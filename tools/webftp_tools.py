"""WebFTP (Web FTP) management tools for Alpacon MCP server."""

import asyncio
import binascii
import contextlib
import os
import secrets
import shlex
import shutil
from collections.abc import AsyncIterator
from http import HTTPStatus
from pathlib import Path
from typing import Annotated, NamedTuple

import httpx
import pybase64
from pydantic import Field, TypeAdapter

from server import TRANSPORT_STDIO
from utils.api_call import http_call_response
from utils.common import (
    DEFAULT_REFUSAL_RENDERING,
    LEGACY_REFUSAL_RENDERING,
    PAGE_DESCRIPTION,
    PAGE_SIZE_DESCRIPTION,
    RefusalRendering,
    build_list_params,
    empty_value_error,
    error_response,
    is_auth_enabled,
    json_records,
    resolve_work_session_id,
    success_response,
    unwrap_http_result,
    validate_response,
)
from utils.decorators import mcp_tool_handler
from utils.error_handler import format_validation_error, validate_file_path
from utils.host_transfer import (
    CommandHidden,
    Failed,
    Refused,
    Stalled,
    TimedOut,
    await_command_handled,
    await_transfer_success,
    deadline_after,
)
from utils.http_client import http_client
from utils.tool_annotations import ADDITIVE, READ_ONLY
from utils.types import (
    OptionalServerId,
    ServerId,
    ToolErrorResponse,
    ToolResponse,
    WorkSessionId,
)
from utils.webftp_shapes import (
    TRANSFER_REQUEST,
    TRANSFER_STATE,
    TransferRequest,
)

# base64 inflates bytes 4/3x; this keeps the decoded upload at 3 MiB even
# though the ASGI layer allows a larger envelope (see #144, design in #275).
_MAX_UPLOAD_CONTENT_BYTES = 3 * 1024 * 1024

_FILE_CONTENT_DESCRIPTION = (
    'Base64-encoded bytes. On streamable-http it is capped at '
    f'{_MAX_UPLOAD_CONTENT_BYTES // (1024 * 1024)} MiB decoded; '
    'use webftp_upload_file in local mode for larger files.'
)
_LOCAL_PATH_DESCRIPTION = 'Absolute path of the local file.'
_REMOTE_PATH_DESCRIPTION = 'Absolute path of the file on the server.'
_BULK_REMOTE_PATHS_DESCRIPTION = (
    'Files or folders on the server; all must share the same parent directory.'
)
_RESOURCE_TYPE_DESCRIPTION = 'file or folder; set "folder" for directories.'

_REMOTE_MODE_ERROR = (
    'This tool reads or writes a local file, which the MCP server cannot reach in remote mode. '
    'Use local mode (stdio), or webftp_upload_content and webftp_download_file, '
    'which work in remote mode.'
)

# API endpoints
_API_SESSIONS = '/api/webftp/sessions/'
_API_UPLOADS = '/api/webftp/uploads/'
_API_DOWNLOADS = '/api/webftp/downloads/'
_API_BULK_UPLOADS = '/api/webftp/uploads/bulk/'
_API_BULK_UPLOAD_TRIGGER = '/api/webftp/uploads/bulk-upload/'
_API_BULK_DOWNLOADS = '/api/webftp/downloads/bulk/'
_API_UPLOAD_STATUS = _API_UPLOADS + '{}/status/'
_API_DOWNLOAD_STATUS = _API_DOWNLOADS + '{}/status/'

# Transfer configuration
_CHUNK_SIZE = 65536
_UPLOAD_CONCURRENCY = 10
_BULK_DOWNLOAD_TIMEOUT = 60.0
_DOWNLOAD_TIMEOUT = int(os.getenv('ALPACON_MCP_WEBFTP_DOWNLOAD_TIMEOUT', '60'))  # s
_DOWNLOAD_POLL_INTERVAL = 1.0
_S3_SUCCESS_CODES = (HTTPStatus.OK, HTTPStatus.CREATED)

# Result statuses
_STATUS_ERROR = 'error'
_UNKNOWN_FILE = 'unknown'

# Type aliases
type _UploadResult = dict[str, str | int | None]

_UPLOAD_SLOTS = TypeAdapter(list[TransferRequest])  # one entry per bulk-created file


class _S3DownloadError(Exception):
    pass


class _LocalSaveError(Exception):
    pass


async def _stream_s3_to_file(
    url: str,
    local_path: str,
    *,
    timeout: float | None = None,
) -> int:
    """Stream a presigned S3 GET to a local file. Returns bytes written."""
    await _ensure_parent_dir(local_path)
    try:
        async with (
            httpx.AsyncClient() as client,
            client.stream('GET', url, timeout=timeout) as response,
        ):
            if response.status_code != HTTPStatus.OK:
                await response.aread()
                raise _S3DownloadError(f'{response.status_code} - {response.text}')
            return await _save_stream(response, local_path)
    except httpx.HTTPError as e:
        raise _S3DownloadError(str(e)) from e


async def _ensure_parent_dir(local_path: str) -> None:
    """Create parent directory for the destination file if needed."""
    dir_name = os.path.dirname(local_path)
    if not dir_name:
        return
    try:
        await asyncio.to_thread(Path(dir_name).mkdir, parents=True, exist_ok=True)
    except OSError as e:
        raise _LocalSaveError(str(e)) from e


async def _save_stream(response: httpx.Response, local_path: str) -> int:
    """Write the body to `local_path`, return bytes written; failure deletes it."""
    try:
        dest_file = await asyncio.to_thread(open, local_path, 'wb')
    except OSError as e:
        raise _LocalSaveError(str(e)) from e
    file_size = 0
    success = False
    try:
        async for chunk in response.aiter_bytes(chunk_size=_CHUNK_SIZE):
            file_size += len(chunk)
            await asyncio.to_thread(dest_file.write, chunk)
        success = True
    except OSError as e:
        raise _LocalSaveError(str(e)) from e
    finally:
        try:
            await asyncio.to_thread(dest_file.close)
        except OSError:
            pass  # don't shadow the original stream error
        if not success:
            try:
                await asyncio.to_thread(os.unlink, local_path)
            except OSError:
                pass  # best-effort partial-file cleanup
    return file_size


async def _aiter_file(path: str, chunk_size: int = _CHUNK_SIZE) -> AsyncIterator[bytes]:
    """Yield file chunks for streaming uploads. Single-shot: not replayable on retry."""
    src_file = await asyncio.to_thread(open, path, 'rb')
    try:
        while chunk := await asyncio.to_thread(src_file.read, chunk_size):
            yield chunk
    finally:
        await asyncio.to_thread(src_file.close)


async def _upload_bytes_to_s3(upload_url: str, data: bytes) -> str | None:
    """PUT bytes to a presigned S3 URL. Returns an error message on failure, None on success."""
    async with httpx.AsyncClient() as client:
        resp = await client.put(upload_url, content=data)
    if resp.status_code not in _S3_SUCCESS_CODES:
        return f'Failed to upload to S3: {resp.status_code} - {resp.text}'
    return None


class _HostDownload(NamedTuple):  # a download the server handed to the host
    file_id: str
    url: str
    command_id: str


def _no_upload_url(request: TransferRequest) -> ToolErrorResponse:
    """The create response carried no upload URL, so no bytes were sent.

    An upcoming Alpacon server release withholds the URL from a token that
    holds neither ``uploaded_file:upload`` nor ``uploaded_file:bulk_upload``;
    current servers always return it.
    """
    return error_response(
        'Upload request created, but the server returned no upload_url, so no '
        'file content was sent. The token most likely lacks the '
        'uploaded_file:upload scope.',
        upload_id=request.get('id'),
    )


def _download_failed(reason: str, *, file_id: str) -> ToolErrorResponse:
    return error_response(
        f'Server failed to process download: {reason}',
        file_id=file_id,
        code='download_failed',
    )


def _host_download(request: TransferRequest) -> _HostDownload | ToolErrorResponse:
    file_id = request['id']
    if not (url := request.get('download_url')):
        return _download_failed(
            'the download request returned no URL; the token most likely lacks '
            'the WebFTP download scope',
            file_id=file_id,
        )
    if not (command_id := request.get('command')):
        return _download_failed(
            'the download request returned no command', file_id=file_id
        )
    return _HostDownload(file_id, url, command_id)


def _download_stalled(
    outcome: Stalled,
    poll_message: str,
    download: _HostDownload,
    *,
    workspace: str,
    region: str,
    remote: bool,
    rendering: RefusalRendering = DEFAULT_REFUSAL_RENDERING,
) -> ToolErrorResponse:
    file_id = download.file_id
    match outcome:
        case Refused(response):
            refused = unwrap_http_result(
                response,
                rendering,
                default_message=poll_message,
                file_id=file_id,
                region=region,
                workspace=workspace,
            )
            return refused or _download_failed(poll_message, file_id=file_id)
        case Failed(reason):
            return _download_failed(
                reason or 'the host refused the download', file_id=file_id
            )
        case TimedOut():
            message = (
                'Download timed out waiting for server. '
                f'Use webftp_check_status("{file_id}", "download", workspace="{workspace}", region="{region}") to poll manually.'
            )
            if not remote:
                return error_response(message, file_id=file_id, code='download_timeout')
            return error_response(  # the transfer may still land
                message
                + ' Once it reports the download completed, fetch download_url.',
                file_id=file_id,
                code='download_timeout',
                download_url=download.url,
            )


async def _download_ready(
    download: _HostDownload, *, region: str, workspace: str, token: str, remote: bool
) -> ToolErrorResponse | None:
    """None once the server reports the file is behind the presigned URL."""
    deadline = deadline_after(_DOWNLOAD_TIMEOUT)
    command = await await_command_handled(
        download.command_id,
        region=region,
        workspace=workspace,
        token=token,
        deadline=deadline,
        interval=_DOWNLOAD_POLL_INTERVAL,
    )
    if command is not None and not isinstance(command, CommandHidden):
        return _download_stalled(
            command,
            'Failed to poll the download command',
            download,
            workspace=workspace,
            region=region,
            remote=remote,
            rendering=LEGACY_REFUSAL_RENDERING,
        )
    if transfer := await await_transfer_success(
        _API_DOWNLOAD_STATUS.format(download.file_id),
        region=region,
        workspace=workspace,
        token=token,
        deadline=deadline,
        interval=_DOWNLOAD_POLL_INTERVAL,
    ):
        return _download_stalled(
            transfer,
            'Failed to poll download status',
            download,
            workspace=workspace,
            region=region,
            remote=remote,
        )
    return None


def _create_part(part_path: str, local_file_path: str) -> None:
    # Owner-only beside an existing file, whose mode it takes on at the move.
    mode = 0o600 if os.path.lexists(local_file_path) else 0o666
    try:
        os.close(os.open(part_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode))
    except OSError as e:
        raise _LocalSaveError(str(e)) from e


def _move_into_place(part_path: str, local_file_path: str) -> None:
    with contextlib.suppress(FileNotFoundError):  # an existing file keeps its mode
        shutil.copymode(local_file_path, part_path)
    os.replace(part_path, local_file_path)


async def _discard(path: str) -> None:
    try:
        await asyncio.to_thread(os.unlink, path)
    except OSError:
        pass  # already gone, or best-effort cleanup


async def _download_remote_mode(
    *,
    server_id: str,
    remote_file_path: str,
    resource_type: str,
    workspace: str,
    region: str,
    username: str | None,
    work_session_id: str | None,
    token: str,
) -> ToolResponse:
    """Handle webftp_download_file in remote mode: wait for the host, return presigned URL."""
    file_name = os.path.basename(remote_file_path)
    if resource_type == 'folder':
        file_name += '.zip'

    download_data: dict[str, object] = {
        'server': server_id,
        'path': remote_file_path,
        'name': file_name,
        'resource_type': resource_type,
    }
    if username:
        download_data['username'] = username
    if ws_id := resolve_work_session_id(work_session_id):
        download_data['work_session'] = ws_id

    result = await http_client.post(
        region=region,
        workspace=workspace,
        endpoint=_API_DOWNLOADS,
        token=token,
        data=download_data,
    )

    if err := unwrap_http_result(
        result,
        default_message='Failed to create download request',
        server_id=server_id,
        region=region,
        workspace=workspace,
    ):
        return err

    download = _host_download(validate_response(TRANSFER_REQUEST, result))
    if not isinstance(download, _HostDownload):
        return download
    if failed := await _download_ready(
        download, region=region, workspace=workspace, token=token, remote=True
    ):
        return failed

    return success_response(
        message=f'File ready for download: {file_name}',
        data=result,
        server_id=server_id,
        remote_file_path=remote_file_path,
        resource_type=resource_type,
        download_url=download.url,
        expires_in='24 hours',
        tip=f'curl -o {shlex.quote(file_name)} {shlex.quote(download.url)}',
        region=region,
        workspace=workspace,
    )


@mcp_tool_handler(
    description='Create a new WebFTP file transfer session on a server. Returns session ID and connection details. When to use: advanced session management. For simple file transfers, use webftp_upload_file or webftp_download_file directly. Related: webftp_sessions_list (view sessions), webftp_upload_file, webftp_download_file, work_session_create (create a Work Session).',
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'webftp session create file transfer'},
)
async def webftp_session_create(
    server_id: ServerId,
    workspace: str,
    username: str | None = None,
    work_session_id: WorkSessionId = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Create a new WebFTP session."""
    token = kwargs.get('token')

    session_data = {'server': server_id}
    if username:
        session_data['username'] = username
    if ws_id := resolve_work_session_id(work_session_id):
        session_data['work_session'] = ws_id

    result = await http_client.post(
        region=region,
        workspace=workspace,
        endpoint=_API_SESSIONS,
        token=token,
        data=session_data,
    )

    if err := unwrap_http_result(
        result,
        default_message='Failed to create WebFTP session',
        server_id=server_id,
        region=region,
        workspace=workspace,
    ):
        return err

    return success_response(
        data=result,
        server_id=server_id,
        username=username,
        region=region,
        workspace=workspace,
    )


@mcp_tool_handler(
    description='List active and past WebFTP file transfer sessions in a workspace. Filterable by server ID. When to use: checking which file transfer sessions are currently open. Results are paginated: compare the response `count` against the number of `results` and follow the `next` page number to see every session. Related: webftp_session_create (create new session).',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'webftp sessions list active file transfer'},
)
async def webftp_sessions_list(
    workspace: str,
    server_id: OptionalServerId = None,
    region: str = '',
    page: Annotated[
        int | None, Field(strict=True, description=PAGE_DESCRIPTION)
    ] = None,
    page_size: Annotated[int | None, Field(description=PAGE_SIZE_DESCRIPTION)] = None,
    **kwargs: str,
) -> ToolResponse:
    """Get list of WebFTP sessions."""
    token = kwargs.get('token')

    params = build_list_params(page=page, page_size=page_size, server=server_id)

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=_API_SESSIONS,
        token=token,
        params=params,
        default_message='Failed to list WebFTP sessions',
        server_id=server_id,
    )


@mcp_tool_handler(
    description='Upload a local file to a remote server. Reads the local file, transfers it via S3 presigned URL, and places it at the specified remote path on the server. In remote mode (ALPACON_MCP_AUTH_ENABLED=true) the MCP server cannot reach your local filesystem, so this returns error code remote_mode_unsupported; use webftp_upload_content instead. When to use: transferring a single file to a server. To run a script on the server, do not upload it first: execute_file with write_file=true uploads and runs it in one call. Related: webftp_bulk_upload (multiple files), webftp_download_file (download from server), webftp_uploads_list (check upload history), work_session_create (create a Work Session).',
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'file upload transfer scp sftp send server'},
)
async def webftp_upload_file(
    server_id: ServerId,
    local_file_path: Annotated[str, Field(description=_LOCAL_PATH_DESCRIPTION)],
    remote_file_path: Annotated[str, Field(description=_REMOTE_PATH_DESCRIPTION)],
    workspace: str,
    username: str | None = None,
    work_session_id: WorkSessionId = None,
    region: str = '',
    allow_overwrite: bool = True,
    **kwargs: str,
) -> ToolResponse:
    """Upload a local file to a server via S3 presigned URL."""
    token = kwargs.get('token')

    if is_auth_enabled():
        return error_response(_REMOTE_MODE_ERROR, code='remote_mode_unsupported')

    if not validate_file_path(local_file_path):
        return format_validation_error('local_file_path', local_file_path)
    if not validate_file_path(remote_file_path):
        return format_validation_error('remote_file_path', remote_file_path)

    try:
        file_content = await asyncio.to_thread(Path(local_file_path).read_bytes)
    except FileNotFoundError:
        return error_response(f'Local file not found: {local_file_path}')
    except Exception as e:
        return error_response(f'Failed to read local file: {str(e)}')

    upload_data = {
        'server': server_id,
        'name': os.path.basename(remote_file_path),
        'path': remote_file_path,
        'allow_overwrite': allow_overwrite,
    }
    if username:
        upload_data['username'] = username
    if ws_id := resolve_work_session_id(work_session_id):
        upload_data['work_session'] = ws_id

    result = await http_client.post(
        region=region,
        workspace=workspace,
        endpoint=_API_UPLOADS,
        token=token,
        data=upload_data,
    )

    if http_err := unwrap_http_result(
        result,
        default_message='Failed to create upload request',
        server_id=server_id,
        region=region,
        workspace=workspace,
    ):
        return http_err

    request = validate_response(TRANSFER_REQUEST, result)
    upload_url = request.get('upload_url')
    if not upload_url:
        return _no_upload_url(request)
    err = await _upload_bytes_to_s3(upload_url, file_content)
    if err:
        return error_response(err, upload_url=upload_url)

    upload_id = request['id']
    upload_trigger = await http_client.get(
        region=region,
        workspace=workspace,
        endpoint=f'{_API_UPLOADS}{upload_id}/upload/',
        token=token,
    )

    if trigger_err := unwrap_http_result(
        upload_trigger,
        default_message='File uploaded to S3 but server processing trigger failed',
        server_id=server_id,
        region=region,
        workspace=workspace,
    ):
        return trigger_err

    return success_response(
        message='File uploaded successfully and processed by server',
        data=result,
        server_id=server_id,
        local_file_path=local_file_path,
        remote_file_path=remote_file_path,
        file_size=len(file_content),
        upload_url=upload_url,
        download_url=request.get('download_url'),
        region=region,
        workspace=workspace,
    )


@mcp_tool_handler(
    description=(
        'Upload file content to a remote server using base64-encoded bytes. '
        'Use this when you have the file content directly rather than a local file path. '
        'Suitable for: remote mode (streamable-http), Claude Desktop file attachments, '
        'or when Claude Code reads a file with its Read tool. '
        'To run a script on the server, do not upload it first: execute_file '
        'with write_file=true uploads and runs it in one call. '
        'Related: webftp_upload_file (local path), webftp_download_file.'
    ),
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'file upload content base64 remote mode attach'},
)
async def webftp_upload_content(
    server_id: ServerId,
    file_content: Annotated[str, Field(description=_FILE_CONTENT_DESCRIPTION)],
    remote_file_path: str,
    workspace: str,
    file_name: str | None = None,
    username: str | None = None,
    work_session_id: WorkSessionId = None,
    region: str = '',
    allow_overwrite: bool = True,
    **kwargs: str,
) -> ToolResponse:
    """Non-stdio transports cap decoded `file_content` at 3 MiB (content_too_large);
    use webftp_upload_file in local mode for larger files."""
    token = kwargs.get('token')

    try:
        raw_bytes = await asyncio.to_thread(
            pybase64.b64decode, file_content, validate=True
        )
    except binascii.Error as exc:
        return error_response(f'Invalid base64 content: {exc}', code='invalid_content')

    # Only streamable-http carries the SDK body cap this works around. An unset
    # transport means a caller outside prepare(), and fails closed.
    transport = os.environ.get('ALPACON_MCP_TRANSPORT', '')
    if transport != TRANSPORT_STDIO and len(raw_bytes) > _MAX_UPLOAD_CONTENT_BYTES:
        return error_response(
            f'File content exceeds the {_MAX_UPLOAD_CONTENT_BYTES} byte '
            f'(3 MiB) limit for webftp_upload_content; got {len(raw_bytes)} bytes. '
            'Use webftp_upload_file in local mode for larger files.',
            code='content_too_large',
            limit_bytes=_MAX_UPLOAD_CONTENT_BYTES,
            content_bytes=len(raw_bytes),
        )

    if not validate_file_path(remote_file_path):
        return format_validation_error('remote_file_path', remote_file_path)

    name = file_name or os.path.basename(remote_file_path)

    upload_data: dict[str, object] = {
        'server': server_id,
        'name': name,
        'path': remote_file_path,
        'allow_overwrite': allow_overwrite,
    }
    if username:
        upload_data['username'] = username
    if ws_id := resolve_work_session_id(work_session_id):
        upload_data['work_session'] = ws_id

    result = await http_client.post(
        region=region,
        workspace=workspace,
        endpoint=_API_UPLOADS,
        token=token,
        data=upload_data,
    )

    if http_err := unwrap_http_result(
        result,
        default_message='Failed to create upload request',
        server_id=server_id,
        region=region,
        workspace=workspace,
    ):
        return http_err

    request = validate_response(TRANSFER_REQUEST, result)
    upload_url = request.get('upload_url')
    if not upload_url:
        return _no_upload_url(request)
    err = await _upload_bytes_to_s3(upload_url, raw_bytes)
    if err:
        return error_response(err, upload_url=upload_url)

    upload_id = request['id']
    upload_trigger = await http_client.get(
        region=region,
        workspace=workspace,
        endpoint=f'{_API_UPLOADS}{upload_id}/upload/',
        token=token,
    )

    if trigger_err := unwrap_http_result(
        upload_trigger,
        default_message='Content uploaded to S3 but server processing trigger failed',
        server_id=server_id,
        region=region,
        workspace=workspace,
    ):
        return trigger_err

    return success_response(
        message='File content uploaded successfully and processed by server',
        data=result,
        server_id=server_id,
        remote_file_path=remote_file_path,
        file_size=len(raw_bytes),
        upload_url=upload_url,
        region=region,
        workspace=workspace,
    )


@mcp_tool_handler(
    description=(
        'Download a file or folder from a remote server. '
        'Waits until the host reports the file transferred, up to '
        'ALPACON_MCP_WEBFTP_DOWNLOAD_TIMEOUT seconds (default 60); a failed '
        'transfer returns error code download_failed, and one still running '
        'when the wait ends returns download_timeout; in remote mode that error '
        'carries download_url, to fetch once webftp_check_status reports the '
        'download completed. '
        'In local mode: saves to local_file_path, leaving an existing file '
        'there untouched when the download fails. '
        'In remote mode (streamable-http): returns a presigned download URL valid for 24 hours—'
        'open it in a browser or run the curl command in the response. '
        'For folders, content is packaged as a ZIP archive. '
        'Related: webftp_bulk_download (multiple files as ZIP), '
        'webftp_upload_file (upload to server), '
        'webftp_downloads_list (check download history), '
        'work_session_create (create a Work Session).'
    ),
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'file download transfer get retrieve server'},
)
async def webftp_download_file(
    server_id: ServerId,
    remote_file_path: str,
    workspace: str,
    local_file_path: str | None = None,
    resource_type: Annotated[
        str, Field(description=_RESOURCE_TYPE_DESCRIPTION)
    ] = 'file',
    username: str | None = None,
    work_session_id: WorkSessionId = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Download a file or folder from a server via S3 presigned URL."""
    token = kwargs.get('token')
    if not isinstance(token, str) or not token:
        raise RuntimeError('token must be injected by mcp_tool_handler')

    if not validate_file_path(remote_file_path):
        return format_validation_error('remote_file_path', remote_file_path)

    if is_auth_enabled():
        return await _download_remote_mode(
            server_id=server_id,
            remote_file_path=remote_file_path,
            resource_type=resource_type,
            workspace=workspace,
            region=region,
            username=username,
            work_session_id=work_session_id,
            token=token,
        )

    if local_file_path is None:
        return error_response('local_file_path is required in local mode')
    if not validate_file_path(local_file_path):
        return format_validation_error('local_file_path', local_file_path)

    file_name = os.path.basename(remote_file_path)
    if resource_type == 'folder':
        file_name += '.zip'

    download_data = {
        'server': server_id,
        'path': remote_file_path,
        'name': file_name,
        'resource_type': resource_type,
    }

    if username:
        download_data['username'] = username
    if ws_id := resolve_work_session_id(work_session_id):
        download_data['work_session'] = ws_id

    result = await http_client.post(
        region=region,
        workspace=workspace,
        endpoint=_API_DOWNLOADS,
        token=token,
        data=download_data,
    )

    if err := unwrap_http_result(
        result,
        default_message='Failed to create download request',
        server_id=server_id,
        region=region,
        workspace=workspace,
    ):
        return err

    download = _host_download(validate_response(TRANSFER_REQUEST, result))
    if not isinstance(download, _HostDownload):
        return download
    if failed := await _download_ready(
        download, region=region, workspace=workspace, token=token, remote=False
    ):
        return failed

    # The file lands under a temporary name, so a failed fetch never
    # replaces what is already at local_file_path.
    part_path = f'{local_file_path}.{secrets.token_hex(4)}.part'
    try:
        try:
            await _ensure_parent_dir(local_file_path)
            await asyncio.to_thread(_create_part, part_path, local_file_path)
            file_size = await _stream_s3_to_file(
                download.url, part_path, timeout=_DOWNLOAD_TIMEOUT
            )
        except _S3DownloadError as e:
            return error_response(
                f'Failed to download from S3: {e}', download_url=download.url
            )
        except _LocalSaveError as e:
            return error_response(f'Failed to save file locally: {e}')
        try:
            await asyncio.to_thread(_move_into_place, part_path, local_file_path)
        except OSError as e:
            return error_response(f'Failed to save file locally: {e}')
    finally:
        await _discard(part_path)

    return success_response(
        message=f'File downloaded successfully from {resource_type}: {remote_file_path}',
        data=result,
        server_id=server_id,
        remote_file_path=remote_file_path,
        local_file_path=local_file_path,
        resource_type=resource_type,
        file_size=file_size,
        download_url=download.url,
        region=region,
        workspace=workspace,
    )


@mcp_tool_handler(
    description='List file upload history showing filenames, sizes, timestamps, and transfer status. Filterable by server ID. When to use: verifying past uploads or checking upload progress. Results are paginated: compare the response `count` against the number of `results` and follow the `next` page number to see every upload. Related: webftp_upload_file (upload files), webftp_check_status (check specific transfer), list_webftp_logs (audit trail).',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'webftp uploads history list files'},
)
async def webftp_uploads_list(
    workspace: str,
    server_id: OptionalServerId = None,
    region: str = '',
    page: Annotated[
        int | None, Field(strict=True, description=PAGE_DESCRIPTION)
    ] = None,
    page_size: Annotated[int | None, Field(description=PAGE_SIZE_DESCRIPTION)] = None,
    **kwargs: str,
) -> ToolResponse:
    """List uploaded files (upload history)."""
    token = kwargs.get('token')

    params = build_list_params(page=page, page_size=page_size, server=server_id)

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=_API_UPLOADS,
        token=token,
        params=params,
        default_message='Failed to list uploads',
        server_id=server_id,
    )


@mcp_tool_handler(
    description='List file download history showing filenames, sizes, timestamps, and transfer status. Filterable by server ID. When to use: verifying past downloads or checking download progress. Results are paginated: compare the response `count` against the number of `results` and follow the `next` page number to see every download. Related: webftp_download_file (download files), webftp_check_status (check specific transfer), list_webftp_logs (audit trail).',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'webftp downloads history list files'},
)
async def webftp_downloads_list(
    workspace: str,
    server_id: OptionalServerId = None,
    region: str = '',
    page: Annotated[
        int | None, Field(strict=True, description=PAGE_DESCRIPTION)
    ] = None,
    page_size: Annotated[int | None, Field(description=PAGE_SIZE_DESCRIPTION)] = None,
    **kwargs: str,
) -> ToolResponse:
    """List download requests (download history)."""
    token = kwargs.get('token')

    params = build_list_params(page=page, page_size=page_size, server=server_id)

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=_API_DOWNLOADS,
        token=token,
        params=params,
        default_message='Failed to list downloads',
        server_id=server_id,
    )


@mcp_tool_handler(
    description='Upload multiple local files to a remote server in a single operation. All files are placed in the same destination directory. Uses S3 presigned URLs with concurrent uploads. In remote mode (ALPACON_MCP_AUTH_ENABLED=true) the MCP server cannot reach your local filesystem, so this returns error code remote_mode_unsupported; use webftp_upload_content instead. When to use: uploading several files at once (more efficient than repeated webftp_upload_file calls). To run a script on the server, do not upload it first: execute_file with write_file=true uploads and runs it in one call. Related: webftp_upload_file (single file), webftp_bulk_download (download multiple), work_session_create (create a Work Session). Note: All files go to the same remote directory.',
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'bulk upload multiple files batch transfer'},
)
async def webftp_bulk_upload(
    server_id: ServerId,
    local_file_paths: list[str],
    remote_directory: str,
    workspace: str,
    username: str | None = None,
    work_session_id: WorkSessionId = None,
    region: str = '',
    allow_overwrite: bool = True,
    **kwargs: str,
) -> ToolResponse:
    """Upload multiple files to a server using bulk WebFTP API."""
    token = kwargs.get('token')

    if is_auth_enabled():
        return error_response(_REMOTE_MODE_ERROR, code='remote_mode_unsupported')

    if not local_file_paths:
        return empty_value_error('local_file_paths')

    for path in local_file_paths:
        if not validate_file_path(path):
            return format_validation_error('local_file_paths', path)
        if not await asyncio.to_thread(Path(path).is_file):
            return error_response(f'Local file is not a regular file: {path}')
        if not await asyncio.to_thread(os.access, path, os.R_OK):
            return error_response(f'Local file is not readable: {path}')
    if not validate_file_path(remote_directory):
        return format_validation_error('remote_directory', remote_directory)

    file_names = [os.path.basename(p) for p in local_file_paths]
    bulk_data: dict[str, object] = {
        'server': server_id,
        'path': remote_directory,
        'names': file_names,
        'allow_overwrite': allow_overwrite,
    }
    if username:
        bulk_data['username'] = username
    if ws_id := resolve_work_session_id(work_session_id):
        bulk_data['work_session'] = ws_id

    result = await http_client.post(
        region=region,
        workspace=workspace,
        endpoint=_API_BULK_UPLOADS,
        token=token,
        data=bulk_data,
    )

    if err := unwrap_http_result(
        result,
        default_message='Failed to create bulk upload request',
        server_id=server_id,
        region=region,
        workspace=workspace,
    ):
        return err

    upload_items = validate_response(
        _UPLOAD_SLOTS, json_records(result, single_object_as_record=True)
    )
    file_ids = [item['id'] for item in upload_items if item['id']]

    semaphore = asyncio.Semaphore(_UPLOAD_CONCURRENCY)

    async def _upload_one(
        client: httpx.AsyncClient,
        idx: int,
        item: TransferRequest,
    ) -> _UploadResult:
        upload_url = item.get('upload_url')
        file_id = item['id']
        name = file_names[idx] if idx < len(file_names) else _UNKNOWN_FILE

        if not upload_url or idx >= len(local_file_paths):
            return {'file': name, 'status': 'created', 'file_id': file_id}

        async with semaphore:
            try:
                resp = await client.put(
                    upload_url,
                    content=_aiter_file(local_file_paths[idx]),
                )
                file_size = (
                    await asyncio.to_thread(os.stat, local_file_paths[idx])
                ).st_size
                return {
                    'file': name,
                    'status': 'uploaded'
                    if resp.status_code in _S3_SUCCESS_CODES
                    else 'failed',
                    'file_id': file_id,
                    'size': file_size,
                }
            except Exception as e:
                return {'file': name, 'status': _STATUS_ERROR, 'message': str(e)}

    async with httpx.AsyncClient() as client:
        raw_results = await asyncio.gather(
            *[_upload_one(client, idx, item) for idx, item in enumerate(upload_items)],
            return_exceptions=True,
        )
    upload_results: list[_UploadResult] = []
    for idx, gathered in enumerate(raw_results):
        if isinstance(gathered, BaseException):
            if not isinstance(gathered, Exception):
                raise gathered
            upload_results.append(
                {
                    'file': file_names[idx] if idx < len(file_names) else _UNKNOWN_FILE,
                    'status': _STATUS_ERROR,
                    'message': str(gathered),
                }
            )
        else:
            upload_results.append(gathered)

    if file_ids:
        trigger_result = await http_client.post(
            region=region,
            workspace=workspace,
            endpoint=_API_BULK_UPLOAD_TRIGGER,
            token=token,
            data={'ids': file_ids},
        )
        if trigger_err := unwrap_http_result(
            trigger_result,
            default_message='Files uploaded but bulk processing trigger failed',
            server_id=server_id,
            region=region,
            workspace=workspace,
        ):
            return trigger_err

    successful = sum(
        1 for r in upload_results if r['status'] in ['uploaded', 'created']
    )

    return success_response(
        message=f'Bulk upload completed: {successful}/{len(local_file_paths)} files',
        data=upload_results,
        server_id=server_id,
        remote_directory=remote_directory,
        total_files=len(local_file_paths),
        successful_count=successful,
        failed_count=len(local_file_paths) - successful,
        region=region,
        workspace=workspace,
    )


@mcp_tool_handler(
    description='Download multiple files or folders from a remote server as a single ZIP archive. In remote mode (ALPACON_MCP_AUTH_ENABLED=true) the MCP server cannot reach your local filesystem, so this returns error code remote_mode_unsupported; use webftp_download_file per file instead. When to use: downloading several files at once. Related: webftp_download_file (single file), webftp_bulk_upload (upload multiple), webftp_check_status (poll if still processing), work_session_create (create a Work Session). Note: If ZIP is not ready, poll with webftp_check_status then retry.',
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'bulk download multiple files zip archive batch'},
)
async def webftp_bulk_download(
    server_id: ServerId,
    remote_paths: Annotated[
        list[str], Field(description=_BULK_REMOTE_PATHS_DESCRIPTION)
    ],
    local_file_path: str,
    workspace: str,
    username: str | None = None,
    work_session_id: WorkSessionId = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Download multiple files/folders as a ZIP archive."""
    token = kwargs.get('token')

    if is_auth_enabled():
        return error_response(_REMOTE_MODE_ERROR, code='remote_mode_unsupported')

    if not remote_paths:
        return empty_value_error('remote_paths')

    for path in remote_paths:
        if not validate_file_path(path):
            return format_validation_error('remote_paths', path)
    if not validate_file_path(local_file_path):
        return format_validation_error('local_file_path', local_file_path)

    if len(remote_paths) > 1:
        base_dir = os.path.dirname(remote_paths[0])
        for path in remote_paths[1:]:
            if os.path.dirname(path) != base_dir:
                return error_response(
                    'All remote_paths must share the same parent directory',
                    remote_paths=remote_paths,
                )

    download_data: dict[str, object] = {
        'server': server_id,
        'path': remote_paths,
    }
    if username:
        download_data['username'] = username
    if ws_id := resolve_work_session_id(work_session_id):
        download_data['work_session'] = ws_id

    result = await http_client.post(
        region=region,
        workspace=workspace,
        endpoint=_API_BULK_DOWNLOADS,
        token=token,
        data=download_data,
    )

    if err := unwrap_http_result(
        result,
        default_message='Failed to create bulk download request',
        server_id=server_id,
        region=region,
        workspace=workspace,
    ):
        return err

    download_url = validate_response(TRANSFER_REQUEST, result).get('download_url')
    if download_url:
        try:
            file_size = await _stream_s3_to_file(
                download_url, local_file_path, timeout=_BULK_DOWNLOAD_TIMEOUT
            )
        except _S3DownloadError as e:
            return error_response(
                f'Failed to download from S3: {e}',
                download_url=download_url,
            )
        except _LocalSaveError as e:
            return error_response(f'Failed to save file locally: {e}')

        return success_response(
            message=f'Bulk download completed: {len(remote_paths)} items saved as ZIP',
            data=result,
            server_id=server_id,
            remote_paths=remote_paths,
            local_file_path=local_file_path,
            file_size=file_size,
            download_url=download_url,
            region=region,
            workspace=workspace,
        )
    else:
        return success_response(
            message='Bulk download request created (file processing in progress)',
            data=result,
            server_id=server_id,
            remote_paths=remote_paths,
            region=region,
            workspace=workspace,
        )


@mcp_tool_handler(
    description='Check the transfer status of a WebFTP upload or download operation. Returns whether the transfer is still in progress, succeeded, or failed. When to use: polling for completion after webftp_bulk_download or other async file transfers. Related: webftp_bulk_download, webftp_upload_file.',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'webftp transfer status check poll progress'},
)
async def webftp_check_status(
    file_id: str,
    transfer_type: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Check status of a WebFTP file transfer."""
    token = kwargs.get('token')

    endpoint_map = {
        'upload': _API_UPLOAD_STATUS.format(file_id),
        'download': _API_DOWNLOAD_STATUS.format(file_id),
    }

    if transfer_type not in endpoint_map:
        return error_response(
            f'Invalid transfer_type: {transfer_type}. Must be "upload" or "download".'
        )

    result = await http_client.get(
        region=region,
        workspace=workspace,
        endpoint=endpoint_map[transfer_type],
        token=token,
    )

    if err := unwrap_http_result(
        result,
        default_message='Failed to check transfer status',
        file_id=file_id,
        region=region,
        workspace=workspace,
    ):
        return err

    state = validate_response(TRANSFER_STATE, result)
    transfer_state = state.get('success')
    if transfer_state is True:
        message = f'{transfer_type.capitalize()} completed'
    elif transfer_state is False:
        message = f'{transfer_type.capitalize()} failed'
        if server_message := state.get('message'):
            message = f'{message}: {server_message}'
    else:
        message = f'{transfer_type.capitalize()} still in progress; check again shortly'

    return success_response(
        message=message,
        data=result,
        file_id=file_id,
        transfer_type=transfer_type,
        region=region,
        workspace=workspace,
    )
