"""WebFTP (Web FTP) management tools for Alpacon MCP server."""

import asyncio
import binascii
import contextlib
import os
import secrets
import shutil
from collections import Counter
from http import HTTPStatus
from pathlib import Path
from typing import Annotated

import httpx
import pybase64
from pydantic import Field, TypeAdapter, ValidationError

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
    is_http_error,
    json_records,
    resolve_work_session_id,
    success_response,
    unwrap_http_result,
    validate_response,
)
from utils.decorators import mcp_tool_handler
from utils.env import parse_env_int
from utils.error_handler import format_validation_error, validate_file_path
from utils.host_transfer import (
    CommandHidden,
    Failed,
    FetchLink,
    Refused,
    Stalled,
    TimedOut,
    await_command_handled,
    await_download_ready,
    await_transfer_success,
    deadline_after,
    fetch_link,
    missing_status_scope,
    read_transfer_status,
    transfer_failure,
)
from utils.http_client import http_client
from utils.tool_annotations import ADDITIVE, READ_ONLY
from utils.types import (
    JsonValue,
    OptionalServerId,
    ServerId,
    ToolErrorResponse,
    ToolResponse,
    WorkSessionId,
)
from utils.webftp_shapes import (
    TRANSFER_MESSAGES,
    TRANSFER_REQUEST,
    TRANSFER_STATE,
    UPLOAD_TRIGGER,
    TransferId,
    TransferRequest,
    TransferState,
    settled_data,
    transfer_data,
)
from utils.webftp_storage import (
    DownloadVerifier,
    StorageError,
    declarations,
    put_bytes,
    put_object,
    storage_client,
    storage_failure,
    upload_target,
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
_DOWNLOAD_TIMEOUT_ENV = 'ALPACON_MCP_WEBFTP_DOWNLOAD_TIMEOUT'
_DOWNLOAD_TIMEOUT = parse_env_int(  # s
    _DOWNLOAD_TIMEOUT_ENV, os.getenv(_DOWNLOAD_TIMEOUT_ENV), 60
)
_DOWNLOAD_POLL_INTERVAL = 1.0
_UPLOAD_TIMEOUT = 60.0

# Result statuses
_STATUS_ERROR = 'error'

# Type aliases
type _UploadResult = dict[str, object]

_TRANSFER_ID = TypeAdapter(TransferId)
_UPLOAD_SLOTS = TypeAdapter(list[TransferRequest])  # one entry per bulk-created file


class _S3DownloadError(Exception):
    pass


class _LocalSaveError(Exception):
    pass


async def _stream_s3_to_file(
    url: str,
    local_path: str,
    *,
    verifier: DownloadVerifier,
    timeout: float | None = None,
) -> int:
    """Stream the signed GET to a temporary file and return the byte count received."""
    await _ensure_parent_dir(local_path)
    try:
        async with (
            storage_client(url) as client,
            client.stream('GET', url, timeout=timeout) as response,
        ):
            if response.status_code != HTTPStatus.OK:
                await response.aread()
                raise _S3DownloadError(storage_failure(response))
            return await _save_stream(response, local_path, verifier)
    except StorageError as e:
        raise _S3DownloadError(str(e)) from None


async def _ensure_parent_dir(local_path: str) -> None:
    """Create parent directory for the destination file if needed."""
    dir_name = os.path.dirname(local_path)
    if not dir_name:
        return
    try:
        await asyncio.to_thread(Path(dir_name).mkdir, parents=True, exist_ok=True)
    except OSError as e:
        raise _LocalSaveError(str(e)) from e


async def _save_stream(
    response: httpx.Response, local_path: str, verifier: DownloadVerifier
) -> int:
    """Return bytes received and discard partial files, including oversized ones."""
    try:
        dest_file = await asyncio.to_thread(open, local_path, 'wb')
    except OSError as e:
        raise _LocalSaveError(str(e)) from e
    file_size = 0
    success = False
    try:
        async for chunk in response.aiter_bytes(chunk_size=_CHUNK_SIZE):
            file_size += len(chunk)
            if verifier.exceeds_size(file_size):
                return file_size
            verifier.update(chunk)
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


def _download_failed(reason: str, *, file_id: str) -> ToolErrorResponse:
    return error_response(
        f'Server failed to process download: {reason}',
        file_id=file_id,
        code='download_failed',
    )


def _download_stalled(
    outcome: Stalled,
    poll_message: str,
    file_id: str,
    *,
    workspace: str,
    region: str,
    rendering: RefusalRendering = DEFAULT_REFUSAL_RENDERING,
) -> ToolErrorResponse:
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
        case Failed(reason, code):
            if code:
                return error_response(
                    reason or 'Download failed',
                    error_code=code,
                    file_id=file_id,
                    code='download_failed',
                )
            return _download_failed(
                reason or 'the host refused the download', file_id=file_id
            )
        case TimedOut(status_scope_missing=True):
            return error_response(
                'Download timed out waiting for the transfer command. '
                f'Call webftp_download_link(file_id="{file_id}", workspace="{workspace}", '
                f'region="{region}") later to check completion and get the link.',
                file_id=file_id,
                code='download_timeout',
            )
        case TimedOut():
            return error_response(
                'Download timed out waiting for server. '
                f'Use webftp_check_status("{file_id}", "download", workspace="{workspace}", region="{region}") to poll manually. '
                'Once ready, call webftp_download_link with the same file_id.',
                file_id=file_id,
                code='download_timeout',
            )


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


async def _save_download(
    download: TransferRequest,
    state: TransferState,
    local_file_path: str,
    *,
    bulk: bool,
    region: str,
    workspace: str,
    token: str | None,
) -> int | ToolResponse:
    """
    Fetch a ready transfer beside its destination, verify it and move it into place.
    Returns the byte count or an error response; a failure leaves the destination as is.
    """
    file_id = download['id']
    part_path = f'{local_file_path}.{secrets.token_hex(4)}.part'
    try:
        await _ensure_parent_dir(local_file_path)
        await asyncio.to_thread(_create_part, part_path, local_file_path)
    except _LocalSaveError as exc:
        return error_response(f'Failed to save file locally: {exc}', file_id=file_id)
    try:
        link = await fetch_link(
            download, region=region, workspace=workspace, token=token
        )
        if not isinstance(link, FetchLink):
            return link
        verifier = DownloadVerifier(state)
        file_size = await _stream_s3_to_file(
            link.url,
            part_path,
            verifier=verifier,
            timeout=_BULK_DOWNLOAD_TIMEOUT if bulk else _DOWNLOAD_TIMEOUT,
        )
        if reason := verifier.mismatch(
            file_size,
            file_id=file_id,
            tool='webftp_bulk_download' if bulk else 'webftp_download_file',
        ):
            return error_response(
                reason,
                code='download_failed',
                error_code='webftp_checksum_mismatch',
                file_id=file_id,
            )
        await asyncio.to_thread(_move_into_place, part_path, local_file_path)
        return file_size
    except _S3DownloadError as exc:
        return error_response(f'Failed to download from S3: {exc}', file_id=file_id)
    except (_LocalSaveError, OSError) as exc:
        return error_response(f'Failed to save file locally: {exc}', file_id=file_id)
    finally:
        await _discard(part_path)


async def _finish_download(
    result: JsonValue,
    *,
    server_id: str,
    workspace: str,
    region: str,
    token: str | None,
    local_file_path: str | None,
    remote_paths: list[str] | None = None,
    **context: object,
) -> ToolResponse:
    download = validate_response(TRANSFER_REQUEST, result)
    file_id = download['id']
    deadline = deadline_after(_DOWNLOAD_TIMEOUT)
    if download.get('download_link_path') is None:
        if not download.get('download_url'):
            if remote_paths is not None:
                return success_response(
                    message='Bulk download request created (file processing in progress)',
                    data=result,
                    server_id=server_id,
                    remote_paths=remote_paths,
                    region=region,
                    workspace=workspace,
                )
            return _download_failed(
                'the download request returned no URL, check the WebFTP download scope',
                file_id=file_id,
            )
        if remote_paths is None:
            if not (command_id := download.get('command')):
                return _download_failed(
                    'the download request returned no command', file_id=file_id
                )
            command = await await_command_handled(
                command_id,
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
                    file_id,
                    workspace=workspace,
                    region=region,
                    rendering=LEGACY_REFUSAL_RENDERING,
                )
    state = await await_download_ready(
        download,
        bulk=remote_paths is not None,
        region=region,
        workspace=workspace,
        token=token,
        deadline=deadline,
        interval=_DOWNLOAD_POLL_INTERVAL,
    )
    if (
        remote_paths is not None
        and download.get('download_link_path') is None
        and missing_status_scope(state)
    ):
        # Legacy ZIP downloads did not require downloaded_file:status.
        state = {'success': None}
    if not isinstance(state, dict):
        return _download_stalled(
            state,
            'Failed to poll download status',
            file_id,
            workspace=workspace,
            region=region,
        )
    data = settled_data(result, state)
    if local_file_path is None:
        return success_response(
            message='File ready. Call webftp_download_link with this file_id when ready to fetch.',
            data=data,
            file_id=file_id,
            server_id=server_id,
            region=region,
            workspace=workspace,
            **context,
        )

    file_size = await _save_download(
        download,
        state,
        local_file_path,
        bulk=remote_paths is not None,
        region=region,
        workspace=workspace,
        token=token,
    )
    if not isinstance(file_size, int):
        return file_size
    if remote_paths:
        context['remote_paths'] = remote_paths
        message = f'Bulk download completed: {len(remote_paths)} items saved as ZIP'
    else:
        message = f'File downloaded successfully from {context["resource_type"]}: {context["remote_file_path"]}'
    return success_response(
        message=message,
        data=data,
        server_id=server_id,
        file_id=file_id,
        local_file_path=local_file_path,
        file_size=file_size,
        region=region,
        workspace=workspace,
        **context,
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
    description='Upload a local file to a remote server. Reads the local file, transfers it via S3 presigned URL, and places it at the specified remote path on the server. Waits up to 60 seconds for completion when status is available. On upload_timeout, use the returned webftp_check_status call before sending the file again. In remote mode (ALPACON_MCP_AUTH_ENABLED=true) the MCP server cannot reach your local filesystem, so this returns error code remote_mode_unsupported; use webftp_upload_content instead. When to use: transferring a single file to a server. To run a script on the server, do not upload it first: execute_file with write_file=true uploads and runs it in one call. Related: webftp_bulk_upload (multiple files), webftp_download_file (download from server), webftp_uploads_list (check upload history), work_session_create (create a Work Session).',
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

    return await _upload_single(
        file_content,
        server_id=server_id,
        remote_file_path=remote_file_path,
        workspace=workspace,
        region=region,
        token=token,
        username=username,
        work_session_id=work_session_id,
        allow_overwrite=allow_overwrite,
        name=os.path.basename(remote_file_path),
        local_file_path=local_file_path,
    )


@mcp_tool_handler(
    description=(
        'Upload file content to a remote server using base64-encoded bytes. '
        'Use this when you have the file content directly rather than a local file path. '
        'Suitable for: remote mode (streamable-http), Claude Desktop file attachments, '
        'or when Claude Code reads a file with its Read tool. '
        'To run a script on the server, do not upload it first: execute_file '
        'with write_file=true uploads and runs it in one call. '
        'Waits up to 60 seconds for completion when status is available. '
        'On upload_timeout, use the returned webftp_check_status call before sending the file again. '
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

    return await _upload_single(
        raw_bytes,
        server_id=server_id,
        remote_file_path=remote_file_path,
        workspace=workspace,
        region=region,
        token=token,
        username=username,
        work_session_id=work_session_id,
        allow_overwrite=allow_overwrite,
        name=file_name or os.path.basename(remote_file_path),
    )


async def _upload_single(
    raw_bytes: bytes,
    *,
    server_id: str,
    remote_file_path: str,
    workspace: str,
    region: str,
    token: str | None,
    username: str | None,
    work_session_id: str | None,
    allow_overwrite: bool,
    name: str,
    local_file_path: str | None = None,
) -> ToolResponse:
    upload_data: dict[str, object] = {
        **await asyncio.to_thread(declarations, raw_bytes),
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
    target = upload_target(request)
    if isinstance(target, str):
        return error_response(target, upload_id=request['id'])
    err = await put_bytes(target, raw_bytes)
    if err:
        return error_response(err, upload_id=request['id'])

    upload_id = request['id']
    upload_trigger = await http_client.get(
        region=region,
        workspace=workspace,
        endpoint=f'{_API_UPLOADS}{upload_id}/upload/',
        token=token,
    )

    if trigger_err := unwrap_http_result(
        upload_trigger,
        default_message='Upload trigger failed after the PUT',
        upload_id=upload_id,
        server_id=server_id,
        region=region,
        workspace=workspace,
    ):
        return trigger_err

    trigger = validate_response(UPLOAD_TRIGGER, upload_trigger)
    state = await _wait_upload(
        upload_id,
        command_id=trigger.get('command') or request.get('command'),
        workspace=workspace,
        region=region,
        token=token,
        deadline=deadline_after(_UPLOAD_TIMEOUT),
    )
    if 'status' in state:
        return state
    data = settled_data(result, state)
    extra = {'local_file_path': local_file_path} if local_file_path else {}
    return success_response(
        message='File uploaded successfully and processed by server',
        data=data,
        server_id=server_id,
        remote_file_path=remote_file_path,
        file_size=len(raw_bytes),
        upload_id=upload_id,
        region=region,
        workspace=workspace,
        **extra,
    )


async def _wait_upload(
    file_id: str,
    *,
    workspace: str,
    region: str,
    token: str | None,
    deadline: float,
    command_id: str | None,
) -> ToolResponse:
    outcome = await await_transfer_success(
        _API_UPLOAD_STATUS.format(file_id),
        command_id=command_id,
        region=region,
        workspace=workspace,
        token=token,
        deadline=deadline,
        interval=_DOWNLOAD_POLL_INTERVAL,
    )
    if missing_status_scope(outcome):
        # Ordinary uploads have always allowed a trigger without uploaded_file:status.
        return {}
    match outcome:
        case Refused(response):
            return unwrap_http_result(
                response,
                default_message='Failed to poll upload status',
                workspace=workspace,
                region=region,
                upload_id=file_id,
            ) or error_response('Failed to poll upload status', upload_id=file_id)
        case Failed(reason, code):
            return error_response(
                reason or 'Upload failed',
                upload_id=file_id,
                error_code=code or 'upload_failed',
            )
        case TimedOut():
            return error_response(
                'Upload timed out. Before sending the file again, call '
                f'webftp_check_status(file_id="{file_id}", transfer_type="upload", '
                f'workspace="{workspace}", region="{region}").',
                upload_id=file_id,
                code='upload_timeout',
            )
        case _:
            return dict(outcome)


@mcp_tool_handler(
    description=(
        'Download a file or folder from a remote server. '
        'Waits for transfer success up to ALPACON_MCP_WEBFTP_DOWNLOAD_TIMEOUT seconds (default 60). '
        'On download_timeout, follow the returned instructions with the same file_id. '
        'Local mode saves to local_file_path. Hosted mode returns file_id. '
        'Use webftp_download_link with that ID to fetch a ready download. '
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
        local_file_path = None
    elif local_file_path is None:
        return error_response('local_file_path is required in local mode')
    elif not validate_file_path(local_file_path):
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

    return await _finish_download(
        result,
        server_id=server_id,
        workspace=workspace,
        region=region,
        token=token,
        local_file_path=local_file_path,
        remote_file_path=remote_file_path,
        resource_type=resource_type,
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


async def _local_files_error(paths: list[str]) -> ToolResponse | None:
    for path in paths:
        if not validate_file_path(path):
            return format_validation_error('local_file_paths', path)
        if not await asyncio.to_thread(Path(path).is_file):
            return error_response(f'Local file is not a regular file: {path}')
        if not await asyncio.to_thread(os.access, path, os.R_OK):
            return error_response(f'Local file is not readable: {path}')
    return None


async def _confirm_uploads(
    rows: list[_UploadResult],
    slots: list[TransferRequest],
    *,
    region: str,
    workspace: str,
    token: str | None,
) -> ToolResponse | None:
    """Wait for the host to settle each uploaded row, updating it in place. Returns
    the refusal that ends the whole call, or None."""
    deadline = deadline_after(_UPLOAD_TIMEOUT)
    for row, slot in zip(rows, slots, strict=True):
        if row['status'] != 'uploaded':
            continue
        state = await _wait_upload(
            slot['id'],
            command_id=slot.get('command'),
            workspace=workspace,
            region=region,
            token=token,
            deadline=deadline,
        )
        if 'status' not in state:
            evidence = settled_data(None, state)
            if evidence.get('size') is None:
                # The PUT measured the bytes sent even if the host did not.
                evidence.pop('size', None)
            row.update(evidence)
        elif 'status_code' in state or 'gate' in state or state['status'] != 'error':
            return {**state, 'data': rows}
        else:
            row.update(state)
            row['status'] = 'failed'
    return None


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

    if invalid := await _local_files_error(local_file_paths):
        return invalid
    if not validate_file_path(remote_directory):
        return format_validation_error('remote_directory', remote_directory)

    file_names = [os.path.basename(p) for p in local_file_paths]
    repeated = [name for name, count in Counter(file_names).items() if count > 1]
    if repeated:
        return error_response(
            'Files with the same name would overwrite each other in '
            f'remote_directory: {", ".join(repeated)}. Upload them in separate calls '
            'to different directories.'
        )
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
    if len(upload_items) != len(local_file_paths) or len(
        {item['id'] for item in upload_items}
    ) != len(upload_items):
        return error_response('Bulk create returned unexpected upload slots.')
    semaphore = asyncio.Semaphore(_UPLOAD_CONCURRENCY)

    async def _upload_one(path: str, name: str, item: TransferRequest) -> _UploadResult:
        row: _UploadResult = {'file': name, 'file_id': item['id']}
        target = upload_target(item)
        if isinstance(target, str):
            return {**row, 'status': 'failed', 'message': target}
        async with semaphore:
            try:
                size = await put_object(target, Path(path))
            except StorageError as exc:
                return {**row, 'status': 'failed', 'message': str(exc)}
        return {**row, 'status': 'uploaded', 'size': size}

    outcomes = await asyncio.gather(
        *map(_upload_one, local_file_paths, file_names, upload_items),
        return_exceptions=True,  # one file must not end the batch
    )
    upload_results: list[_UploadResult] = []
    for name, slot, outcome in zip(file_names, upload_items, outcomes, strict=True):
        if isinstance(outcome, Exception):
            outcome = {
                'file': name,
                'file_id': slot['id'],
                'status': _STATUS_ERROR,
                'message': type(outcome).__name__,
            }
        elif isinstance(outcome, BaseException):
            raise outcome
        upload_results.append(outcome)

    file_ids = [r['file_id'] for r in upload_results if r['status'] == 'uploaded']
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

        if stopped := await _confirm_uploads(
            upload_results,
            upload_items,
            region=region,
            workspace=workspace,
            token=token,
        ):
            return stopped

    successful = sum(1 for r in upload_results if r['status'] == 'uploaded')
    return (success_response if successful else error_response)(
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
    description='Download multiple files or folders from a remote server as a single ZIP archive. In remote mode (ALPACON_MCP_AUTH_ENABLED=true) the MCP server cannot reach your local filesystem, so this returns error code remote_mode_unsupported; use webftp_download_file per file instead. When to use: downloading several files at once. Related: webftp_download_file (single file), webftp_bulk_upload (upload multiple), webftp_check_status (poll if still processing), work_session_create (create a Work Session). On timeout follow the returned instructions with the same file_id.',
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

    return await _finish_download(
        result,
        server_id=server_id,
        workspace=workspace,
        region=region,
        token=token,
        local_file_path=local_file_path,
        remote_paths=remote_paths,
    )


def _transfer_id_error(file_id: str) -> ToolErrorResponse | None:
    # Direct callers bypass the MCP input schema.
    try:
        _TRANSFER_ID.validate_python(file_id)
    except ValidationError:
        return format_validation_error(
            'file_id', file_id, 'Use letters, digits, underscores or hyphens.'
        )
    return None


@mcp_tool_handler(
    description='Request a download link by file_id when ready to fetch a completed WebFTP transfer. Use after webftp_download_file or webftp_bulk_download. The link is sensitive. Fetch immediately without workspace credentials. Request a fresh link to resume before available_until.',
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'webftp download link resume'},
)
async def webftp_download_link(
    file_id: TransferId,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Request a link without creating another transfer or saving the file."""
    if invalid := _transfer_id_error(file_id):
        return invalid
    token = kwargs.get('token')
    deadline = deadline_after(_DOWNLOAD_TIMEOUT)
    status = await read_transfer_status(
        deadline=deadline,
        interval=_DOWNLOAD_POLL_INTERVAL,
        region=region,
        workspace=workspace,
        token=token,
        endpoint=_API_DOWNLOAD_STATUS.format(file_id),
    )
    refusal = Refused(status) if is_http_error(status) else None
    if refusal is not None:
        if not missing_status_scope(refusal):
            return _download_stalled(
                refusal,
                'Failed to check transfer status',
                file_id,
                region=region,
                workspace=workspace,
            )
    else:
        state = validate_response(TRANSFER_STATE, status)
        if state['success'] is None:
            return error_response(
                TRANSFER_MESSAGES['webftp_not_ready'],
                error_code='webftp_not_ready',
                file_id=file_id,
            )
        if state['success'] is False:
            return _download_stalled(
                transfer_failure(state),
                'Download failed',
                file_id,
                workspace=workspace,
                region=region,
            )
    detail = await http_client.get(
        region=region,
        workspace=workspace,
        token=token,
        endpoint=f'{_API_DOWNLOADS}{file_id}/',
    )
    if err := unwrap_http_result(
        detail,
        default_message='Failed to read download details',
        file_id=file_id,
        region=region,
        workspace=workspace,
    ):
        return err
    download = validate_response(TRANSFER_REQUEST, detail)
    if download['id'] != file_id:
        return _download_failed('unexpected download ID', file_id=file_id)
    if refusal is not None:
        outcome = await await_download_ready(
            download,
            region=region,
            workspace=workspace,
            token=token,
            deadline=deadline,
            interval=_DOWNLOAD_POLL_INTERVAL,
            status_refusal=refusal,
        )
        if not isinstance(outcome, dict):
            return _download_stalled(
                outcome,
                'Failed to confirm download readiness',
                file_id,
                workspace=workspace,
                region=region,
            )
    link = await fetch_link(download, region=region, workspace=workspace, token=token)
    if not isinstance(link, FetchLink):
        return link
    return success_response(
        message='Fetch immediately without sending workspace credentials.',
        file_id=file_id,
        download_url=link.url,
        link_expires_at=link.link_expires_at,
        available_until=link.available_until,
        region=region,
        workspace=workspace,
    )


@mcp_tool_handler(
    description='Check the transfer status of a WebFTP upload or download operation. A successful lookup can report a failed transfer. Check data.success for null (pending), true (completed) or false (failed). When to use: polling for completion after webftp_bulk_download or other async file transfers. Related: webftp_bulk_download, webftp_upload_file.',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'webftp transfer status check poll progress'},
)
async def webftp_check_status(
    file_id: TransferId,
    transfer_type: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Check status of a WebFTP file transfer."""
    if invalid := _transfer_id_error(file_id):
        return invalid
    token = kwargs.get('token')

    endpoint_map = {
        'upload': _API_UPLOAD_STATUS.format(file_id),
        'download': _API_DOWNLOAD_STATUS.format(file_id),
    }

    if transfer_type not in endpoint_map:
        return error_response(
            f'Invalid transfer_type: {transfer_type}. Must be "upload" or "download".'
        )

    result = await read_transfer_status(
        deadline=deadline_after(
            _UPLOAD_TIMEOUT if transfer_type == 'upload' else _DOWNLOAD_TIMEOUT
        ),
        interval=_DOWNLOAD_POLL_INTERVAL,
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
        failure = transfer_failure(state)
        if failure.reason:
            message = f'{message}: {failure.reason}'
    else:
        message = f'{transfer_type.capitalize()} still in progress; check again shortly'

    if 'size' in state:
        size = state['size']
        label = 'unknown' if size is None else f'{size} bytes'
        message += f' (size: {label})'
    extra = {}
    if transfer_state is False and state.get('error_code'):
        extra['error_code'] = state['error_code']
    return success_response(
        message=message,
        data=transfer_data(result),
        file_id=file_id,
        transfer_type=transfer_type,
        region=region,
        workspace=workspace,
        **extra,
    )
