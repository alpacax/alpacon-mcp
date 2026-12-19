"""Read and write verified-file scripts on a host over WebFTP."""

from utils.common import (
    DEFAULT_REFUSAL_RENDERING,
    LEGACY_REFUSAL_RENDERING,
    RefusalRendering,
    UnexpectedResponseShapeError,
    error_response,
    resolve_work_session_id,
    unwrap_http_result,
    validate_response,
)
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
)
from utils.http_client import http_client
from utils.types import ToolErrorResponse
from utils.webftp_shapes import TRANSFER_REQUEST, UPLOAD_TRIGGER
from utils.webftp_storage import (
    DownloadVerifier,
    StorageError,
    declarations,
    storage_client,
    storage_failure,
    upload_target,
)
from utils.webftp_storage import put_bytes as _put_to_s3

#: Ceiling the server puts on a verified file's content, in UTF-8 bytes (ADR
#: 0053). Checked here too so an oversized script is refused before it travels.
FILE_CONTENT_MAX_BYTES = 65536

#: WebFTP endpoints the write_file and read_from_server paths call. Reached
#: over HTTP rather than through tools.webftp_tools: importing that module
#: registers its tools, and --toolsets commands must not publish the webftp
#: toolset.
_API_WEBFTP_UPLOADS = '/api/webftp/uploads/'
_API_WEBFTP_DOWNLOADS = '/api/webftp/downloads/'

#: How long write_file waits for the host to report the file written: the
#: upload lands asynchronously, and submitting before it does would hash
#: whatever was there before.
_FILE_WRITE_TIMEOUT = 60.0  # seconds
_FILE_WRITE_POLL_INTERVAL = 1.0

#: How long read_from_server waits for the host to hand the file over. Same
#: budget as a write: both wait on the host, not on this process.
_FILE_READ_TIMEOUT = 60.0  # seconds
_FILE_READ_POLL_INTERVAL = 1.0


def _transfer_refusal(
    result: object,
    default_message: str,
    rendering: RefusalRendering = DEFAULT_REFUSAL_RENDERING,
    /,
    *,
    prefix: str,
    error_code: str,
    region: str,
    workspace: str,
    **extra: object,
) -> ToolErrorResponse | None:
    """Render a refused WebFTP call on the file lane, or None if not refused."""
    # Only a bare refusal gets error_code: beside a gate's `code` or `gate`, or
    # a pending_approval, it would read as a separate transfer failure.
    # region and workspace let a plan-limit answer build its billing link.
    if refused := unwrap_http_result(
        result,
        rendering,
        default_message=default_message,
        region=region,
        workspace=workspace,
        **extra,
    ):
        if refused['status'] == 'error' and not {'code', 'gate'} & refused.keys():
            refused.setdefault('error_code', error_code)
        # A plan-limit answer carries no message of its own.
        refused['message'] = prefix + refused.get('message', default_message)
    return refused


async def _get_capped(url: str, limit: int) -> bytes | str:
    """GET a presigned URL, reading at most `limit + 1` bytes; return the bytes
    or an error message."""
    # Like _put_to_s3, this bypasses http_client, so a transport error is
    # caught here to keep it a file_read_failed answer.
    try:
        async with (
            storage_client(url) as client,
            client.stream('GET', url) as resp,
        ):
            if not resp.is_success:
                await resp.aread()
                return f'Failed to download from S3: {storage_failure(resp)}'
            body = bytearray()
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) > limit:
                    break
            return bytes(body[: limit + 1])
    except StorageError as exc:
        return f'Failed to download from S3: {exc}'


async def _read_file_from_host(
    *,
    server_id: str,
    path: str,
    workspace: str,
    username: str | None,
    work_session_id: str | None,
    region: str,
    token: str | None,
) -> str | ToolErrorResponse:
    """Read `path` from the host through WebFTP, returning its UTF-8 contents
    unnormalized or an error response."""
    download_data: dict[str, object] = {
        'server': server_id,
        'name': path.rsplit('/', 1)[-1],
        'path': path,
        'resource_type': 'file',
    }
    if username:
        download_data['username'] = username
    if ws_id := resolve_work_session_id(work_session_id):
        download_data['work_session'] = ws_id

    prefix = f'Could not read {path} from the host, so nothing was submitted: '

    def _failed(reason: str, **extra: object) -> ToolErrorResponse:
        return error_response(prefix + reason, error_code='file_read_failed', **extra)

    def _refused(
        result: object,
        default_message: str,
        rendering: RefusalRendering = DEFAULT_REFUSAL_RENDERING,
        /,
        **extra: object,
    ) -> ToolErrorResponse | None:
        return _transfer_refusal(
            result,
            default_message,
            rendering,
            prefix=prefix,
            error_code='file_read_failed',
            region=region,
            workspace=workspace,
            **extra,
        )

    download = await http_client.post(
        region=region,
        workspace=workspace,
        endpoint=_API_WEBFTP_DOWNLOADS,
        token=token,
        data=download_data,
    )
    if refused := _refused(
        download, 'Failed to create download request', server_id=server_id
    ):
        return refused

    try:
        request = validate_response(TRANSFER_REQUEST, download)
    except UnexpectedResponseShapeError as e:
        return _failed(str(e))
    download_id = request['id']
    command_id = request.get('command')
    if request.get('download_link_path') is None and (
        not request.get('download_url') or not command_id
    ):
        return _failed(
            'the download request returned no download id, URL or command',
            download_id=download_id,
        )
    timed_out = error_response(
        f'{path} was not read from the host in time, so nothing was '
        'submitted. Re-run execute_file with read_from_server once the '
        'host is reachable.',
        error_code='file_read_timeout',
        download_id=download_id,
    )

    def _stalled(
        outcome: Stalled,
        poll_message: str,
        rendering: RefusalRendering = DEFAULT_REFUSAL_RENDERING,
    ) -> ToolErrorResponse:
        match outcome:
            case Refused(response):
                refused = _refused(
                    response,
                    poll_message,
                    rendering,
                    download_id=download_id,
                )
                return refused or _failed(poll_message, download_id=download_id)
            case Failed(reason, code):
                if code:
                    return error_response(
                        prefix + (reason or 'Download failed'),
                        error_code=code,
                        download_id=download_id,
                    )
                return _failed(
                    reason or 'the host refused the read', download_id=download_id
                )
            case TimedOut():
                return timed_out

    deadline = deadline_after(_FILE_READ_TIMEOUT)
    if request.get('download_link_path') is None and command_id:
        command = await await_command_handled(
            command_id,
            region=region,
            workspace=workspace,
            token=token,
            deadline=deadline,
            interval=_FILE_READ_POLL_INTERVAL,
        )
        if command is not None and not isinstance(command, CommandHidden):
            return _stalled(
                command, 'Failed to poll the download command', LEGACY_REFUSAL_RENDERING
            )
    transfer = await await_download_ready(
        request,
        region=region,
        workspace=workspace,
        token=token,
        deadline=deadline,
        interval=_FILE_READ_POLL_INTERVAL,
    )
    if not isinstance(transfer, dict):
        return _stalled(transfer, 'Failed to poll download status')

    link = await fetch_link(request, region=region, workspace=workspace, token=token)
    if not isinstance(link, FetchLink):
        link['download_id'] = download_id
        link['message'] = prefix + link.get(
            'message', 'Failed to request a download link'
        )
        return link
    body = await _get_capped(link.url, FILE_CONTENT_MAX_BYTES)
    if isinstance(body, str):
        return _failed(body, download_id=download_id)

    verifier = DownloadVerifier(transfer)
    if len(body) > FILE_CONTENT_MAX_BYTES and not verifier.exceeds_size(len(body)):
        return error_response(
            f'{path} on the host is over the 64 KB (65536-byte) ceiling, so '
            'nothing was submitted. Split the script, or move bulk data out of '
            'the entrypoint into a file it reads.',
            error_code='file_exec_content_too_large',
        )
    verifier.update(body)
    if reason := verifier.mismatch(len(body), file_id=download_id, tool='execute_file'):
        return error_response(
            prefix + reason,
            error_code='webftp_checksum_mismatch',
            file_id=download_id,
            download_id=download_id,
        )
    if not body:
        return error_response(
            f'{path} is empty on the host, so nothing was submitted: an empty '
            'entrypoint has nothing to verify.',
            error_code='file_exec_empty_content',
        )
    try:
        return body.decode('utf-8')
    except UnicodeDecodeError:
        # content travels as a JSON string, so bytes that are not UTF-8 cannot
        # be submitted as they are, and changing them would fail the hash.
        return _failed(
            'the file is not UTF-8 text, so its exact bytes cannot be submitted',
            download_id=download_id,
        )


async def _write_file_to_host(
    *,
    server_id: str,
    path: str,
    content: str,
    workspace: str,
    username: str | None,
    groupname: str | None,
    overwrite: bool,
    work_session_id: str | None,
    region: str,
    token: str | None,
) -> ToolErrorResponse | None:
    """Write `content` (UTF-8) to `path` through WebFTP and wait; return an
    error response, or None once written. An existing file needs `overwrite`."""
    raw = content.encode('utf-8')
    upload_data: dict[str, object] = {
        **declarations(raw),
        'server': server_id,
        'name': path.rsplit('/', 1)[-1],
        'path': path,
        'allow_overwrite': overwrite,
    }
    if username:
        upload_data['username'] = username
    # Left off when unnamed so a new file takes the writing account's own group.
    if groupname:
        upload_data['groupname'] = groupname
    if ws_id := resolve_work_session_id(work_session_id):
        upload_data['work_session'] = ws_id

    prefix = f'Could not write {path} on the host, so nothing was submitted: '

    def _failed(reason: str, **extra: object) -> ToolErrorResponse:
        return error_response(prefix + reason, error_code='file_write_failed', **extra)

    def _refused(
        result: object, default_message: str, **extra: object
    ) -> ToolErrorResponse | None:
        return _transfer_refusal(
            result,
            default_message,
            prefix=prefix,
            error_code='file_write_failed',
            region=region,
            workspace=workspace,
            **extra,
        )

    upload = await http_client.post(
        region=region,
        workspace=workspace,
        endpoint=_API_WEBFTP_UPLOADS,
        token=token,
        data=upload_data,
    )
    if refused := _refused(
        upload, 'Failed to create upload request', server_id=server_id
    ):
        return refused

    try:
        request = validate_response(TRANSFER_REQUEST, upload)
    except UnexpectedResponseShapeError as e:
        return _failed(str(e))
    upload_id = request['id']
    target = upload_target(request)
    if isinstance(target, str):
        return _failed(target, upload_id=upload_id)
    if err := await _put_to_s3(target, raw):
        return _failed(err, upload_id=upload_id)
    trigger = await http_client.get(
        region=region,
        workspace=workspace,
        endpoint=f'{_API_WEBFTP_UPLOADS}{upload_id}/upload/',
        token=token,
    )
    if refused := _refused(trigger, 'Upload trigger failed', upload_id=upload_id):
        return refused

    dispatched = validate_response(UPLOAD_TRIGGER, trigger)
    match await await_transfer_success(
        f'{_API_WEBFTP_UPLOADS}{upload_id}/status/',
        command_id=dispatched.get('command') or request.get('command'),
        region=region,
        workspace=workspace,
        token=token,
        deadline=deadline_after(_FILE_WRITE_TIMEOUT),
        interval=_FILE_WRITE_POLL_INTERVAL,
    ):
        case dict():
            return None
        case Refused(response):
            refused = _refused(
                response, 'Failed to poll upload status', upload_id=upload_id
            )
            return refused or _failed(
                'Failed to poll upload status', upload_id=upload_id
            )
        case Failed(reason, code):
            if code:
                return error_response(
                    prefix + (reason or 'Upload failed'),
                    error_code=code,
                    upload_id=upload_id,
                )
            reason = reason or 'the host refused the write'
            # The agent answers "PATH already exists." for an existing file.
            if not overwrite and 'already exists' in reason:
                reason += (
                    ' Pass overwrite=true to replace it, or read_from_server=true'
                    ' without content to run the file already there.'
                )
            return _failed(reason, upload_id=upload_id)
        case TimedOut():
            return error_response(
                f'{path} was not reported written on the host in time, so nothing '
                'was submitted. Re-run execute_file with write_file once the host '
                'is reachable; if the write landed late, the file is now there, so '
                'pass overwrite=true or run it with read_from_server.',
                error_code='file_write_timeout',
                upload_id=upload_id,
            )
