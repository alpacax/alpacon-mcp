"""Wait for a host command, or a WebFTP transfer the host runs; only a settled
transfer can be fetched."""

from asyncio import sleep, timeout
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from time import monotonic
from typing import NamedTuple, TypedDict

from pydantic import TypeAdapter

from utils.common import (
    UnexpectedResponseShapeError,
    error_response,
    http_error_code,
    is_http_error,
    unwrap_http_result,
    validate_response,
)
from utils.http_client import http_client
from utils.types import JsonValue, ToolErrorResponse
from utils.webftp_shapes import (
    DOWNLOAD_LINK,
    TRANSFER_MESSAGES,
    TRANSFER_STATE,
    TransferRequest,
    TransferState,
    safe_reason,
)
from utils.webftp_storage import storage_url

#: Command statuses that mean it never ran and never will.
COMMAND_NEVER_RAN = frozenset({'denied', 'rejected', 'stuck', 'cancelled'})

# The file_download and file_transfer token presets carry no command:read.
_SCOPE_MISSING = 'api_token_scope_missing'


class _CommandState(TypedDict, total=False):  # as /api/events/commands/{id}/ reports it
    status: str
    handled_at: str | None
    success: bool | None
    result: str | None


_COMMAND_STATE = TypeAdapter(_CommandState)


@dataclass(frozen=True)
class Refused:  # an http_client error envelope, for the caller to render
    response: JsonValue


@dataclass(frozen=True)
class Failed:
    reason: str | None  # None when the host gave no reason
    error_code: str | None = None


@dataclass(frozen=True)
class TimedOut:
    status_scope_missing: bool = False


type Stalled = Refused | Failed | TimedOut


@dataclass(frozen=True)
class CommandHidden:  # the token may not read the command; only the transfer shows
    pass


class _Pending:
    pass


_PENDING = _Pending()


def deadline_after(seconds: float) -> float:
    return monotonic() + seconds


async def _poll[T](
    check: Callable[[], Awaitable[T | _Pending]],
    *,
    deadline: float,
    interval: float,
) -> T | TimedOut:
    """Run ``check`` until it settles; the last run starts at or after ``deadline``."""
    while True:
        final = monotonic() >= deadline
        outcome = await check()
        if not isinstance(outcome, _Pending):
            return outcome
        if final:
            return TimedOut()
        await sleep(max(min(interval, deadline - monotonic()), 0))


async def _read_command(
    command_id: str,
    *,
    region: str,
    workspace: str,
    token: str | None,
    require_success: bool = False,
) -> Refused | Failed | CommandHidden | _Pending | None:
    command = await http_client.get(
        region=region,
        workspace=workspace,
        endpoint=f'/api/events/commands/{command_id}/',
        token=token,
    )
    if is_http_error(command):
        if isinstance(command, dict) and http_error_code(command) == _SCOPE_MISSING:
            return CommandHidden()
        return Refused(command)
    try:
        state = validate_response(_COMMAND_STATE, command)
    except UnexpectedResponseShapeError as e:
        return Failed(str(e))
    if (status := state.get('status')) in COMMAND_NEVER_RAN:
        return Failed(f'the transfer command ended as {status}')
    # Verification can keep a handled command running until the server
    # projects the final transfer result.
    if status == 'running':
        return _PENDING
    if status == 'failed':
        return Failed(safe_reason(state.get('result')))
    if require_success and state.get('success') is None:
        return _PENDING
    if state.get('handled_at') is None and not (
        status == 'completed' and state.get('success') is True
    ):
        return _PENDING
    return (
        Failed(safe_reason(state.get('result')))
        if state.get('success') is False
        else None
    )


async def await_command_handled(
    command_id: str,
    *,
    region: str,
    workspace: str,
    token: str | None,
    deadline: float,
    interval: float,
    require_success: bool = False,
) -> Stalled | CommandHidden | None:
    """Wait until the host has handled command_id; None once it succeeded."""

    async def check() -> Stalled | CommandHidden | _Pending | None:
        return await _read_command(
            command_id,
            region=region,
            workspace=workspace,
            token=token,
            require_success=require_success,
        )

    return await _poll(check, deadline=deadline, interval=interval)


#: Statuses that end a command without running it, or park it until a person
#: or its agent answers; a stuck one may still finish on its own.
_COMMAND_STOPPED = (COMMAND_NEVER_RAN - {'stuck'}) | {
    'awaiting_purpose',
    'awaiting_approval',
}


async def await_command_settled(
    command_id: str,
    *,
    region: str,
    workspace: str,
    token: str | None,
    deadline: float,
    interval: float,
    halted: Callable[[dict[str, JsonValue]], Awaitable[bool]],
) -> dict[str, JsonValue] | Refused | None:
    """Read command_id until it finished, ended without running, waits for an
    answer or is ``halted``, or until ``deadline``, which also cuts off a read.

    The last row read, None when there is none, or a read's error envelope."""
    last: dict[str, JsonValue] | None = None

    async def check() -> dict[str, JsonValue] | Refused | _Pending | None:
        nonlocal last
        command = await http_client.get(
            region=region,
            workspace=workspace,
            endpoint=f'/api/events/commands/{command_id}/',
            token=token,
        )
        if is_http_error(command):
            return Refused(command)
        if not isinstance(command, dict):
            return None
        last = command
        # Asked for a finished command too, so its caller sees the last row.
        if await halted(command) or command.get('handled_at') is not None:
            return command
        status = command.get('status')
        if isinstance(status, str) and status in _COMMAND_STOPPED:
            return command
        return _PENDING

    try:
        async with timeout(max(deadline - monotonic(), 0)):
            outcome = await _poll(check, deadline=deadline, interval=interval)
    except TimeoutError:
        return last
    return last if isinstance(outcome, TimedOut) else outcome


async def _get_transfer_status(
    endpoint: str, *, region: str, workspace: str, token: str | None
) -> JsonValue:
    status = await http_client.get(
        region=region, workspace=workspace, endpoint=endpoint, token=token
    )
    # A not-ready status ends a run of read errors. A refused mint stays final.
    if (
        isinstance(status, dict)
        and status.get('status_code') == 409
        and is_http_error(status)
        and http_error_code(status) == 'webftp_not_ready'
    ):
        return {'success': None}
    return status


def _transient_status(status: JsonValue) -> bool:
    return (
        isinstance(status, dict)
        and is_http_error(status)
        and (
            status.get('status_code') == 409
            or (
                status.get('status_code') == 503
                and http_error_code(status) == 'webftp_storage_unavailable'
            )
        )
    )


async def read_transfer_status(
    endpoint: str,
    *,
    region: str,
    workspace: str,
    token: str | None,
    deadline: float,
    interval: float,
) -> JsonValue:
    """A one-shot lookup returns pending immediately. Retry only a transient GET."""
    last: JsonValue = None

    async def check() -> JsonValue | _Pending:
        nonlocal last
        last = await _get_transfer_status(
            endpoint, region=region, workspace=workspace, token=token
        )
        return _PENDING if _transient_status(last) else last

    result = await _poll(check, deadline=deadline, interval=interval)
    return last if isinstance(result, TimedOut) else result


async def await_transfer_success(
    status_endpoint: str,
    *,
    region: str,
    workspace: str,
    token: str | None,
    deadline: float,
    interval: float,
    command_id: str | None = None,
) -> Stalled | TransferState:
    """Wait for settlement and retain the evidence from the final status."""

    async def check() -> Stalled | _Pending | TransferState:
        nonlocal command_id
        status = await _get_transfer_status(
            status_endpoint, region=region, workspace=workspace, token=token
        )
        if not _transient_status(status):
            if is_http_error(status):
                return Refused(status)
            try:
                transfer = validate_response(TRANSFER_STATE, status)
            except UnexpectedResponseShapeError as e:
                return Failed(str(e))
            if transfer['success'] is False:
                return transfer_failure(transfer)
            if transfer['success'] is True:
                return transfer

        # A rejected command can leave older transfers pending indefinitely.
        # Command success alone never settles an observable transfer.
        if command_id:
            command = await _read_command(
                command_id, region=region, workspace=workspace, token=token
            )
            if isinstance(command, Failed):
                return command
            if not isinstance(command, _Pending):
                command_id = None
        return _PENDING

    return await _poll(check, deadline=deadline, interval=interval)


def missing_status_scope(outcome: object) -> bool:
    return (
        isinstance(outcome, Refused)
        and isinstance(outcome.response, dict)
        and outcome.response.get('status_code') == 403
        and http_error_code(outcome.response) == _SCOPE_MISSING
    )


async def await_download_ready(
    download: TransferRequest,
    *,
    region: str,
    workspace: str,
    token: str | None,
    deadline: float,
    interval: float,
    status_refusal: Refused | None = None,
    bulk: bool = False,
) -> Stalled | TransferState:
    """Use command completion only when the token cannot read transfer status."""
    command_id = download.get('command')
    # Legacy single downloads have already checked the command.
    watch_command = bulk or download.get('download_link_path') is not None
    state = status_refusal or await await_transfer_success(
        f'/api/webftp/downloads/{download["id"]}/status/',
        region=region,
        workspace=workspace,
        token=token,
        deadline=deadline,
        interval=interval,
        command_id=command_id if watch_command else None,
    )
    if (
        not missing_status_scope(state)
        or download.get('download_link_path') is None
        or not command_id
    ):
        return state
    command = await await_command_handled(
        command_id,
        region=region,
        workspace=workspace,
        token=token,
        deadline=deadline,
        interval=interval,
        require_success=True,
    )
    if isinstance(command, CommandHidden):
        return state
    if isinstance(command, TimedOut):
        return TimedOut(status_scope_missing=True)
    if command is not None:
        return command
    # The mint still checks readiness. Never use it as a poll.
    return {'success': True}


def transfer_failure(state: TransferState) -> Failed:
    code = state.get('error_code')
    return Failed(
        TRANSFER_MESSAGES.get(code or '') or safe_reason(state.get('message')), code
    )


class FetchLink(NamedTuple):
    url: str
    link_expires_at: str | None = None
    available_until: str | None = None


async def fetch_link(
    transfer: TransferRequest, *, region: str, workspace: str, token: str | None
) -> FetchLink | ToolErrorResponse:
    """Resolve a confirmed download immediately before use. Never downgrade a mint."""
    file_id = transfer['id']
    # Only absent or null discovery permits the old URL, even while
    # the server still returns both fields.
    path = transfer.get('download_link_path')
    if path is None:
        legacy = transfer.get('download_url')
        if legacy and storage_url(legacy):
            return FetchLink(legacy)
        return error_response(
            'No usable download URL. Check the WebFTP download scope.',
            file_id=file_id,
            code='download_failed',
        )

    # urljoin would otherwise allow an absolute endpoint to move the credential.
    if path != f'/api/webftp/downloads/{file_id}/download-link/':
        return error_response(
            'Invalid download link path.', file_id=file_id, code='download_failed'
        )
    # The server may keep the old object past the mint window,
    # so ask for a fresh link on every fetch.
    result = await http_client.post(
        region=region, workspace=workspace, token=token, endpoint=path, data={}
    )
    if refused := unwrap_http_result(
        result,
        default_message='Failed to request a download link',
        file_id=file_id,
        region=region,
        workspace=workspace,
    ):
        if refused.get('status_code') == 503 or (
            isinstance(result, dict) and result.get('error') == 'Timeout'
        ):
            refused['message'] = (
                'The download link request timed out or storage is temporarily unavailable. Request a new link with webftp_download_link using this file_id.'
            )
        elif refused.get('status_code') == 429:
            refused['message'] = (
                'Too many download link requests. Wait before requesting another link for this file_id.'
            )
        return refused
    try:
        link = validate_response(DOWNLOAD_LINK, result)
    except UnexpectedResponseShapeError as exc:
        return error_response(str(exc), file_id=file_id, code='download_failed')
    if not storage_url(link['url']):
        return error_response(
            'Invalid download URL.', file_id=file_id, code='download_failed'
        )
    return FetchLink(link['url'], link['link_expires_at'], link['available_until'])
