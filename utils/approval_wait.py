"""Bound a single approval read and carry its original start across MCP calls."""

import asyncio
from asyncio import sleep
from collections.abc import Awaitable, Callable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from functools import wraps
from inspect import signature
from math import ceil
from time import monotonic
from typing import Annotated

from pydantic import Field

from utils.common import error_response
from utils.error_handler import validate_uuid_format
from utils.types import ApiMethod, JsonValue, ToolResponse, ToolResult

GUIDANCE = (
    'For human approval, tell the user once as next_action directs. '
    'Follow next_tool_call. Repeat quietly.'
)

WaitSince = Annotated[
    str | None,
    Field(
        description='Copy wait_since from next_tool_call to wait up to 45 seconds. Omit for one read.'
    ),
]
_SLICE = 45
_POLL_BUDGET = _SLICE - 1
_REPORT_AFTER = 900
_SLOW_AFTER = 120
# Leave room in the shared HTTP pool for calls outside the wait loop.
_poll_slots = asyncio.Semaphore(16)


def _now() -> datetime:
    return datetime.now(UTC)


def _start(value: object, now: datetime) -> datetime:
    if isinstance(value, str):
        try:
            stamp = datetime.fromisoformat(value)
            if stamp.tzinfo is not None:
                return min(stamp.astimezone(UTC), now)
        except (ValueError, OverflowError):
            pass
    return now


@dataclass
class _Wait:
    since: datetime
    started: float
    age: float
    retry_after: int | None = None

    def elapsed(self) -> int:
        return int(self.age + (monotonic() - self.started))

    def interval(self) -> int:
        return 3 if self.elapsed() < _SLOW_AFTER else 10


# Validation and a resumed MFA challenge also spend the client's time budget.
_current: ContextVar[_Wait | None] = ContextVar('approval_wait', default=None)


def bounded[**P, R](
    func: Callable[P, Awaitable[ToolResult[R]]],
) -> Callable[P, Awaitable[ToolResult[R]]]:
    sig = signature(func)

    @wraps(func)
    async def wrapper(*args: P.args, **kwargs: P.kwargs) -> ToolResult[R]:
        arguments = sig.bind_partial(*args, **kwargs).arguments
        value = arguments.get('wait_since')
        if value is None:
            return await func(*args, **kwargs)
        now = _now()
        since = _start(value, now)
        wait = _Wait(since, monotonic(), (now - since).total_seconds())
        token = _current.set(wait)
        try:
            async with asyncio.timeout(_SLICE):
                result = await func(*args, **kwargs)
        except TimeoutError:
            result = error_response('Could not verify the decision in time.')
            wait.retry_after = 0
        finally:
            _current.reset(token)
        if isinstance(result, dict):
            if wait.retry_after is not None and result.get('status') in (
                'error',
                'pending_approval',
            ):
                _retry_read(result, func.__name__, arguments, wait)
            elif (
                result.get('status') in ('success', 'pending_approval')
                or 'details' in result
            ):
                result.setdefault('waited_seconds', wait.elapsed())
        return result

    return wrapper


def _retry_read(
    result: ToolResponse, tool: str, arguments: ToolResponse, wait: _Wait
) -> None:
    """Carry the exact read through a temporary outage without claiming a decision."""
    seconds = wait.elapsed()
    ids = {
        key: value for key, value in arguments.items() if key.endswith('_id') and value
    }
    workspace = result.get('workspace') or arguments['workspace']
    region = result.get('region') or arguments.get('region')
    # A generic recovery hint could shorten Retry-After or invite an endless retry.
    result.pop('recovery_hints', None)
    result.pop('related_tools', None)
    result['waited_seconds'] = seconds
    delay = (
        f'Wait {wait.retry_after} seconds before another read. '
        if wait.retry_after
        else ''
    )
    result['message'] = ('Could not verify the decision. ' + delay).rstrip()
    if seconds + (wait.retry_after or 0) >= _REPORT_AFTER:
        result['next_action'] = (
            f'Tell the user once that the decision for {", ".join(ids.values())} '
            f'in {workspace} could not be verified. Stop checking. The user can check the Alpacon web console. '
            'Say you can resume when they tell you it is ready. Do not resubmit.'
        )
    elif call := next_read(
        tool,
        workspace,
        region,
        wait_since=wait.since.isoformat(),
        waiting_for_rating=arguments.get('waiting_for_rating') is True,
        **ids,
    ):
        result['next_tool_call'] = call
        result['next_action'] = (
            f'{delay}Repeat only {tool} quietly using next_tool_call with the same wait_since.'
        )


def active() -> bool:
    """The approval loop owns the retry budget for the current read."""
    return _current.get() is not None


async def pace_repeat() -> int:
    """Leave the last command read to the agent when it needs a session lookup."""
    wait = _current.get()
    if wait and (remaining := _REPORT_AFTER - wait.elapsed()) > 0:
        if remaining <= wait.interval():
            return remaining
        await sleep(wait.interval())
    return 0


def wait_predates(value: object) -> bool:
    wait = _current.get()
    now = _now()
    return wait is not None and wait.since < _start(value, now) < now


def end_current_wait() -> None:
    """A different request in the same result needs its own start time."""
    _current.set(None)


def needs_attention(row: Mapping[str, object]) -> bool:
    return (
        row.get('approver_configured') is False
        or row.get('has_blocking_resolution') is True
    )


def _delay(result: JsonValue, interval: int) -> int | None:
    if not isinstance(result, dict) or 'error' not in result:
        return None
    status = result.get('status_code')
    if status in (429, 503):
        # Back off even when a 429 omits Retry-After or asks for a shorter pause.
        if status == 429:
            interval *= 2
        value = result.get('retry_after')
        if isinstance(value, str):
            try:
                return max(interval, int(value))
            except ValueError:
                try:
                    retry_at = parsedate_to_datetime(value)
                    if retry_at.tzinfo is None:
                        retry_at = retry_at.replace(tzinfo=UTC)
                    return max(interval, ceil((retry_at - _now()).total_seconds()))
                except (ValueError, TypeError, OverflowError):
                    pass
        return interval
    if isinstance(status, int):
        return interval if 500 <= status < 600 else None
    if result.get('error') in ('Timeout', 'Request Error'):
        return interval
    return None


def follow_up_delay(result: JsonValue, *, awaiting_approval: bool) -> str | None:
    """A session lookup during a command wait shares the server's backoff."""
    wait = _current.get()
    if (
        wait is None
        or not isinstance(result, dict)
        or result.get('status_code') not in (429, 503)
        or not (delay := _delay(result, wait.interval()))
    ):
        return None
    if awaiting_approval:
        # The wrapper restores the exact command read and original wait_since.
        wait.retry_after = delay
        return None
    notice = f'Wait {delay} seconds before another read.'
    if wait.elapsed() + delay >= _REPORT_AFTER:
        return (
            f'{notice} Stop checking. Tell the user once that the Work Session '
            'status could not be verified. Do not resubmit.'
        )
    return (
        f'{notice} Check work_session_get before proceeding. Continue only if active.'
    )


def same_id(value: object, expected: str) -> bool:
    return isinstance(value, str) and value.lower() == expected.lower()


async def poll(
    read: ApiMethod,
    identifier: str,
    pending: Callable[[dict[str, JsonValue]], bool],
    **kwargs: object,
) -> JsonValue:
    """Poll an existing detail GET. Never reuse a prior answer after a refusal."""
    wait = _current.get()
    if wait is None:
        return await read(**kwargs)
    # A repeated call reads immediately. Leave whole intervals between reads
    # instead of squeezing one more GET into the end of each long wait.
    budget = _POLL_BUDGET - _POLL_BUDGET % wait.interval()
    # Reserve the rest of the call for a final GET at the reminder, even
    # when the last sleep lands exactly on an interval boundary.
    if wait.age + budget >= _REPORT_AFTER:
        budget = _POLL_BUDGET
    deadline = wait.started + budget
    timeout: JsonValue = {
        'error': 'Timeout',
        'message': 'Could not verify the decision in time.',
    }
    last = timeout
    while (remaining := deadline - monotonic()) > 0:
        try:
            async with asyncio.timeout(remaining), _poll_slots:
                row = await read(**kwargs)
        except TimeoutError:
            last = timeout
            break
        interval = wait.interval()
        delay = _delay(row, interval)
        if delay is None:
            if isinstance(row, dict) and 'error' in row:
                return row
            if (
                not isinstance(row, dict)
                or not same_id(row.get('id', identifier), identifier)
                or not isinstance(row.get('status'), str)
            ):
                return {
                    'error': 'Invalid response',
                    'message': 'Could not verify the requested record. Stop and tell the user.',
                }
            if not pending(row):
                return row
            delay = interval
        last = row
        remaining = min(deadline - monotonic(), _REPORT_AFTER - wait.elapsed())
        if (
            delay >= remaining
            and isinstance(row, dict)
            and row.get('status_code') in (429, 503)
        ):
            wait.retry_after = delay
            return row
        if remaining <= 0:
            break
        await sleep(min(delay, remaining))
    if _delay(last, wait.interval()) is not None:
        wait.retry_after = 0
    return last


def offer_request(
    response: ToolResponse, request_id: object, row: object, *, read: bool = False
) -> ToolResponse:
    if (
        isinstance(request_id, str)
        and isinstance(row, dict)
        and not needs_attention(row)
    ):
        offer(
            response,
            'get_approval_request',
            response['workspace'],
            response['region'],
            request_id=request_id,
            subject=f'approval request {request_id}',
            added_at=row.get('added_at') if read else None,
        )
    return response


def next_read(
    tool: str,
    workspace: str,
    region: str | None,
    *,
    waiting_for_rating: bool = False,
    **ids: str,
) -> ToolResponse | None:
    # server imports decorators, which register the tools this checks.
    from server import tool_accepts_arguments
    from utils.decorators import validate_path_identifier

    if not workspace:
        return None
    for name, value in ids.items():
        if name.endswith('_id') and (
            not isinstance(value, str) or validate_path_identifier(name, value)
        ):
            return None
    if 'session_id' in ids and not validate_uuid_format(ids['session_id']):
        return None
    arguments: ToolResponse = dict(workspace=workspace, **ids)
    if waiting_for_rating:
        arguments['waiting_for_rating'] = True
    # A timeout during validation can precede resolution of an omitted region.
    if region:
        arguments['region'] = region
    if not tool_accepts_arguments(tool, arguments):
        return None
    return {'tool': tool, 'arguments': arguments}


def offer(
    response: ToolResponse,
    tool: str,
    workspace: str,
    region: str,
    *,
    subject: str,
    reviewer: str = 'an approver in the Alpacon web console',
    added_at: object = None,
    repeat_after: int = 0,
    announce: bool | None = None,
    waiting_for_rating: bool = False,
    **ids: str,
) -> None:
    if 'next_tool_call' in response:
        return
    wait = _current.get()
    now = _now()
    since = wait.since if wait else _start(added_at, now)
    call = next_read(
        tool,
        workspace,
        region,
        wait_since=since.isoformat(),
        waiting_for_rating=waiting_for_rating,
        **ids,
    )
    if not call:
        return
    seconds = wait.elapsed() if wait else int((now - since).total_seconds())
    response['waited_seconds'] = seconds
    if seconds >= _REPORT_AFTER:
        response['next_action'] = (
            f'After 15 minutes, tell the user once that {subject} in {workspace} is still waiting for {reviewer}. '
            'Stop checking. Say “I can resume when you tell me it is ready.” '
            'Do not resubmit.'
        )
        return
    response['next_tool_call'] = call
    action = response.get('next_action', '')
    when = f'in {repeat_after} seconds' if repeat_after else 'now'
    if announce is None:
        announce = wait is None
    if announce:
        lead = (
            f'Tell the user now in one sentence that {subject} in {workspace} '
            f'is waiting for {reviewer} and you will continue automatically after approval.'
        )
    else:
        lead = f'Still waiting ({seconds} seconds). Say nothing to the user.'
    response['next_action'] = (
        f'{lead} Call {tool} {when} using next_tool_call. '
        f'Repeat quietly while it carries wait_since. {action}'
    ).rstrip()
