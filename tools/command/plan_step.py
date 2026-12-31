"""Hold a command for the previous step of its Work Session's execution plan."""

from http import HTTPStatus

from tools.command.pause import _attach_work_session_pause, _work_session_status
from tools.command.submission import _COMMAND_REFUSED
from utils.common import (
    WORK_SESSION_ENDED_STATUSES,
    refuses_blocked_agent,
    unwrap_http_result,
)
from utils.host_transfer import Refused, await_command_settled, deadline_after
from utils.types import JsonValue, ToolErrorResponse, ToolResponse

#: The longest a held plan step waits for the step before it, and how often the
#: previous step's command is read meanwhile.
_PLAN_STEP_WAIT_SECONDS = 60
_PLAN_STEP_POLL_INTERVAL = 1
_PLAN_STEP_HELD = (
    "Not created: this command is the next step of the Work Session's approved "
    "execution plan, and the previous step's command had not finished."
)
_PLAN_STEP_DECIDE = 'This call did not resend it; decide what to send next.'
_PLAN_STEP_RESEND = (
    'Once it has finished, send this command again only if it succeeded and this '
    'is still the step to run. If it failed or never ran, tell the user, and do '
    'not send this command again unless the user asks.'
)
_PLAN_STEP_NEXT_ACTION = (
    "Read the previous step's command with check_command_status. " + _PLAN_STEP_RESEND
)
_PLAN_STEP_FINISHED_NEXT_ACTION = (
    'The previous step has finished. Send this command again only if it is '
    'still the step to run.'
)
_PLAN_STEP_FAILED_NEXT_ACTION = (
    'The previous step has finished but failed, so this one cannot follow it. '
    'Tell the user, and do not send this command again unless the user asks.'
)
_PLAN_STEP_ENDED_NEXT_ACTION = (
    'The previous step did not run, so this one cannot follow it. Tell the '
    'user, and do not send this command again unless the user asks.'
)
_PLAN_STEP_SESSION_ENDED_NEXT_ACTION = (
    'The Work Session has ended. Stop polling and tell the user; do not send this '
    'command again in this session.'
)
#: A previous step parked for an answer: what it waits for, and the next move.
_PLAN_STEP_PARKED = {
    'awaiting_purpose': (
        'That command is waiting for its purpose.',
        (
            "Answer the previous step's purpose demand with state_command_purpose "
            'and its command_id, then read that command with check_command_status. '
            + _PLAN_STEP_RESEND
        ),
    ),
    'awaiting_approval': (
        'That command is waiting for a person to approve it.',
        (
            'A person must approve the previous step out-of-band; read it with '
            'check_command_status. ' + _PLAN_STEP_RESEND
        ),
    ),
}
#: The same for a step its Work Session's assignee confirms, not an approver.
_PLAN_STEP_ASSIGNEE = (
    "That command is waiting for the user's own confirmation.",
    (
        "As this Work Session's assignee, the user must confirm the previous step "
        'themselves in the Alpacon web console; you cannot confirm it. Tell the user '
        'and wait, then read it with check_command_status. ' + _PLAN_STEP_RESEND
    ),
)


def _plan_step_held(response: ToolErrorResponse) -> ToolResponse | None:
    """A refusal that holds the submission for the plan's previous step, as a held
    result that is not an error; None for any other refusal."""
    step = response.get('next_step')
    if not (
        response.get('status_code') == HTTPStatus.CONFLICT
        and response.get('decision') == 'held'
        and isinstance(step, dict)
        and step.get('kind') == 'wait_for_command'
        # Present only once the refusal reader validated the step.
        and isinstance(previous := step.get('command'), str)
    ):
        return None
    held: ToolResponse = {
        'status': 'held',
        'message': f'{_PLAN_STEP_HELD} {_PLAN_STEP_DECIDE}',
        'code': response.get('error_code'),
    }
    held.update(
        (key, value)
        for key, value in response.items()
        if key not in ('status', 'message', 'error_code')
    )
    held['previous_command'] = {'command_id': previous}
    held['next_action'] = _PLAN_STEP_NEXT_ACTION
    return held


async def _await_previous_step(
    held: ToolResponse,
    *,
    timeout: int,
    region: str,
    workspace: str,
    token: str | None,
) -> ToolResponse:
    """Wait for the held step's previous command, then report its state in the
    held result; a read that tells the agent to stop is the result instead."""
    previous = held['previous_command']
    seconds = max(0, min(timeout, _PLAN_STEP_WAIT_SECONDS))
    pause: ToolResponse = {}

    async def halted(command: dict[str, JsonValue]) -> bool:
        read: ToolResponse = {}
        marked = command.get('work_session_paused') is True
        # The server marks only the command that triggered a pause, so any other
        # command shows a paused or ended session in the session's status alone.
        stopped = _work_session_status(command.get('work_session')) in (
            'paused',
            *WORK_SESSION_ENDED_STATUSES,
        )
        await _attach_work_session_pause(
            read,
            {**command, 'work_session_paused': True} if stopped else command,
            region=region,
            workspace=workspace,
            token=token,
        )
        if not marked:
            read.pop('work_session_paused', None)
        # Kept only once complete: the deadline can cut off the session read.
        pause.clear()
        pause.update(read)
        return 'next_action' in pause

    row = await await_command_settled(
        previous['command_id'],
        region=region,
        workspace=workspace,
        token=token,
        deadline=deadline_after(seconds),
        interval=_PLAN_STEP_POLL_INTERVAL,
        halted=halted,
    )
    if isinstance(row, Refused):
        refusal = unwrap_http_result(
            row.response,
            default_message="Failed to read the previous step's command",
            region=region,
            workspace=workspace,
        )
        if refusal is not None and refuses_blocked_agent(refusal):
            return refusal
        row = None
    if row is None:
        state, next_action = 'That command could not be read.', _PLAN_STEP_NEXT_ACTION
    else:
        state, next_action = _previous_step_state(row, previous, seconds)
        # A session that is active again has nothing left to report.
        if pause and pause['work_session_status'] != 'active':
            state, next_action = _paused_state(held, pause, row, state, next_action)
        if (
            previous['finished']
            or row.get('status') in (*_COMMAND_REFUSED, 'awaiting_purpose')
            or 'next_action' in pause
        ):
            # It reads the previous command, which is no longer the next move.
            held.pop('next_tool_call', None)
    held['message'] = f'{_PLAN_STEP_HELD} {state} {_PLAN_STEP_DECIDE}'
    held['next_action'] = next_action
    return held


def _previous_step_state(
    row: dict[str, JsonValue], previous: ToolResponse, seconds: int
) -> tuple[str, str]:
    """Record the previous step's row in ``previous``; its state and the next move."""
    status = row.get('status')
    # The server also sets handled_at when it refuses a command.
    refused = isinstance(status, str) and status in _COMMAND_REFUSED
    previous['finished'] = row.get('handled_at') is not None and not refused
    if isinstance(status, str):
        previous['status'] = status
    if refused:
        return (
            f'That command ended as {status} without running.',
            _PLAN_STEP_ENDED_NEXT_ACTION,
        )
    if previous['finished']:
        next_action = (
            _PLAN_STEP_FAILED_NEXT_ACTION
            if row.get('success') is False
            else _PLAN_STEP_FINISHED_NEXT_ACTION
        )
        exit_code = row.get('exit_code')
        if isinstance(exit_code, int) and not isinstance(exit_code, bool):
            previous['exit_code'] = exit_code
            return (
                f'That command has since finished with exit code {exit_code}.',
                next_action,
            )
        return 'That command has since finished.', next_action
    if status == 'awaiting_approval' and row.get('approval_lane') == 'assignee':
        previous['approval_lane'] = 'assignee'
        return _PLAN_STEP_ASSIGNEE
    if isinstance(status, str) and status in _PLAN_STEP_PARKED:
        return _PLAN_STEP_PARKED[status]
    return (
        f'That command had not finished after {seconds} seconds.',
        _PLAN_STEP_NEXT_ACTION,
    )


def _paused_state(
    held: ToolResponse,
    pause: ToolResponse,
    row: dict[str, JsonValue],
    state: str,
    next_action: str,
) -> tuple[str, str]:
    """Add the Work Session pause to the held result; the state and next move with it."""
    held.update(
        (key, value)
        for key, value in pause.items()
        if key not in ('message', 'next_action', 'denial_code')
    )
    session, status = pause['work_session_status'], row.get('status')
    ended = session in WORK_SESSION_ENDED_STATUSES
    paused = str(
        pause.get('message')
        or (
            f'The Work Session is {session}.'
            if ended or session == 'paused'
            else 'That command records a Work Session pause.'
        )
        # Here that would read as the state of the command that was not created.
    ).removeprefix(f'Command status is {status}. ')
    settled = row.get('handled_at') is not None or status in _COMMAND_REFUSED
    # None for a cancelled command, or a session neither paused nor ended.
    guidance = pause.get('next_action')
    if guidance is None or settled or (status in _PLAN_STEP_PARKED and not ended):
        paused = f'{state} {paused}'
    if guidance is None:
        return paused, next_action
    if ended:
        return paused, _PLAN_STEP_SESSION_ENDED_NEXT_ACTION
    return paused, f'{guidance} {next_action}'
