"""Hold a command for the previous step of its Work Session's execution plan."""

from http import HTTPStatus

from tools.command.submission import _COMMAND_REFUSED
from utils.host_transfer import await_command_settled, deadline_after
from utils.types import ToolErrorResponse, ToolResponse

#: The longest a held plan step waits for the step before it, and how often the
#: previous step's command is read meanwhile.
_PLAN_STEP_WAIT_SECONDS = 60
_PLAN_STEP_POLL_INTERVAL = 1
_PLAN_STEP_HELD = (
    "Not created: this command is the next step of the Work Session's approved "
    "execution plan, and the previous step's command had not finished."
)
_PLAN_STEP_DECIDE = 'This call did not resend it; decide what to send next.'
_PLAN_STEP_NEXT_ACTION = (
    "Read the previous step's command with check_command_status. Once it has "
    'finished, send this command again only if it is still the step to run.'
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
#: A previous step parked for an answer: what it waits for, and the next move.
_PLAN_STEP_PARKED = {
    'awaiting_purpose': (
        'That command is waiting for its purpose.',
        (
            "Answer the previous step's purpose demand with state_command_purpose "
            'and its command_id. Once that step has finished, send this command '
            'again only if it is still the step to run.'
        ),
    ),
    'awaiting_approval': (
        'That command is waiting for a person to approve it.',
        (
            'A person must approve the previous step out-of-band; read it with '
            'check_command_status. Once it has finished, send this command again '
            'only if it is still the step to run.'
        ),
    ),
}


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
) -> None:
    """Wait for the held step's previous command, then report its state in place."""
    previous = held['previous_command']
    seconds = max(0, min(timeout, _PLAN_STEP_WAIT_SECONDS))
    row = await await_command_settled(
        previous['command_id'],
        region=region,
        workspace=workspace,
        token=token,
        deadline=deadline_after(seconds),
        interval=_PLAN_STEP_POLL_INTERVAL,
    )
    next_action = _PLAN_STEP_NEXT_ACTION
    if row is None:
        state = 'That command could not be read.'
    else:
        status = row.get('status')
        # The server also sets handled_at when it refuses a command.
        refused = isinstance(status, str) and status in _COMMAND_REFUSED
        finished = row.get('handled_at') is not None and not refused
        if isinstance(status, str):
            previous['status'] = status
        previous['finished'] = finished
        exit_code = row.get('exit_code')
        if refused:
            next_action = _PLAN_STEP_ENDED_NEXT_ACTION
            state = f'That command ended as {status} without running.'
        elif finished:
            next_action = (
                _PLAN_STEP_FAILED_NEXT_ACTION
                if row.get('success') is False
                else _PLAN_STEP_FINISHED_NEXT_ACTION
            )
            if isinstance(exit_code, int) and not isinstance(exit_code, bool):
                previous['exit_code'] = exit_code
                state = f'That command has since finished with exit code {exit_code}.'
            else:
                state = 'That command has since finished.'
        elif isinstance(status, str) and status in _PLAN_STEP_PARKED:
            state, next_action = _PLAN_STEP_PARKED[status]
        else:
            state = f'That command had not finished after {seconds} seconds.'
    held['message'] = f'{_PLAN_STEP_HELD} {state} {_PLAN_STEP_DECIDE}'
    held['next_action'] = next_action
