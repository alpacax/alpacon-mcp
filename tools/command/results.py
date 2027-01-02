"""Settle and poll Alpacon command results."""

import asyncio
from collections.abc import Mapping
from datetime import UTC, datetime
from http import HTTPStatus
from typing import TypedDict

from pydantic import TypeAdapter

from tools.command.file_lane import (
    _attach_file_execution_suggestion,
    _attach_file_phase_hint,
    _use_file_execution_refusal,
)
from tools.command.pause import _attach_work_session_pause
from tools.command.plan_step import _await_previous_step, _plan_step_held
from tools.command.submission import (
    _COMMAND_IN_PROGRESS,
    _COMMAND_REFUSED,
    _CommandRecord,
    _get_command_result,
    _purpose_was_truncated,
)
from tools.command.sudo_denial import _attach_sudo_denial, _live_sudo_approval
from utils import approval_wait
from utils.command_rejection import attach_rejection
from utils.common import (
    AGENT_BLOCK_TERMINATED_MESSAGE,
    COMMAND_ENV_REFUSAL_HINTS,
    PAUSE_DENIAL_CODES,
    error_response,
    has_refusal_outcome_fields,
    legacy_command_poll_details,
    pending_approval_response,
    refuses_blocked_agent,
    success_response,
    terminated_by_agent_block,
    unwrap_http_result,
    validate_response,
)
from utils.error_handler import MfaStepUpRequired
from utils.notification_context import remember_console_link
from utils.types import JsonValue, ToolResponse

#: The one prohibition every held-command response repeats. Each site appends
#: its own reason—double execution here, a second approval request there—but the
#: instruction itself lives in one place so one copy cannot be reworded alone.
DO_NOT_RESUBMIT = 'Do not resubmit the command'

# A held command whose `approval_lane` is `assignee` is the session assignee's to
# confirm, not an approver's (ADR 0114). Neither text names a judgment detail.
_ASSIGNEE_CONFIRMATION_MESSAGE = (
    "Command is waiting for the user's own confirmation. As this Work "
    "Session's assignee, the user must confirm it themselves in the Alpacon "
    'web console. It then runs automatically. The check_command_status tool '
    f'reports progress and the result. {DO_NOT_RESUBMIT}: a '
    'resubmission is held again and may double-execute the command.'
)
_ASSIGNEE_CONFIRMATION_NEXT_ACTION = (
    'The user must confirm this command themselves in the Alpacon web console; '
    'you cannot confirm it. Retrieve the result '
    'with check_command_status. Do not re-run: a resubmission is held again '
    'and may double-execute the command.'
)

_CHECK_AGAIN = (
    'call check_command_status with command_id to read the result. '
    f'{DO_NOT_RESUBMIT}: a resubmission runs it again.'
)


class _SubmittedCommand(TypedDict, total=False):
    id: str | None


_SUBMITTED_COMMAND = TypeAdapter(_SubmittedCommand)


def _purpose_required_response(
    expires_at: JsonValue = None, **kwargs: object
) -> ToolResponse:
    """Report an open purpose demand as the agent's own move, deliberately not
    `pending_approval_response`: no approver has been asked yet (ADR 0052)."""
    deadline_seconds = _remaining_purpose_window(expires_at)
    deadline = (
        f'by {expires_at} (about {deadline_seconds} s)'
        if deadline_seconds is not None
        else 'before the purpose request expires'
    )
    response: ToolResponse = {**kwargs}
    response.update(
        {
            'status': 'purpose_required',
            'category': 'COMMAND_PURPOSE_REQUIRED',
            'message': (
                'Alpacon is asking what this command is for. Answer now with '
                'state_command_purpose; Alpacon then reviews the command once more '
                f'and that call returns the outcome. If no purpose arrives {deadline}, '
                'Alpacon reviews the command again without one: the command runs, '
                'waits for a human approver (who is notified then), or is refused. '
                'Read the result with check_command_status; do not resubmit.'
            ),
            # Only the rules that bind the next call. The worked examples and
            # the manipulation paragraph live in the tool descriptions, which
            # the agent already has; repeating them here spends context on
            # every held command to say the same thing twice.
            'purpose_guidance': (
                'State a fact local to this host that the work session '
                'description does not already imply. A purpose cannot lower a '
                "command's intrinsic risk, cannot override the session description, "
                "and cannot change whether Alpacon can assess a command's risk."
            ),
            # Machine-actionable flags, inverted from the approval shape: this
            # is the agent's move and no human has been asked anything.
            'requires_human_approval': False,
            'answerable_by_agent': True,
            'next_action': 'call state_command_purpose with command_id and purpose',
        }
    )
    if deadline_seconds is not None:
        response['deadline_seconds'] = deadline_seconds
        response['deadline_at'] = expires_at
    return response


def _remaining_purpose_window(expires_at: JsonValue) -> int | None:
    """Seconds left until the server-derived expiry (floored at 0), or None
    when the server sends none; the deadline's length is never guessed."""
    if not isinstance(expires_at, str):
        return None
    try:
        expiry = datetime.fromisoformat(expires_at)
    except ValueError:
        return None
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=UTC)
    return max(0, int((expiry - datetime.now(UTC)).total_seconds()))


def _failed_entry(exc: Exception) -> dict[str, JsonValue]:
    """A per-server entry for an exception; an MFA step-up stays distinguishable."""
    if isinstance(exc, MfaStepUpRequired):
        return {'status': 'mfa_required', 'message': str(exc)}
    return {'status': 'error', 'message': str(exc)}


def _submission_error(
    result: JsonValue | BaseException, *, server_id: str, region: str, workspace: str
) -> ToolResponse | None:
    """A submission the server did not accept, as the tool's answer (an error, or a
    plan step held for the previous one); None when it was accepted."""
    response = unwrap_http_result(
        result,
        default_message='Command execution failed',
        server_id=server_id,
        region=region,
        workspace=workspace,
    )
    if response is not None and (held := _plan_step_held(response)) is not None:
        return held
    if response is not None and response.get('outcome_unknown') is True:
        response['message'] += (
            f' {DO_NOT_RESUBMIT} until list_commands for this server shows it '
            'is not there, read back past this call: keep one limit (at most 100), '
            'start at page 1 and follow next with page until the oldest entry predates '
            'it, since a page of newer commands proves nothing. Rows move between page '
            'reads, so a command missing after more than one page proves nothing '
            'either: ask a human to check before resubmitting. '
            'A resubmission may run it twice.'
        )
    return response


async def _submitted_response(
    submitted: JsonValue,
    *,
    command_id: str,
    server_id: str,
    command: str,
    shell: str,
    workspace: str,
    region: str,
    stdin_fed: bool,
    run_as: Mapping[str, str] | None = None,
    token: str | None,
) -> ToolResponse:
    """A refusal stamped at creation (an ACL denial), else the handle to read it with."""
    echo = _echo(server_id, command, shell)
    if (
        isinstance(submitted, dict)
        and (
            settled := await _settled_response(
                submitted,
                command_id=command_id,
                region=region,
                workspace=workspace,
                echo=echo,
                stdin_fed=stdin_fed,
                run_as=run_as,
                token=token,
            )
        )
        is not None
    ):
        return settled
    response = success_response(
        message=(
            'Submitted without waiting. Call check_command_status with command_id '
            f'to read the result. {DO_NOT_RESUBMIT}: a resubmission runs it again.'
        ),
        data=submitted,
        next_action=_CHECK_AGAIN,
        command_id=command_id,
        region=region,
        workspace=workspace,
        **echo,
    )
    if isinstance(submitted, dict):
        await _attach_work_session_pause(
            response, submitted, region=region, workspace=workspace, token=token
        )
    return response


async def _submitted_entry(
    result: JsonValue,
    *,
    region: str,
    workspace: str,
    token: str | None,
    sessions: dict[str, JsonValue],
) -> dict[str, JsonValue]:
    entry: dict[str, JsonValue] = {'status': 'success', 'data': result}
    row = result[0] if isinstance(result, list) and result else result
    if isinstance(row, dict):
        command_id = row.get('id')
        if isinstance(command_id, str):
            entry['command_id'] = command_id
        await _attach_work_session_pause(
            entry,
            row,
            region=region,
            workspace=workspace,
            token=token,
            sessions=sessions,
        )
        if isinstance(command_id, str):
            await _offer_command_wait(entry, row, command_id, workspace, region)
    return entry


async def _settle_submission(
    exec_data: JsonValue,
    *,
    server_id: str,
    workspace: str,
    timeout: int,
    purpose: str | None,
    region: str,
    token: str | None,
    command: str = '',
    shell: str = '',
    stdin_fed: bool = False,
    run_as: Mapping[str, str] | None = None,
    wait: bool = True,
) -> ToolResponse:
    """Turn a submit response into the tool's answer (refusal, id, then the
    wait, or the handle when wait is False); shared by both lanes (ADR 0053)."""
    if err := _submission_error(
        exec_data, server_id=server_id, region=region, workspace=workspace
    ):
        if wait and err['status'] == 'held':
            return await _await_previous_step(
                err, timeout=timeout, region=region, workspace=workspace, token=token
            )
        return err

    if isinstance(exec_data, list):
        if exec_data:
            submitted = exec_data[0]
        else:
            return error_response(
                'No command data returned', workspace=workspace, region=region
            )
    elif isinstance(exec_data, dict):
        submitted = exec_data
    else:
        return error_response(
            f'Unexpected response format: {type(exec_data).__name__}',
            workspace=workspace,
            region=region,
        )
    command_id = validate_response(_SUBMITTED_COMMAND, submitted).get('id')

    if not command_id:
        return error_response(
            'Command ID not found in response - possible permission issue or API error',
            workspace=workspace,
            region=region,
            details=exec_data,
        )

    if wait:
        response = await _poll_command_result(
            command_id=command_id,
            server_id=server_id,
            command=command,
            workspace=workspace,
            shell=shell,
            timeout=timeout,
            region=region,
            token=token,
            stdin_fed=stdin_fed,
            run_as=run_as,
        )
    else:
        response = await _submitted_response(
            submitted,
            command_id=command_id,
            server_id=server_id,
            command=command,
            shell=shell,
            workspace=workspace,
            region=region,
            stdin_fed=stdin_fed,
            run_as=run_as,
            token=token,
        )
    if _purpose_was_truncated(purpose):
        response['purpose_truncated'] = True
    return response


def _echo(server_id: str, command: str, shell: str) -> dict[str, str]:
    """The known submit-side fields; an empty one is left out, not echoed as a value."""
    return {
        key: value
        for key, value in (
            ('server_id', server_id),
            ('command', command),
            ('shell', shell),
        )
        if value
    }


async def _settled_response(
    result: dict[str, JsonValue],
    *,
    command_id: str,
    region: str,
    workspace: str,
    echo: Mapping[str, str],
    stdin_fed: bool,
    run_as: Mapping[str, str] | None = None,
    token: str | None,
) -> ToolResponse | None:
    """The tool answer for a command row, or None while it has nothing to report yet."""
    response = _settled_row_response(
        result,
        command_id=command_id,
        region=region,
        workspace=workspace,
        echo=echo,
        stdin_fed=stdin_fed,
        run_as=run_as,
    )
    if response is not None:
        await _attach_work_session_pause(
            response, result, region=region, workspace=workspace, token=token
        )
        await _offer_command_wait(response, result, command_id, workspace, region)
    return response


def _command_pending(row: _CommandRecord, resolved_status: object = None) -> bool:
    session = row.get('work_session')
    current = resolved_status or (
        session.get('status') if isinstance(session, dict) else None
    )
    if current is not None and current != 'active':
        return False
    code = row.get('denial_code')
    if row.get('work_session_paused') or (
        isinstance(code, str) and code in PAUSE_DENIAL_CODES
    ):
        if current != 'active':
            return False
    if row.get('handled_at') is None:
        return row.get('status') == 'awaiting_approval'
    status = row.get('status')
    return (
        isinstance(status, str)
        and status not in _COMMAND_REFUSED
        and _live_sudo_approval(row)
    )


async def _offer_command_wait(
    response: ToolResponse,
    row: _CommandRecord,
    command_id: str,
    workspace: str,
    region: str,
) -> None:
    resolved = response.get('work_session_status')
    if response.get('status') == 'error' or not _command_pending(row, resolved):
        return
    repeat_after = 0
    if resolved == 'active' and not _command_pending(row):
        repeat_after = await approval_wait.pace_repeat()
    target = response
    subject = f'command {command_id}'
    reviewer = 'an approver in the Alpacon web console or Slack'
    if row.get('handled_at') is not None:
        if 'sudo_denial' not in response:
            _attach_sudo_denial(response, row, command_id=command_id)
        target = response['sudo_denial']
        subject = f'sudo approval for {subject}'
    elif row.get('approval_lane') == 'assignee':
        reviewer = 'the Work Session assignee to confirm in the Alpacon web console'
    approval_wait.offer(
        target,
        'check_command_status',
        workspace,
        region,
        command_id=command_id,
        subject=subject,
        reviewer=reviewer,
        repeat_after=repeat_after,
    )


def _attach_wait_hint(response: ToolResponse, result: _CommandRecord) -> None:
    """Pass on the server's advice for a held command; an older server sends none."""
    if isinstance(hint := result.get('hint'), str) and hint.strip():
        response['hint'] = hint


def _settled_row_response(
    result: _CommandRecord,
    *,
    command_id: str,
    region: str,
    workspace: str,
    echo: Mapping[str, str],
    stdin_fed: bool,
    run_as: Mapping[str, str] | None = None,
) -> ToolResponse | None:
    status = result.get('status', '')

    if terminated_by_agent_block(result):
        return error_response(
            AGENT_BLOCK_TERMINATED_MESSAGE,
            denial_code=result.get('denial_code'),
            command_id=command_id,
            region=region,
            workspace=workspace,
            details=result,
            **echo,
        )

    if (
        status in _COMMAND_REFUSED
        and isinstance(
            denial_code := result.get('denial_code'), str
        )  # unhashable otherwise
        and denial_code in COMMAND_ENV_REFUSAL_HINTS
    ):
        reason = result.get('result')
        message = (
            reason
            if isinstance(reason, str) and reason
            else (f'Command failed with status: {status}')
        )
        return error_response(
            message,
            denial_code=denial_code,
            command_id=command_id,
            region=region,
            workspace=workspace,
            **echo,
        )

    # Checked ahead of the status match so the refusal keeps its own
    # error_code instead of reading as a bare 'rejected'.
    if refusal := _use_file_execution_refusal(result, stdin_fed):
        response = error_response(
            refusal['message'],
            error_code=refusal['error_code'],
            next_action=refusal['next_action'],
            command_id=command_id,
            region=region,
            workspace=workspace,
            details=result,
            **echo,
        )
        attach_rejection(response, result)  # message already says it
        return response

    # handled_at is set once the agent reports the result (status then
    # becomes 'success'/'failed'); the Command API has no 'finished_at'.
    # The server also sets it when it rejects a command, which never ran.
    if result.get('handled_at') is not None and status not in _COMMAND_REFUSED:
        response = success_response(
            data=result,
            command_id=command_id,
            region=region,
            workspace=workspace,
            **echo,
        )
        _attach_sudo_denial(response, result, command_id=command_id)
        _attach_file_phase_hint(response, result)
        return response

    match status:
        # Parked for its purpose (ADR 0052). No approval request exists
        # and none will until the re-judgment says so, so this returns
        # rather than polling: the demand is answered by this agent, and
        # the window is short enough that burning it on sleep wastes the
        # one chance the command gets.
        case 'awaiting_purpose':
            return _purpose_required_response(
                command_id=command_id,
                region=region,
                workspace=workspace,
                expires_at=result.get('purpose_expires_at'),
                **echo,
            )

        # HITL verification gate: a human must approve out-of-band
        # (ADR 0015). Return the handle before starting an approval wait.
        case 'awaiting_approval':
            if result.get('approval_lane') == 'assignee':
                response = pending_approval_response(
                    _ASSIGNEE_CONFIRMATION_MESSAGE,
                    category='COMMAND_AWAITING_APPROVAL',
                    command_id=command_id,
                    region=region,
                    workspace=workspace,
                    **echo,
                )
                # Set after the builder, whose category default it replaces.
                response['next_action'] = _ASSIGNEE_CONFIRMATION_NEXT_ACTION
                response['approval_lane'] = 'assignee'
                _attach_wait_hint(response, result)
                # The file-lane hint speaks of approvers, so it is left off.
                return remember_console_link(response, result)
            else:
                response = pending_approval_response(
                    'Command is awaiting human approval. A human must '
                    'approve it out-of-band (Alpacon web console or Slack); '
                    'it then runs automatically. The check_command_status tool '
                    f'reports progress and the result. {DO_NOT_RESUBMIT}: a '
                    'resubmission needs its own approval and may '
                    'double-execute the command.',
                    category='COMMAND_AWAITING_APPROVAL',
                    command_id=command_id,
                    region=region,
                    workspace=workspace,
                    **echo,
                )
            _attach_wait_hint(response, result)
            _attach_file_execution_suggestion(
                response,
                result,
                server_id=echo.get('server_id', ''),
                workspace=workspace,
                region=region,
                shell_lane='command' in echo,
                stdin_fed=stdin_fed,
                run_as=run_as,
            )
            return remember_console_link(response, result)

        # A person cancelled it before delivery; the server keeps the row.
        case 'cancelled':
            return error_response(
                'Command was cancelled and did not run.',
                next_action=(
                    'Tell the user. Do not resubmit it unless the user asks for '
                    'the command again.'
                ),
                command_id=command_id,
                region=region,
                workspace=workspace,
                details=result,
                **echo,
            )

        # Refused commands never run, so fail fast instead of polling.
        case str() if status in _COMMAND_REFUSED:
            response = error_response(
                f'Command failed with status: {status}',
                command_id=command_id,
                region=region,
                workspace=workspace,
                details=result,
                **echo,
            )
            if hint := attach_rejection(response, result):
                response['message'] += f'. {hint}'
            return response

    return None


async def _poll_command_result(
    command_id: str,
    workspace: str,
    timeout: int,
    region: str,
    token: str | None,
    server_id: str = '',
    command: str = '',
    # Empty, not 'system': the default is what a caller who never chose a shell
    # gets echoed back, and reporting a shell the command may not have run under
    # is the misleading metadata this echo exists to avoid.
    shell: str = '',
    # Whether the submitting call fed stdin, which some rows do not echo back.
    stdin_fed: bool = False,
    run_as: Mapping[str, str] | None = None,
) -> ToolResponse:
    """Wait for a submitted command to reach a reportable state; shared by
    execute_command and state_command_purpose."""
    echo = _echo(server_id, command, shell)

    # Poll for command completion with progress-based timeout reset
    # Hard cap at 3x timeout to prevent indefinite waiting
    loop = asyncio.get_running_loop()
    hard_deadline = loop.time() + timeout * 3
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        result = await _get_command_result(
            command_id=command_id,
            region=region,
            workspace=workspace,
            token=token,
        )

        if isinstance(result, dict) and 'error' in result:
            message = f'Failed to poll command result: {result.get("error")}'
            if has_refusal_outcome_fields(result) and (
                refusal := unwrap_http_result(
                    result,
                    default_message=message,
                    command_id=command_id,
                    region=region,
                    workspace=workspace,
                    **echo,
                )
            ):
                if refuses_blocked_agent(refusal):
                    return refusal
                if refusal['status'] == 'error' and 'next_tool_call' not in refusal:
                    hints = [
                        (
                            'Use check_command_status with this command_id to read the accepted command. '
                            f'{DO_NOT_RESUBMIT}.'
                        ),
                    ]
                    if refusal.get('status_code') == HTTPStatus.TOO_MANY_REQUESTS:
                        hints.insert(0, 'Wait a few seconds before checking status.')
                    refusal['recovery_hints'] = hints
                return refusal
            return error_response(
                message,
                command_id=command_id,
                region=region,
                workspace=workspace,
                details=legacy_command_poll_details(result),
                **echo,
            )

        if isinstance(result, dict):
            if (
                settled := await _settled_response(
                    result,
                    command_id=command_id,
                    region=region,
                    workspace=workspace,
                    echo=echo,
                    stdin_fed=stdin_fed,
                    run_as=run_as,
                    token=token,
                )
            ) is not None:
                return settled

            progress = success_response(
                data=result,
                command_id=command_id,
                region=region,
                workspace=workspace,
                **echo,
            )
            await _attach_work_session_pause(
                progress, result, region=region, workspace=workspace, token=token
            )
            if 'next_action' in progress:
                return progress

            # Still advancing—reset deadline (within hard cap) so a slow AI
            # verification or delayed delivery does not time out a command
            # that is moving. An unrecognized status neither returns nor resets.
            status = result.get('status')
            if isinstance(status, str) and status in _COMMAND_IN_PROGRESS:
                deadline = min(loop.time() + timeout, hard_deadline)

        await asyncio.sleep(1)

    return error_response(
        f'Command execution timed out after {timeout} seconds',
        error_type='timeout',
        next_action=_CHECK_AGAIN,
        command_id=command_id,
        region=region,
        workspace=workspace,
        **echo,
    )


async def _command_status_response(
    command_id: str, region: str, workspace: str, token: str | None
) -> ToolResponse:
    """Read one command, optionally following its pending decision."""
    waiting_for_command = False

    def pending(row: _CommandRecord) -> bool:
        nonlocal waiting_for_command
        if row.get('status') == 'awaiting_approval':
            waiting_for_command = True
        elif (
            (handled_at := row.get('handled_at')) is not None
            and (waiting_for_command or approval_wait.wait_predates(handled_at))
            and _live_sudo_approval(row)
        ):
            # A historical pause can defer the session check past this transition.
            approval_wait.end_current_wait()
            return False
        return _command_pending(row)

    result = await approval_wait.poll(
        _get_command_result,
        command_id,
        pending,
        command_id=command_id,
        region=region,
        workspace=workspace,
        token=token,
    )

    if err := unwrap_http_result(
        result,
        default_message='Failed to check command status',
        command_id=command_id,
        region=region,
        workspace=workspace,
    ):
        return err

    if not isinstance(result, dict):
        return error_response(
            f'Unexpected response format: {type(result).__name__}',
            command_id=command_id,
            region=region,
            workspace=workspace,
        )

    # The caller knows neither the server nor the line, and cannot say whether
    # it fed stdin, so this reads the row as state_command_purpose does.
    if (
        settled := await _settled_response(
            result,
            command_id=command_id,
            region=region,
            workspace=workspace,
            echo={},
            stdin_fed=False,
            token=token,
        )
    ) is not None:
        return settled

    status = result.get('status')
    if status == 'stuck':
        message = (
            'The agent has not reported a result in time; the command may still '
            f'finish. Check again later. {DO_NOT_RESUBMIT}: a resubmission runs it '
            'again.'
        )
    elif isinstance(status, str) and status in _COMMAND_IN_PROGRESS:
        message = f'Command still {status}; check again shortly.'
    else:
        message = (
            f'Command status {status!r} is not one this tool recognizes, and the '
            'command has reported no result yet; check again shortly.'
        )
    response = success_response(
        message=message,
        data=result,
        next_action=_CHECK_AGAIN,
        command_id=command_id,
        region=region,
        workspace=workspace,
    )
    await _attach_work_session_pause(
        response,
        result,
        region=region,
        workspace=workspace,
        token=token,
    )
    return response
