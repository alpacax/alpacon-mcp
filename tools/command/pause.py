"""Work Session pause guidance for command results."""

from collections.abc import MutableMapping

from tools.command.submission import _COMMAND_IN_PROGRESS, _CommandRecord
from utils import approval_wait, mfa_step_up, request_signal
from utils.common import (
    PAUSE_DENIAL_CODES,
    WORK_SESSION_ENDED_STATUSES,
    WORK_SESSION_PAUSED_NEXT_ACTION,
)
from utils.decorators import sign_in_due, validate_path_identifier
from utils.error_handler import MfaStepUpRequired, UpstreamAuthError
from utils.http_client import http_client
from utils.types import JsonValue

_READ_NEEDS_MFA = 'Alpacon needs a fresh MFA before this Work Session can be read.'


async def _guidance_session(
    session_id: object,
    *,
    region: str,
    workspace: str,
    token: str | None,
    sessions: dict[str, JsonValue] | None,
) -> tuple[JsonValue, str | None]:
    """The session the pause guidance reads, or None and why: once a request of this
    call went through, a read needing MFA or a sign-in must not discard it (#557)."""
    # Callers read once their fan-out has finished, so no other request of this call
    # can signal between this sample and the read.
    already_signalled = request_signal.is_set()
    try:
        session = await _current_work_session(
            session_id,
            region=region,
            workspace=workspace,
            token=token,
            sessions=sessions,
        )
    except (UpstreamAuthError, MfaStepUpRequired) as exc:
        if not mfa_step_up.sent_requests():
            raise
        if isinstance(exc, MfaStepUpRequired):
            return None, _READ_NEEDS_MFA
        # A sign-in would replace the result: leave it to the next call, unless
        # another request of this one needs it too, before this read or after it.
        request_signal.withdraw_if_new(already_signalled)
        return None, sign_in_due(with_mfa=exc.mfa_required)
    return session, None


async def _current_work_session(
    session_id: object,
    *,
    region: str,
    workspace: str,
    token: str | None,
    sessions: dict[str, JsonValue] | None,
) -> JsonValue:
    if not isinstance(session_id, str) or validate_path_identifier(
        'session_id', session_id
    ):
        return None
    if sessions is not None and session_id in sessions:
        return sessions[session_id]
    session = await http_client.get(
        region=region,
        workspace=workspace,
        endpoint=f'/api/work-sessions/sessions/{session_id}/',
        token=token,
    )
    if sessions is not None:
        sessions[session_id] = session
    return session


def _lead_next_action(
    response: MutableMapping[str, JsonValue], unread: str | None
) -> None:
    """Open next_action with why the session could not be read, when it could not."""
    if unread:
        rest = response.get('next_action')
        response['next_action'] = unread + (
            f' {rest}' if isinstance(rest, str) and rest else ''
        )


def _work_session_status(session: JsonValue) -> str | None:
    status = (
        session.get('status')
        if isinstance(session, dict) and 'error' not in session
        else None
    )
    return (
        status
        if isinstance(status, str)
        and status
        in (
            'paused',
            'active',
            'completed',
            'revoked',
            'expired',
            'rejected',
            'cancelled',
            'pending',
            'approved',
        )
        else None
    )


async def _attach_work_session_pause(
    response: MutableMapping[str, JsonValue],
    result: _CommandRecord,
    *,
    region: str,
    workspace: str,
    token: str | None,
    sessions: dict[str, JsonValue] | None = None,
    checking_progress: bool = False,
) -> None:
    """Keep pause history separate from the visible current Work Session state."""
    marked = result.get('work_session_paused') is True
    code = result.get('denial_code')
    pause_code = code if isinstance(code, str) and code in PAUSE_DENIAL_CODES else None
    visible = _work_session_status(result.get('work_session'))
    blocked = visible == 'paused' or visible in WORK_SESSION_ENDED_STATUSES
    if not (
        marked
        or pause_code
        or (blocked and result.get('status') == 'awaiting_approval')
        or (
            blocked
            and checking_progress
            and result.get('status') in _COMMAND_IN_PROGRESS
        )
    ):
        return
    if marked:
        response['work_session_paused'] = True
    if pause_code:
        response['denial_code'] = pause_code
    session = result.get('work_session')
    session_id = result.get('work_session_id')
    if isinstance(session, dict):
        session_id = session.get('id') or session_id
    unread: str | None = None
    if _work_session_status(session) is None:
        session, unread = await _guidance_session(
            session_id,
            region=region,
            workspace=workspace,
            token=token,
            sessions=sessions,
        )
    if isinstance(session_id, str) and session_id:
        response['work_session_id'] = session_id
    status = _work_session_status(session)
    response['work_session_status'] = status
    if status == 'paused' and isinstance(session, dict):
        if isinstance(paused_at := session.get('paused_at'), str):
            response['work_session_paused_at'] = paused_at
    if result.get('status') == 'cancelled':
        _lead_next_action(response, unread)
        return
    if status != 'paused':
        if status in WORK_SESSION_ENDED_STATUSES:
            response['message'] = f'The Work Session is {status}; it cannot resume.'
            response['next_action'] = (
                'The Work Session has ended. Stop polling and tell the user; '
                'do not resubmit a command against this session.'
            )
            response.pop('requires_human_approval', None)
            if response.get('status') == 'pending_approval':
                response['status'] = 'success'
                response['data'] = dict(result)
                response.pop('category', None)
        elif status is None:
            response['next_action'] = approval_wait.follow_up_delay(
                session, awaiting_approval=result.get('status') == 'awaiting_approval'
            ) or (
                'This command records a past Work Session pause. Check work_session_get '
                'for its current status before proceeding; continue only if active, '
                'wait for a person if paused, and stop if completed, revoked or expired.'
            )
            _lead_next_action(response, unread)
            if result.get('status') == 'awaiting_approval':
                response['message'] = (
                    'The current Work Session status could not be verified. Any '
                    'pending command approval or confirmation may still be decided; '
                    'if the session is paused, that decision is recorded but '
                    'delivery also waits for Resume.'
                )
        return
    response['requires_human_approval'] = True
    response['next_action'] = WORK_SESSION_PAUSED_NEXT_ACTION
    if response.get('status') == 'error':
        if isinstance(message := response.get('message'), str):
            response['message'] = message + ' The Work Session is paused.'
    elif (
        result.get('status') == 'awaiting_approval'
        or result.get('status') in _COMMAND_IN_PROGRESS
    ):
        response['message'] = (
            'The Work Session is paused. Any pending command approval can still be '
            'decided. Approval recorded while paused does not release the command; '
            'delivery waits for both approval and Resume.'
        )
        response['next_action'] = WORK_SESSION_PAUSED_NEXT_ACTION + (
            ' Any pending command approval must also be decided. Resume does not '
            'approve a held command or replay a refused command.'
        )
