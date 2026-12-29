"""Where a Work Session's admission stands, read off the session the server returns.

A new session may first wait for the server's AI risk rating; then a workspace rule
opens it, sends it to an approver, or rejects it. The server reports this in several
fields and in no single one, so this module names the outcome once for the session
tools and the local signal. alpacon-cli uses the same field and values; keep the two
clients in sync.
"""

from typing import Literal

from utils import approval_wait
from utils.common import (
    WORK_SESSION_ENDED_STATUSES,
    WORK_SESSION_NOT_ACTIVE,
    WORK_SESSION_PAUSED_NEXT_ACTION,
    WORK_SESSION_STATUS_PAUSED,
)
from utils.types import ToolResponse

type AdmissionState = Literal[
    'risk_band_pending',
    'approval_pending',
    'opened_by_rule',
    'approved_by_person',
    'rejected_by_rule',
]

# The states of a session that nobody has decided yet.
ADMISSION_WAITS: frozenset[AdmissionState] = frozenset(
    {'risk_band_pending', 'approval_pending'}
)

ADMISSION_STATE_DESCRIPTION = (
    'When the server reports it, admission_state says where the session stands: '
    'risk_band_pending (the server is rating its risk and has asked no approver yet), '
    'approval_pending (a person must approve it), opened_by_rule (a workspace rule '
    'opened it and no person approved it), approved_by_person, or rejected_by_rule '
    '(data.rejection_gate names the gate, data.next_step the next step). '
)

RISK_BAND_PENDING_MESSAGE = (
    'This Work Session was created and waits for its AI risk rating. No approver has '
    'been asked yet: once it is rated, a workspace rule opens the session, sends it to '
    'an approver, or rejects it. No command or file transfer runs in it until '
    'data.status is active.'
)

RISK_BAND_PENDING_NEXT_ACTION = (
    'Wait: the server is rating the risk of this Work Session. No approver has been '
    'asked yet, so there is nothing for a person to approve. Use work_session_get '
    'to follow admission_state and proceed only once data.status is active. '
    'Do not open another session, and do not close, recreate or reword this one to '
    'change its rating.'
)

# Unlike the next action of a refused operation, this names nothing to retry: the
# read or the edit it comes with already succeeded.
APPROVAL_PENDING_NEXT_ACTION = (
    'A human must approve this Work Session out-of-band (Alpacon web console or '
    'Slack) before it activates. You cannot approve it yourself. Do not open another '
    'session. Use work_session_get and proceed only once data.status is '
    'active; stop if it is rejected, cancelled, expired, revoked, or completed.'
)

REJECTED_BY_RULE_NEXT_ACTION = (
    'A workspace rule rejected this Work Session; data.rejection_gate names the gate. '
    'Stop: it never becomes active and no approver can be asked. Do not recreate or '
    'reword the session to change its rating. Tell the user.'
)

_NEXT_ACTIONS: dict[AdmissionState, str] = {
    'risk_band_pending': RISK_BAND_PENDING_NEXT_ACTION,
    'approval_pending': APPROVAL_PENDING_NEXT_ACTION,
    'rejected_by_rule': REJECTED_BY_RULE_NEXT_ACTION,
}

# The last three are ended statuses too: an admitted session ends in one of them, while
# `rejected` and `cancelled` end a session that was never admitted.
_ADMITTED_STATUSES = (
    'approved',
    'active',
    WORK_SESSION_STATUS_PAUSED,
    'completed',
    'expired',
    'revoked',
)


def _rule_allowed(decision: object) -> bool:
    """Whether the recorded decision is a rule's own Allow.

    ``lane`` is the rule's answer and each clamp moved it after that, so the last
    clamp holds the lane acted on. An ``advisory`` clamp waived an approval the rule
    asked for: no rule allowed that session.
    """
    if not isinstance(decision, dict) or not decision.get('layer'):
        return False
    clamps = decision.get('clamps') or []
    if not isinstance(clamps, list) or not all(isinstance(c, dict) for c in clamps):
        return False  # unreadable, so it names no rule
    if any(clamp.get('kind') == 'advisory' for clamp in clamps):
        return False
    lane = clamps[-1].get('to') if clamps else decision.get('lane')
    return lane == 'auto_approve'


def admission_state(session: object) -> AdmissionState | None:
    """Name where ``session`` stands, or None when the server does not say.

    ``risk_band_pending`` is absent from a server that predates the rating wait, which
    keeps its results as they were. For an admitted session ``approval_request_id``
    decides: a person's approval keeps it and an automatic admission clears it, while
    a later extension or target change rewrites ``admission_decision``.
    """
    if not isinstance(session, dict) or 'risk_band_pending' not in session:
        return None
    status = session.get('status')
    if status == 'pending':
        return (
            'risk_band_pending' if session['risk_band_pending'] else 'approval_pending'
        )
    if status == 'rejected':
        return 'rejected_by_rule' if session.get('rejection_gate') else None
    if status not in _ADMITTED_STATUSES:
        return None
    if session.get('approval_request_id'):
        return 'approved_by_person'
    if _rule_allowed(session.get('admission_decision')):
        return 'opened_by_rule'
    return None


def attach_admission_state(response: ToolResponse) -> ToolResponse:
    """Add ``admission_state`` and its guidance to a single-session result.

    ``data`` stays as the server sent it, the rating included. A new session's
    ``pending_approval`` result already says what to do while an approver decides.
    """
    asks_for_approval = response.get('category') == 'WORK_SESSION_PENDING'
    if response.get('status') != 'success' and not asks_for_approval:
        return response
    state = admission_state(response.get('data'))
    if state is None:
        return response
    response['admission_state'] = state
    if asks_for_approval and state == 'approval_pending':
        return response
    if state in _NEXT_ACTIONS:
        response['next_action'] = _NEXT_ACTIONS[state]
    if state in ADMISSION_WAITS:
        response['requires_human_approval'] = state == 'approval_pending'
    return response


def offer_admission_wait(
    response: ToolResponse,
    session: object,
    session_id: str | None = None,
    *,
    read: bool = False,
    was_rating: bool = False,
) -> ToolResponse:
    if not isinstance(session, dict) or session.get('status') not in (
        'pending',
        'approved',
    ):
        return response
    session_id = session_id or session.get('id')
    if not isinstance(session_id, str) or not approval_wait.same_id(
        session.get('id', session_id), session_id
    ):
        return response
    reviewer = 'an approver in the Alpacon web console'
    rating = session['status'] == 'pending' and session.get('risk_band_pending') is True
    if rating:
        reviewer = 'Alpacon to finish the risk rating. No approver has been asked yet'
    elif session['status'] == 'approved':
        reviewer = 'Alpacon to activate the approved session'
        response.setdefault('next_action', 'Proceed only once data.status is active.')
    approval_wait.offer(
        response,
        'work_session_get',
        response['workspace'],
        response['region'],
        session_id=session_id,
        subject=f'Work Session {session_id}',
        reviewer=reviewer,
        announce=session['status'] == 'pending'
        and not rating
        and (was_rating or not approval_wait.active()),
        waiting_for_rating=rating,
        added_at=session.get('added_at') if read else None,
    )
    return response


def offer_change(
    response: ToolResponse, change: object, *, read: bool = False
) -> ToolResponse:
    if isinstance(change, dict) and change.get('id'):
        approval_wait.offer(
            response,
            'work_session_get',
            response['workspace'],
            response['region'],
            session_id=response['session_id'],
            change_request_id=change['id'],
            subject=f'change {change["id"]} to Work Session {response["session_id"]}',
            added_at=change.get('added_at') if read else None,
        )
    return response


def attach_admission_states(response: ToolResponse) -> ToolResponse:
    """Add ``admission_states``, session id to state, to a successful session page."""
    data = response.get('data')
    if response.get('status') != 'success' or not isinstance(data, dict):
        return response
    sessions = data.get('results')
    states = {
        session['id']: state
        for session in (sessions if isinstance(sessions, list) else ())
        if (state := admission_state(session)) is not None and 'id' in session
    }
    if states:
        response['admission_states'] = states
    return response


def explain_refused_wait(refusal: ToolResponse, session: object) -> ToolResponse:
    """Say where ``session`` stands in a refusal that says it is not active yet.

    That refusal asks for a person's approval whatever the session waits for, and the
    decision may have been made since. Only a session that still waits stays a
    ``pending_approval``. A session that does not say leaves the refusal as it is.
    """
    if not isinstance(session, dict) or 'risk_band_pending' not in session:
        return refusal
    state, status = admission_state(session), session.get('status')
    # What a tool put in front of the gate's own text, such as the step that failed.
    prefix = refusal['message'].partition(WORK_SESSION_NOT_ACTIVE)[0]
    approval = False
    if state == 'approval_pending':
        refusal['admission_state'] = state
        return refusal
    if state == 'risk_band_pending':
        message = (
            f'{WORK_SESSION_NOT_ACTIVE} It waits for its AI risk rating, and '
            'no approver has been asked yet: once it is rated, a workspace rule opens '
            'it, sends it to an approver, or rejects it.'
        )
        next_action = f'{RISK_BAND_PENDING_NEXT_ACTION} Then retry this operation.'
    elif status in ('approved', 'active'):
        message = (
            'The attached Work Session was not active yet, so this operation did not '
            'run. The session has been admitted since and waits for no approval.'
        )
        next_action = (
            'Call work_session_get, and retry this operation once data.status is '
            'active. Do not ask for an approval or open another session.'
        )
    elif status == WORK_SESSION_STATUS_PAUSED:
        approval = True
        message = 'The attached Work Session is paused, so this operation did not run.'
        next_action = WORK_SESSION_PAUSED_NEXT_ACTION
    elif status in WORK_SESSION_ENDED_STATUSES:
        message = f'The attached Work Session is {status} and never becomes active.'
        next_action = (
            'Stop: do not retry this operation in this Work Session, and do not '
            'recreate or reword a rejected one to change its rating. Tell the user; '
            'work_session_get shows how the session ended.'
        )
    else:
        return refusal
    if state is not None:
        refusal['admission_state'] = state
    if state == 'rejected_by_rule':
        refusal['rejection_gate'] = session['rejection_gate']
    refusal['message'] = f'{prefix}{message}'
    refusal['requires_human_approval'] = approval
    refusal['next_action'] = next_action
    if state != 'risk_band_pending':
        refusal['status'] = 'error'
        refusal['code'] = 'work_session_not_active'
        refusal.pop('category', None)
    return refusal
