"""Where a Work Session's admission stands, read off the session the server returns.

A new session may first wait for the server's AI risk rating; then a workspace rule
opens it, sends it to an approver, or rejects it. The server reports this in several
fields and in no single one, so this module names the outcome once for the session
tools and the local signal. alpacon-cli uses the same field and values; keep the two
clients in sync.
"""

from typing import Literal

from utils.common import WORK_SESSION_NOT_ACTIVE
from utils.types import ToolResponse

type AdmissionState = Literal[
    'risk_band_pending',
    'approval_pending',
    'opened_by_rule',
    'approved_by_person',
    'rejected_by_rule',
]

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
    'asked yet, so there is nothing for a person to approve. Call work_session_get '
    'again until admission_state changes, and proceed only once data.status is active. '
    'Do not open another session, and do not close, recreate or reword this one to '
    'change its rating.'
)

# Unlike the next action of a refused operation, this names nothing to retry: the
# read or the edit it comes with already succeeded.
APPROVAL_PENDING_NEXT_ACTION = (
    'A human must approve this Work Session out-of-band (Alpacon web console or '
    'Slack) before it activates. You cannot approve it yourself. Do not open another '
    'session. Call work_session_get again, and proceed only once data.status is '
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

# The statuses only an admitted session reaches.
_ADMITTED_STATUSES = (
    'approved',
    'active',
    'paused',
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
    """Add ``admission_state`` and its guidance to a successful single-session result.

    ``data`` stays as the server sent it, the rating included.
    """
    if response.get('status') != 'success':
        return response
    state = admission_state(response.get('data'))
    if state is None:
        return response
    response['admission_state'] = state
    if state in _NEXT_ACTIONS:
        response['next_action'] = _NEXT_ACTIONS[state]
    if state in ('risk_band_pending', 'approval_pending'):
        response['requires_human_approval'] = state == 'approval_pending'
    return response


def attach_admission_states(response: ToolResponse) -> ToolResponse:
    """Add ``admission_states``, session id to state, to a successful session page."""
    data = response.get('data')
    if response.get('status') != 'success' or not isinstance(data, dict):
        return response
    states = {
        session['id']: state
        for session in data.get('results') or []
        if (state := admission_state(session)) is not None
    }
    if states:
        response['admission_states'] = states
    return response


def explain_refused_wait(refusal: ToolResponse, session: object) -> None:
    """Say what ``session`` waits for in a refusal that says it is not active yet.

    That refusal asks for a person's approval whatever the session waits for, and no
    person has been asked while the server rates it. A session that does not say
    leaves the refusal as it is.
    """
    state = admission_state(session)
    if state not in ('risk_band_pending', 'approval_pending'):
        return
    refusal['admission_state'] = state
    if state == 'risk_band_pending':
        prefix = refusal['message'].partition(WORK_SESSION_NOT_ACTIVE)[0]
        refusal['message'] = (
            f'{prefix}{WORK_SESSION_NOT_ACTIVE} It waits for its AI risk rating, and '
            'no approver has been asked yet: once it is rated, a workspace rule opens '
            'it, sends it to an approver, or rejects it.'
        )
        refusal['requires_human_approval'] = False
        refusal['next_action'] = (
            f'{RISK_BAND_PENDING_NEXT_ACTION} Then retry this operation.'
        )
