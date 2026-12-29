"""Sudo denial and held-approval guidance for command results."""

import re
import uuid
from collections.abc import MutableMapping
from datetime import UTC, datetime

from tools.command.submission import _CommandRecord
from utils.common import (
    SESSION_SUDO_GUIDANCE,
    SESSION_SUDO_MFA_GUIDANCE,
    SUDO_RETRY_CAUTION,
    WORK_SESSION_PURPOSE_APPROVAL_HINT,
    exclude_none,
    pending_approval_response,
)
from utils.types import JsonValue

# Non-interactive sudo denial codes, as they reach the command output via
# alpacon_approval.c's [A-Z0-9_] sanitizer (UPPERCASE). Kept in sync with
# alpacon-server utils/error_codes.py. Surfaced to the agent as category-level
# guidance only—the server never sends the risk score or reasoning to a client.
_SUDO_DENIAL_HINTS: dict[str, str] = {
    'SUDO_NO_WORKSESSION_POLICY': 'sudo was denied. ' + SESSION_SUDO_GUIDANCE,
    'SUDO_PRESENCE_REQUIRED': (
        'sudo needs a recent human MFA: a human must complete a step-up, then '
        're-run. An agent cannot satisfy this.'
    ),
    'SUDO_APPROVAL_REQUIRED': (
        'sudo needs human approval: an approval request was created. Re-run '
        f'after a reviewer approves it. {SUDO_RETRY_CAUTION}'
    ),
    'SUDO_RISK_DENIED': (
        'sudo was denied by runtime risk assessment; this command is not '
        'permitted in this Work Session.'
    ),
    'SUDO_POLICY_MFA_REQUIRED': 'sudo was denied. ' + SESSION_SUDO_MFA_GUIDANCE,
    'SUDO_INTENT_DEVIATION': (
        'sudo was denied: Alpacon found that the command falls outside the Work '
        "Session's stated purpose, and an approval request was created. Either "
        'wait for a reviewer, or—if the session description understates the work '
        'it was always meant to cover—restate that purpose in prose with '
        'work_session_update(description=...) and re-run. Never put the command '
        'text in the description. It is a purpose statement for the approver and '
        f'nothing in it is executed. {WORK_SESSION_PURPOSE_APPROVAL_HINT} {SUDO_RETRY_CAUTION}'
    ),
    'SUDO_COMMAND_NOT_AUTHORIZED': (
        'sudo was denied: the command carries no requesting identity, so no '
        'sudo policy can be matched to it. Re-running as-is will fail the same '
        'way; report this to a workspace administrator.'
    ),
    'WORK_SESSION_SCOPE_NOT_ALLOWED': (
        'sudo was denied: this Work Session lacks the sudo scope. Add it to this '
        'session with work_session_update(scopes=[...]), keeping every scope you need. '
        'Name the commands in sudo_commands. Next time, request "command" and "sudo" '
        'together for system changes or protected reads. '
        f'{WORK_SESSION_PURPOSE_APPROVAL_HINT} {SUDO_RETRY_CAUTION}'
    ),
    # These three never advise a re-run: another sudo call in the same command may
    # carry a rejected or expired approval, which rules one out.
    'WORK_SESSION_SERVER_NOT_ALLOWED': (
        'sudo was denied: the Work Session does not include this server. Add it '
        'with work_session_update(servers=[...]), listing every server the session '
        'keeps, or open a session that has it. On an approved or active session the '
        'change may need approval and counts only once it applies.'
    ),
    'WORK_SESSION_EXPIRED': (
        'sudo was denied: the Work Session has expired, and an expired session '
        'cannot be extended. The work needs a new session from work_session_create, '
        'once it is approved.'
    ),
    'WORK_SESSION_NOT_ACTIVE': (
        'sudo was denied: the Work Session is not active. Read data.status from '
        'work_session_get: pending or approved can still become active, so wait for '
        'that; completed, rejected, cancelled, expired or revoked cannot, so the work '
        'needs a new session from work_session_create, once it is approved.'
    ),
    'SUDO_SESSION_MISSING': (
        'sudo was denied: the server could not tie this sudo request back to '
        'the command that issued it, so no policy can be evaluated. This is an '
        'agent/server plumbing failure, not a permissions one—report it rather '
        'than re-running.'
    ),
    'SUDO_NO_AUTHORITY': (
        'sudo was denied: the OS user running the command is a local account '
        'not mapped to an Alpacon identity, and local users cannot use sudo '
        'through Alpacon. Re-run as a system user bound to an Alpacon account.'
    ),
    'WORKSPACE_SUDO_WITH_MFA_DISABLED': (
        'sudo was denied: this workspace has sudo-with-MFA turned off in its '
        'security settings, which blocks every sudo command workspace-wide. '
        'Re-running changes nothing; a workspace administrator must change the '
        'setting.'
    ),
}


# The exact terminal-facing denial line. Three sites emit one carrying a code,
# in two wordings: "...this sudo command (CODE)." from alpacon_approval.c
# (g_plugin_printf) and pam_alpamon.c's pam_authorize_sudo_rs (pam_error), and
# "...this sudo invocation (CODE)." from pam_alpamon.c's pam_sm_authenticate
# hard-deny path (pam_error), which is scoped to a deploy shell—exactly what
# execute_command produces. Both wordings must match or a real hard-deny loses
# its hint. Matching the whole line—closing period included—rather than a bare
# '(CODE)' token is what stops a command that prints the token in its own output
# from forging a hint on a run that actually succeeded. Deliberately not
# anchored to a line start: the line is written to stderr and lands mid-line
# whenever preceding output left no trailing newline, and losing a real denial
# to that is worse than the residual false positive. The other
# "Permission denied (CODE)" form is assigned to *errstr, which only reaches the
# audit log—not the invoking terminal—so it must not be matched here.
_SUDO_DENIAL_LINE_RE = re.compile(
    r'Alpacon denied this sudo (?:command|invocation) \(([A-Z0-9_]+)\)\.'
)


# Denial categories a human can resolve out-of-band (approve / step-up / grant).
# These also get a machine-actionable pending-approval block (ADR 0015) so an
# agent branches on stable flags instead of prose, and waits rather than
# retry-spams. Codes absent here are hard denials with nothing pending behind
# them: telling the agent to wait would mean waiting forever.
_SUDO_HUMAN_APPROVAL_CODES = frozenset(
    {
        'SUDO_NO_WORKSESSION_POLICY',
        'SUDO_PRESENCE_REQUIRED',
        'SUDO_APPROVAL_REQUIRED',
        'SUDO_POLICY_MFA_REQUIRED',
        'SUDO_INTENT_DEVIATION',
        'WORK_SESSION_SCOPE_NOT_ALLOWED',
    }
)


#: A self-relative path of plain segments, none starting with '.'.
_HELD_STATUS_PATH_RE = re.compile(r'(/[A-Za-z0-9_~-][A-Za-z0-9_.~-]*)+/?')

_HELD_STATUS_PATH_MAX_LENGTH = 256

_HELD_WAIT_HINT = (
    '{deadline} Approval does not resume this command. When calling '
    'check_command_status with command_id {command_id}, read '
    f'data.sudo_grant_status. {SUDO_RETRY_CAUTION} '
    'Only re-submit the whole command if the grant is authorized, the Work '
    'Session permits execution and any deadline has not passed. '
    'On rejected, stop. On expired, ask the user whether to re-submit '
    'it for a new approval; on null or used, another submission of the line '
    'took the approval, so stop and ask the user. held turning null while it '
    'still reads pending_approval means the request was cancelled, so stop and '
    'ask the user, and a command re-submitted before the decision never shows it. '
    'approval_request is a reference to give the person, not a place to wait.'
)

_HELD_EXPIRED_HINT = (
    'The approval deadline ({expires_at}) has passed, so an approval given now '
    'cannot be used. Do not re-submit on your own; ask the user whether to '
    're-submit the command, which may request a new approval.'
)

_HELD_EXPIRED_NEXT_ACTION = (
    'Do not wait on this approval, since its deadline has passed, and do not '
    're-submit on your own: ask the user whether to re-submit the whole '
    'command, which may request a new approval.'
)

#: The denials that file an approval request a person decides.
_SUDO_APPROVAL_CODES = frozenset({'SUDO_APPROVAL_REQUIRED', 'SUDO_INTENT_DEVIATION'})

_HELD_HARD_NOTE = (
    'Another sudo call in this command was denied outright ({code}) and is '
    'denied again on a re-submission, so tell the user before re-submitting.'
)

_OTHER_DENIAL_NOTE = (
    'Another sudo call in this command was denied with {code}, which a person '
    'must clear first ({hint}); a re-submission before that is denied there '
    'again{spent}, so tell the user before re-submitting.'
)

_NEWEST_GRANT_NOTE = (
    'This command filed more than one approval ({codes}); category, held and '
    'data.sudo_grant_status follow the newest, so a re-submission after it is '
    'approved can stop on another.'
)

#: The sudo_grant_reason of an expired grant whose request was cancelled, by a
#: person or by a stricter retry that replaced it.
_CANCELLED = 'approval_cancelled'

_CANCELLED_GRANT_HINT = (
    'The approval request is no longer pending, since it was cancelled or a '
    'newer request replaced it, so no one can decide it. Do not wait; ask the '
    'user whether to re-submit the command, which may request a new approval.'
)

_UNBOUND_GRANT_HINT = (
    'data.sudo_grant_status no longer tracks this approval: another submission '
    'of the line took it, or another sudo call in the line used its own grant, '
    'so reading this command never reports the decision. Do not re-submit on '
    'your own; ask the user.'
)

#: What a settled grant means on a later read, when held is already null.
_SETTLED_GRANT_HINTS = {
    'authorized': (
        'data.sudo_grant_status reads authorized, which follows the newest sudo '
        f'grant of this command. {SUDO_RETRY_CAUTION} '
        'If an earlier result for this command carried held, its approval was '
        'granted. If none did, the grant can belong to another sudo call in the '
        'line that succeeded on its own, so do not re-submit; ask the user. '
        'For a previously held grant, only re-submit the whole command if the '
        'Work Session permits execution. If held.expires_at has passed, ask '
        'the user whether to request a new approval instead.'
    ),
    'rejected': (
        'The sudo grant was rejected. Do not re-submit the command; tell the user.'
    ),
    'expired': (
        'The sudo grant expired before it was used. Do not re-submit on your '
        'own; ask the user whether to re-submit the command, which may request a '
        'new approval.'
    ),
}


def _sudo_denial_codes(result: _CommandRecord) -> list[str]:
    """The known sudo denial codes in the output, in the order the calls ran."""
    output = result.get('result') or ''
    if not isinstance(output, str):
        return []
    return [
        code
        for code in _SUDO_DENIAL_LINE_RE.findall(output)
        if code in _SUDO_DENIAL_HINTS
    ]


def _held_reference(value: JsonValue) -> str | None:
    """The approval request id in canonical form, or None when it is not a UUID."""
    if not isinstance(value, str):
        return None
    try:
        return str(uuid.UUID(value))
    except ValueError:
        return None


def _held_deadline(value: JsonValue) -> datetime | None:
    """The parsed deadline, or None when absent or not an offset datetime."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _held_status_path(value: JsonValue) -> str | None:
    if (
        isinstance(value, str)
        and len(value) <= _HELD_STATUS_PATH_MAX_LENGTH
        and _HELD_STATUS_PATH_RE.fullmatch(value)
    ):
        return value
    return None


def _open_sudo_grant(record: _CommandRecord) -> bool:
    held = record.get('held')
    if (
        not isinstance(held, dict)
        or record.get('sudo_grant_status', 'pending_approval') != 'pending_approval'
    ):
        return False
    deadline = _held_deadline(held.get('expires_at'))
    return deadline is None or deadline > datetime.now(UTC)


def _live_sudo_approval(record: _CommandRecord) -> bool:
    if not _open_sudo_grant(record):
        return False
    # A second denial may require immediate intervention even if one grant is open.
    codes = _sudo_denial_codes(record)
    return bool(codes) and all(code in _SUDO_APPROVAL_CODES for code in codes)


def _held_approval(
    record: _CommandRecord, command_id: str
) -> dict[str, JsonValue] | None:
    """The open sudo approval and how to wait on it (a lapsed one adds message and
    next_action), or None for a null or missing held (an older server)."""
    held = record.get('held')
    if not isinstance(held, dict):
        return None
    sent_expiry = held.get('expires_at')
    deadline = _held_deadline(sent_expiry)
    expires_at = sent_expiry if deadline is not None else None
    carried: dict[str, JsonValue] = {
        **exclude_none(approval_request=_held_reference(held.get('approval_request'))),
        'expires_at': expires_at,
    }
    if deadline is not None and deadline <= datetime.now(UTC):
        # No status_path: waiting cannot redeem a hold whose deadline passed.
        expired_hint = _HELD_EXPIRED_HINT.format(expires_at=expires_at)
        return {
            'held': carried,
            'wait_hint': expired_hint,
            'message': expired_hint,
            'next_action': _HELD_EXPIRED_NEXT_ACTION,
        }
    status_path = exclude_none(status_path=_held_status_path(held.get('status_path')))
    deadline_text = (
        f'It must be decided by {expires_at}, and an approval cannot be used after '
        'then: if data.sudo_grant_status reads authorized only after that time, ask '
        'the user whether to re-submit instead of re-submitting on your own.'
        if deadline is not None
        else 'The server reports no deadline for the decision.'
    )
    return {
        'held': {**carried, **status_path},
        'wait_hint': _HELD_WAIT_HINT.format(
            deadline=deadline_text, command_id=command_id
        ),
    }


def _attach_sudo_denial(
    target: MutableMapping[str, JsonValue],
    source: _CommandRecord | None = None,
    *,
    command_id: str | None = None,
) -> None:
    """Attach denial guidance read from `source` (default `target`) onto `target`.
    Pass `command_id` for a command detail so its `held` and grant status are read."""
    record = target if source is None else source
    codes = _sudo_denial_codes(record)
    if not codes:
        return
    hard = next((c for c in codes if c not in _SUDO_HUMAN_APPROVAL_CODES), None)
    human = [c for c in codes if c in _SUDO_HUMAN_APPROVAL_CODES]
    if not human:
        target['sudo_hint'] = _SUDO_DENIAL_HINTS[codes[0]]
        return
    approvals = [c for c in human if c in _SUDO_APPROVAL_CODES]
    grant = record.get('sudo_grant_status')
    settled = held = unbound = None
    if approvals and command_id:
        settled = _SETTLED_GRANT_HINTS.get(grant) if isinstance(grant, str) else None
        if grant == 'expired' and record.get('sudo_grant_reason') == _CANCELLED:
            settled = _CANCELLED_GRANT_HINT
        # A settled grant wins over a held the contract says it cannot carry.
        held = None if settled else _held_approval(record, command_id)
        if not settled and not held and 'sudo_grant_status' in record:
            if grant in (None, 'used'):
                unbound = _UNBOUND_GRANT_HINT
            elif grant == 'pending_approval' and 'held' in record:
                # A server that sends no sudo_grant_reason leaves a cancelled
                # request's grant pending, with held null.
                unbound = _CANCELLED_GRANT_HINT
    code = approvals[-1] if approvals else human[0]  # held names the newest grant
    # Only the category is disclosed—never the risk score or reasoning.
    sudo_denial = pending_approval_response(_SUDO_DENIAL_HINTS[code], category=code)
    if held:
        sudo_denial.update(held)  # a lapsed hold replaces message and next_action
    elif settled or unbound:
        sudo_denial.update(message=settled or unbound, next_action=settled or unbound)
    others = dict.fromkeys(
        c for c in human if c not in _SUDO_APPROVAL_CODES and c != code
    )
    if held and 'message' not in held and not hard and not others:
        reason = (
            'The command fell outside the Work Session’s stated purpose.'
            if code == 'SUDO_INTENT_DEVIATION'
            else 'The sudo invocation needed human approval.'
        )
        sudo_denial['message'] = (
            f'{reason} The command finished with a sudo denial. Approval cannot restart it.'
        )
        sudo_denial['next_action'] = (
            'Use check_command_status for this command_id. '
            'Do not resubmit while the grant is pending.'
        )
    notes = [
        *([_HELD_HARD_NOTE.format(code=hard)] if hard else []),
        *(
            _OTHER_DENIAL_NOTE.format(
                code=c,
                hint=_SUDO_DENIAL_HINTS[c],
                spent=' and uses up this approval' if approvals else '',
            )
            for c in others
        ),
    ]
    if len(approvals) > 1 and grant not in ('rejected', 'expired'):
        notes.append(_NEWEST_GRANT_NOTE.format(codes=', '.join(approvals)))
    for key in ('message', 'next_action', 'wait_hint'):
        if notes and key in sudo_denial:
            sudo_denial[key] = ' '.join([str(sudo_denial[key]), *notes])
    # A re-run is denied on a hard denial again, so it is the hint when present.
    target['sudo_hint'] = _SUDO_DENIAL_HINTS[hard] if hard else sudo_denial['message']
    target['sudo_denial'] = sudo_denial
