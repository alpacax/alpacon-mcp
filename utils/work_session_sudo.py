"""Request and check session-authorized sudo commands."""

import json
import posixpath
import unicodedata
from typing import Annotated
from uuid import UUID

from pydantic import Field

from utils.common import error_response
from utils.session_admission import offer_admission_wait, offer_change
from utils.types import ToolResponse

OMIT_SUDO = 'Leave out `sudo` and its options.'

SudoCommands = Annotated[
    list[str] | None,
    Field(
        description=f'One full command per item, including arguments. {OMIT_SUDO} '
        'Use wildcards only if the task needs them. A person approves in the web console.'
    ),
]
SudoReason = Annotated[
    str | None,
    Field(description='Why the sudo_commands need root. Omit unless naming commands.'),
]

type Policy = dict[str, object]

WAIT = 'Wait for the decision on the pending change. Check work_session_get before requesting another change.'
SCOPE = 'Call work_session_update with every scope to keep plus "sudo" in scopes and the commands in sudo_commands.'
CONSOLE = (
    'Check the policies with a person in the web console before changing this session.'
)


def trim_commands(commands: list[str] | None) -> list[str]:
    # Other whitespace must remain visible to validation, even at the edges.
    return [command.strip(' ') for command in commands or []]


def validate_commands(commands: list[str], reason: str | None) -> str | None:
    if reason and not commands:
        return 'Provide sudo_commands with sudo_reason.'
    for command in commands:
        if not command:
            return 'Provide one nonempty command per sudo_commands item.'
        if any(
            char != ' ' and unicodedata.category(char) in {'Cc', 'Cf', 'Zl', 'Zp', 'Zs'}
            for char in command
        ):
            return (
                'Invalid sudo_commands item. Use plain visible characters. '
                'Leave that command out. It may need approval when it runs.'
            )
        if (
            command.startswith('-')
            or posixpath.basename(command.partition(' ')[0]) == 'sudo'
        ):
            return OMIT_SUDO
    return None


def new_policy(commands: list[str], reason: str | None) -> Policy:
    policy: Policy = {
        'commands': commands,
        'session_authorized': True,
        'allow_bypass_mfa': True,
    }
    if reason:
        policy['reason'] = reason
    return policy


def _authorized(policy: Policy) -> bool | None:
    flag = policy.get('session_authorized', policy.get('allow_bypass_mfa'))
    if isinstance(flag, bool) and policy.get('allow_bypass_mfa', flag) is flag:
        return flag
    return None


def _commands(policy: Policy) -> list[str]:
    commands = policy.get('commands')
    if isinstance(commands, list) and all(
        isinstance(c, str) and c.strip() for c in commands
    ):
        return commands
    return []


def _existing_policies(raw: object) -> list[Policy] | None:
    if not isinstance(raw, list):
        return None
    policies: list[Policy] = []
    seen = set()
    for item in raw:
        if not isinstance(item, dict):
            return None
        key = item.get('id')
        reason = item.get('reason')
        flag = _authorized(item)
        commands = _commands(item)
        if (
            not isinstance(key, str)
            or not key.strip()
            or key in seen
            or not isinstance(reason, str)
            or flag is None
            or not commands
        ):
            return None
        seen.add(key)
        # Only send editable fields needed to retain the policy.
        policies.append(
            {
                'id': key,
                'commands': commands,
                'reason': reason,
                'session_authorized': flag,
                'allow_bypass_mfa': flag,
            }
        )
    return policies


def _same_session(value: object, session_id: str) -> bool:
    try:
        return isinstance(value, str) and UUID(value) == UUID(session_id)
    except ValueError:
        return False


def prepare_update(
    session: object,
    session_id: str,
    scopes: list[str] | None,
    policy: Policy,
    data: dict[str, object],
) -> ToolResponse | None:
    """Fill the replacement list only when every existing policy can be retained."""
    if not isinstance(session, dict) or not _same_session(
        session.get('id'), session_id
    ):
        return error_response(
            'Could not read this Work Session.',
            next_action='Check work_session_get before updating.',
        )
    if session.get('pending_modification_request') is not None:
        return error_response('Another change is pending.', next_action=WAIT)
    if session.get('status') == 'pending':
        return error_response(
            'This Work Session is pending.',
            next_action=(
                'Add the commands once the session is active, or close it and create one with sudo_commands.'
            ),
        )
    if session.get('status') not in ('approved', 'active'):
        return error_response(
            'This Work Session cannot accept sudo commands.',
            next_action='Check its status with work_session_get.',
        )
    effective = scopes if scopes is not None else session.get('scopes')
    if not isinstance(effective, list) or 'sudo' not in effective:
        return error_response('These commands need the sudo scope.', next_action=SCOPE)
    existing = _existing_policies(session.get('sudo_policies'))
    if existing is None:
        return error_response(
            'Cannot retain every sudo policy. A policy with an empty command list covers all commands.',
            next_action=CONSOLE,
        )
    data['sudo_policies'] = [*existing, policy]
    return None


def explain_refusal(error: ToolResponse, *, create: bool) -> ToolResponse:
    if error.get('outcome_unknown'):
        tool = 'work_session_list' if create else 'work_session_get'
        error['next_action'] = f'Check {tool} before trying again.'
        return error
    if 'next_tool_call' in error:
        return error
    match error.get('error_code'):
        case (
            'work_session_sudo_bypass_console_only'
            | 'work_session_session_authorized_sudo_console_only'
        ):
            hint = (
                'Create the session again without sudo_commands or sudo_reason. Keep the sudo scope. '
                'Once active, run the command and wait for approval if prompted.'
                if create
                else 'Ask a person to run the command.'
            )
        case (
            'sudo_policy_bypass_agent_session_needs_presence'
            | 'sudo_policy_session_authorized_agent_session_needs_presence'
        ):
            hint = 'Ask a person to sign in with MFA and run the command.'
        case 'work_session_sudo_policy_too_many':
            hint = 'A session can have up to 10 sudo policies. Ask a person to review them in the web console.'
        case 'work_session_sudo_policy_id_not_bound':
            hint = 'Read the session again with work_session_get, then retry once.'
        case 'work_session_mod_already_pending':
            hint = WAIT
        case 'work_session_sudo_policy_without_scope':
            hint = SCOPE
        case 'sudo_policy_pattern_has_sudo_prefix':
            hint = OMIT_SUDO
        case 'acl_command_not_allowed' | 'acl_command_unsupported_syntax':
            hint = 'Use one plain command per item, no pipes or operators.'
        case _:
            return error
    error['next_action'] = hint
    error.setdefault('hint', hint)
    return error


def _policies(value: object) -> list[Policy]:
    return [p for p in value if isinstance(p, dict)] if isinstance(value, list) else []


def _unexpected_changes(live: list[Policy], pending: list[Policy]) -> list[str]:
    """Name live commands lost or widened by a proposed replacement."""
    by_id = {p['id']: p for p in pending if isinstance(p.get('id'), str)}
    affected: list[str] = []
    for policy in live:
        replacement = by_id.get(str(policy.get('id')))
        current = _commands(policy)
        if replacement is None:
            affected.extend(current or ['all commands'])
            continue
        proposed = _commands(replacement)
        authorized = _authorized(policy)
        if (
            set(current) != set(proposed)
            or authorized is None
            or _authorized(replacement) is not authorized
        ):
            affected.extend(current or ['all commands'])
            affected.extend(proposed or ['all commands'])
    return list(dict.fromkeys(affected))


def check_result(
    response: ToolResponse, commands: list[str], *, create: bool
) -> ToolResponse:
    """Distinguish requested commands from commands present on the session."""
    data = response.get('data')
    session = data if isinstance(data, dict) else {}
    live = _policies(session.get('sudo_policies'))
    modification = session.get('pending_modification_request')
    changes = modification.get('changes') if isinstance(modification, dict) else None
    replacement = changes.get('sudo_policies') if isinstance(changes, dict) else None
    proposed = _policies(
        session.get('proposed_sudo_policies') if create else replacement
    )
    actions: list[str] = []
    affected = (
        _unexpected_changes(live, proposed)
        if not create and replacement is not None
        else []
    )
    if affected:
        response['message'] = 'A person should reject this request in the web console.'
        actions.append(
            f'{response["message"]} It would remove or widen existing sudo permissions for {json.dumps(affected)}.'
        )

    recorded = {
        c for p in live + proposed if _authorized(p) is True for c in _commands(p)
    }
    missing = [c for c in commands if c not in recorded]
    waiting = [c for c in commands if c in recorded]
    if missing:
        actions.append(
            f"Could not confirm that the session's approval covers {json.dumps(missing)}. "
            'Each command may need approval when it runs.'
        )
    broad = [
        c
        for p in live + proposed
        if isinstance(patterns := p.get('broad_patterns'), list)
        for c in patterns
        if c in commands
    ]
    if broad:
        actions.append(
            f'These broad patterns may allow arbitrary commands as root: {json.dumps(broad)}. Request exact commands instead.'
        )

    if response.get('status') == 'pending_approval':
        rating = response.get('admission_state') == 'risk_band_pending'
        if rating:
            actions.append(response['next_action'])
        elif not affected:
            subject = 'This Work Session' if create else 'This change'
            response['message'] = (
                f'{subject} needs approval from a person in the web console.'
            )
            actions.append(response['message'])
        if waiting:
            label = (
                'Requested sudo commands'
                if rating or affected
                else 'Sudo commands awaiting approval'
            )
            actions.append(f'{label}: {json.dumps(waiting)}.')
        if not affected:
            actions.append('Check work_session_get. Wait for an active session.')
            if not create:
                actions.append(
                    'When pending_modification_request clears, check data.sudo_policies. '
                    'If the requested commands are missing, the change was refused or cancelled.'
                )
            else:
                actions.append(
                    'Check data.sudo_policies for the approved commands. Stop if the session ends or is rejected.'
                )
    elif response.get('next_action'):
        actions.append(response['next_action'])
    if actions:
        response['next_action'] = ' '.join(actions)
    if affected or broad:
        return response
    if response.get('category') == 'WORK_SESSION_MOD_PENDING':
        return offer_change(response, modification)
    return offer_admission_wait(response, session, response.get('session_id'))
