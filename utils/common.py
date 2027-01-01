"""Common utilities for all MCP tools."""

import importlib.metadata
import json
import os
import platform
import re
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from typing import Literal, NamedTuple, TypeGuard, assert_never, get_args
from urllib.parse import urlparse

from pydantic import TypeAdapter, ValidationError

from utils.error_handler import validate_region_format, validate_workspace_format
from utils.logger import get_logger
from utils.notification_context import remember_console_link
from utils.token_manager import get_token_manager
from utils.types import (
    JsonValue,
    QueryParam,
    ToolErrorResponse,
    ToolResponse,
)
from utils.webftp_shapes import TRANSFER_MESSAGES

# Initialize shared instances
token_manager = get_token_manager()
logger = get_logger('common')

# Get version from package metadata (pyproject.toml)
try:
    MCP_VERSION = importlib.metadata.version('alpacon-mcp')
except importlib.metadata.PackageNotFoundError:
    # Fallback for development environment
    MCP_VERSION = '0.4.2-dev'

# MCP User-Agent for identification
MCP_USER_AGENT = f'alpacon-mcp/{MCP_VERSION} (MCP-Server; persistent-pool) Python/{platform.python_version()}'

PAGE_DESCRIPTION = (
    'Page number, starting at 1; follow `next` in the response for the following pages, '
    'keeping the page size unchanged.'
)
PAGE_SIZE_DESCRIPTION = 'Records per page, up to 100; the server defaults to 15.'

WORK_SESSION_SCOPE_GUIDANCE = (
    'If the task changes system files, packages or system services or reads protected '
    'files or logs, open the session with scopes=["command","sudo"]. You can request the '
    'scope before you know the exact commands. If you know them, name them in '
    'sudo_commands. Adding sudo later usually asks a person a second time. If your account'
    ' can do the whole task itself, such as editing its own files or restarting its own '
    'user service, scopes=["command"] is enough.'
)

SUDO_RETRY_CAUTION = (
    'If an earlier part of the command already ran and is unsafe to repeat, '
    'ask the user first.'
)

_REQUEST_SESSION_SUDO = (
    'Use work_session_update with sudo_commands on this session. '
    'A person must approve in the web console. '
    f'Check data.sudo_policies with work_session_get before rerunning the command. {SUDO_RETRY_CAUTION}'
)
SESSION_SUDO_GUIDANCE = (
    'This session has no sudo policy covering the command. ' + _REQUEST_SESSION_SUDO
)
SESSION_SUDO_MFA_GUIDANCE = (
    'The matching policy requires MFA. A non-interactive command needs a '
    'session-authorized sudo policy. ' + _REQUEST_SESSION_SUDO
)

WORK_SESSION_PURPOSE_APPROVAL_HINT = (
    "MCP edits to a session's title or description and additions to its scopes are "
    'queued for human approval even for an admin or group manager, unless the workspace '
    'uses advisory execution control. Wait until the change applies before retrying.'
)
WORK_SESSION_NOT_ACTIVE = 'The attached Work Session is not active yet.'
_WORK_SESSION_NOT_ACTIVE_MESSAGE = (
    f'{WORK_SESSION_NOT_ACTIVE} A human must approve '
    'it out-of-band (Alpacon web console or Slack)'
)

# One string for the two transports the same denial arrives on—an HTTP error
# envelope (lowercase code) and the sudo plugin's terminal line (uppercase)—so
# the guidance cannot drift apart.
_SCOPE_NOT_ALLOWED_NEXT_ACTION = (
    'The attached Work Session does not include the scope for this operation. '
    'Use work_session_update on this session instead of opening another. '
    'Pass the full list of scopes to keep, including the missing scope. '
    + WORK_SESSION_PURPOSE_APPROVAL_HINT
)

# The human-resolvable next action differs by category: SUDO_APPROVAL_REQUIRED /
# WORK_SESSION_PENDING need an out-of-band approval, while SUDO_PRESENCE_REQUIRED
# is an MFA step-up—neither of which the agent can perform itself.
# SUDO_NO_WORKSESSION_POLICY points to a session update. COMMAND_AWAITING_APPROVAL is the
# command-level analogue of WORK_SESSION_PENDING. APPROVAL_DECISION_HUMAN_ONLY is
# a pure explanation that approving/rejecting is human-only; nothing to retry.
# SUDO_POLICY_MFA_REQUIRED needs a policy edit, not a step-up (a Command is
# non-interactive, so it can never supply MFA). SUDO_INTENT_DEVIATION and
# WORK_SESSION_SCOPE_NOT_ALLOWED each carry a second path the agent can start
# via work_session_update, though the server may still queue that edit.
# WORK_SESSION_EXTENSION_PENDING is narrower than WORK_SESSION_PENDING: the
# session itself is already usable at its prior expires_at, so "retry" would
# mislead—the agent instead polls work_session_get for the new expiry.
# WORK_SESSION_MOD_PENDING applies by itself on approval as well; sending an id-less
# sudo policy again would replace the approved one.
_NEXT_ACTION_BY_CATEGORY: dict[str, str] = {
    'SUDO_APPROVAL_REQUIRED': (
        'A human must approve this out-of-band (Alpacon web console or Slack). '
        'You cannot approve it yourself. Wait for approval, then retry; do not '
        f'repeatedly resubmit. {SUDO_RETRY_CAUTION}'
    ),
    'WORK_SESSION_PENDING': (
        'A human must approve this Work Session out-of-band (Alpacon web console '
        'or Slack) before it activates. You cannot approve it yourself. Do not open '
        'another session. Check work_session_get: once data.status is active, retry '
        'the action; if it is rejected, cancelled, expired, revoked, or completed, stop.'
    ),
    'COMMAND_AWAITING_APPROVAL': (
        'A human must approve this command out-of-band (Alpacon web console or '
        'Slack); it then runs automatically. You cannot approve it yourself. '
        'Wait for approval, then retrieve the result with check_command_status. Do not '
        're-run: a resubmission needs its own approval and may double-execute '
        'the command.'
    ),
    'SUDO_PRESENCE_REQUIRED': (
        'A human must complete a fresh MFA step-up out-of-band, then retry. You '
        'cannot complete MFA yourself.'
    ),
    'SUDO_NO_WORKSESSION_POLICY': SESSION_SUDO_GUIDANCE,
    'SUDO_POLICY_REQUEST_PENDING': (
        'The policy does not exist yet: an admin must approve this request '
        'out-of-band (Alpacon web console or Slack). You cannot approve it '
        'yourself. Wait for the decision, then retry the sudo command; do not '
        f'resubmit, which only creates a duplicate request. {SUDO_RETRY_CAUTION}'
    ),
    'SUDO_POLICY_MFA_REQUIRED': SESSION_SUDO_MFA_GUIDANCE,
    'SUDO_INTENT_DEVIATION': (
        "Alpacon found that the command falls outside the Work Session's stated "
        'purpose, and an approval request was created. Either wait for a human '
        'reviewer to approve it out-of-band, or restate in prose what the session is '
        'actually for with work_session_update(description=...). Never put the '
        'command text there. The description is a purpose statement for the '
        f'approver and nothing in it is executed. {WORK_SESSION_PURPOSE_APPROVAL_HINT} {SUDO_RETRY_CAUTION}'
    ),
    'WORK_SESSION_SCOPE_NOT_ALLOWED': _SCOPE_NOT_ALLOWED_NEXT_ACTION,
    'WORK_SESSION_EXTENSION_PENDING': (
        'A human must approve this extension request out-of-band (Alpacon web '
        'console or Slack); the approver may adjust the requested expiry. The '
        'session keeps its prior expires_at until then. You cannot approve it '
        'yourself. Verify expires_at with work_session_get after the decision; '
        'do not resubmit work_session_extend, which only files a second '
        'request.'
    ),
    'WORK_SESSION_MOD_PENDING': (
        'A human must approve this modification out-of-band (Alpacon web console '
        'or Slack); it then applies by itself. You cannot approve it yourself. Use '
        'work_session_get to check the actual values when pending_modification_request '
        'clears. Clearance alone does not mean approval. Do not send the update again.'
    ),
    'APPROVAL_DECISION_HUMAN_ONLY': (
        'Surface this request to a human reviewer; only a human can approve or '
        'reject it, out-of-band (Alpacon web console or Slack). You cannot make '
        'this decision and no MCP tool does it for you. Wait for the human '
        'decision—there is nothing for you to retry or resubmit.'
    ),
}
_DEFAULT_NEXT_ACTION = _NEXT_ACTION_BY_CATEGORY['SUDO_APPROVAL_REQUIRED']

PAUSE_DENIAL_CODES: frozenset[str] = frozenset(
    {'session_paused', 'superseded_by_pause'}
)

# The stored status of a paused Work Session.
WORK_SESSION_STATUS_PAUSED = 'paused'

# The stored statuses a Work Session never leaves.
WORK_SESSION_ENDED_STATUSES = (
    'rejected',
    'cancelled',
    'completed',
    'expired',
    'revoked',
)

WORK_SESSION_PAUSED_NEXT_ACTION = (
    'The Work Session is paused. Stop: do not retry, resubmit, or open another '
    'Work Session to get around it. Only a person can resume or end it, in the '
    'Alpacon web console. Tell the user, then wait: check work_session_get and '
    'continue only once data.status is active again. If the session has ended '
    '(completed, revoked, expired, rejected or cancelled), stop polling and tell '
    'the user; that session cannot resume.'
)

# Mirrors alpacon-cli worksession_error.go.
type WorkSessionGateCode = Literal[
    'work_session_not_active',
    'work_session_required',
    'work_session_not_usable',
    'work_session_expired',
    'work_session_scope_not_allowed',
    'work_session_server_not_allowed',
    'work_session_assignee_mismatch',
]

_WORK_SESSION_GATE_CODES: frozenset[str] = frozenset(
    get_args(WorkSessionGateCode.__value__)
)


def is_work_session_gate_code(code: str) -> TypeGuard[WorkSessionGateCode]:
    return code in _WORK_SESSION_GATE_CODES


#: Refusals the file lane (ADR 0053) answers with on submit, each a 400 carrying
#: the code. None of them has a human behind it—every one is something the
#: caller fixes or gives up on, never something to wait out or retry as-is—so
#: they take the generic hint path rather than a pending-approval shape. Public
#: because execute_file renders the same text when it refuses locally, so a
#: caller reads one wording whichever side caught it. Covers the codes this
#: client can receive: the server also has file_exec_line_not_allowed,
#: file_exec_data_not_allowed and file_exec_env_not_allowed, which a body that
#: never carries line, data or env cannot draw.
FILE_EXEC_REFUSAL_HINTS: dict[str, str] = {
    'file_exec_unsupported_agent': (
        'The agent on this server did not report support for verified file '
        'execution. If it runs alpamon older than 2.8.3, which reports no '
        'capabilities, upgrade it to 2.8.3 or newer (upgrade_agent) and retry, '
        'or run the work through execute_command. '
        'If it already runs 2.8.3 or newer, its build has no file lane on that '
        'platform, such as Windows: upgrading does not help, so run the work '
        'through execute_command instead. Retrying as-is fails the same way.'
    ),
    'file_exec_assessor_disabled': (
        'AI review is turned off in this deployment, so verified file execution '
        'is unavailable here. Use execute_command instead; retrying changes '
        'nothing.'
    ),
    'file_exec_invalid_path': (
        'path and interpreter must both be absolute paths on the target host '
        '(start with /). A bare interpreter name such as bash is refused because '
        "the host's PATH would then decide what actually runs."
    ),
    'file_exec_content_too_large': (
        'content is over the 64 KB (65536-byte) ceiling. Split the script, or '
        'move bulk data out of the entrypoint into a file it reads.'
    ),
    'file_exec_empty_content': (
        'content is empty. Submit the exact bytes of the file as it exists on '
        'the target host; an empty entrypoint has nothing to verify.'
    ),
    'file_exec_line_too_long': (
        'The rendered "interpreter path args" line exceeds the command line '
        'ceiling. Shorten or drop args; move them into the script if it needs '
        'them.'
    ),
    'file_exec_invalid_reuse_days': (
        'reuse_days must be an integer from 1 to 366. Fix the value, or omit '
        'it to propose no duration.'
    ),
    'file_exec_reuse_exceeds_max': (
        "reuse_days is above this workspace's ceiling for standing approvals "
        '(1 to 366 days, default 90), and the server refuses rather than '
        'shortens it. Resubmit with a shorter duration, or omit reuse_days to '
        'propose none; the approver may still grant reuse up to the ceiling.'
    ),
}

#: HTTP 503: alpacon-server could not check the credential (identity provider,
#: cache or database outage). Unlike a 401 the credential was not refused.
AUTH_VERIFICATION_UNAVAILABLE_HINT = (
    'Alpacon could not verify the credential right now. The credential was '
    'not rejected, so do not re-authenticate or re-run setup. Retry the call '
    'in a moment.'
)

# Actionable hints for server error `code` values that are not WorkSession
# gate codes (see http_error_code). Keyed by code so new hints can be
# added without touching unwrap_http_result. Appended to the error message
# so an AI agent reading the response text alone knows how to retry.
INLINE_CREDENTIAL_HINT = (
    'The server rejected this command because it carries an inline '
    'credential on the command line (e.g. `mysql -pSecret`, '
    '`PGPASSWORD=...`, or a `user:pw@host` URL), which would otherwise be '
    'stored in plaintext in the audit log. Move the secret into the '
    '`env` parameter of execute_command and retry.'
)

#: The same refusal on the file lane, where the secret sits inside the script
#: and `env` is not accepted. The generic hint would send the caller to the
#: shell lane, away from the review this lane exists for.
FILE_EXEC_INLINE_CREDENTIAL_HINT = (
    'The server rejected this script because it carries an inline credential, '
    'which would otherwise be stored in plaintext with the approval record. '
    'Take the secret out of the script and have it read from a file or the '
    'environment on the host at run time, then resubmit; the file lane does not '
    'accept env, and moving the run to execute_command would leave the script '
    'unreviewed.'
)

#: The workspace extension gates: endpoints owned by a workspace extension
#: (metrics, and since alpacax/alpacon-server#3559 also dns, proxy and
#: private_ssl) return one of these two codes when the caller's workspace
#: cannot use them.
#: 402 means the plan itself excludes the extension; 403 means the plan
#: allows it but a workspace admin has not turned it on yet. The body does not
#: name the extension, so the hint stays generic. The 402 also refuses adding
#: an extension to enabled_extensions.
WORKSPACE_EXTENSION_PLAN_REQUIRED_HINT = (
    "This workspace's plan does not include the extension this request needs; "
    'upgrading the plan is required before it is available.'
)
WORKSPACE_EXTENSION_NOT_ENABLED_HINT = (
    'The workspace extension that owns this endpoint is not enabled; a '
    'workspace admin can enable it in workspace settings.'
)

#: work_session_extend's own required-field refusal (#294): reason is required
#: on every request, including one an auto-approve lane would extend directly.
WORK_SESSION_EXTENSION_REASON_REQUIRED_HINT = (
    'reason must not be blank: a short justification the human approver can '
    'judge the extension request by. Retry with reason set.'
)

#: The alert rule evaluation preview's own limits (preview_alert_rule). Each
#: is settled by the request itself, so the hint names what to narrow.
ALERT_RULE_PREVIEW_REFUSAL_HINTS: dict[str, str] = {
    'metrics_alert_rule_preview_window_too_long': (
        'window_s is over 604800 seconds (seven days), as far back as realtime '
        'samples are kept. Retry with a shorter window_s.'
    ),
    'metrics_alert_rule_preview_too_many_servers': (
        'The preview covers more than 20 servers, or servers x window_s is '
        'over 5 x 604800. Pass fewer servers or a shorter window_s; a rule '
        'attached to more than 20 servers needs servers named explicitly.'
    ),
    'metrics_alert_rule_preview_too_many_samples': (
        'The replay would read or judge more than 300,000 samples. Narrow '
        'servers, set device to one disk or interface, or shorten window_s.'
    ),
    'metrics_alert_rule_preview_servers_required': (
        'Without rule_id there are no attached servers to default to. Pass '
        'servers (server UUIDs from list_servers), or rule_id to preview a '
        'saved rule over its own servers.'
    ),
}

#: `agent_rollout_policy` writes on `update_workspace_preferences`. The tool
#: validates the shape locally before sending, so these only fire on a rule
#: the client-side check does not (yet) mirror, or one that depends on
#: server-side state the client cannot see (`_MODE_UNAVAILABLE`).
AGENT_ROLLOUT_POLICY_REFUSAL_HINTS: dict[str, str] = {
    'preferences_agent_rollout_policy_invalid': (
        "agent_rollout_policy must be an object with only 'mode' and/or "
        "'window' keys, e.g. {'mode': 'latest'}. Retry with a corrected shape."
    ),
    'preferences_agent_rollout_mode_invalid': (
        "mode must be one of 'latest', 'n_minus_1', or 'manual'."
    ),
    'preferences_agent_rollout_mode_unavailable': (
        'n_minus_1 cannot be chosen yet on this deployment: it needs pinned '
        "agent-upgrade targets, which are not enabled here. Use 'latest' or "
        "'manual' instead."
    ),
    'preferences_agent_rollout_window_days_invalid': (
        'window.days must be a non-empty list of distinct integers 0-6 (Monday is 0).'
    ),
    'preferences_agent_rollout_window_start_hour_invalid': (
        'window.start_hour must be an integer 0-23.'
    ),
    'preferences_agent_rollout_window_length_invalid': (
        'window.length_hours must be an integer 1-24.'
    ),
    'preferences_agent_rollout_window_timezone_invalid': (
        'window.timezone must be a valid IANA timezone name, e.g. '
        "'Asia/Seoul' or 'UTC'."
    ),
}

#: `enabled_extensions` writes on `update_workspace_preferences`, which the
#: server sends without a hint of its own.
ENABLED_EXTENSIONS_REFUSAL_HINTS: dict[str, str] = {
    'workspace_extension_requires_extension': (
        'dns and proxy require ip: send ip in the same enabled_extensions list, '
        'and do not remove ip while dns or proxy stays in it.'
    ),
    'extension_not_available': (
        'This workspace is not allowlisted for the extension, so no plan '
        'upgrade adds it; leave it out of enabled_extensions.'
    ),
}

COMMAND_RULE_SYNTAX_NOTE = (
    ' A row with syntax_hint shows why the server would refuse to save that '
    'pattern today. A missing hint never means the command is allowed. Older '
    'servers omit hints.'
)
COMMAND_PREAPPROVAL_HANDOFF = (
    'For a service token, ask a Command ACL admin to add or re-enable the command under Pre-approved '
    "commands on the service token's page in the web console. Give them the "
    'exact command pattern, service token, servers, and system account. '
    "For a personal API token, follow the workspace's command approval policy."
)
COMMAND_ACL_REVOKE_HANDOFF = (
    'For a service token entry, ask a Command ACL admin to revoke the entry under Pre-approved commands '
    "on the service token's page in the web console."
)
LEGACY_COMMAND_ACL_REVOKE = 'To revoke an older personal API token entry, call revoke_ledger_entry with the ledger entry ID.'
_LEGACY_COMMAND_ACL_REVOKE_OTHER_SERVER = (
    'To revoke an older personal API token entry, use an MCP server with the ledger tools enabled '
    'and call revoke_ledger_entry with the ledger entry ID there.'
)


def command_acl_revoke_handoff(ledger_selected: bool) -> str:
    """Give the revocation path for each token type."""
    legacy = (
        LEGACY_COMMAND_ACL_REVOKE
        if ledger_selected
        else _LEGACY_COMMAND_ACL_REVOKE_OTHER_SERVER
    )
    return f'{COMMAND_ACL_REVOKE_HANDOFF} {legacy}'


#: 405 on every command-ACL write once the server moved command pre-approvals
#: to the ledger. The service-token console handoff works on every transport.
COMMAND_ACL_MOVED_HINT = (
    'Command ACLs are now managed on the command pre-approval ledger, so this '
    f'endpoint no longer accepts writes. {COMMAND_PREAPPROVAL_HANDOFF} '
    'Do not retry this call.'
)
COMMAND_ACL_MOVED_STDIO_HINT = f'{COMMAND_ACL_MOVED_HINT} {LEGACY_COMMAND_ACL_REVOKE}'

COMMAND_ENV_REFUSAL_HINTS: dict[str, str] = {
    'command_dangerous_env': (
        'Remove environment variables that can change which program runs, '
        'or set them inside the command (env NAME=value cmd).'
    ),
    'command_invalid_env': (
        'Remove or correct the refused environment variables, '
        'or set them inside the command (env NAME=value cmd).'
    ),
}

_ERROR_CODE_HINT: dict[str, str] = {
    **COMMAND_ENV_REFUSAL_HINTS,
    'registration_token_no_access_path': (
        'First check the Alpacon web console for a group assignment waiting for '
        'approval. If one is pending, wait for the decision. Otherwise, ask the user '
        'for a group they may assign that also lets them reach the new servers.'
    ),
    'auth_session_principal_required': (
        'This action requires a signed-in session. Use the Alpacon web console.'
    ),
    'auth_verification_unavailable': AUTH_VERIFICATION_UNAVAILABLE_HINT,
    'command_acl_moved': COMMAND_ACL_MOVED_HINT,
    'command_inline_credential': INLINE_CREDENTIAL_HINT,
    'home_purge_removed': (
        'Omit the purge option when deleting the user. To archive the home '
        'directory, set archive_home=true.'
    ),
    **FILE_EXEC_REFUSAL_HINTS,
    **ALERT_RULE_PREVIEW_REFUSAL_HINTS,
    **AGENT_ROLLOUT_POLICY_REFUSAL_HINTS,
    **ENABLED_EXTENSIONS_REFUSAL_HINTS,
    'workspace_extension_plan_required': WORKSPACE_EXTENSION_PLAN_REQUIRED_HINT,
    'workspace_extension_not_enabled': WORKSPACE_EXTENSION_NOT_ENABLED_HINT,
    'work_session_execution_plan_not_running': (
        "Nothing was stopped: that revision is not the session's running plan. It "
        'waits for approval, was rejected or replaced, or there is no plan. Check '
        'the session with work_session_get and tell the user.'
    ),
    'work_session_extension_reason_required': WORK_SESSION_EXTENSION_REASON_REQUIRED_HINT,
}

#: A 403 with either code: a person blocked this AI agent, or every AI agent in the
#: workspace. Nothing this server sends clears it, so a loop that gets one ends with it.
_AGENT_BLOCK_CODES = frozenset({'agent_blocked', 'workspace_agents_blocked'})

AGENT_BLOCK_TERMINATED_MESSAGE = (
    'Command terminated because this AI agent was blocked. Stop and tell the person '
    'you are working for; do not retry.'
)

#: Guidance by the class of control that refused (`gate`, #242), for a refusal
#: whose code has no entry above. Each names whom to ask or where to wait, never
#: a tool that creates what is missing. `plan` and `rate` stay with the 402 and
#: 429 status hints, which say more.
REFUSAL_GATE_HINT: dict[str, str] = {
    'work_session': (
        'A Work Session gate refused this: the attached session is missing, '
        'no longer active, or does not cover it. Check the session with '
        'work_session_get; a human approves a new or changed session out-of-band.'
    ),
    'role': (
        'Your role in this workspace does not allow this. Ask a workspace admin '
        'for a role that does; you cannot change your own role.'
    ),
    'token_scope': (
        "The credential's scopes do not cover this. Ask a workspace admin for a "
        'token that carries the scope; you cannot add one yourself.'
    ),
    'server_reach': (
        'This credential cannot reach the server. Ask a workspace admin for '
        'access; list_servers shows the servers you can reach.'
    ),
    'command_acl': (
        f'No command pre-approval admits this. {COMMAND_PREAPPROVAL_HANDOFF}'
    ),
    'file_acl': (
        'No file transfer rule on the token covers this path, account and action. '
        'Ask a workspace admin to add one; you cannot grant it yourself.'
    ),
    'approval': (
        'This needs a human decision, made out-of-band (Alpacon web console or '
        'Slack). You cannot approve it yourself; wait for the decision.'
    ),
    'presence': (
        'This needs a fresh MFA step-up by a human. You cannot complete MFA '
        'yourself; wait for the human to do it.'
    ),
    'risk': (
        "Alpacon's risk review refused this, and no decision is pending. Tell the user."
    ),
    'sudo': (
        'The sudo policy refused this. A human must change the Work Session sudo '
        'policy in the Alpacon web console; you cannot grant it yourself.'
    ),
    'block': (
        'A person has blocked AI agent access. Stop and tell the person you are '
        'working for. Retrying will not succeed.'
    ),
}

#: The same by the class of prerequisite absent (`missing`), which is more
#: specific than the gate and so read first.
_MISSING_CLASS_HINT: dict[str, str] = {
    'command_preapproval': REFUSAL_GATE_HINT['command_acl'],
    'file_preapproval': REFUSAL_GATE_HINT['file_acl'],
    'approval': REFUSAL_GATE_HINT['approval'],
    'presence': REFUSAL_GATE_HINT['presence'],
    'work_session': REFUSAL_GATE_HINT['work_session'],
    'role': REFUSAL_GATE_HINT['role'],
    'approved_account': (
        "The Work Session's approval does not cover this account. Use an "
        'account the approval covers, or ask a human for an approval that does.'
    ),
    'other_approver': (
        'Nobody but the requester could decide this, and a requester cannot '
        'approve their own request. Ask another member with approval rights.'
    ),
    'allowed_agent': (
        "The workspace's approval policy does not allow this agent. Ask a "
        'workspace admin to allow it in the approval policy.'
    ),
}

#: What marks a `missing` value as a scope literal rather than a class.
_SCOPE_LITERAL_PREFIX = 'scope:'


def refusal_hint(gate: object, missing: object) -> str | None:
    """Local guidance for a refusal's `gate` and `missing` classes, or None when
    neither is known here; a scope literal is named in the text."""
    named = [missing] if isinstance(missing, str) else missing
    items = [m for m in named if isinstance(m, str)] if isinstance(named, list) else []
    scopes = [
        m.removeprefix(_SCOPE_LITERAL_PREFIX)
        for m in items
        if m.startswith(_SCOPE_LITERAL_PREFIX)
    ]
    if scopes:
        return (
            f'The credential lacks the {", ".join(scopes)} scope. Ask a workspace '
            'admin for a token that carries it; you cannot add a scope yourself.'
        )
    for item in items:
        if hint := _MISSING_CLASS_HINT.get(item):
            return hint
    return REFUSAL_GATE_HINT.get(gate) if isinstance(gate, str) else None


# A plan-limit 402 (#296) is distinct from every other _ERROR_CODE_HINT entry
# above: it always carries `gate: "plan"` plus an `axis` on a current
# Alpacon server, so unwrap_http_result classifies it structurally instead of
# by `code`. A feature lock also carries `gate: "plan"` but no `axis`, and
# keeps taking the generic _ERROR_CODE_HINT/(402, "general") path above
# unchanged.
#
# An older or self-hosted alpacon-server omits `gate` entirely but still sends
# one of these six legacy `*_limit_exceeded` codes for backward compatibility;
# this table is what recovers the axis in that case.
_LIMIT_EXCEEDED_CODE_TO_AXIS: dict[str, str] = {
    'server_limit_exceeded': 'server',
    'user_limit_exceeded': 'user',
    'application_limit_exceeded': 'application',
    'websh_limit_exceeded': 'websh',
    'webftp_limit_exceeded': 'webftp',
    'websh_share_limit_exceeded': 'websh-share',
}

# The three axes alpacon-server resets on a monthly cycle rather than freeing
# by deleting something. A current server also sends a `Retry-After` header
# with the exact reset time on these, but utils.http_client's error dict
# carries only the response body (no headers), so the remedy names the cycle
# without a day count instead of extending the client to plumb the header
# through (#296).
_MONTHLY_PLAN_LIMIT_AXES: frozenset[str] = frozenset({'websh', 'webftp', 'websh-share'})

# Human-readable axis names for the plan-limit next_action (#296).
_PLAN_LIMIT_AXIS_NAME: dict[str, str] = {
    'server': 'servers',
    'user': 'users (pending invitations count)',
    'application': 'applications',
    'websh': 'Websh hours this month',
    'webftp': 'WebFTP transfer volume this month',
    'websh-share': 'Websh session sharing',
    'workspace': 'Free workspaces',
}

_PLAN_LIMIT_TALK_TO_US_URL = 'https://www.alpacax.com/alpacon/pricing'
_PLAN_LIMIT_SELF_HOSTED_BILLING_WORDS = 'Settings → Billing in your Alpacon console'

# Matches only an Alpacon Cloud host, `<label>.<region>.alpacon.io`; anything
# else (a self-hosted deployment) gets the words above instead of a guessed
# or broken link (#296).
_ALPACON_CLOUD_HOST_RE = re.compile(r'^(?P<label>[^.]+)\.[^.]+\.alpacon\.io$')


def is_auth_enabled() -> bool:
    """Whether remote mode with Auth0 JWT auth is on (ALPACON_MCP_AUTH_ENABLED=true);
    stdio authenticates with tokens from token.json."""
    return os.getenv('ALPACON_MCP_AUTH_ENABLED', '').lower() == 'true'


def is_stdio_transport() -> bool:
    """Whether this process serves stdio (ALPACON_MCP_TRANSPORT, set by prepare()).
    Unset reads as not stdio, so a stdio-only path fails closed."""
    return os.getenv('ALPACON_MCP_TRANSPORT', '') == 'stdio'


REMOTE_LEDGER_ENV = 'ALPACON_MCP_REMOTE_LEDGER'


def is_remote_ledger_enabled() -> bool:
    """Remote ledger tools: off until the Auth0 app is allowed the ledger audience,
    and only on authenticated streamable-http."""
    return (
        is_auth_enabled()
        and os.getenv('ALPACON_MCP_TRANSPORT', '') == 'streamable-http'
        and os.getenv(REMOTE_LEDGER_ENV, '').lower() == 'true'
    )


def ledger_transport_supported() -> bool:
    """Whether the current transport can serve the command pre-approval ledger."""
    return is_stdio_transport() or is_remote_ledger_enabled()


_ledger_tools_selected = False


def set_ledger_tools_selected(selected: bool) -> None:
    """Record the resolved ledger toolset before registering tools."""
    global _ledger_tools_selected
    _ledger_tools_selected = selected


def serves_ledger_tools() -> bool:
    """Whether this process registers the command pre-approval ledger tools."""
    return _ledger_tools_selected and ledger_transport_supported()


def resolve_work_session_id(explicit: str | None) -> str | None:
    """Return the explicit id, else ALPACON_WORK_SESSION, else None."""
    return (
        (explicit or '').strip()
        or os.environ.get('ALPACON_WORK_SESSION', '').strip()
        or None
    )


def build_list_params(
    page: int | None = None,
    page_size: int | None = None,
    **filters: QueryParam,
) -> dict[str, QueryParam]:
    """Assemble a list endpoint's query params, omitting what is None. Filter keys are
    the names the API expects, not always the tool argument's (``server=server_id``)."""
    return exclude_none(page=page, page_size=page_size, **filters)


def exclude_none[T](**fields: T | None) -> dict[str, T]:
    """Drop the fields whose value is None; ``False`` and ``0`` are values and stay."""
    return {name: value for name, value in fields.items() if value is not None}


def resolve_time_window(
    start_date: str | None, end_date: str | None
) -> tuple[str, str | None]:
    """Default a missing or blank start while preserving the supplied end."""
    # A blank start is not a bound the API can read, so it takes the default too.
    # 12 hours is all the realtime endpoints keep: the server clamps an older start.
    start = start_date or (datetime.now(UTC) - timedelta(hours=12)).isoformat()
    return start, end_date


def error_response(message: str, **kwargs: object) -> ToolErrorResponse:
    """Build an error result; extra kwargs become fields."""
    response: ToolErrorResponse = {'status': 'error', 'message': message}
    response.update(kwargs)
    return response


def empty_value_error(field: str) -> ToolErrorResponse:
    """Reject an argument that was supplied but carries no value."""
    return error_response(f'{field} must not be empty')


def success_response(data: object = None, **kwargs: object) -> ToolResponse:
    """Build a success result; ``data`` is omitted when None."""
    response: ToolResponse = {'status': 'success'}
    if data is not None:
        response['data'] = data
    response.update(kwargs)
    return response


def pending_approval_response(
    message: str,
    *,
    category: str,
    **kwargs: object,
) -> ToolResponse:
    """Build a ``pending_approval`` result (ADR 0015): a human must approve out-of-band;
    the agent cannot. Fixed flags win over kwargs; no risk scores are disclosed."""
    # Apply caller context first so the fixed, security-relevant fields below
    # (the flags and category) always win and cannot be overridden by a kwarg.
    response: ToolResponse = {**kwargs}
    response.update(
        {
            'status': 'pending_approval',
            'category': category,
            'message': message,
            # Machine-actionable flags: the agent must wait/escalate, not act.
            'requires_human_approval': True,
            'approvable_by_agent': False,
        }
    )
    response.setdefault(
        'next_action', _NEXT_ACTION_BY_CATEGORY.get(category, _DEFAULT_NEXT_ACTION)
    )
    return response


def validate_token(region: str, workspace: str) -> str | None:
    """Return the token for region and workspace, or None (logged) if absent."""
    token = token_manager.get_token(region, workspace)
    if not token:
        logger.error('No token found for %s.%s', workspace, region)
    return token


def token_error_response(region: str, workspace: str) -> ToolErrorResponse:
    """Build the error result for a missing token."""
    return error_response(
        f'No token found for {workspace}.{region}. Please set token first.',
        region=region,
        workspace=workspace,
    )


def work_session_gate_response(
    code: WorkSessionGateCode, **kwargs: object
) -> ToolResponse:
    """Turn a WorkSession gate code (ADR 0014) into an agent-actionable result:
    ``work_session_not_active`` is pending approval; any other code errors."""
    match code:
        case 'work_session_not_active':
            return pending_approval_response(
                f'{_WORK_SESSION_NOT_ACTIVE_MESSAGE} before this operation '
                'will run. Call work_session_get and retry once data.status is active; '
                'stop if it is rejected, cancelled, expired, revoked, or completed.',
                category='WORK_SESSION_PENDING',
                **kwargs,
            )
        case 'work_session_required':
            next_action = (
                'No Work Session is attached. Create one with work_session_create '
                '(scope covering this operation—"command" for command execution, '
                '"webftp" for file transfers—plus the target server), have a human '
                'approve it out-of-band, then retry passing its id as work_session_id. '
                + WORK_SESSION_SCOPE_GUIDANCE
            )
        case 'work_session_not_usable':
            next_action = (
                'The attached Work Session is in a terminal state and cannot be used. '
                'Create a new Work Session, get it approved, then retry.'
            )
        case 'work_session_expired':
            next_action = (
                'The attached Work Session has expired, and an expired session '
                'cannot be extended. Create a new one with work_session_create, get '
                'it approved, then retry.'
            )
        case 'work_session_scope_not_allowed':
            next_action = _SCOPE_NOT_ALLOWED_NEXT_ACTION
        case 'work_session_server_not_allowed':
            next_action = (
                'The target server is not in the attached Work Session. Add it with '
                'work_session_update, or create a new session including the server, '
                'then retry.'
            )
        case 'work_session_assignee_mismatch':
            next_action = (
                'The attached Work Session is assigned to a different principal. Use a '
                'session assigned to you, or create your own, then retry.'
            )
        case _:
            assert_never(code)
    return error_response(
        f'Operation blocked by the Work Session gate: {code}.',
        code=code,
        next_action=next_action,
        requires_human_approval=False,
        **kwargs,
    )


def _plan_limit_billing_link(region: object, workspace: object) -> str:
    """Console billing URL for an Alpacon Cloud host, also via a pinned base URL;
    words for a self-hosted one or a missing region or workspace (#296)."""
    if not (
        isinstance(region, str) and region and isinstance(workspace, str) and workspace
    ):
        return _PLAN_LIMIT_SELF_HOSTED_BILLING_WORDS
    override = token_manager.get_base_url_override(region, workspace)
    host = (
        urlparse(override).netloc
        if isinstance(override, str) and override
        else f'{workspace}.{region}.alpacon.io'
    )
    match = _ALPACON_CLOUD_HOST_RE.match(host)
    if match is None:
        return _PLAN_LIMIT_SELF_HOSTED_BILLING_WORDS
    return f'https://alpacon.io/{match.group("label")}/settings/billing'


def _plan_limit_remedy(axis: str) -> str:
    """The action that lifts this axis's cap, named in the plan-limit next_action."""
    remedy = (
        'resets at the end of the month'
        if axis in _MONTHLY_PLAN_LIMIT_AXES
        else 'remove one no longer used or upgrade'
    )
    if axis == 'server':
        # A re-registering host creates a new Server row instead of updating
        # the old one, so at the cap it is that new row which gets refused;
        # the fix is to clear the stale one first (#296).
        remedy += (
            '; if this host was registered before, delete the old server '
            'entry first, then retry'
        )
    return remedy


def _plan_limit_next_action(axis: str, region: object, workspace: object) -> str:
    """The agent-facing instruction for a plan-limit 402 on the given axis."""
    axis_name = _PLAN_LIMIT_AXIS_NAME.get(axis, axis)
    return (
        f'Do not retry. Tell the user the {axis_name} plan limit was reached; '
        f'{_plan_limit_remedy(axis)}; upgrade at '
        f'{_plan_limit_billing_link(region, workspace)}; or talk to us: '
        f'{_PLAN_LIMIT_TALK_TO_US_URL}'
    )


def _plan_limit_axis(
    body: Mapping[str, JsonValue] | None, code: str | None
) -> str | None:
    """Return the axis of a 402 plan-limit body, else None: ``gate: "plan"`` with an
    ``axis``, or no gate and a legacy ``*_limit_exceeded`` code. Feature lock: None."""
    if not isinstance(body, dict):
        return None
    gate = body.get('gate')
    if gate == 'plan':
        axis = body.get('axis')
        return axis if isinstance(axis, str) and axis else None
    if gate is None and code in _LIMIT_EXCEEDED_CODE_TO_AXIS:
        return _LIMIT_EXCEEDED_CODE_TO_AXIS[code]
    return None


def plan_limit_response(
    *,
    error_code: str | None,
    axis: str,
    next_value: str | None,
    **kwargs: object,
) -> ToolResponse:
    """Build the plan-limit 402 result; ``next_action`` says not to retry and names
    the remedy and billing link (from ``region``/``workspace`` kwargs, #296)."""
    # Apply caller context first so the fixed fields below always win and
    # cannot be overridden by a kwarg (mirrors pending_approval_response).
    response: ToolResponse = {**kwargs}
    response.update(
        {
            'status': 'error',
            'error_code': error_code,
            'gate': 'plan',
            'axis': axis,
            'next': next_value,
            'requires_human_approval': False,
            'next_action': _plan_limit_next_action(
                axis, kwargs.get('region'), kwargs.get('workspace')
            ),
        }
    )
    return response


def is_http_error(result: object) -> bool:
    """True when ``result`` is the 4xx/5xx envelope ``unwrap_http_result`` renders."""
    return isinstance(result, dict) and 'error' in result


class RefusalRendering(NamedTuple):
    read_outcome: bool = True
    typed_message: str | None = None
    command_acl_delete: bool = False
    command_acl_save: bool = False
    work_session_write: bool = False


DEFAULT_REFUSAL_RENDERING = RefusalRendering()
LEGACY_REFUSAL_RENDERING = RefusalRendering(read_outcome=False)


def _change_info_hint(code: str | None, fields: JsonValue) -> str | None:
    if code == 'work_session_recovery_required':
        return (
            'A change needs a recovery plan with visible text. Set recovery to what '
            'you will do if it goes wrong: undo it, or restore the service another way. '
            'No approver was asked about this change.'
        )
    if code == 'work_session_change_info_locked':
        return (
            "The approved session's change information can't be edited. "
            'Open a new session for different work.'
        )
    if not isinstance(fields, dict):
        return None

    # Field messages can echo input. Give guidance only for known paths.
    hints = []
    if fields.get('change_info.kind'):
        hints.append('Set kind to read, change or emergency_change.')
    if fields.get('change_info.recovery'):
        hints.append('Keep recovery to 500 characters or fewer.')
    if fields.get('change_info.reference'):
        hints.append(
            'Keep reference on one line of at most 128 characters. '
            'Remove control characters, bidirectional formatting and invisible characters.'
        )
    return ' '.join(hints) or None


def _command_rule_errors(fields: JsonValue) -> dict[str, list[dict[str, str]]]:
    """Other validation errors may echo submitted values."""
    errors: dict[str, list[dict[str, str]]] = {}
    if not isinstance(fields, dict):
        return errors
    for path, entries in fields.items():
        if not isinstance(entries, list) or not re.fullmatch(
            r'(?:items\.[0-9]+\.)?command', path
        ):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            code = entry.get('code')
            hint = entry.get('syntax_hint')
            message = entry.get('message')
            if (
                code in ('acl_command_unsupported_syntax', 'acl_command_not_allowed')
                and isinstance(hint, str)
                and hint
                and isinstance(message, str)
            ):
                errors.setdefault(path, []).append(
                    {'code': code, 'message': message, 'syntax_hint': hint}
                )
    return errors


# DRF's default text, sent by servers before the named refusals; it explains nothing.
_DRF_DEFAULT_MESSAGE = 'Invalid input.'


def _is_explanation(text: JsonValue) -> TypeGuard[str]:
    return isinstance(text, str) and bool(text) and text != _DRF_DEFAULT_MESSAGE


def _non_field_messages(body: Mapping[str, JsonValue]) -> list[str]:
    """The sentences in the body's ``field_errors.non_field_errors``, minus DRF's default."""
    fields = body.get('field_errors')
    entries = fields.get('non_field_errors') if isinstance(fields, dict) else None
    if not isinstance(entries, list):
        return []
    return [
        text
        for entry in entries
        if isinstance(entry, dict) and _is_explanation(text := entry.get('message'))
    ]


def _are_env_names(names: JsonValue) -> bool:
    return isinstance(names, list) and all(
        isinstance(name, str) and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name)
        for name in names
    )


def _work_session_message(
    code: WorkSessionGateCode,
    body: Mapping[str, JsonValue] | None,
    refusal: Mapping[str, JsonValue],
    default: str,
    *,
    has_call: bool,
) -> str | None:
    """The message replacing a gate response's ``default``, or None to keep it."""
    hint = refusal.get('hint')
    if has_call:
        if code == 'work_session_not_active':
            default = f'{_WORK_SESSION_NOT_ACTIVE_MESSAGE}.'
        return _with_refusal_hint(default, hint)
    if code != 'work_session_required' or body is None:
        return None
    message = ' '.join(_non_field_messages(body))
    for text in (body.get('detail'), body.get('message'), default):
        if not message and _is_explanation(text):
            message = text
    if isinstance(hint, str) and hint not in message:
        message = f'{message} {hint}'
    return message


def _message_hint(
    code: str | None,
    refusal: Mapping[str, JsonValue],
    rendering: RefusalRendering,
    *,
    explained: bool,
    change_info_hint: str | None,
) -> JsonValue:
    """The advice appended to a refusal's message. The server's own hint comes first;
    ``explained`` (message says what to do) falls back to ``change_info_hint`` only."""
    hint = refusal.get('hint')
    if explained:
        return change_info_hint if hint is None else hint
    if code == 'command_acl_moved' and rendering.command_acl_delete:
        # The shared server hint says where ACL writes moved. Add the
        # operation the caller needs to perform there.
        return _with_refusal_hint(
            hint
            if isinstance(hint, str)
            else 'Command ACLs are now managed on the command pre-approval ledger.',
            f'{command_acl_revoke_handoff(serves_ledger_tools())} Do not retry this call.',
        )
    if hint is not None:
        return hint
    if code == 'command_acl_moved' and serves_ledger_tools():
        return COMMAND_ACL_MOVED_STDIO_HINT
    if code is not None and code in _ERROR_CODE_HINT:
        return _ERROR_CODE_HINT[code]
    if change_info_hint is not None:
        return change_info_hint
    return refusal_hint(refusal.get('gate'), refusal.get('missing'))


def unwrap_http_result(
    result: object,
    rendering: RefusalRendering = DEFAULT_REFUSAL_RENDERING,
    /,
    *,
    default_message: str,
    **id_context: object,
) -> ToolErrorResponse | None:
    """Return an error result for an http_client 4xx/5xx envelope, else None.
    Gate codes and 402 plan limits get dedicated results; other codes set error_code.
    The body's gate, missing, next and hint ride every result. The session
    principal refusal uses console guidance for MCP callers."""
    if not (isinstance(result, dict) and 'error' in result):
        return None

    error_kwargs: dict[str, object] = dict(id_context)
    status_code = result.get('status_code')
    if status_code is not None:
        error_kwargs['status_code'] = status_code
    if result.get('outcome_unknown') is True:  # a POST or PATCH that may have acted
        error_kwargs['outcome_unknown'] = True
    body = _parse_error_body(result)
    if rendering.command_acl_save and status_code == HTTPStatus.BAD_REQUEST and body:
        if errors := _command_rule_errors(body.get('field_errors')):
            error_kwargs['field_errors'] = errors
    refusal = _refusal_fields(body)
    code = http_error_code(result)
    outcome = (
        _refusal_outcome(body, status_code, code, id_context)
        if rendering.read_outcome or _is_agent_block(status_code, code)
        else {}
    )
    has_call = 'next_tool_call' in outcome
    if code == 'auth_session_principal_required' and 'hint' in refusal and not has_call:
        refusal['hint'] = _ERROR_CODE_HINT[code]
    error_kwargs.update(refusal)

    if code is not None and is_work_session_gate_code(code):
        response = work_session_gate_response(code, **error_kwargs)
        if message := _work_session_message(
            code, body, refusal, response['message'], has_call=has_call
        ):
            response['message'] = message
        return remember_console_link(_apply_refusal_outcome(response, outcome), body)

    # A plan-limit refusal gets its own actionable result, ahead of the
    # generic _ERROR_CODE_HINT lookup below. The contract is 402-specific
    # (every PlanUpgradeRequired answers 402); gated on status_code so a
    # different status that happens to carry a similarly shaped body (e.g. a
    # 400 or 500) is never misclassified as a plan limit.
    if status_code == HTTPStatus.PAYMENT_REQUIRED:
        axis = _plan_limit_axis(body, code)
        if axis is not None:
            next_value = body.get('next') if body is not None else None
            response = plan_limit_response(
                error_code=code,
                axis=axis,
                next_value=next_value if isinstance(next_value, str) else None,
                **error_kwargs,
            )
            if has_call:
                response['message'] = _with_refusal_hint(
                    response['next_action'], refusal.get('hint')
                )
            return _apply_refusal_outcome(response, outcome)

    message = result.get('message', default_message)
    if code in TRANSFER_MESSAGES:
        if result.get('outcome_unknown') is not True:
            message = TRANSFER_MESSAGES[code]
        elif code == 'webftp_storage_unavailable':
            message = f'Storage is temporarily unavailable. {message}'
    explained = has_call  # the message already says what to do: no generic hint
    if has_call:
        message = rendering.typed_message or default_message
    elif rendering.typed_message and _is_agent_block(status_code, code):
        # The default may name a next call, and a block leaves none to make.
        message = rendering.typed_message
    elif code in COMMAND_ENV_REFUSAL_HINTS and body is not None:
        if status_code == HTTPStatus.BAD_REQUEST and _are_env_names(
            names := body.get('refused_keys')
        ):
            error_kwargs['refused_keys'] = names
        # These policy messages name keys and reasons, never submitted values.
        if reasons := _non_field_messages(body):
            message = f'{message}: {" ".join(reasons)}'
            explained = True
    if code is not None:
        error_kwargs['error_code'] = code
    change_info_hint = None
    if rendering.work_session_write and status_code == HTTPStatus.BAD_REQUEST:
        change_info_hint = _change_info_hint(
            code, body.get('field_errors') if body else None
        )
    hint = _message_hint(
        code,
        refusal,
        rendering,
        explained=explained,
        change_info_hint=change_info_hint,
    )
    message = _with_refusal_hint(message, hint)
    if code in PAUSE_DENIAL_CODES and body is not None:
        # Only a person resumes a paused session; the console link stays with
        # the local signal, as for every other refusal.
        if isinstance(session_id := body.get('work_session_id'), str) and session_id:
            error_kwargs['work_session_id'] = session_id
        error_kwargs['requires_human_approval'] = True
        error_kwargs['next_action'] = WORK_SESSION_PAUSED_NEXT_ACTION

    response = error_response(message, **error_kwargs)
    return remember_console_link(_apply_refusal_outcome(response, outcome), body)


def _with_refusal_hint(message: str, hint: JsonValue) -> str:
    if not isinstance(hint, str):
        return message
    separator = ' ' if message.endswith('.') else '. '
    return f'{message}{separator}{hint}'


_OUTCOME_IDENTIFIER = re.compile(r'[a-z][a-z0-9_]{0,63}')
_COMMAND_UUID = re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}')
_OUTCOME_FIELD_NAMES = frozenset({'reason_class', 'next_step'})
_OUTCOME_STATUS_CODES = (
    HTTPStatus.PAYMENT_REQUIRED,
    HTTPStatus.FORBIDDEN,
    HTTPStatus.METHOD_NOT_ALLOWED,
    HTTPStatus.CONFLICT,
    HTTPStatus.TOO_MANY_REQUESTS,
)


def _outcome_identifier(body: Mapping[str, JsonValue], name: str) -> str | None:
    value = body.get(name)
    if isinstance(value, str) and _OUTCOME_IDENTIFIER.fullmatch(value):
        return value
    return None


def _carries_outcome(body: Mapping[str, JsonValue], status_code: object) -> bool:
    # Other conflicts are plain errors; only a 409 with a reason class is typed.
    if status_code == HTTPStatus.CONFLICT:
        return _outcome_identifier(body, 'reason_class') is not None
    return status_code in _OUTCOME_STATUS_CODES


def _refusal_outcome(
    body: Mapping[str, JsonValue] | None,
    status_code: object,
    code: str | None,
    context: Mapping[str, object],
) -> dict[str, JsonValue]:
    if (
        body is None
        or not code
        or body.get('code') != code
        or not _carries_outcome(body, status_code)
    ):
        return {}

    outcome: dict[str, JsonValue] = {}
    for name in ('reason_class', 'decision'):
        if (value := _outcome_identifier(body, name)) is not None:
            outcome[name] = value

    step = body.get('next_step')
    if not isinstance(step, dict):
        return outcome
    kind = step.get('kind')
    if not isinstance(kind, str) or not _OUTCOME_IDENTIFIER.fullmatch(kind):
        return outcome
    next_step: dict[str, JsonValue] = {'kind': kind}
    outcome['next_step'] = next_step

    command = step.get('command')
    status_path = step.get('status_path')
    if (
        kind != 'wait_for_command'
        or not isinstance(command, str)
        or not _COMMAND_UUID.fullmatch(command)
        or status_path != f'/api/events/commands/{command}/'
    ):
        return outcome
    next_step.update(command=command, status_path=status_path)

    workspace, region = context.get('workspace'), context.get('region')
    if (
        'reason_class' in outcome
        and isinstance(workspace, str)
        and validate_workspace_format(workspace)
        and validate_region_format(region)
    ):
        # server imports common before building the tool registry.
        from server import tool_accepts_arguments

        arguments: dict[str, JsonValue] = {
            'command_id': command,
            'workspace': workspace,
            'region': region,
        }
        if tool_accepts_arguments('check_command_status', arguments):
            outcome['next_tool_call'] = {
                'tool': 'check_command_status',
                'arguments': arguments,
            }
    return outcome


def _apply_refusal_outcome(
    response: ToolErrorResponse, outcome: Mapping[str, JsonValue]
) -> ToolErrorResponse:
    if 'next_tool_call' in outcome:
        for key in ('next_action', 'recovery_hints', 'related_tools'):
            response.pop(key, None)
    response.update(outcome)
    return response


def has_refusal_outcome_fields(result: Mapping[str, object]) -> bool:
    """Whether a refusal says what happens next; a block does by its code alone."""
    if _is_agent_block(result.get('status_code'), http_error_code(result)):
        return True
    body = _parse_error_body(result)
    return (
        body is not None
        and _carries_outcome(body, result.get('status_code'))
        and not _OUTCOME_FIELD_NAMES.isdisjoint(body)
    )


def legacy_command_poll_details(result: dict[str, JsonValue]) -> dict[str, JsonValue]:
    """Keep the poll's legacy envelope while excluding unrecognized refusal fields."""
    status_code = result.get('status_code')
    raw = result.get('response')
    if not isinstance(raw, str):
        return result

    has_duplicate_keys = False

    def parse_pairs(pairs: list[tuple[str, JsonValue]]) -> dict[str, JsonValue]:
        nonlocal has_duplicate_keys
        obj = dict(pairs)
        if len(obj) != len(pairs):
            has_duplicate_keys = True
        return obj

    try:
        body = json.loads(raw, object_pairs_hook=parse_pairs)
    except ValueError:
        return result
    if not isinstance(body, dict):
        return result
    has_outcome_fields = not _OUTCOME_FIELD_NAMES.isdisjoint(body)
    if not has_outcome_fields and (
        not isinstance(status_code, int) or not 400 <= status_code < 600
    ):
        return result
    code = body.get('code')
    if not isinstance(code, str) or not code:
        if not has_outcome_fields:
            return result
        return {**result, 'response': json.dumps(_refusal_fields(body))}

    fields = {'code': code, **_refusal_fields(body)}
    axis = body.get('axis')
    if (
        status_code == HTTPStatus.PAYMENT_REQUIRED
        and isinstance(axis, str)
        and axis == _plan_limit_axis(body, code)
    ):
        fields['axis'] = axis
    if code in PAUSE_DENIAL_CODES and isinstance(
        session_id := body.get('work_session_id'), str
    ):
        fields['work_session_id'] = session_id
    if has_duplicate_keys or fields != body:
        return {**result, 'response': json.dumps(fields)}
    return result


def _refusal_fields(body: Mapping[str, JsonValue] | None) -> dict[str, JsonValue]:
    """The refusal envelope's gate, missing, next and hint as sent (#242); a field
    absent, empty or of another type is left out, and so is every unknown one."""
    if body is None:
        return {}
    fields: dict[str, JsonValue] = {
        name: value
        for name in ('gate', 'next', 'hint')
        if isinstance(value := body.get(name), str) and value
    }
    missing = body.get('missing')
    if (isinstance(missing, str) and missing) or (
        isinstance(missing, list)
        and missing
        and all(isinstance(m, str) and m for m in missing)
    ):
        fields['missing'] = missing
    return fields


def _parse_error_body(result: Mapping[str, object]) -> dict[str, JsonValue] | None:
    """Return the JSON object in the envelope's ``response`` text, or None."""
    raw = result.get('response')
    if not isinstance(raw, str):
        return None
    try:
        body = json.loads(raw)
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def http_error_code(result: Mapping[str, object]) -> str | None:
    """Return the string ``code`` from an http error envelope's body, or None. An
    explicit string ``error_code`` on the envelope wins (a 5xx carries no body)."""
    explicit = result.get('error_code')
    if isinstance(explicit, str):
        return explicit
    body = _parse_error_body(result)
    if body is None:
        return None
    code = body.get('code')
    return code if isinstance(code, str) else None


def _is_agent_block(status_code: object, code: object) -> bool:
    return status_code == HTTPStatus.FORBIDDEN and code in _AGENT_BLOCK_CODES


def refuses_blocked_agent(refusal: ToolErrorResponse) -> bool:
    """Whether an `unwrap_http_result` refusal says a person blocked this AI agent."""
    return _is_agent_block(refusal.get('status_code'), refusal.get('error_code'))


def agent_block_refusal(
    results: Iterable[object], **id_context: object
) -> ToolErrorResponse | None:
    """The first refusal in a batch that says a person blocked this AI agent.

    A tool that joins several requests returns it as its own result, so a
    client reads a block in one place."""
    for result in results:
        refusal = unwrap_http_result(
            result, default_message='Request refused', **id_context
        )
        if refusal and refuses_blocked_agent(refusal):
            return refusal
    return None


def terminated_by_agent_block(command: Mapping[str, object]) -> bool:
    """Whether a command row ended because the AI agent that ran it was blocked."""
    return (
        command.get('error_phase') == 'terminated'
        and command.get('denial_code') == 'agent_blocked'
    )


class UnexpectedResponseShapeError(ValueError):
    """Upstream answered with a JSON body whose shape the caller cannot use."""


def expect_json_object(result: JsonValue) -> dict[str, JsonValue]:
    """Return `result` if a JSON object, else raise UnexpectedResponseShapeError."""
    if not isinstance(result, dict):
        raise UnexpectedResponseShapeError(
            f'Expected a JSON object from upstream, got {type(result).__name__}'
        )
    return result


def json_records(
    result: JsonValue, *, single_object_as_record: bool = False
) -> list[JsonValue]:
    """Return a list body or an object's `results`; with no `results`, [] or [object].
    Raises UnexpectedResponseShapeError on a scalar body or a non-list `results`."""
    if isinstance(result, list):
        return result
    obj = expect_json_object(result)
    if 'results' in obj:
        records = obj['results']
        if not isinstance(records, list):
            raise UnexpectedResponseShapeError(
                f'Expected a list in upstream `results`, got {type(records).__name__}'
            )
        return records
    return [obj] if single_object_as_record else []


def validate_response[T](adapter: TypeAdapter[T], result: JsonValue) -> T:
    """Return `result` validated strictly by `adapter`, dropping undeclared keys.
    Raises UnexpectedResponseShapeError naming field paths, never the values."""
    try:
        return adapter.validate_python(result, strict=True)
    except ValidationError as e:  # field paths and reasons only: inputs may be secret
        problems = '; '.join(
            f'{".".join(map(str, err["loc"])) or "<root>"}: {err["msg"]}'
            for err in e.errors(include_url=False, include_input=False)
        )
        raise UnexpectedResponseShapeError(
            f'Unexpected upstream response shape: {problems}'
        ) from None
