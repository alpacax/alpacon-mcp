"""Recovery hints for error responses to help LLM self-recover."""

from http import HTTPStatus

from utils.common import COMMAND_PREAPPROVAL_HANDOFF, refusal_hint, serves_ledger_tools
from utils.types import ToolResponse

# Closing advice every plan gate shares: the call is settled, only a plan change moves it.
_PLAN_HINTS = [
    'Retrying will not change the answer.',
    'Ask a workspace owner to upgrade the plan.',
]

# Hint registry: (status_code, domain) -> {recovery_hints, related_tools}
_HINT_REGISTRY: dict[tuple[int, str], dict[str, list[str]]] = {
    (HTTPStatus.UNAUTHORIZED, 'general'): {
        'recovery_hints': [
            'API token may be expired or invalid.',
            'Re-run setup to refresh your token: uvx alpacon-mcp setup',
        ],
        'related_tools': ['list_workspaces'],
    },
    (HTTPStatus.PAYMENT_REQUIRED, 'alert'): {
        'recovery_hints': [
            'Creating and updating an alert rule needs a paid plan.',
            'Reading a rule, and attaching one to a server, work on any plan.',
            *_PLAN_HINTS,
        ],
        'related_tools': ['get_alert_rules', 'attach_alert_rule'],
    },
    (HTTPStatus.PAYMENT_REQUIRED, 'webhook'): {
        'recovery_hints': [
            'Creating and updating a webhook needs a paid plan.',
            'Listing and reading webhooks work on any plan.',
            *_PLAN_HINTS,
        ],
        'related_tools': ['list_webhooks', 'get_webhook'],
    },
    (HTTPStatus.PAYMENT_REQUIRED, 'general'): {
        'recovery_hints': [
            'This action needs a paid plan; reading the same resource may not.',
            *_PLAN_HINTS,
        ],
        'related_tools': ['get_workspace_preferences'],
    },
    (HTTPStatus.FORBIDDEN, 'command'): {
        'recovery_hints': [
            "Check if the API token has 'command_execute' ACL permission.",
            'Use list_command_acls to view current permissions.',
            'Ask a workspace admin to grant command ACL via create_command_acl.',
            (
                'If the workspace uses the command pre-approval ledger, check which token submitted '
                f'the command. {COMMAND_PREAPPROVAL_HANDOFF}'
            ),
        ],
        'related_tools': ['list_command_acls', 'create_command_acl'],
    },
    (HTTPStatus.FORBIDDEN, 'server'): {
        'recovery_hints': [
            'Check if you have access to this server.',
            'Use list_server_acls to view current server permissions.',
        ],
        'related_tools': ['list_server_acls', 'create_server_acl'],
    },
    (HTTPStatus.FORBIDDEN, 'file'): {
        'recovery_hints': [
            'Check if you have file access permission for this server.',
            'Use list_file_acls to view current file permissions.',
        ],
        'related_tools': ['list_file_acls', 'create_file_acl'],
    },
    (HTTPStatus.FORBIDDEN, 'general'): {
        'recovery_hints': [
            'Check if your token has the required permissions for this action.',
            'Contact your workspace administrator for access.',
        ],
        'related_tools': [],
    },
    (HTTPStatus.NOT_FOUND, 'server'): {
        'recovery_hints': [
            'The server ID may be incorrect. Server IDs must be UUIDs.',
            'Use list_servers to find the correct server UUID.',
        ],
        'related_tools': ['list_servers'],
    },
    (HTTPStatus.NOT_FOUND, 'user'): {
        'recovery_hints': [
            'The user may not exist in this workspace.',
            'Use list_iam_users to check available users.',
        ],
        'related_tools': ['list_iam_users'],
    },
    (HTTPStatus.NOT_FOUND, 'alert'): {
        'recovery_hints': [
            'The alert or alert rule ID may be incorrect.',
            'Use list_alerts or get_alert_rules to find valid IDs.',
            (
                'A 404 on attach_alert_rule or detach_alert_rule means a wrong '
                'server_id; a bad alert rule ID there gives a 400 instead.'
            ),
            (
                'A 404 on preview_alert_rule means no rule with that rule_id, or '
                'every server the rule is attached to is outside what you can see.'
            ),
        ],
        'related_tools': ['list_alerts', 'get_alert_rules', 'list_servers'],
    },
    (HTTPStatus.NOT_FOUND, 'general'): {
        'recovery_hints': [
            'The resource was not found. Check the ID or name.',
            'Use the corresponding list tool to find valid IDs.',
        ],
        'related_tools': [],
    },
    (HTTPStatus.TOO_MANY_REQUESTS, 'general'): {
        'recovery_hints': [
            'Too many requests. Wait a few seconds before retrying.',
        ],
        'related_tools': [],
    },
    (HTTPStatus.SERVICE_UNAVAILABLE, 'general'): {
        'recovery_hints': [
            'The server is temporarily unavailable. Try again in a moment.',
            'If the issue persists, check server health.',
        ],
        'related_tools': [],
    },
    (HTTPStatus.INTERNAL_SERVER_ERROR, 'general'): {
        'recovery_hints': [
            'The server encountered an internal error. Try again in a moment.',
            'If the issue persists, check server health.',
        ],
        'related_tools': [],
    },
}


def _detect_error_domain(
    status_code: int | None,
    message: str,
    tool_name: str | None = None,
    endpoint: str | None = None,
    *,
    server_scoped: bool = False,
) -> str:
    msg_lower = message.lower()
    tool_lower = (tool_name or '').lower()
    ep_lower = (endpoint or '').lower()

    # execute_file posts to the command endpoint, but its name does not
    # contain the word 'command', so it is matched explicitly.
    if (
        'command' in msg_lower
        or 'command' in tool_lower
        or tool_lower == 'execute_file'
    ):
        return 'command'
    # Before the server and user checks: a webhook message may name either.
    if 'webhook' in msg_lower or 'webhook' in tool_lower:
        return 'webhook'
    if (
        any(k in msg_lower for k in ('webftp', 'upload', 'download', 'file'))
        or 'webftp' in tool_lower
    ):
        return 'file'
    # Before the server check: attach_alert_rule resolves the server first, so its
    # 404 message names the server while the alert hints are the useful ones.
    if 'alert' in msg_lower or 'alert' in tool_lower:
        return 'alert'
    if 'server' in msg_lower or 'server' in tool_lower or server_scoped:
        return 'server'
    if 'user' in msg_lower or 'iam' in tool_lower:
        return 'user'
    if '/api/events/commands/' in ep_lower:
        return 'command'
    if '/api/webftp/' in ep_lower:
        return 'file'
    if '/api/servers/' in ep_lower:
        return 'server'
    if '/api/iam/' in ep_lower:
        return 'user'

    return 'general'


def _parse_status_code(raw: int | str | None) -> int | None:
    if raw is None:
        return None
    try:
        return int(raw)
    except (ValueError, TypeError):
        return None


# Appended on a server that registers the ledger tools (stdio, or remote mode
# with the ledger enabled); any other is never pointed at a tool it does not serve.
_LEDGER_HINT_ADDITIONS: dict[tuple[int, str], dict[str, list[str]]] = {
    (HTTPStatus.FORBIDDEN, 'command'): {
        'recovery_hints': [
            (
                'On this server get_ledger_capability says whether the ledger '
                'is in use, and list_ledger_entries shows existing pre-approvals.'
            ),
        ],
        'related_tools': ['get_ledger_capability', 'list_ledger_entries'],
    },
}


def _copy_hints(hints: dict[str, list[str]]) -> dict[str, list[str]]:
    return {
        'recovery_hints': list(hints['recovery_hints']),
        'related_tools': list(hints['related_tools']),
    }


def get_recovery_hints(
    status_code: int | str | None = None,
    message: str = '',
    tool_name: str | None = None,
    endpoint: str | None = None,
    *,
    server_scoped: bool = False,
) -> dict[str, list[str]]:
    """Hints and related tools for an error, picked by status code and domain; both
    lists are empty when none match."""
    code = _parse_status_code(status_code)

    # No hints when status code is missing or unrecognized
    if code is None:
        return {'recovery_hints': [], 'related_tools': []}

    domain = _detect_error_domain(
        code, message, tool_name, endpoint, server_scoped=server_scoped
    )

    # Try domain-specific first, then general fallback
    hints = _HINT_REGISTRY.get((code, domain))
    if hints:
        found = _copy_hints(hints)
        extra = _LEDGER_HINT_ADDITIONS.get((code, domain))
        if extra and serves_ledger_tools():
            found['recovery_hints'] += extra['recovery_hints']
            found['related_tools'] += extra['related_tools']
        return found

    hints = _HINT_REGISTRY.get((code, 'general'))
    if hints:
        return _copy_hints(hints)

    return {'recovery_hints': [], 'related_tools': []}


def enrich_error_response(
    response: ToolResponse,
    tool_name: str | None = None,
    endpoint: str | None = None,
) -> ToolResponse:
    """Add recovery_hints and related_tools to an error response in place; success
    responses and already-enriched ones pass through."""
    is_error = response.get('status') == 'error' or 'error' in response
    if not is_error:
        return response

    # Already enriched — don't overwrite
    if 'recovery_hints' in response:
        return response

    # The 5xx hints say try again, and resending a write that may have acted can repeat it.
    if response.get('outcome_unknown') is True or 'next_tool_call' in response:
        return response

    # A held write's refusal already names the next step. Generic 401/403
    # advice would suggest replacing a valid token.
    if (
        tool_name in ('create_registration_token', 'add_iam_member')
        and response.get('status_code')
        in (HTTPStatus.UNAUTHORIZED, HTTPStatus.FORBIDDEN)
        and 'next_action' in response
    ):
        return response

    # A server hint, or a gate or missing class known here, says more than a status guess.
    if 'hint' in response or refusal_hint(
        response.get('gate'), response.get('missing')
    ):
        return response

    status_code = response.get('status_code') or response.get('error_code')
    message = response.get('message', '')

    hints = get_recovery_hints(
        status_code=status_code,
        message=message,
        tool_name=tool_name,
        endpoint=endpoint,
        server_scoped=response.get('server_id') is not None,
    )

    if hints['recovery_hints']:
        response['recovery_hints'] = hints['recovery_hints']
    if hints['related_tools']:
        response['related_tools'] = hints['related_tools']

    return response
