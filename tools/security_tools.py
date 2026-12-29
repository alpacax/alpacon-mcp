"""Security ACL tools for Alpacon MCP server."""

from http import HTTPStatus
from typing import Annotated

from pydantic import Field

from utils.api_call import approval_review_url, http_call_response
from utils.approval_wait import offer_request
from utils.common import (
    COMMAND_PREAPPROVAL_HANDOFF,
    COMMAND_RULE_SYNTAX_NOTE,
    LEGACY_COMMAND_ACL_REVOKE,
    RefusalRendering,
    build_list_params,
    command_acl_revoke_handoff,
    empty_value_error,
    error_response,
    exclude_none,
    pending_approval_response,
    serves_ledger_tools,
)
from utils.decorators import mcp_tool_handler
from utils.http_client import http_client
from utils.tool_annotations import ADDITIVE, DESTRUCTIVE, IDEMPOTENT_WRITE, READ_ONLY
from utils.types import (
    ApiMethod,
    OptionalServerId,
    RequestBody,
    ServerId,
    ServerIds,
    ToolErrorResponse,
    ToolResponse,
)

VALID_BULK_ACTIONS = ('add', 'remove')
_BULK_ACTIONS_STR = ', '.join(f"'{a}'" for a in VALID_BULK_ACTIONS)
VALID_FILE_ACL_ACTIONS = ('upload', 'download', '*')
_FILE_ACL_ACTIONS_STR = ', '.join(f"'{a}'" for a in VALID_FILE_ACL_ACTIONS)

_API_COMMAND_ACL = '/api/security/command-acl/'
_API_SERVER_ACL = '/api/security/server-acl/'
_API_FILE_ACL = '/api/security/file-acl/'
_API_SERVER_ACL_BULK = f'{_API_SERVER_ACL}bulk/'
_API_SERVER_ACL_BULK_DELETE = f'{_API_SERVER_ACL}bulk/delete/'

# Mirrors the server-side bulk serializer cap (servers list max_length=100)
_BULK_MAX_SERVERS = 100

_BOTH_TOKENS_ERROR = 'Provide either api_token_id or service_token_id, not both'
_TOKEN_REQUIRED_ERROR = 'Either api_token_id or service_token_id must be provided'
_ACL_USERNAME_DESCRIPTION = (
    'System account matched by the rule. For an API token, an empty value '
    "matches only the system account named like the token user's Alpacon "
    'username. For a service token, which has no user, an empty value allows any '
    "system account. '*' allows any system account, and any other value matches "
    'that username exactly.'
)
_ACL_USERNAME_UPDATE_DESCRIPTION = (
    f'{_ACL_USERNAME_DESCRIPTION} Omit to leave the current value unchanged.'
)
_ACL_PENDING_NOTE = (
    ' If Alpacon queues the change for approval, this tool returns '
    'pending_approval. Follow next_tool_call quietly when offered. Do not resubmit.'
)
_SERVICE_TOKEN_REFUSAL_HINTS = {
    'service_token_expired': (
        'The service token has expired. You can delete the rule, or ask a person '
        'to rotate the token in the Alpacon web console before trying the change again.'
    ),
    'service_token_update_pending': (
        'Another change to this service token is waiting for a decision. '
        'Wait for the decision, then try again.'
    ),
}


async def _acl_change_response(
    method: ApiMethod,
    *,
    region: str,
    workspace: str,
    endpoint: str,
    token: str | None,
    data: RequestBody,
    default_message: str,
    list_tool: str,
    acl_id: str | None = None,
    action: str | None = None,
) -> ToolResponse:
    """Render approval and refusal guidance for ACL changes."""
    id_context = exclude_none(acl_id=acl_id, action=action)
    response = await http_call_response(
        method,
        RefusalRendering(command_acl_save=endpoint.startswith(_API_COMMAND_ACL)),
        region=region,
        workspace=workspace,
        endpoint=endpoint,
        token=token,
        data=data,
        params=None,
        held_write=None,  # ACL changes have their own approval contract below.
        default_message=default_message,
        **id_context,
    )
    if response.get('status_code') == HTTPStatus.BAD_REQUEST and 'hint' not in response:
        if hint := _SERVICE_TOKEN_REFUSAL_HINTS.get(response.get('error_code', '')):
            message = response['message'].rstrip('.')
            response['message'] = f'{message}. {hint}'
        return response

    # Older replies with both ACL markers also identify a queued change.
    held = response.get('category') == 'HELD_WRITE_PENDING'
    body = response if held else response.get('data')
    if (
        action != 'remove'
        and isinstance(body, dict)
        and body.get('status') == 'pending_approval'
    ):
        approval_id = body.get('approval_request_id')
        if not isinstance(approval_id, str) or not approval_id.strip():
            if not held:
                return response
            approval_id = None
        review_url = (
            approval_review_url(body.get('review_url')) if approval_id else None
        )
        response = pending_approval_response(
            'The ACL change is waiting for approval.',
            category='ACL_CHANGE_PENDING',
            region=region,
            workspace=workspace,
            **id_context,
            **exclude_none(
                approval_request_id=approval_id,
                server_id=data.get('server'),
                server_ids=data.get('servers'),
                api_token_id=data.get('token'),
                service_token_id=data.get('service_token'),
                review_url=review_url,
            ),
        )
        review_location = f' ({review_url})' if review_url else ''
        if not approval_id:
            review_location = ' under Approval requests'
        edit_note = 'The old rule stays in force until approval. ' if acl_id else ''
        verify = f'{edit_note}Each requested rule appears after approval. Check {list_tool} to verify the result.'
        if held and 'next_tool_call' in body:
            response['waited_seconds'] = body['waited_seconds']
            response['next_tool_call'] = body['next_tool_call']
            response['next_action'] = f'{body["next_action"]} {verify}'
        else:
            response['next_action'] = (
                f'A person decides this request in the Alpacon web console{review_location}. '
                f'You cannot approve it. Do not resubmit the change. {verify}'
            )
            if not held:
                offer_request(response, approval_id, body)
    return response


def _token_binding_error(
    api_token_id: str | None, service_token_id: str | None
) -> ToolErrorResponse | None:
    """Error unless exactly one of the two token ids binds the rule."""
    if api_token_id is None and service_token_id is None:
        return error_response(_TOKEN_REQUIRED_ERROR)
    if api_token_id is not None and service_token_id is not None:
        return error_response(_BOTH_TOKENS_ERROR)
    return None


def _command_acl_moved_note(serves_ledger: bool, *, delete: bool = False) -> str:
    """Send each command ACL write to the corresponding ledger action."""
    if delete:
        handoff = command_acl_revoke_handoff(serves_ledger)
    elif serves_ledger:
        handoff = f'{COMMAND_PREAPPROVAL_HANDOFF} {LEGACY_COMMAND_ACL_REVOKE}'
    else:
        handoff = COMMAND_PREAPPROVAL_HANDOFF
    return (
        ' On a server that manages command ACLs on the command pre-approval '
        f'ledger, this write is refused with 405 command_acl_moved. {handoff} '
        'Do not retry it.'
    )


def _command_acl_list_note(serves_ledger: bool) -> str:
    """The note list_command_acls carries about the ledger."""
    where = (
        'use list_ledger_entries.'
        if serves_ledger
        else (
            "see Pre-approved commands on the token's page in the web console for service token entries. "
            'To list older personal API token entries, use an MCP server with the ledger tools enabled.'
        )
    )
    return (
        ' On a server whose command_acl_surface is "ai" these rules no longer '
        f'decide anything; {where}'
    )


# prepare() resolves the toolsets before importing this module.
_COMMAND_ACL_MOVED_NOTE = _command_acl_moved_note(serves_ledger_tools())
_COMMAND_ACL_DELETE_MOVED_NOTE = _command_acl_moved_note(
    serves_ledger_tools(), delete=True
)
_COMMAND_ACL_LIST_NOTE = _command_acl_list_note(serves_ledger_tools())


@mcp_tool_handler(
    description='List command ACL rules that control which commands can be executed. When to use: checking command execution permissions or debugging 403 errors from execute_command. Related: create_command_acl (add rules on the workspace server), list_server_acls (server access rules), list_file_acls (file access rules).'
    + COMMAND_RULE_SYNTAX_NOTE
    + _COMMAND_ACL_LIST_NOTE,
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'command acl permission rules security'},
)
async def list_command_acls(
    workspace: str,
    region: str = '',
    api_token_id: str | None = None,
    service_token_id: str | None = None,
    page: int | None = None,
    page_size: int | None = None,
    **kwargs: str,
) -> ToolResponse:
    """List command ACL rules.

    Args:
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided
        api_token_id: Filter by API token ID (optional)
        service_token_id: Filter by service token ID (optional)
        page: Page number for pagination (optional)
        page_size: Number of items per page (optional)

    Returns:
        Command ACL rules list response
    """
    if api_token_id is not None and service_token_id is not None:
        return error_response(_BOTH_TOKENS_ERROR)

    token = kwargs.get('token')

    params = build_list_params(
        page=page,
        page_size=page_size,
        api_token=api_token_id,
        service_token=service_token_id,
    )

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=_API_COMMAND_ACL,
        token=token,
        params=params,
        default_message='Failed to list command ACLs',
    )


@mcp_tool_handler(
    description='Create a command ACL rule to allow a token to execute specific commands. When to use: granting command execution permissions to an API or service token. Related: list_command_acls (view existing), update_command_acl (modify), delete_command_acl (remove).'
    + _COMMAND_ACL_MOVED_NOTE
    + _ACL_PENDING_NOTE,
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'command acl create permission allow deny'},
)
async def create_command_acl(
    workspace: str,
    command: str,
    api_token_id: str | None = None,
    service_token_id: str | None = None,
    username: Annotated[str, Field(description=_ACL_USERNAME_DESCRIPTION)] = '',
    groupname: str = '',
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Create a rule bound to one token; empty username is owner-only for an API
    token and unrestricted for a service token."""
    if not command.strip():
        return empty_value_error('command')
    if err := _token_binding_error(api_token_id, service_token_id):
        return err

    token = kwargs.get('token')

    acl_data: dict[str, object] = {
        'command': command,
        'username': username,
        'groupname': groupname,
    }
    acl_data.update(exclude_none(token=api_token_id, service_token=service_token_id))

    return await _acl_change_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint=_API_COMMAND_ACL,
        token=token,
        data=acl_data,
        default_message='Failed to create command ACL',
        list_tool='list_command_acls',
    )


@mcp_tool_handler(
    description='Update an existing command ACL rule. Related: list_command_acls (find rule ID), delete_command_acl (remove rule).'
    + _COMMAND_ACL_MOVED_NOTE
    + _ACL_PENDING_NOTE,
    annotations=IDEMPOTENT_WRITE,
    meta={'anthropic/searchHint': 'command acl update modify'},
)
async def update_command_acl(
    acl_id: str,
    workspace: str,
    command: str | None = None,
    username: Annotated[
        str | None, Field(description=_ACL_USERNAME_UPDATE_DESCRIPTION)
    ] = None,
    groupname: str | None = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Update a rule without rebinding its token; omit a field to keep it unchanged.
    Empty username uses the bound token type's documented behavior."""
    if command is not None and not command.strip():
        return empty_value_error('command')

    token = kwargs.get('token')

    update_data: dict[str, object] = exclude_none(
        command=command, username=username, groupname=groupname
    )

    if not update_data:
        return error_response('No update data provided')

    return await _acl_change_response(
        http_client.patch,
        region=region,
        workspace=workspace,
        endpoint=f'{_API_COMMAND_ACL}{acl_id}/',
        token=token,
        data=update_data,
        default_message='Failed to update command ACL',
        list_tool='list_command_acls',
        acl_id=acl_id,
    )


@mcp_tool_handler(
    description='Delete a command ACL rule permanently. Related: list_command_acls (find rule ID), update_command_acl (modify instead). Note: Cannot be undone.'
    + _COMMAND_ACL_DELETE_MOVED_NOTE,
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'command acl delete remove'},
)
async def delete_command_acl(
    acl_id: str, workspace: str, region: str = '', **kwargs: str
) -> ToolResponse:
    token = kwargs.get('token')

    return await http_call_response(
        http_client.delete,
        RefusalRendering(command_acl_delete=True),
        region=region,
        workspace=workspace,
        endpoint=f'{_API_COMMAND_ACL}{acl_id}/',
        token=token,
        default_message='Failed to delete command ACL',
        acl_id=acl_id,
    )


@mcp_tool_handler(
    description='List server ACL rules that control which servers a token can access. When to use: checking server access permissions. Related: create_server_acl, list_command_acls (command permissions), list_file_acls (file permissions).',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'server acl access permission rules'},
)
async def list_server_acls(
    workspace: str,
    region: str = '',
    api_token_id: str | None = None,
    service_token_id: str | None = None,
    page: int | None = None,
    page_size: int | None = None,
    **kwargs: str,
) -> ToolResponse:
    """List server ACL rules.

    Args:
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided
        api_token_id: Filter by API token ID (optional)
        service_token_id: Filter by service token ID (optional)
        page: Page number for pagination (optional)
        page_size: Number of items per page (optional)

    Returns:
        Server ACL rules list response
    """
    if api_token_id is not None and service_token_id is not None:
        return error_response(_BOTH_TOKENS_ERROR)

    token = kwargs.get('token')

    params = build_list_params(
        page=page,
        page_size=page_size,
        api_token=api_token_id,
        service_token=service_token_id,
    )

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=_API_SERVER_ACL,
        token=token,
        params=params,
        default_message='Failed to list server ACLs',
    )


@mcp_tool_handler(
    description='Create a server ACL rule granting a token access to a specific server. When to use: allowing an API or service token to execute commands on a server. Related: list_server_acls (view existing), bulk_server_acl (add multiple at once).'
    + _ACL_PENDING_NOTE,
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'server acl create permission allow access'},
)
async def create_server_acl(
    workspace: str,
    server_id: ServerId,
    api_token_id: str | None = None,
    service_token_id: str | None = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Grant exactly one of `api_token_id`, `service_token_id` access to one server."""
    if err := _token_binding_error(api_token_id, service_token_id):
        return err

    token = kwargs.get('token')

    acl_data: dict[str, object] = {'server': server_id}
    acl_data.update(exclude_none(token=api_token_id, service_token=service_token_id))

    return await _acl_change_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint=_API_SERVER_ACL,
        token=token,
        data=acl_data,
        default_message='Failed to create server ACL',
        list_tool='list_server_acls',
    )


@mcp_tool_handler(
    description='Update an existing server ACL rule. Related: list_server_acls (find rule ID), delete_server_acl (remove rule).'
    + _ACL_PENDING_NOTE,
    annotations=IDEMPOTENT_WRITE,
    meta={'anthropic/searchHint': 'server acl update modify'},
)
async def update_server_acl(
    acl_id: str,
    workspace: str,
    server_id: OptionalServerId = None,
    api_token_id: str | None = None,
    service_token_id: str | None = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Update a rule; a token id rebinds it, and the other token type is nulled."""
    if api_token_id is not None and service_token_id is not None:
        return error_response(_BOTH_TOKENS_ERROR)

    token = kwargs.get('token')

    update_data: dict[str, object] = exclude_none(server=server_id)
    # When rebinding, null the opposing field explicitly: the server enforces
    # exactly-one-token-type, and PATCH keeps the old binding otherwise.
    if api_token_id is not None:
        update_data['token'] = api_token_id
        update_data['service_token'] = None
    if service_token_id is not None:
        update_data['service_token'] = service_token_id
        update_data['token'] = None

    if not update_data:
        return error_response('No update data provided')

    return await _acl_change_response(
        http_client.patch,
        region=region,
        workspace=workspace,
        endpoint=f'{_API_SERVER_ACL}{acl_id}/',
        token=token,
        data=update_data,
        default_message='Failed to update server ACL',
        list_tool='list_server_acls',
        acl_id=acl_id,
    )


@mcp_tool_handler(
    description='Delete a server ACL rule permanently. Related: list_server_acls (find rule ID), update_server_acl (modify instead). Note: Cannot be undone.',
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'server acl delete remove'},
)
async def delete_server_acl(
    acl_id: str, workspace: str, region: str = '', **kwargs: str
) -> ToolResponse:
    token = kwargs.get('token')

    return await http_call_response(
        http_client.delete,
        region=region,
        workspace=workspace,
        endpoint=f'{_API_SERVER_ACL}{acl_id}/',
        token=token,
        default_message='Failed to delete server ACL',
        acl_id=acl_id,
    )


@mcp_tool_handler(
    description=(
        'Bulk add or remove server ACL entries for multiple servers in a single operation. '
        'When to use: applying the same token access to many servers at once. '
        'Related: list_server_acls (view existing), create_server_acl (single create). '
        'If Alpacon queues a bulk add for approval, this tool returns pending_approval. '
        'Follow next_tool_call quietly when offered. Do not resubmit the add.'
    ),
    # Annotations are fixed at decorator-time; the destructive 'remove' path dominates.
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'server acl bulk add remove multiple'},
)
async def bulk_server_acl(
    workspace: str,
    action: str,
    server_ids: ServerIds,
    api_token_id: str | None = None,
    service_token_id: str | None = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Add or remove 1 to 100 servers for exactly one of the two token ids."""
    if action not in VALID_BULK_ACTIONS:
        return error_response(
            f"Invalid action '{action}'. Must be one of: {_BULK_ACTIONS_STR}."
        )
    if not server_ids:
        return empty_value_error('server_ids')
    if len(server_ids) > _BULK_MAX_SERVERS:
        return error_response(
            f'server_ids must contain at most {_BULK_MAX_SERVERS} items'
        )
    if err := _token_binding_error(api_token_id, service_token_id):
        return err

    token = kwargs.get('token')

    body: dict[str, object] = {'servers': server_ids}
    body.update(exclude_none(token=api_token_id, service_token=service_token_id))

    endpoint = _API_SERVER_ACL_BULK if action == 'add' else _API_SERVER_ACL_BULK_DELETE

    return await _acl_change_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint=endpoint,
        token=token,
        data=body,
        default_message='Failed to bulk update server ACLs',
        list_tool='list_server_acls',
        action=action,
    )


@mcp_tool_handler(
    description='List file ACL rules that control file access permissions (WebFTP). When to use: checking file transfer permissions. Related: create_file_acl, list_command_acls (command permissions), list_server_acls (server permissions).',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'file acl access permission rules path'},
)
async def list_file_acls(
    workspace: str,
    region: str = '',
    api_token_id: str | None = None,
    service_token_id: str | None = None,
    page: int | None = None,
    page_size: int | None = None,
    **kwargs: str,
) -> ToolResponse:
    """List file ACL rules.

    Args:
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided
        api_token_id: Filter by API token ID (optional)
        service_token_id: Filter by service token ID (optional)
        page: Page number for pagination (optional)
        page_size: Number of items per page (optional)

    Returns:
        File ACL rules list response
    """
    if api_token_id is not None and service_token_id is not None:
        return error_response(_BOTH_TOKENS_ERROR)

    token = kwargs.get('token')

    params = build_list_params(
        page=page,
        page_size=page_size,
        api_token=api_token_id,
        service_token=service_token_id,
    )

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=_API_FILE_ACL,
        token=token,
        params=params,
        default_message='Failed to list file ACLs',
    )


@mcp_tool_handler(
    description='Create a file ACL rule to control file upload/download access. When to use: granting or restricting file transfer permissions for specific paths. Related: list_file_acls (view existing), update_file_acl (modify), delete_file_acl (remove).'
    + _ACL_PENDING_NOTE,
    annotations=ADDITIVE,
    meta={
        'anthropic/searchHint': 'file acl create permission allow deny path upload download'
    },
)
async def create_file_acl(
    workspace: str,
    path: str,
    action: str,
    api_token_id: str | None = None,
    service_token_id: str | None = None,
    username: Annotated[str, Field(description=_ACL_USERNAME_DESCRIPTION)] = '',
    groupname: str = '',
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Create a path rule bound to one token; empty username is owner-only for an API
    token and unrestricted for a service token."""
    if not path.strip():
        return empty_value_error('path')
    if action not in VALID_FILE_ACL_ACTIONS:
        return error_response(
            f"Invalid action '{action}'. Must be one of: {_FILE_ACL_ACTIONS_STR}."
        )
    if err := _token_binding_error(api_token_id, service_token_id):
        return err

    token = kwargs.get('token')

    acl_data: dict[str, object] = {
        'path': path,
        'action': action,
        'username': username,
        'groupname': groupname,
    }
    acl_data.update(exclude_none(token=api_token_id, service_token=service_token_id))

    return await _acl_change_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint=_API_FILE_ACL,
        token=token,
        data=acl_data,
        default_message='Failed to create file ACL',
        list_tool='list_file_acls',
    )


@mcp_tool_handler(
    description='Update an existing file ACL rule. Related: list_file_acls (find rule ID), delete_file_acl (remove rule).'
    + _ACL_PENDING_NOTE,
    annotations=IDEMPOTENT_WRITE,
    meta={'anthropic/searchHint': 'file acl update modify path action'},
)
async def update_file_acl(
    acl_id: str,
    workspace: str,
    path: str | None = None,
    action: str | None = None,
    username: Annotated[
        str | None, Field(description=_ACL_USERNAME_UPDATE_DESCRIPTION)
    ] = None,
    groupname: str | None = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Update a rule without rebinding its token; omit a field to keep it unchanged.
    Empty username uses the bound token type's documented behavior."""
    if path is not None and not path.strip():
        return empty_value_error('path')
    if action is not None and action not in VALID_FILE_ACL_ACTIONS:
        return error_response(
            f"Invalid action '{action}'. Must be one of: {_FILE_ACL_ACTIONS_STR}."
        )

    token = kwargs.get('token')

    update_data: dict[str, object] = exclude_none(
        path=path, action=action, username=username, groupname=groupname
    )

    if not update_data:
        return error_response('No update data provided')

    return await _acl_change_response(
        http_client.patch,
        region=region,
        workspace=workspace,
        endpoint=f'{_API_FILE_ACL}{acl_id}/',
        token=token,
        data=update_data,
        default_message='Failed to update file ACL',
        list_tool='list_file_acls',
        acl_id=acl_id,
    )


@mcp_tool_handler(
    description='Delete a file ACL rule permanently. Related: list_file_acls (find rule ID), update_file_acl (modify instead). Note: Cannot be undone.',
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'file acl delete remove'},
)
async def delete_file_acl(
    acl_id: str, workspace: str, region: str = '', **kwargs: str
) -> ToolResponse:
    token = kwargs.get('token')

    return await http_call_response(
        http_client.delete,
        region=region,
        workspace=workspace,
        endpoint=f'{_API_FILE_ACL}{acl_id}/',
        token=token,
        default_message='Failed to delete file ACL',
        acl_id=acl_id,
    )
