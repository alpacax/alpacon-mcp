"""Server management tools for Alpacon MCP server."""

from typing import Annotated

from pydantic import Field

from utils.api_call import http_call_response
from utils.common import (
    PAGE_DESCRIPTION,
    PAGE_SIZE_DESCRIPTION,
    build_list_params,
    exclude_none,
)
from utils.decorators import mcp_tool_handler
from utils.error_handler import format_validation_error, uuid_field_error
from utils.http_client import http_client
from utils.tool_annotations import ADDITIVE, DESTRUCTIVE, IDEMPOTENT_WRITE, READ_ONLY
from utils.types import ServerId, ToolErrorResponse, ToolResponse

VALID_PLATFORMS = frozenset({'debian', 'rhel', 'suse', 'darwin', 'windows'})
_PLATFORM_LIST_STR = ', '.join(f'"{p}"' for p in sorted(VALID_PLATFORMS))
_FORCE_DESCRIPTION = (
    'The server refuses this action while the host is busy with an open Websh or '
    'WebFTP session or an in-flight command; pass True to run anyway, which tears '
    'that live work down.'
)
_PAGE_SIZE_DESCRIPTION = 'Servers per page, up to 100; the server defaults to 15.'
_TAGS_DESCRIPTION = (
    'Supply one or more key:value strings, one per list item. All must match. '
    'Use a nonempty key and no commas. A condition with multiple colons cannot end in a colon.'
)
_NOTE_PINNED_DESCRIPTION = (
    'A server holds at most three pinned notes; only the server can enforce that limit.'
)
_OFFLINE_ALERT_DESCRIPTION = (
    'Defaults to true on the server and is independent of any workspace alert rule. '
    "The server refuses the field from the host's own agent credential, so only a "
    'human or service caller may set it.'
)
_AUTO_DESCRIPTION = (
    'With the default (false) the server refuses a still-connected host with 400 '
    'SERVER_CANNOT_BE_DELETED; set it to true to tear the Alpamon agent off a host '
    'that is still running.'
)
_PURGE_DESCRIPTION = (
    'Also deletes the OS accounts Alpacon provisioned on that host; on an '
    'already-disconnected host the purge is skipped, because the host cannot be '
    'reached.'
)
_PLATFORM_DESCRIPTION = f'One of {_PLATFORM_LIST_STR}.'
_SERVER_NAME_DESCRIPTION = 'Pre-names the host.'
_STAR_STATUS_DESCRIPTION = 'True pins the server, False unpins it.'
_ALLOWED_GROUPS_DESCRIPTION = (
    'IAM group UUIDs that servers registered with the token join. A non-admin must '
    'name at least one group they may assign: list_iam_groups gives the ids, in '
    'rows whose `permissions.update` is true; read every page before deciding '
    'that none or only one qualifies. At least one named group must also let them '
    'reach the new servers. On `registration_token_no_access_path`, first check '
    'whether the group assignment is waiting for approval. If so, wait for the '
    'decision. Otherwise, ask the user for a group that meets both conditions. '
    'If list_iam_groups is refused with '
    '`api_token_scope_missing`, ask the user for the group UUID. Without a group, '
    'which only an admin may choose, those servers are reachable by admins only.'
)

# Mirrors Note.content max_length; a longer body is a guaranteed 400.
NOTE_CONTENT_MAX_LENGTH = 512
_CONTENT_SENTENCE = f'content must be at most {NOTE_CONTENT_MAX_LENGTH} characters.'
_NOTE_CONTENT_DESCRIPTION = f'At most {NOTE_CONTENT_MAX_LENGTH} characters.'


@mcp_tool_handler(
    description=(
        'List servers in a workspace. Returns names, UUIDs, status, OS, connection info '
        'and tags as a key-value map ({} if untagged). '
        'Pass tags=["env:prod", "cloud:region:us1"] to require both conditions. '
        'The tool sends one comma-separated parameter, tag=env:prod,cloud:region:us1. '
        'Matching the key cloud:region with value us1 requires a server that supports colons in filter keys. '
        'It also matches the key cloud with value region:us1. Older servers split at the first colon '
        'and match only the latter. Check the returned tags for the exact key. '
        'Use this to discover available servers and obtain server IDs required by other tools. '
        'Results are paginated: compare the response `count` against the number of `results` '
        'and follow the `next` page number with the same filters to see every match. '
        'Related: get_server (single server details), get_server_overview (full system info).'
    ),
    annotations=READ_ONLY,
    meta={
        'anthropic/alwaysLoad': True,
        'anthropic/searchHint': 'server list inventory discover find all',
    },
)
async def list_servers(
    workspace: str,
    region: str = '',
    page: int | None = None,
    page_size: Annotated[int | None, Field(description=_PAGE_SIZE_DESCRIPTION)] = None,
    tags: Annotated[list[str] | None, Field(description=_TAGS_DESCRIPTION)] = None,
    **kwargs: str,
) -> ToolResponse:
    """Get list of servers.

    Args:
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided
        page: Page number for pagination (optional)
        page_size: Number of results per page, up to 100 (optional)
        tags: Require every key:value condition on each page (optional)

    Returns:
        Server list response
    """
    # Get token (injected by decorator)
    token = kwargs.get('token')

    params = build_list_params(page=page, page_size=page_size)
    if tags is not None:
        if not tags:
            return format_validation_error('tags', tags, _TAGS_DESCRIPTION)
        for condition in tags:
            key, separator, value = condition.partition(':')
            if (
                not key.strip()
                or not separator
                or ',' in condition
                or value.endswith(':')
            ):
                return format_validation_error('tags', condition, _TAGS_DESCRIPTION)
        params['tag'] = ','.join(tags)

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint='/api/servers/servers/',
        token=token,
        default_message='Failed to get servers list',
        params=params,
    )


@mcp_tool_handler(
    description=(
        'Get detailed information about a specific server by its UUID. Returns hostname, IP address, OS, agent version, and online status. '
        'Read tags as a key-value map ({} if untagged). Keys may contain colons. '
        'Use list_servers with tags=["env:prod"] to filter by tag. '
        "Carries `offline_alert_enabled`, the server's own offline-alert toggle (see update_server). "
        'Use this when you need full details about a single server rather than the summary list. '
        'Related: list_servers (find server UUID first), get_server_overview (includes hardware and OS details).'
    ),
    annotations=READ_ONLY,
    meta={
        'anthropic/alwaysLoad': True,
        'anthropic/searchHint': 'server detail info status hostname IP',
    },
)
async def get_server(
    server_id: ServerId, workspace: str, region: str = '', **kwargs: str
) -> ToolResponse:
    """Get detailed information about a specific server.

    Args:
        server_id: Server ID
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        Server details response. Carries `offline_alert_enabled`, the
        server's own offline-alert toggle (see update_server).
    """
    # Get token (injected by decorator)
    token = kwargs.get('token')

    # The list endpoint has no 'id' filter, so filtering there is silently ignored
    # and returns the first server of the default ordering. Address the server directly.
    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=f'/api/servers/servers/{server_id}/',
        token=token,
        default_message='Failed to get server details',
        server_id=server_id,
    )


@mcp_tool_handler(
    description=(
        'Get what a server collects and at what cadence: `core[]` (always-on '
        'families, e.g. the core disk-usage alert, whose entries carry a '
        '`latest[]` reading per volume), `metrics[]` (the workspace metrics-'
        'extension families, each with `retention_days`), and `not_collected[]` '
        '(families this workspace does not collect, with `reason` and the '
        '`unlocked_by` extension). `enabled` says whether the metrics extension '
        'is on for this workspace; each `core[]` and `metrics[]` entry carries '
        '`name`, `interval_s`, `last_sample_at`, `collected`, `scope`, and '
        '`reason` when not collected. Not gated behind the metrics extension '
        'itself, unlike the metric-data tools, so it answers on every plan. '
        'When to use: explaining an empty chart, or checking whether a family '
        'is collected before asking for its data. '
        'Related: get_server_metrics_summary (the numbers), get_alert_rules.'
    ),
    annotations=READ_ONLY,
    meta={
        'anthropic/searchHint': 'collection profile metrics cadence retention not collected'
    },
)
async def get_collection_profile(
    server_id: ServerId, workspace: str, region: str = '', **kwargs: str
) -> ToolResponse:
    """Get a server's collection profile.

    Args:
        server_id: Server ID
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        Collection profile response: `enabled` (whether the metrics extension
        is on for this workspace), `core[]` and `metrics[]`—each entry
        carrying `name`, `interval_s`, `last_sample_at`, `collected`, `scope`,
        and `reason` when not collected; `metrics[]` entries also carry
        `retention_days`, and the core disk-usage entry alone carries
        `latest[]` (per-volume readings)—and `not_collected[]`, each entry
        carrying `name`, `reason`, and `unlocked_by`.
    """
    token = kwargs.get('token')

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=f'/api/servers/servers/{server_id}/collection-profile/',
        token=token,
        default_message='Failed to get server collection profile',
        server_id=server_id,
    )


@mcp_tool_handler(
    description=(
        'List documentation notes attached to a server. Returns note content, author, and timestamps. '
        'Use this to review existing server documentation or operational records. '
        'Results are paginated: compare the response `count` against the number of `results` '
        'and follow the `next` page number to see every note. '
        'Related: create_server_note (add new notes).'
    ),
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'server notes documentation'},
)
async def list_server_notes(
    server_id: ServerId,
    workspace: str,
    region: str = '',
    page: Annotated[
        int | None, Field(strict=True, description=PAGE_DESCRIPTION)
    ] = None,
    page_size: Annotated[int | None, Field(description=PAGE_SIZE_DESCRIPTION)] = None,
    **kwargs: str,
) -> ToolResponse:
    """Get list of notes for a specific server.

    Args:
        server_id: Server ID
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        Server notes list response
    """
    # Get token (injected by decorator)
    token = kwargs.get('token')

    params = build_list_params(page=page, page_size=page_size, server=server_id)

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint='/api/servers/notes/',
        token=token,
        params=params,
        default_message='Failed to list server notes',
        server_id=server_id,
    )


@mcp_tool_handler(
    description=(
        'Create a documentation note on a server. '
        'Use this to record operational notes, maintenance logs, or configuration documentation for a server. '
        'Related: list_server_notes (view existing notes).'
    ),
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'server note create documentation'},
)
async def create_server_note(
    server_id: ServerId,
    content: Annotated[str, Field(description=_NOTE_CONTENT_DESCRIPTION)],
    workspace: str,
    private: bool | None = None,
    pinned: Annotated[bool | None, Field(description=_NOTE_PINNED_DESCRIPTION)] = None,
    mentioned_users: list[str] | None = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Create a server note; content is capped at NOTE_CONTENT_MAX_LENGTH and
    mentioned_users is accepted on create only."""
    if len(content) > NOTE_CONTENT_MAX_LENGTH:
        return format_validation_error('content', content, _CONTENT_SENTENCE)

    token = kwargs.get('token')

    note_data: dict[str, object] = {
        'server': server_id,
        'content': content,
        **exclude_none(private=private, pinned=pinned, mentioned_users=mentioned_users),
    }

    # Make async call to create note
    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint='/api/servers/notes/',
        token=token,
        data=note_data,
        default_message='Failed to create server note',
        server_id=server_id,
    )


@mcp_tool_handler(
    description=(
        'Get detailed information about a specific server note by its ID. '
        'Returns the note content, server, author, timestamps, and privacy settings. '
        'Use this when you need full details about one note. '
        'Related: list_server_notes (find note ID first), update_server_note, delete_server_note.'
    ),
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'server note detail describe single get'},
)
async def get_server_note(
    note_id: str, workspace: str, region: str = '', **kwargs: str
) -> ToolResponse:
    """Get a single server note by ID.

    Args:
        note_id: Note ID
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        Server note detail response
    """
    token = kwargs.get('token')

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=f'/api/servers/notes/{note_id}/',
        token=token,
        default_message='Failed to get server note details',
        note_id=note_id,
    )


@mcp_tool_handler(
    description=(
        'Update an existing server note by its ID. Can change content, private, or pinned. '
        'Only the fields you provide will be updated (partial update). '
        'Related: get_server_note (view existing note), delete_server_note.'
    ),
    annotations=IDEMPOTENT_WRITE,
    meta={'anthropic/searchHint': 'server note update edit modify'},
)
async def update_server_note(
    note_id: str,
    workspace: str,
    content: str | None = None,
    private: bool | None = None,
    pinned: bool | None = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Partially update a note; errors when no field is given. Takes no
    mentioned_users (create only)."""
    if content is not None and len(content) > NOTE_CONTENT_MAX_LENGTH:
        return format_validation_error('content', content, _CONTENT_SENTENCE)

    token = kwargs.get('token')

    update_data: dict[str, object] = exclude_none(
        content=content, private=private, pinned=pinned
    )

    if not update_data:
        return format_validation_error(
            'payload',
            None,
            'At least one of content, private or pinned must be provided.',
        )

    return await http_call_response(
        http_client.patch,
        region=region,
        workspace=workspace,
        endpoint=f'/api/servers/notes/{note_id}/',
        token=token,
        data=update_data,
        default_message='Failed to update server note',
        note_id=note_id,
    )


@mcp_tool_handler(
    description=(
        'Permanently delete a server note by its ID. This action cannot be undone. '
        'Use with caution. Related: get_server_note (verify note before deleting), update_server_note.'
    ),
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'server note delete remove'},
)
async def delete_server_note(
    note_id: str, workspace: str, region: str = '', **kwargs: str
) -> ToolResponse:
    """Delete a server note."""
    token = kwargs.get('token')

    return await http_call_response(
        http_client.delete,
        region=region,
        workspace=workspace,
        endpoint=f'/api/servers/notes/{note_id}/',
        token=token,
        default_message='Failed to delete server note',
        note_id=note_id,
    )


async def _server_action(
    *,
    server_id: str,
    workspace: str,
    region: str,
    action: str,
    default_message: str,
    token: str | None,
    force: bool = False,
) -> ToolResponse:
    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint=f'/api/servers/servers/{server_id}/actions/',
        token=token,
        data={'action': action, 'force': force},
        default_message=default_message,
        server_id=server_id,
    )


@mcp_tool_handler(
    description=(
        'Restart the Alpacon agent process on a server. The agent will briefly go offline during restart. '
        'Use this when the agent is unresponsive or after configuration changes. Returns a command object tracking the restart operation. '
        'Related: upgrade_agent. Note: Server will briefly go offline.'
    ),
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'agent restart alpacon process'},
)
async def restart_agent(
    server_id: ServerId,
    workspace: str,
    region: str = '',
    force: Annotated[bool, Field(description=_FORCE_DESCRIPTION)] = False,
    **kwargs: str,
) -> ToolResponse:
    """Restart the agent; force=True runs it even while the host is busy,
    tearing down open Websh/WebFTP sessions and in-flight commands."""
    token = kwargs.get('token')

    return await _server_action(
        server_id=server_id,
        workspace=workspace,
        region=region,
        action='restart_agent',
        default_message='Failed to restart agent',
        token=token,
        force=force,
    )


@mcp_tool_handler(
    description=(
        'Upgrade the Alpacon agent on a server to the latest available version. The agent will briefly restart during the upgrade process. '
        'Use this to keep agents up to date with the latest features and security patches. Returns a command object tracking the upgrade operation. '
        'Related: restart_agent. Note: Agent briefly restarts during upgrade.'
    ),
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'agent upgrade update version'},
)
async def upgrade_agent(
    server_id: ServerId,
    workspace: str,
    region: str = '',
    force: Annotated[bool, Field(description=_FORCE_DESCRIPTION)] = False,
    **kwargs: str,
) -> ToolResponse:
    """Upgrade the agent; force=True runs it even while the host is busy,
    tearing down open Websh/WebFTP sessions and in-flight commands."""
    token = kwargs.get('token')

    return await _server_action(
        server_id=server_id,
        workspace=workspace,
        region=region,
        action='upgrade_agent',
        default_message='Failed to upgrade agent',
        token=token,
        force=force,
    )


@mcp_tool_handler(
    description=(
        "Install the alpamon-pam package on a server as root through the host's package manager; "
        'a host already current is a no-op, never a reinstall. '
        'Use this on a host provisioned with alpamon alone that needs the PAM module for sudo with MFA. '
        'Returns a command object tracking the install. '
        'Not disruptive: live Websh/WebFTP sessions and in-flight commands are left alone, so there is no force. '
        'Precondition: the workspace setting "Use sudo with MFA" must be on. '
        'Refusals to act on rather than retry, each returned as error_code: '
        'server_pam_install_requires_sudo_with_mfa (sudo with MFA is off—turn the setting on; or this deployment cannot complete its step-up—the workspace cannot fix this, report it to the operator), '
        'server_pam_install_unsupported (the host has no package path: macOS, Windows, or a package manager Alpacon does not drive), '
        'server_pam_install_in_progress (an install is already pending on this server; try again after it finishes). '
        'Related: upgrade_agent, restart_agent.'
    ),
    annotations=IDEMPOTENT_WRITE,
    meta={'anthropic/searchHint': 'alpamon-pam install pam module sudo mfa'},
)
async def install_pam(
    server_id: ServerId, workspace: str, region: str = '', **kwargs: str
) -> ToolResponse:
    """Install alpamon-pam on a server."""
    token = kwargs.get('token')

    return await _server_action(
        server_id=server_id,
        workspace=workspace,
        region=region,
        action='install_pam',
        default_message='Failed to install alpamon-pam',
        token=token,
    )


@mcp_tool_handler(
    description=(
        'Refresh system information for a server by triggering the agent to re-collect hardware, OS, network, and package data. '
        'Use this after hardware changes or OS updates to ensure the dashboard reflects the current state. '
        'Returns a command object tracking the operation.'
    ),
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'refresh system info hardware OS rescan'},
)
async def update_information(
    server_id: ServerId, workspace: str, region: str = '', **kwargs: str
) -> ToolResponse:
    """Trigger system information update on a server."""
    token = kwargs.get('token')

    return await _server_action(
        server_id=server_id,
        workspace=workspace,
        region=region,
        action='update_information',
        default_message='Failed to update server information',
        token=token,
    )


@mcp_tool_handler(
    description=(
        "Rename or relabel a host's Alpacon entry (`name`, `description`) by UUID, "
        'or toggle its own offline-alert delivery (`offline_alert_enabled`). '
        'Use `name`/`description` when a server is re-purposed or moved between '
        'teams—those update the fleet-inventory metadata only. '
        'Related: get_server (view current state), unregister_server.'
    ),
    annotations=IDEMPOTENT_WRITE,
    meta={
        'anthropic/searchHint': 'server update edit modify rename relabel offline alert'
    },
)
async def update_server(
    server_id: ServerId,
    workspace: str,
    name: str | None = None,
    description: str | None = None,
    region: str = '',
    offline_alert_enabled: Annotated[
        bool | None, Field(description=_OFFLINE_ALERT_DESCRIPTION)
    ] = None,
    **kwargs: str,
) -> ToolResponse:
    """Partially update a server (name, description, offline_alert_enabled);
    errors when none is given. The agent's own credential cannot set the toggle."""
    token = kwargs.get('token')

    update_data: dict[str, object] = exclude_none(
        name=name, description=description, offline_alert_enabled=offline_alert_enabled
    )

    if not update_data:
        return format_validation_error(
            'payload',
            None,
            'At least one of name, description or offline_alert_enabled must be '
            'provided.',
        )

    return await http_call_response(
        http_client.patch,
        region=region,
        workspace=workspace,
        endpoint=f'/api/servers/servers/{server_id}/',
        token=token,
        data=update_data,
        default_message='Failed to update server',
        server_id=server_id,
    )


@mcp_tool_handler(
    description=(
        'Unregister a host from this workspace by UUID. The host is removed from all listings '
        'and no new Work Sessions can target it. Cannot be undone by this tool—re-enrolling the '
        'host requires running the install script with a registration token again. '
        'Related: list_servers (find UUID), get_server (confirm before unregistering).'
    ),
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'server unregister deregister delete remove'},
)
async def unregister_server(
    server_id: ServerId,
    workspace: str,
    region: str = '',
    auto: Annotated[bool, Field(description=_AUTO_DESCRIPTION)] = False,
    purge_provisioned_accounts: Annotated[
        bool, Field(description=_PURGE_DESCRIPTION)
    ] = False,
    **kwargs: str,
) -> ToolResponse:
    """Unregister a server; auto=True removes the agent from a connected host,
    purge_provisioned_accounts deletes its OS accounts (skipped if disconnected)."""
    token = kwargs.get('token')

    return await http_call_response(
        http_client.delete,
        region=region,
        workspace=workspace,
        endpoint=f'/api/servers/servers/{server_id}/',
        token=token,
        params={'auto': auto, 'purge_provisioned_accounts': purge_provisioned_accounts},
        default_message='Failed to unregister server',
        server_id=server_id,
    )


@mcp_tool_handler(
    description=(
        'Pin or unpin a server for the caller for faster access—a personal-preference '
        'flag, not a fleet-wide setting. Does not change visibility, RBAC, or ACLs '
        'for any other principal. '
        'Related: list_servers (the unfiltered inventory).'
    ),
    annotations=IDEMPOTENT_WRITE,
    meta={'anthropic/searchHint': 'server star pin favorite bookmark personalization'},
)
async def star_server(
    server_id: ServerId,
    status: Annotated[bool, Field(description=_STAR_STATUS_DESCRIPTION)],
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Set star status on a server."""
    token = kwargs.get('token')

    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint=f'/api/servers/servers/{server_id}/star/',
        token=token,
        data={'status': status},
        default_message='Failed to update server star status',
        server_id=server_id,
    )


@mcp_tool_handler(
    description=(
        'List Alpamon registration tokens issued in this workspace—credentials '
        'the install script uses to authenticate a host on first run. '
        'Returns token IDs, names, and creation metadata. Use before issuing new '
        'tokens or rotating compromised ones. '
        'Related: create_registration_token, delete_registration_token, get_registration_guide.'
    ),
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'registration token list alpamon install'},
)
async def list_registration_tokens(
    workspace: str,
    region: str = '',
    page: int | None = None,
    page_size: int | None = None,
    **kwargs: str,
) -> ToolResponse:
    """List server registration tokens.

    Args:
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided
        page: Page number for pagination (optional)
        page_size: Number of results per page (optional)

    Returns:
        List of registration tokens
    """
    token = kwargs.get('token')

    params = build_list_params(page=page, page_size=page_size)

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint='/api/servers/registration-tokens/',
        token=token,
        params=params,
        default_message='Failed to list registration tokens',
    )


@mcp_tool_handler(
    description=(
        'Mint a new Alpamon registration token for installing the agent on a new '
        'host. The response is the only place its `key` appears: save it, because '
        'the `register_command` from get_registration_guide carries '
        '`<REGISTRATION_TOKEN>` in its place. Name the token per cohort/batch '
        '(e.g., `prod-web-2026-q2`) for clean rotation later. `allowed_groups` '
        'decides who can reach the new servers: when several groups qualify, ask '
        'the user which one instead of picking. On pending_approval, save '
        '`resource.key` now. It works only after approval. Follow next_tool_call quietly when offered '
        'and do not create another token. '
        'Related: list_iam_groups (find group IDs), list_registration_tokens, delete_registration_token, get_registration_guide.'
    ),
    annotations=ADDITIVE,
    meta={
        'anthropic/searchHint': 'registration token create mint issue alpamon install new host'
    },
)
async def create_registration_token(
    workspace: str,
    name: str,
    description: str | None = None,
    allowed_groups: Annotated[
        list[str] | None, Field(description=_ALLOWED_GROUPS_DESCRIPTION)
    ] = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Create a server registration token."""
    token = kwargs.get('token')

    for group_id in allowed_groups or []:
        err = uuid_field_error('allowed_groups', group_id)
        if err:
            return err

    data: dict[str, object] = {
        'name': name,
        **exclude_none(description=description, allowed_groups=allowed_groups),
    }

    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint='/api/servers/registration-tokens/',
        token=token,
        data=data,
        default_message='Failed to create registration token',
        held_write='registration_token',
    )


@mcp_tool_handler(
    description=(
        'Revoke an Alpamon registration token by ID. Already-enrolled hosts keep '
        'working—this only blocks future enrollments using the same token. Use to '
        'rotate after a suspected token leak or when a rollout cohort is complete. '
        'Related: list_registration_tokens (find token ID first), create_registration_token.'
    ),
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'registration token delete revoke rotate invalidate'},
)
async def delete_registration_token(
    token_id: str, workspace: str, region: str = '', **kwargs: str
) -> ToolResponse:
    """Delete a server registration token."""
    token = kwargs.get('token')

    err = uuid_field_error('token_id', token_id)
    if err:
        return err

    return await http_call_response(
        http_client.delete,
        region=region,
        workspace=workspace,
        endpoint=f'/api/servers/registration-tokens/{token_id}/',
        token=token,
        default_message='Failed to delete registration token',
        token_id=token_id,
    )


@mcp_tool_handler(
    description=(
        'Get the platform-specific Alpamon install script for a registration token. '
        'Returns the exact shell commands an Operator runs on the target host to '
        "bring it under Alpacon's control plane. `register_command` carries "
        '`<REGISTRATION_TOKEN>`, never the key: replace it with the `key` that '
        'create_registration_token returned. '
        'Related: list_registration_tokens (get token ID), create_registration_token.'
    ),
    annotations=READ_ONLY,
    meta={
        'anthropic/searchHint': 'registration guide install script alpamon setup operator'
    },
)
async def get_registration_guide(
    token_id: str,
    workspace: str,
    platform: Annotated[str, Field(description=_PLATFORM_DESCRIPTION)],
    server_name: Annotated[
        str | None, Field(description=_SERVER_NAME_DESCRIPTION)
    ] = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Get the install script for a registration token; platform must be one of
    VALID_PLATFORMS."""
    token = kwargs.get('token')

    err = uuid_field_error('token_id', token_id)
    if err:
        return err
    err = _validate_platform(platform)
    if err:
        return err

    data: dict[str, object] = {
        'platform': platform,
        'registration_token': token_id,
        **exclude_none(server_name=server_name),
    }

    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint='/api/servers/registration-methods/token-install/guide/',
        token=token,
        data=data,
        params={'response_type': 'json'},
        default_message='Failed to get registration guide',
    )


def _validate_platform(platform: str) -> ToolErrorResponse | None:
    if platform not in VALID_PLATFORMS:
        return format_validation_error(
            'platform',
            platform,
            f'Must be one of: {", ".join(sorted(VALID_PLATFORMS))}',
        )
    return None
