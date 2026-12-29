"""IAM (Identity and Access Management) tools for Alpacon MCP server."""

import re
from typing import Annotated

from pydantic import Field, StrictBool

from utils import approval_wait
from utils.api_call import http_call_response
from utils.common import build_list_params, error_response, exclude_none
from utils.decorators import mcp_tool_handler
from utils.error_handler import format_validation_error, uuid_field_error
from utils.http_client import http_client
from utils.tool_annotations import ADDITIVE, DESTRUCTIVE, IDEMPOTENT_WRITE, READ_ONLY
from utils.types import ToolResponse

VALID_MEMBERSHIP_ROLES = frozenset({'member', 'manager', 'owner'})
VALID_SERVICE_TYPES = frozenset({'ci_cd', 'monitoring', 'automation', 'integration'})
GROUP_NAME_PATTERN = re.compile(r'^[a-z0-9_-]+$')

_GROUP_NAME_DESCRIPTION = (
    'Group name: lowercase letters, digits, hyphens, and underscores only.'
)
_GROUP_FILTER_DESCRIPTION = (
    'Exact group name to look up; omit it to list every group. A blank name is refused.'
)
_MEMBERSHIP_GROUP_DESCRIPTION = 'Filter by group ID to list the members of one group.'
_ROLE_DESCRIPTION = 'member, manager or owner; default member.'
_SERVICE_TYPE_DESCRIPTION = (
    'ci_cd, monitoring, automation or integration; default integration.'
)


# ===============================
# USER MANAGEMENT TOOLS
# ===============================


@mcp_tool_handler(
    description='List all IAM users in a workspace. Returns username, email, active status, and group count (num_groups) for each user. Supports pagination for large user lists. Related: get_iam_user (details), create_iam_user, list_system_users (OS-level users, not IAM).',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'iam users list workspace identity access'},
)
async def list_iam_users(
    workspace: str,
    region: str = '',
    page: int | None = None,
    page_size: int | None = None,
    **kwargs: str,
) -> ToolResponse:
    """List all IAM users in workspace.

    Args:
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided
        page: Page number for pagination (optional)
        page_size: Number of users per page (optional)

    Returns:
        IAM users list response
    """
    token = kwargs.get('token')

    params = build_list_params(page=page, page_size=page_size)

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint='/api/iam/users/',
        token=token,
        default_message='Failed to list IAM users',
        params=params,
    )


@mcp_tool_handler(
    description='Get detailed information about a specific IAM user by their user ID. Returns email, first/last name, active status, and group count (num_groups). Use list_iam_memberships to see which groups the user belongs to. Use this when you need full profile details for a single user.',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'iam user detail profile'},
)
async def get_iam_user(
    user_id: str, workspace: str, region: str = '', **kwargs: str
) -> ToolResponse:
    """Get detailed information about a specific IAM user.

    Group memberships are not included in the user payload (the user
    serializer has no groups field); use list_iam_memberships to look up
    the groups a user belongs to.

    Args:
        user_id: IAM user ID
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        IAM user details response
    """
    err = uuid_field_error('user_id', user_id)
    if err:
        return err

    token = kwargs.get('token')

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=f'/api/iam/users/{user_id}/',
        token=token,
        default_message='Failed to get IAM user',
        user_id=user_id,
    )


@mcp_tool_handler(
    description='Create a new IAM user account in the workspace. Requires username and email. Optionally set first/last name. Use add_iam_member to assign the user to groups after creation. Related: update_iam_user, delete_iam_user, add_iam_member.',
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'iam user create add new account'},
)
async def create_iam_user(
    username: str,
    email: str,
    workspace: str,
    first_name: str | None = None,
    last_name: str | None = None,
    is_active: bool = True,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Create an IAM user. Groups are assigned separately via
    add_iam_member."""
    token = kwargs.get('token')

    user_data = {
        'username': username,
        'email': email,
        'is_active': is_active,
        **exclude_none(first_name=first_name, last_name=last_name),
    }

    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint='/api/iam/users/',
        token=token,
        default_message='Failed to create IAM user',
        data=user_data,
        username=username,
    )


@mcp_tool_handler(
    description=(
        'Update an existing IAM user profile. Can change email, first/last name, or active/inactive status. '
        'Only the fields you provide will be updated (partial update). '
        'Alpacon 2.48.0 or later needs the web console to reactivate a user: '
        'setting is_active=true on an inactive user returns HTTP 403 for MCP credentials and personal API tokens. '
        'Use add_iam_member/remove_iam_member to change group memberships.'
    ),
    annotations=IDEMPOTENT_WRITE,
    meta={'anthropic/searchHint': 'iam user update modify edit'},
)
async def update_iam_user(
    user_id: str,
    workspace: str,
    email: str | None = None,
    first_name: str | None = None,
    last_name: str | None = None,
    is_active: bool | None = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Partially update an IAM user; errors when no field is given. Group
    changes go through add_iam_member/remove_iam_member."""
    err = uuid_field_error('user_id', user_id)
    if err:
        return err

    token = kwargs.get('token')

    update_data: dict[str, object] = exclude_none(
        email=email, first_name=first_name, last_name=last_name, is_active=is_active
    )

    if not update_data:
        return error_response('No update data provided')

    return await http_call_response(
        http_client.patch,
        region=region,
        workspace=workspace,
        endpoint=f'/api/iam/users/{user_id}/',
        token=token,
        default_message='Failed to update IAM user',
        data=update_data,
        user_id=user_id,
    )


@mcp_tool_handler(
    description=(
        'Permanently delete an IAM user account from the workspace. This action cannot be undone. '
        'Alpacon 2.50.0 requires a signed-in web console session to delete a user, '
        'with or without archive_home. MCP credentials and personal API tokens receive HTTP 403. '
        'Sign in to the Alpacon web console to delete the user. '
        'Alpacon 2.50.0 with Alpamon 2.9.2 or later keeps the home directory by default. '
        'For an authorized deletion, archive_home=true requests an archive under /home/deleted_users/. '
        'Archiving requires Debian- and RHEL-family Linux with openat2 '
        'and can disrupt services using the home. '
        'Without openat2, Alpamon can delete an eligible host account and leave the home in place. '
        'Passing archive_home=false and omitting it both omit the query parameter. '
        'Older servers or agents may archive the home in either case. '
        'Success confirms the workspace deletion and does not confirm host cleanup or archiving. '
        'Use update_iam_user to deactivate a user instead if you want to preserve the account.'
    ),
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'iam user delete remove'},
)
async def delete_iam_user(
    user_id: str,
    workspace: str,
    region: str = '',
    archive_home: StrictBool = False,
    **kwargs: str,
) -> ToolResponse:
    """Delete an IAM user."""
    err = uuid_field_error('user_id', user_id)
    if err:
        return err
    unvalidated_archive_home: object = archive_home
    if not isinstance(unvalidated_archive_home, bool):
        return format_validation_error(
            'archive_home', unvalidated_archive_home, 'Boolean (true or false).'
        )

    token = kwargs.get('token')

    return await http_call_response(
        http_client.delete,
        region=region,
        workspace=workspace,
        endpoint=f'/api/iam/users/{user_id}/',
        token=token,
        default_message='Failed to delete IAM user',
        params={'archive_home': 'true'} if archive_home else None,
        user_id=user_id,
    )


# ===============================
# GROUP MANAGEMENT TOOLS
# ===============================


@mcp_tool_handler(
    description="List all IAM permission groups in a workspace, or look one up by name. Returns group IDs, names, display names, member information, and the caller's `permissions` on each group: `permissions.update` is true on a group the caller may assign, such as in create_registration_token `allowed_groups`. Supports pagination for large group lists. Related: create_registration_token, create_iam_group, list_system_groups (OS-level groups, not IAM).",
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'iam groups list workspace'},
)
async def list_iam_groups(
    workspace: str,
    region: str = '',
    page: int | None = None,
    page_size: int | None = None,
    name: Annotated[str | None, Field(description=_GROUP_FILTER_DESCRIPTION)] = None,
    **kwargs: str,
) -> ToolResponse:
    """List all IAM groups in workspace.

    Args:
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided
        page: Page number for pagination (optional)
        page_size: Number of groups per page (optional)

    Returns:
        IAM groups list response
    """
    token = kwargs.get('token')

    # The server ignores a blank name and lists every group.
    if name is not None and not name.strip():
        return format_validation_error('name', name, 'Use a nonblank group name.')

    params = build_list_params(page=page, page_size=page_size, name=name)

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint='/api/iam/groups/',
        token=token,
        default_message='Failed to list IAM groups',
        params=params,
    )


@mcp_tool_handler(
    description='Create a new IAM permission group in the workspace. Requires a group name. Optionally set a display name and description. Users can then be added to this group via add_iam_member.',
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'iam group create add new'},
)
async def create_iam_group(
    name: Annotated[str, Field(description=_GROUP_NAME_DESCRIPTION)],
    workspace: str,
    display_name: str | None = None,
    description: str | None = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Create an IAM group; name must match lowercase letters, digits,
    hyphens and underscores."""
    if not GROUP_NAME_PATTERN.match(name):
        return format_validation_error(
            'name',
            name,
            'Must contain only lowercase letters, digits, hyphens, and underscores',
        )

    token = kwargs.get('token')

    group_data: dict[str, object] = {
        'name': name,
        **exclude_none(display_name=display_name, description=description),
    }

    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint='/api/iam/groups/',
        token=token,
        default_message='Failed to create IAM group',
        data=group_data,
        group_name=name,
    )


# ===============================
# NOTE: Role and Permission management endpoints are not implemented in the server
# The following sections have been removed:
# - ROLE MANAGEMENT TOOLS (list_iam_roles, assign_iam_user_role)
# - PERMISSION MANAGEMENT TOOLS (list_iam_permissions, get_iam_user_permissions)
# ===============================


# ===============================
# EXTENDED GROUP MANAGEMENT TOOLS
# ===============================


@mcp_tool_handler(
    description='Get detailed information about a specific IAM group by its group ID. Returns group name, display name, description, member count (num_members), and member names. Related: list_iam_groups (all groups), update_iam_group, delete_iam_group.',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'iam group detail get'},
)
async def get_iam_group(
    group_id: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Get IAM group details.

    Args:
        group_id: Group ID
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        IAM group detail response
    """
    err = uuid_field_error('group_id', group_id)
    if err:
        return err

    token = kwargs.get('token')
    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=f'/api/iam/groups/{group_id}/',
        token=token,
        default_message='Failed to get IAM group',
        group_id=group_id,
    )


@mcp_tool_handler(
    description='Update an existing IAM group. Can change the display name or description (the group name itself is immutable on the server). Only the fields you provide will be updated (partial update). Related: get_iam_group, delete_iam_group.',
    annotations=IDEMPOTENT_WRITE,
    meta={'anthropic/searchHint': 'iam group update modify edit'},
)
async def update_iam_group(
    group_id: str,
    workspace: str,
    display_name: str | None = None,
    description: str | None = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Update an IAM group's display_name or description; errors when none
    is given. The name is read-only."""
    err = uuid_field_error('group_id', group_id)
    if err:
        return err

    token = kwargs.get('token')

    update_data: dict[str, object] = exclude_none(
        display_name=display_name, description=description
    )

    if not update_data:
        return error_response('No update data provided')

    return await http_call_response(
        http_client.patch,
        region=region,
        workspace=workspace,
        endpoint=f'/api/iam/groups/{group_id}/',
        token=token,
        default_message='Failed to update IAM group',
        data=update_data,
        group_id=group_id,
    )


@mcp_tool_handler(
    description='Permanently delete an IAM group from the workspace. This action cannot be undone. Users in the group will lose group-based permissions. Related: get_iam_group, list_iam_groups.',
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'iam group delete remove'},
)
async def delete_iam_group(
    group_id: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Delete an IAM group."""
    err = uuid_field_error('group_id', group_id)
    if err:
        return err

    token = kwargs.get('token')
    return await http_call_response(
        http_client.delete,
        region=region,
        workspace=workspace,
        endpoint=f'/api/iam/groups/{group_id}/',
        token=token,
        default_message='Failed to delete IAM group',
        group_id=group_id,
    )


# ===============================
# MEMBERSHIP MANAGEMENT TOOLS
# ===============================


@mcp_tool_handler(
    description='List IAM group memberships in the workspace. Supports pagination. Related: add_iam_member, remove_iam_member.',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'iam memberships list group members'},
)
async def list_iam_memberships(
    workspace: str,
    group_id: Annotated[
        str | None, Field(description=_MEMBERSHIP_GROUP_DESCRIPTION)
    ] = None,
    region: str = '',
    page: int | None = None,
    page_size: int | None = None,
    **kwargs: str,
) -> ToolResponse:
    """List IAM group memberships.

    Args:
        workspace: Workspace name. Required parameter
        group_id: Filter by group ID (optional)
        region: Region (ap1, us1). Auto-detected if not provided
        page: Page number for pagination (optional)
        page_size: Number of memberships per page (optional)

    Returns:
        IAM memberships list response
    """
    if group_id is not None:
        err = uuid_field_error('group_id', group_id)
        if err:
            return err

    token = kwargs.get('token')

    params = build_list_params(page=page, page_size=page_size, group=group_id)

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint='/api/iam/memberships/',
        token=token,
        default_message='Failed to list IAM memberships',
        params=params,
    )


@mcp_tool_handler(
    description=f'Add a user to an IAM group by creating a membership. Requires both group ID and user ID. If a manager or owner request returns pending_approval, no membership exists yet. {approval_wait.GUIDANCE} Do not resubmit. Related: remove_iam_member, list_iam_memberships.',
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'iam member add group user membership'},
)
async def add_iam_member(
    group_id: str,
    user_id: str,
    workspace: str,
    role: Annotated[str, Field(description=_ROLE_DESCRIPTION)] = 'member',
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Add a user to an IAM group."""
    err = uuid_field_error('group_id', group_id) or uuid_field_error('user_id', user_id)
    if err:
        return err
    if role not in VALID_MEMBERSHIP_ROLES:
        return format_validation_error(
            'role', role, f'Must be one of: {", ".join(sorted(VALID_MEMBERSHIP_ROLES))}'
        )

    token = kwargs.get('token')
    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint='/api/iam/memberships/',
        token=token,
        default_message='Failed to add IAM member',
        held_write='membership',
        data={'group': group_id, 'user': user_id, 'role': role},
        group_id=group_id,
        user_id=user_id,
    )


@mcp_tool_handler(
    description='Remove a user from an IAM group by deleting a membership record. Requires the membership ID (not user or group ID). Use list_iam_memberships to find the membership ID. Related: add_iam_member, list_iam_memberships.',
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'iam member remove group user membership delete'},
)
async def remove_iam_member(
    membership_id: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Remove a user from an IAM group."""
    err = uuid_field_error('membership_id', membership_id)
    if err:
        return err

    token = kwargs.get('token')
    return await http_call_response(
        http_client.delete,
        region=region,
        workspace=workspace,
        endpoint=f'/api/iam/memberships/{membership_id}/',
        token=token,
        default_message='Failed to remove IAM member',
        membership_id=membership_id,
    )


# ===============================
# WORKSPACE INVITATION TOOLS
# ===============================


@mcp_tool_handler(
    description='Send an email invitation to join the workspace. Requires only the target email address; the invitee does not need an existing IAM user record. Available on Auth0-enabled (cloud) deployments only. Related: list_iam_users, create_iam_user.',
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'workspace user invite email send'},
)
async def invite_workspace_user(
    email: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Send an Auth0 organization invitation and record a pending
    InvitedUser; the invitee is identified by email only."""
    token = kwargs.get('token')
    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint='/api/workspaces/users/invite/',
        token=token,
        default_message='Failed to invite workspace user',
        data={'email': email},
        email=email,
    )


# ===============================
# APPLICATION MANAGEMENT TOOLS
# ===============================


@mcp_tool_handler(
    description='List all IAM applications (machine service accounts for CI/CD, monitoring, automation, or external integrations) in the workspace. Supports pagination. Related: create_iam_application, get_iam_application.',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'iam applications list service accounts oauth'},
)
async def list_iam_applications(
    workspace: str,
    region: str = '',
    page: int | None = None,
    page_size: int | None = None,
    **kwargs: str,
) -> ToolResponse:
    """List all IAM applications in the workspace.

    Args:
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided
        page: Page number for pagination (optional)
        page_size: Number of applications per page (optional)

    Returns:
        IAM applications list response
    """
    token = kwargs.get('token')

    params = build_list_params(page=page, page_size=page_size)

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint='/api/iam/applications/',
        token=token,
        default_message='Failed to list IAM applications',
        params=params,
    )


@mcp_tool_handler(
    description='Create a new IAM application (machine service account) in the workspace. Requires a name. Optionally set a description and service type. Related: list_iam_applications, get_iam_application, assign_application_system_users.',
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'iam application create new service account'},
)
async def create_iam_application(
    name: str,
    workspace: str,
    description: str | None = None,
    service_type: Annotated[
        str | None, Field(description=_SERVICE_TYPE_DESCRIPTION)
    ] = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Create an IAM application; service_type must be ci_cd, monitoring,
    automation or integration (server default: integration)."""
    if service_type is not None and service_type not in VALID_SERVICE_TYPES:
        return format_validation_error(
            'service_type',
            service_type,
            f'Must be one of: {", ".join(sorted(VALID_SERVICE_TYPES))}',
        )

    token = kwargs.get('token')

    app_data: dict[str, object] = {
        'name': name,
        **exclude_none(description=description, service_type=service_type),
    }

    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint='/api/iam/applications/',
        token=token,
        default_message='Failed to create IAM application',
        data=app_data,
        app_name=name,
    )


@mcp_tool_handler(
    description='Get detailed information about a specific IAM application by its application ID. Returns name, description, and configuration details. Related: list_iam_applications, update_iam_application.',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'iam application detail get service account'},
)
async def get_iam_application(
    app_id: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Get IAM application details.

    Args:
        app_id: Application ID
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        IAM application detail response
    """
    err = uuid_field_error('app_id', app_id)
    if err:
        return err

    token = kwargs.get('token')
    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=f'/api/iam/applications/{app_id}/',
        token=token,
        default_message='Failed to get IAM application',
        app_id=app_id,
    )


@mcp_tool_handler(
    description='Update an existing IAM application. Can change the application name or description. Only provided fields will be updated (partial update). Related: get_iam_application, delete_iam_application.',
    annotations=IDEMPOTENT_WRITE,
    meta={'anthropic/searchHint': 'iam application update modify edit'},
)
async def update_iam_application(
    app_id: str,
    workspace: str,
    name: str | None = None,
    description: str | None = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Update an existing IAM application."""
    err = uuid_field_error('app_id', app_id)
    if err:
        return err

    token = kwargs.get('token')

    update_data: dict[str, object] = exclude_none(name=name, description=description)

    if not update_data:
        return error_response('No update data provided')

    return await http_call_response(
        http_client.patch,
        region=region,
        workspace=workspace,
        endpoint=f'/api/iam/applications/{app_id}/',
        token=token,
        default_message='Failed to update IAM application',
        data=update_data,
        app_id=app_id,
    )


@mcp_tool_handler(
    description='Permanently delete an IAM application from the workspace. This action cannot be undone. Related: get_iam_application, list_iam_applications.',
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'iam application delete remove'},
)
async def delete_iam_application(
    app_id: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Delete an IAM application."""
    err = uuid_field_error('app_id', app_id)
    if err:
        return err

    token = kwargs.get('token')
    return await http_call_response(
        http_client.delete,
        region=region,
        workspace=workspace,
        endpoint=f'/api/iam/applications/{app_id}/',
        token=token,
        default_message='Failed to delete IAM application',
        app_id=app_id,
    )


@mcp_tool_handler(
    description='Assign existing system users (OS-level accounts on servers) to an IAM application, binding them as the application service accounts. Requires the application ID and a list of system user IDs. Related: unassign_application_system_users, get_iam_application, list_system_users.',
    annotations=IDEMPOTENT_WRITE,
    meta={
        'anthropic/searchHint': 'iam application assign system users service account bind'
    },
)
async def assign_application_system_users(
    app_id: str,
    system_user_ids: list[str],
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Bind system users to an IAM application; system_user_ids must be a
    non-empty list of UUIDs."""
    err = uuid_field_error('app_id', app_id)
    if err:
        return err
    if not system_user_ids:
        return format_validation_error(
            'system_user_ids',
            system_user_ids,
            'Must contain at least one system user ID',
        )
    for su_id in system_user_ids:
        err = uuid_field_error('system_user_ids', su_id)
        if err:
            return err

    token = kwargs.get('token')
    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint=f'/api/iam/applications/{app_id}/system-users/',
        token=token,
        default_message='Failed to assign system users to IAM application',
        data={'system_user_ids': system_user_ids},
        app_id=app_id,
    )


@mcp_tool_handler(
    description='Unassign system users from an IAM application, releasing them as application service accounts. Requires the application ID and a list of system user IDs. Related: assign_application_system_users, get_iam_application.',
    annotations=IDEMPOTENT_WRITE,
    meta={
        'anthropic/searchHint': 'iam application unassign system users service account release'
    },
)
async def unassign_application_system_users(
    app_id: str,
    system_user_ids: list[str],
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Release system users from an IAM application; system_user_ids must be a
    non-empty list of UUIDs."""
    err = uuid_field_error('app_id', app_id)
    if err:
        return err
    if not system_user_ids:
        return format_validation_error(
            'system_user_ids',
            system_user_ids,
            'Must contain at least one system user ID',
        )
    for su_id in system_user_ids:
        err = uuid_field_error('system_user_ids', su_id)
        if err:
            return err

    token = kwargs.get('token')
    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint=f'/api/iam/applications/{app_id}/system-users/unassign/',
        token=token,
        default_message='Failed to unassign system users from IAM application',
        data={'system_user_ids': system_user_ids},
        app_id=app_id,
    )
