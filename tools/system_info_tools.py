"""System information tools for Alpacon MCP server."""

import asyncio
from typing import Annotated

from pydantic import Field

from utils.api_call import http_call_response
from utils.common import (
    PAGE_DESCRIPTION,
    PAGE_SIZE_DESCRIPTION,
    agent_block_refusal,
    build_list_params,
    error_response,
    refuses_blocked_agent,
    success_response,
    unwrap_http_result,
)
from utils.decorators import mcp_tool_handler
from utils.http_client import http_client
from utils.tool_annotations import READ_ONLY
from utils.types import ServerId, ToolResponse

_ARCHITECTURE_DESCRIPTION = 'Filter by architecture, e.g. x86_64 or aarch64.'


@mcp_tool_handler(
    description='Get hardware and system information for a server including CPU model, core count, total RAM size, and architecture. Use this when you need to understand the physical or virtual hardware specifications of a server. Related: get_server_overview (all system info in one call), get_os_version (OS details).',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'system hardware cpu cores ram architecture specs'},
)
async def get_system_info(
    server_id: ServerId, workspace: str, region: str = '', **kwargs: str
) -> ToolResponse:
    """Get detailed system information for a server.

    Args:
        server_id: Server ID to get system info for
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        System information response
    """
    token = kwargs.get('token')

    # Make async call to get system info
    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint='/api/proc/info/',
        token=token,
        default_message='Failed to get system info',
        params={'server': server_id},
        server_id=server_id,
    )


@mcp_tool_handler(
    description='Get operating system details for a server including OS name, version, kernel version, and Linux distribution info. Use this to check OS compatibility or plan upgrades. Related: get_server_overview (all system info in one call), get_system_info (hardware specs).',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'os operating system version kernel distribution'},
)
async def get_os_version(
    server_id: ServerId, workspace: str, region: str = '', **kwargs: str
) -> ToolResponse:
    """Get operating system version information for a server.

    Args:
        server_id: Server ID to get OS info for
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        OS version information response
    """
    token = kwargs.get('token')

    # Make async call to get OS version
    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint='/api/proc/os/',
        token=token,
        default_message='Failed to get OS version',
        params={'server': server_id},
        server_id=server_id,
    )


@mcp_tool_handler(
    description='List OS-level user accounts (passwd entries) on a server. Filterable by username search or login-enabled status. Returns UID, home directory, shell, and group memberships for each user. Results are paginated: compare the response `count` against the number of `results` and follow the `next` page number to see every user. Related: list_iam_users (workspace-level IAM users, different from OS users).',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'system users accounts passwd uid'},
)
async def list_system_users(
    server_id: ServerId,
    workspace: str,
    username_filter: str | None = None,
    login_enabled_only: bool = False,
    region: str = '',
    page: Annotated[
        int | None, Field(strict=True, description=PAGE_DESCRIPTION)
    ] = None,
    limit: Annotated[int | None, Field(description=PAGE_SIZE_DESCRIPTION)] = None,
    **kwargs: str,
) -> ToolResponse:
    """List system users on a server.

    Args:
        server_id: Server ID to get users from
        workspace: Workspace name. Required parameter
        username_filter: Optional username to search for
        login_enabled_only: Only return users that can login. Defaults to False
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        System users list response
    """
    token = kwargs.get('token')

    params = build_list_params(
        page=page, page_size=limit, server=server_id, search=username_filter
    )
    # False means "do not filter" here, not "filter on false", and the API wants
    # the string, so this one stays a truthiness check.
    if login_enabled_only:
        params['login_enabled'] = 'true'

    # Make async call to get system users
    result = await http_client.get(
        region=region,
        workspace=workspace,
        endpoint='/api/proc/users/',
        token=token,
        params=params,
    )

    err = unwrap_http_result(
        result,
        default_message='Failed to list system users',
        server_id=server_id,
        region=region,
        workspace=workspace,
    )
    if err:
        return err

    return success_response(
        data=result,
        server_id=server_id,
        username_filter=username_filter,
        login_enabled_only=login_enabled_only,
        region=region,
        workspace=workspace,
    )


@mcp_tool_handler(
    description='List OS-level groups on a server. Filterable by group name search. Returns GID and member lists for each group. Results are paginated: compare the response `count` against the number of `results` and follow the `next` page number to see every group. Related: list_iam_groups (workspace-level IAM groups, different from OS groups).',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'system groups gid members'},
)
async def list_system_groups(
    server_id: ServerId,
    workspace: str,
    groupname_filter: str | None = None,
    region: str = '',
    page: Annotated[
        int | None, Field(strict=True, description=PAGE_DESCRIPTION)
    ] = None,
    limit: Annotated[int | None, Field(description=PAGE_SIZE_DESCRIPTION)] = None,
    **kwargs: str,
) -> ToolResponse:
    """List system groups on a server.

    Args:
        server_id: Server ID to get groups from
        workspace: Workspace name. Required parameter
        groupname_filter: Optional group name to search for
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        System groups list response
    """
    token = kwargs.get('token')

    params = build_list_params(
        page=page, page_size=limit, server=server_id, search=groupname_filter
    )

    # Make async call to get system groups
    result = await http_client.get(
        region=region,
        workspace=workspace,
        endpoint='/api/proc/groups/',
        token=token,
        params=params,
    )

    err = unwrap_http_result(
        result,
        default_message='Failed to list system groups',
        server_id=server_id,
        region=region,
        workspace=workspace,
    )
    if err:
        return err

    return success_response(
        data=result,
        server_id=server_id,
        groupname_filter=groupname_filter,
        region=region,
        workspace=workspace,
    )


@mcp_tool_handler(
    description='List installed software packages (rpm/deb) on a server. Searchable by package name and filterable by architecture. Returns package name, version, and architecture. Results are paginated: compare the response `count` against the number of `results` and follow the `next` page number to read further; rows sharing a name may repeat or go missing across pages.',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'system packages installed software rpm deb'},
)
async def list_system_packages(
    server_id: ServerId,
    workspace: str,
    package_name: str | None = None,
    architecture: Annotated[
        str | None, Field(description=_ARCHITECTURE_DESCRIPTION)
    ] = None,
    limit: int = 100,
    region: str = '',
    page: Annotated[
        int | None, Field(strict=True, description=PAGE_DESCRIPTION)
    ] = None,
    **kwargs: str,
) -> ToolResponse:
    """List installed system packages on a server.

    Args:
        server_id: Server ID to get packages from
        workspace: Workspace name. Required parameter
        package_name: Optional package name to search for
        architecture: Optional architecture filter (e.g., 'x86_64', 'aarch64')
        limit: Maximum number of packages to return, a positive integer. Defaults to 100
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        System packages list response
    """
    token = kwargs.get('token')

    params = build_list_params(
        page=page,
        page_size=limit,
        server=server_id,
        search=package_name,
        arch=architecture,
    )

    # Make async call to get system packages
    result = await http_client.get(
        region=region,
        workspace=workspace,
        endpoint='/api/proc/packages/',
        token=token,
        params=params,
    )

    err = unwrap_http_result(
        result,
        default_message='Failed to list system packages',
        server_id=server_id,
        region=region,
        workspace=workspace,
    )
    if err:
        return err

    return success_response(
        data=result,
        server_id=server_id,
        package_name=package_name,
        architecture=architecture,
        limit=limit,
        region=region,
        workspace=workspace,
    )


@mcp_tool_handler(
    description='Get network interface configuration for a server. Returns interface names, IP addresses, MAC addresses, MTU, and link up/down status. Use this to understand network topology or troubleshoot connectivity. Related: get_network_traffic (bandwidth metrics for an interface).',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'network interfaces ip mac address mtu'},
)
async def get_network_interfaces(
    server_id: ServerId, workspace: str, region: str = '', **kwargs: str
) -> ToolResponse:
    """Get network interfaces information for a server.

    Args:
        server_id: Server ID to get network interfaces for
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        Network interfaces information response
    """
    token = kwargs.get('token')

    # Make async call to get network interfaces
    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint='/api/proc/interfaces/',
        token=token,
        default_message='Failed to get network interfaces',
        params={'server': server_id},
        server_id=server_id,
    )


@mcp_tool_handler(
    description='Get physical disk devices and partition layout for a server. Returns disk models, sizes, partition mount points, filesystem types, and capacity. Fetches both disk and partition data concurrently. Related: get_disk_usage (usage metrics over time), get_disk_io (I/O throughput).',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'disk partition mount filesystem storage layout'},
)
async def get_disk_info(
    server_id: ServerId, workspace: str, region: str = '', **kwargs: str
) -> ToolResponse:
    """Get disk and partition information for a server.

    Args:
        server_id: Server ID to get disk info for
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        Disk and partition information response
    """
    token = kwargs.get('token')

    # Get both disks and partitions concurrently
    disks_task = http_client.get(
        region=region,
        workspace=workspace,
        endpoint='/api/proc/disks/',
        token=token,
        params={'server': server_id},
    )

    partitions_task = http_client.get(
        region=region,
        workspace=workspace,
        endpoint='/api/proc/partitions/',
        token=token,
        params={'server': server_id},
    )

    # Wait for both requests
    gather_results = await asyncio.gather(
        disks_task, partitions_task, return_exceptions=True
    )
    disks_result, partitions_result = gather_results

    # Re-raise BaseExceptions that are not regular Exceptions (e.g. CancelledError)
    for r in gather_results:
        if isinstance(r, BaseException) and not isinstance(r, Exception):
            raise r

    if blocked := agent_block_refusal(
        gather_results, server_id=server_id, region=region, workspace=workspace
    ):
        return blocked

    for result, default_message in (
        (disks_result, 'Failed to get disk info'),
        (partitions_result, 'Failed to get partition info'),
    ):
        if isinstance(result, Exception):
            return error_response(
                f'{default_message}: {result}',
                server_id=server_id,
                region=region,
                workspace=workspace,
            )
        err = unwrap_http_result(
            result,
            default_message=default_message,
            server_id=server_id,
            region=region,
            workspace=workspace,
        )
        if err:
            # Work Session gate responses already carry a specific message; only
            # plain upstream errors need the disks-vs-partitions label restored.
            is_plain = err.get('status') == 'error' and 'code' not in err
            if is_plain and not err['message'].startswith(default_message):
                err['message'] = f'{default_message}: {err["message"]}'
            return err

    disk_info = {
        'server_id': server_id,
        'disks': disks_result,
        'partitions': partitions_result,
        'region': region,
        'workspace': workspace,
    }

    return success_response(data=disk_info)


@mcp_tool_handler(
    description='Get the current system clock time, timezone setting, and uptime duration for a server. Use this to check time synchronization or verify how long a server has been running.',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'time timezone uptime clock ntp'},
)
async def get_system_time(
    server_id: ServerId, workspace: str, region: str = '', **kwargs: str
) -> ToolResponse:
    """Get system time and uptime information for a server.

    Args:
        server_id: Server ID to get time info for
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        System time information response
    """
    token = kwargs.get('token')

    # Make async call to get system time
    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint='/api/proc/time/',
        token=token,
        default_message='Failed to get system time',
        params={'server': server_id},
        server_id=server_id,
    )


@mcp_tool_handler(
    description='Get a comprehensive server overview combining hardware specs, OS version, uptime, network interfaces, and disk layout in a single call. Fetches all system information concurrently. Use this for a quick full picture of a server instead of calling individual system info tools. Related: get_server_metrics_summary (monitoring metrics overview). Note: Combines get_system_info, get_os_version, get_system_time, get_network_interfaces, get_disk_info in one call.',
    annotations=READ_ONLY,
    meta={
        'anthropic/alwaysLoad': True,
        'anthropic/searchHint': 'server overview comprehensive system info hardware os all',
    },
)
async def get_server_overview(
    server_id: ServerId, workspace: str, region: str = '', **kwargs: str
) -> ToolResponse:
    """Get comprehensive overview of server system information.

    Args:
        server_id: Server ID to get overview for
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        Comprehensive server overview
    """
    # Never forward **kwargs here: these five are decorated tools whose published
    # signature has no catch-all, and each injects its own token anyway.
    parts = {  # built per call, so a patched module attribute is the one that runs
        'system_info': get_system_info,
        'os_version': get_os_version,
        'system_time': get_system_time,
        'network_interfaces': get_network_interfaces,
        'disk_info': get_disk_info,
    }
    results = await asyncio.gather(
        *(tool(server_id, workspace, region) for tool in parts.values()),
        return_exceptions=True,
    )

    # Re-raise BaseExceptions that are not regular Exceptions (e.g. CancelledError)
    for result in results:
        if isinstance(result, BaseException) and not isinstance(result, Exception):
            raise result

    for result in results:
        if not isinstance(result, BaseException) and refuses_blocked_agent(result):
            return result

    overview: dict[str, object] = {
        'server_id': server_id,
        'region': region,
        'workspace': workspace,
    }
    for key, result in zip(parts, results, strict=True):
        if isinstance(result, BaseException):
            overview[key] = {'error': str(result)}
        elif result.get('status') == 'success':
            overview[key] = result['data']
        else:
            overview[key] = {'error': result.get('message', 'Unknown error')}

    return success_response(data=overview)
