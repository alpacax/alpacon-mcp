"""Event tools for Alpacon MCP server."""

from typing import Annotated

from pydantic import Field

from utils.api_call import http_call_response
from utils.common import PAGE_DESCRIPTION, build_list_params
from utils.decorators import mcp_tool_handler
from utils.http_client import http_client
from utils.tool_annotations import READ_ONLY
from utils.types import OptionalServerId, ToolResponse


@mcp_tool_handler(
    description='List recent server events and activity logs ordered by newest first. Filterable by server ID and reporter. When to use: reviewing audit trails, operational history, or troubleshooting recent changes. Results are paginated: compare the response `count` against the number of `results` and follow the `next` page number to see every event. Related: search_events (keyword search), get_event (full details).',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'events activity log audit recent'},
)
async def list_events(
    workspace: str,
    server_id: OptionalServerId = None,
    reporter: str | None = None,
    limit: int = 50,
    region: str = '',
    page: Annotated[
        int | None, Field(strict=True, description=PAGE_DESCRIPTION)
    ] = None,
    **kwargs: str,
) -> ToolResponse:
    """List events from servers."""
    token = kwargs.get('token')

    params = build_list_params(
        page=page,
        page_size=limit,
        ordering='-added_at',
        server=server_id,
        reporter=reporter,
    )

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint='/api/events/events/',
        token=token,
        default_message='Failed to list events',
        params=params,
        server_id=server_id,
        reporter=reporter,
        limit=limit,
    )


@mcp_tool_handler(
    description='Get full details of a specific event by its ID. Returns description, timestamp, associated server, reporter, and event record. When to use: need complete information about a particular event. Related: list_events (browse events), search_events (find events by keyword).',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'event detail specific'},
)
async def get_event(
    event_id: str, workspace: str, region: str = '', **kwargs: str
) -> ToolResponse:
    """Get detailed information about a specific event."""
    token = kwargs.get('token')

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=f'/api/events/events/{event_id}/',
        token=token,
        default_message='Failed to get event',
        event_id=event_id,
    )


@mcp_tool_handler(
    description='Search events by keyword query across server name, reporter, record, and description fields. Supports full-text search and can be further filtered by server ID. When to use: looking for specific events instead of browsing the full list. Results are paginated: compare the response `count` against the number of `results` and follow the `next` page number to see every match. Related: list_events (browse without search), get_event (full details of a found event).',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'events search find query keyword'},
)
async def search_events(
    search_query: str,
    workspace: str,
    server_id: OptionalServerId = None,
    limit: int = 20,
    region: str = '',
    page: Annotated[
        int | None, Field(strict=True, description=PAGE_DESCRIPTION)
    ] = None,
    **kwargs: str,
) -> ToolResponse:
    """Search events by server name, reporter, record, or description."""
    token = kwargs.get('token')

    params = build_list_params(
        page=page,
        page_size=limit,
        search=search_query,
        ordering='-added_at',
        server=server_id,
    )

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint='/api/events/events/',
        token=token,
        default_message='Failed to search events',
        params=params,
        search_query=search_query,
        server_id=server_id,
        limit=limit,
    )
