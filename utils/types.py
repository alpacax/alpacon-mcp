"""Type aliases shared across modules; importing it has no side effects."""

from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Annotated, Literal

from pydantic import Field
from typing_extensions import ReadOnly, TypedDict

# Every value response.json() can produce; AlpaconHTTPClient methods return it.
type JsonValue = (
    dict[str, JsonValue] | list[JsonValue] | str | int | float | bool | None
)

# Query params httpx accepts: each value a scalar or a sequence of them.
type QueryValue = str | int | float | bool | None
type QueryParam = QueryValue | Sequence[QueryValue]
type QueryParams = Mapping[str, QueryParam]

SERVER_ID_DESCRIPTION = (
    'Server UUID, never a server name; list_servers maps a name to its UUID.'
)

SERVER_IDS_DESCRIPTION = (
    'Server UUIDs, never server names; list_servers maps a name to its UUID.'
)

SESSION_ID_DESCRIPTION = (
    'Work Session UUID, as work_session_create or work_session_list returns it.'
)

WORK_SESSION_ID_DESCRIPTION = (
    'Work Session to link this call to for audit. An active, approved Work Session '
    'is required for command execution and REST file-transfer creation with '
    'personal API tokens, MCP OAuth or browser login. The Alpacon server enforces this; '
    'personal-token enforcement requires a server release that supports it. '
    'This MCP server adds no local authorization check. Service tokens do not '
    'require a Work Session for those operations; endpoint permissions still apply. '
    "Omitted, it falls back to ALPACON_WORK_SESSION in this MCP server's "
    'environment; an explicit value wins.'
)

# Plain assignments, not `type`: pydantic publishes a TypeAliasType as a bare $ref.
ServerId = Annotated[str, Field(description=SERVER_ID_DESCRIPTION)]
OptionalServerId = Annotated[str | None, Field(description=SERVER_ID_DESCRIPTION)]
ServerIds = Annotated[list[str], Field(description=SERVER_IDS_DESCRIPTION)]
OptionalServerIds = Annotated[
    list[str] | None, Field(description=SERVER_IDS_DESCRIPTION)
]
SessionId = Annotated[str, Field(description=SESSION_ID_DESCRIPTION)]
WorkSessionId = Annotated[str | None, Field(description=WORK_SESSION_ID_DESCRIPTION)]

type RequestBody = Mapping[str, object]  # a JSON request body

type ApiMethod = Callable[..., Awaitable[JsonValue]]  # a bound AlpaconHTTPClient method

type ToolStatus = Literal[
    'authorization_required',
    'error',
    'mfa_link_shown',
    'mfa_required',
    'pending_approval',
    'purpose_required',
    'success',
]


class ToolResponse(TypedDict, extra_items=JsonValue):
    status: ReadOnly[ToolStatus]


class ToolErrorResponse(ToolResponse, extra_items=JsonValue):
    status: Literal['error']


type ToolResult[R] = R | ToolErrorResponse
