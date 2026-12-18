"""Type aliases shared across modules; importing it has no side effects."""

from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Annotated, Literal, TypeGuard, get_args

from pydantic import Field
from typing_extensions import ReadOnly, TypedDict

# Every value response.json() can produce; AlpaconHTTPClient methods return it.
type JsonValue = (
    dict[str, JsonValue] | list[JsonValue] | str | int | float | bool | None
)


def is_json_value(value: object) -> TypeGuard[JsonValue]:
    if isinstance(value, dict):
        return all(
            isinstance(key, str) and is_json_value(item) for key, item in value.items()
        )
    if isinstance(value, list):
        return all(is_json_value(item) for item in value)
    return isinstance(value, str | int | float | None)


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

type RequestBody = Mapping[str, JsonValue]  # a JSON request body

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


class ResponseFields(TypedDict, total=False, extra_items=ReadOnly[JsonValue]):
    message: ReadOnly[str]
    next_action: str
    mfa_url: ReadOnly[str | None]
    region: ReadOnly[JsonValue]
    workspace: ReadOnly[JsonValue]
    data: JsonValue
    category: str
    requires_human_approval: bool


def _has_response_fields(fields: dict[str, JsonValue]) -> TypeGuard[ResponseFields]:
    return (
        all(
            key not in fields or isinstance(fields[key], str)
            for key in ('message', 'next_action', 'category')
        )
        and isinstance(fields.get('mfa_url'), str | None)
        and isinstance(fields.get('requires_human_approval', False), bool)
    )


def response_fields(fields: dict[str, JsonValue]) -> ResponseFields:
    """Check dynamically assembled envelope context before merging it into a result."""
    if not _has_response_fields(fields):
        raise TypeError('Invalid tool response fields')
    return fields


class ToolResponse(ResponseFields, extra_items=JsonValue):
    status: ReadOnly[ToolStatus]


class ToolErrorResponse(ToolResponse, extra_items=JsonValue):
    status: ReadOnly[Literal['error']]
    message: str


def is_tool_response(value: object) -> TypeGuard[ToolResponse]:
    return (
        is_json_value(value)
        and isinstance(value, dict)
        and value.get('status') in get_args(ToolStatus.__value__)
        and _has_response_fields(value)
    )


type ToolResult[R] = R | ToolErrorResponse
