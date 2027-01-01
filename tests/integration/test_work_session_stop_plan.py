"""work_session_stop_plan end to end over MockTransport: the registered tool,
its decorators and the real HTTP client, with Alpacon faked at the transport
boundary.
"""

import json
from http import HTTPStatus

import httpx
import pytest
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import CallToolResult

from server import mcp
from tools.work_session_tools import work_session_stop_plan

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]

_SESSION_ID = '7c9e6679-7425-40de-944b-e07fc1f90ae7'
_STOP_PATH = f'/api/work-sessions/sessions/{_SESSION_ID}/execution-plan/stop/'


async def _stop(revision_number: object) -> dict[str, object]:
    result = await mcp.call_tool(
        work_session_stop_plan.__name__,
        {
            'session_id': _SESSION_ID,
            'workspace': 'testworkspace',
            'region': 'ap1',
            'revision_number': revision_number,
        },
    )
    assert isinstance(result, CallToolResult)
    assert isinstance(result.structured_content, dict)
    return result.structured_content


async def test_a_plan_already_stopped_returns_its_first_stop(
    patched_http_client, mock_token_for_integration
) -> None:
    first_stop = {
        'revision_number': 3,
        'stopped_at': '2026-05-19T13:00:00Z',
        'stop_reason': 'operator',
        'stopped_by': {'id': _SESSION_ID, 'username': 'operator'},
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == 'POST'
        assert request.url.path == _STOP_PATH
        assert json.loads(request.content) == {'revision_number': 3}
        return httpx.Response(HTTPStatus.OK, json=first_stop)

    patched_http_client.set_handler(handler)

    body = await _stop(3)

    assert body['status'] == 'success'
    assert body['data'] == first_stop
    assert await _stop(3) == body


async def test_a_plan_that_is_not_running_says_nothing_was_stopped(
    patched_http_client, mock_token_for_integration
) -> None:
    patched_http_client.set_handler(
        lambda request: httpx.Response(
            HTTPStatus.CONFLICT,
            json={'code': 'work_session_execution_plan_not_running'},
        )
    )

    body = await _stop(2)

    assert body['status'] == 'error'
    assert body['status_code'] == HTTPStatus.CONFLICT
    assert body['error_code'] == 'work_session_execution_plan_not_running'
    message = str(body['message'])
    assert 'Nothing was stopped' in message
    assert 'work_session_get' in message


async def test_an_unanswered_stop_asks_for_the_same_call_again(
    patched_http_client, mock_token_for_integration
) -> None:
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        raise httpx.ReadTimeout('no answer', request=request)

    patched_http_client.set_handler(handler)

    body = await _stop(3)

    assert len(sent) == 1
    assert body['status'] == 'error'
    assert body['outcome_unknown'] is True
    next_action = str(body['next_action'])
    assert 'may still be running' in next_action
    assert 'Send the same call again' in next_action


@pytest.mark.parametrize('revision_number', [True, '3', 1.5])
async def test_a_revision_that_is_not_an_integer_is_refused_before_any_request(
    patched_http_client, mock_token_for_integration, revision_number
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        pytest.fail(f'Unexpected {request.method} to {request.url.path}')

    patched_http_client.set_handler(handler)

    with pytest.raises(ToolError, match='revision_number'):
        await _stop(revision_number)
