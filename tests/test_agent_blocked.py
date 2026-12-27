"""A blocked AI agent's refusal reaches the caller whole and ends every loop that gets it."""

import json
from collections.abc import Mapping
from http import HTTPStatus
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from tests.command_support import mock_http_client as mock_http_client
from tests.conftest import VALID_SERVER_ID
from tools.command.results import DO_NOT_RESUBMIT
from tools.command_tools import (
    check_command_status,
    execute_command,
    execute_command_multi_server,
    state_command_purpose,
)
from tools.metrics_tools import get_server_metrics_summary, get_top_servers
from tools.system_info_tools import get_server_overview
from utils.common import (
    AGENT_BLOCK_TERMINATED_MESSAGE,
    LEGACY_REFUSAL_RENDERING,
    REFUSAL_GATE_HINT,
    unwrap_http_result,
)
from utils.cursor_pagination import cursor_list_response
from utils.recovery_hints import enrich_error_response
from utils.types import JsonValue

_SERVER_IDS = [VALID_SERVER_ID, '550e8400-e29b-41d4-a716-446655440002']


def _refused(body: Mapping[str, object]) -> dict[str, JsonValue]:
    return {
        'error': 'HTTP Error',
        'status_code': HTTPStatus.FORBIDDEN,
        'message': 'HTTP 403',
        'response': json.dumps(body),
    }


def _blocked(code: str, hint: str) -> dict[str, JsonValue]:
    return {
        'code': code,
        'gate': 'block',
        'missing': 'unblock',
        'decision': 'denied',
        'reason_class': 'blocked',
        'next_step': {'kind': 'stop'},
        'hint': hint,
    }


BLOCKS = [
    _blocked(
        'agent_blocked',
        'This AI agent has been blocked in this workspace. Stop and tell the person '
        'you are working for. Retrying will not succeed.',
    ),
    _blocked(
        'workspace_agents_blocked',
        'AI agent access to this workspace is blocked. Stop and tell the person you '
        'are working for. Retrying will not succeed.',
    ),
]
OTHERS: list[dict[str, JsonValue]] = [
    {'detail': 'You do not have permission to perform this action.'},
    {'code': 'permission_denied'},
    {'code': 'rbac_permission_required', 'gate': 'role', 'missing': 'role'},
]

each_block = pytest.mark.parametrize('body', BLOCKS, ids=lambda b: b['code'])
each_other = pytest.mark.parametrize('body', OTHERS, ids=['detail', 'code', 'gate'])


def _assert_is(result: Mapping[str, object], body: Mapping[str, JsonValue]) -> None:
    assert result['status'] == 'error'
    assert result['status_code'] == HTTPStatus.FORBIDDEN
    assert result['error_code'] == body['code']
    for field in ('gate', 'missing', 'reason_class', 'next_step', 'hint'):
        assert result[field] == body[field]
    assert str(result['message']).count(str(body['hint'])) == 1
    assert not {'recovery_hints', 'related_tools', 'next_action'} & result.keys()


@each_block
@pytest.mark.parametrize('rendering', [None, LEGACY_REFUSAL_RENDERING])
def test_the_refusal_passes_through_whole(body, rendering):
    args = () if rendering is None else (rendering,)

    refusal = unwrap_http_result(_refused(body), *args, default_message='Failed.')

    assert refusal is not None
    _assert_is(enrich_error_response(refusal, tool_name='execute_command'), body)


def test_the_block_gate_has_a_hint_when_the_server_sends_none():
    body = {'code': 'agent_blocked', 'gate': 'block', 'missing': 'unblock'}

    refusal = unwrap_http_result(_refused(body), default_message='Failed')

    assert refusal is not None
    assert str(refusal['message']).endswith(REFUSAL_GATE_HINT['block'])
    enriched = enrich_error_response(refusal, tool_name='execute_command')
    assert 'recovery_hints' not in enriched


@each_block
@pytest.mark.asyncio
async def test_a_command_poll_ends_with_the_refusal(
    body, mock_http_client: MagicMock, mock_token_manager
):
    mock_http_client.post.return_value = {'id': 'cmd-1', 'status': 'queued'}
    mock_http_client.get.return_value = _refused(body)

    result = await execute_command(
        server_id=VALID_SERVER_ID,
        command='ls',
        workspace='testworkspace',
        region='ap1',
    )

    _assert_is(result, body)
    assert result['command_id'] == 'cmd-1'
    mock_http_client.get.assert_awaited_once()


@pytest.mark.parametrize('code', ['agent_blocked', 'workspace_agents_blocked'])
@pytest.mark.asyncio
async def test_a_command_poll_ends_without_a_hint_or_next_step(
    code, mock_http_client: MagicMock, mock_token_manager
):
    mock_http_client.post.return_value = {'id': 'cmd-1', 'status': 'queued'}
    mock_http_client.get.return_value = _refused(
        {'code': code, 'gate': 'block', 'missing': 'unblock'}
    )

    result = await execute_command(
        server_id=VALID_SERVER_ID,
        command='ls',
        workspace='testworkspace',
        region='ap1',
    )

    assert result['error_code'] == code
    assert result['status_code'] == HTTPStatus.FORBIDDEN
    assert str(result['message']).endswith(REFUSAL_GATE_HINT['block'])
    assert 'recovery_hints' not in result
    mock_http_client.get.assert_awaited_once()


@each_block
@pytest.mark.asyncio
async def test_a_purpose_answer_gives_only_the_stop(
    body, mock_http_client: MagicMock, mock_token_manager
):
    refused = _refused(body)
    del refused['message']
    mock_http_client.post.return_value = refused

    result = await state_command_purpose(
        command_id='550e8400-e29b-41d4-a716-446655440003',
        purpose='Check disk space.',
        workspace='testworkspace',
        region='ap1',
    )

    _assert_is(result, body)
    assert 'check_command_status' not in str(result)


@pytest.mark.asyncio
async def test_another_poll_refusal_still_says_how_to_read_the_command(
    mock_http_client: MagicMock, mock_token_manager
):
    mock_http_client.post.return_value = {'id': 'cmd-1', 'status': 'queued'}
    mock_http_client.get.return_value = _refused(
        {
            'code': 'permission_denied',
            'reason_class': 'permission',
            'next_step': {'kind': 'stop'},
        }
    )

    result = await execute_command(
        server_id=VALID_SERVER_ID,
        command='ls',
        workspace='testworkspace',
        region='ap1',
    )

    assert DO_NOT_RESUBMIT in ' '.join(result['recovery_hints'])


@each_block
@pytest.mark.asyncio
async def test_a_sequential_fleet_command_stops_at_the_refusal(
    body, mock_http_client: MagicMock, mock_token_manager
):
    mock_http_client.post.return_value = _refused(body)

    result = await execute_command_multi_server(
        server_ids=_SERVER_IDS,
        command='ls',
        workspace='testworkspace',
        region='ap1',
        parallel=False,
    )

    mock_http_client.post.assert_awaited_once()
    assert result['failed_count'] == len(_SERVER_IDS)
    for server_id in _SERVER_IDS:
        entry = result['deploy_shell_results'][server_id]
        _assert_is(entry, body)
        assert entry['server_id'] == server_id


@each_other
@pytest.mark.asyncio
async def test_a_sequential_fleet_command_goes_on_after_another_refusal(
    body, mock_http_client: MagicMock, mock_token_manager
):
    mock_http_client.post.return_value = _refused(body)

    await execute_command_multi_server(
        server_ids=_SERVER_IDS,
        command='ls',
        workspace='testworkspace',
        region='ap1',
        parallel=False,
    )

    assert mock_http_client.post.await_count == len(_SERVER_IDS)


TOP = ('tools.metrics_tools', get_top_servers, {'metric_types': 'cpu,memory'})
SUMMARY = (
    'tools.metrics_tools',
    get_server_metrics_summary,
    {'server_id': VALID_SERVER_ID},
)
OVERVIEW = (
    'tools.system_info_tools',
    get_server_overview,
    {'server_id': VALID_SERVER_ID},
)
LOOKUPS: dict[str, JsonValue] = {
    '/api/proc/partitions/': {'id': 'part-1', 'mount_points': ['/']},
    '/api/proc/interfaces/': {'id': 'if-1', 'name': 'eth0', 'is_up': True},
}
JOINED_READS = [
    (TOP, '/api/metrics/realtime/cpu/top/'),
    (TOP, '/api/metrics/realtime/memory/top/'),
    (SUMMARY, '/api/metrics/realtime/cpu/'),
    (SUMMARY, '/api/metrics/realtime/memory/'),
    (SUMMARY, '/api/metrics/realtime/disk-usage/'),
    (SUMMARY, '/api/metrics/realtime/traffic/'),
    (OVERVIEW, '/api/proc/info/'),
    (OVERVIEW, '/api/proc/os/'),
    (OVERVIEW, '/api/proc/time/'),
    (OVERVIEW, '/api/proc/interfaces/'),
    (OVERVIEW, '/api/proc/disks/'),
    (OVERVIEW, '/api/proc/partitions/'),
]


async def _join(
    joined, body: Mapping[str, JsonValue], *, refused: str | None
) -> tuple[Mapping[str, object], list[str]]:
    """Run a joined tool with one endpoint refused, or every one when None.

    The other endpoints fail in an ordinary way, except for the summary's two
    lookups, whose records decide which metrics it asks for."""
    module, tool, arguments = joined
    asked: list[str] = []

    async def get(
        region: str, workspace: str, endpoint: str, token: str, params=None
    ) -> dict[str, JsonValue]:
        asked.append(endpoint)
        if refused is None or endpoint == refused:
            return _refused(body)
        if joined is SUMMARY and endpoint in LOOKUPS:
            return {'results': [LOOKUPS[endpoint]], 'next': None}
        return {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.INTERNAL_SERVER_ERROR,
            'message': 'HTTP 500',
        }

    with patch(f'{module}.http_client') as client:
        client.get = AsyncMock(side_effect=get)
        result: Mapping[str, object] = await tool(
            workspace='testworkspace', region='ap1', **arguments
        )
    return result, asked


@each_block
@pytest.mark.parametrize(
    ('joined', 'endpoint'), JOINED_READS, ids=[read[1] for read in JOINED_READS]
)
@pytest.mark.asyncio
async def test_a_joined_read_returns_the_refusal_of_any_part(
    joined, endpoint, body, mock_token_manager
):
    result, asked = await _join(joined, body, refused=endpoint)

    assert endpoint in asked
    _assert_is(result, body)


@each_block
@pytest.mark.parametrize('lookup', LOOKUPS)
@pytest.mark.asyncio
async def test_a_metrics_summary_asks_for_no_metrics_after_the_refusal(
    lookup, body, mock_token_manager
):
    result, asked = await _join(SUMMARY, body, refused=lookup)

    _assert_is(result, body)
    assert sorted(asked) == sorted(LOOKUPS)


@each_other
@pytest.mark.parametrize(
    'joined', [TOP, SUMMARY, OVERVIEW], ids=['top', 'summary', 'overview']
)
@pytest.mark.asyncio
async def test_a_joined_read_keeps_another_refusal_in_its_part(
    joined, body, mock_token_manager
):
    result, _ = await _join(joined, body, refused=None)

    assert result['status'] == 'success'


async def _walk(body: Mapping[str, JsonValue]) -> tuple[Mapping[str, object], int]:
    method = AsyncMock(
        side_effect=[{'results': [{'id': 'a'}], 'next': 'c1'}, _refused(body)]
    )
    result = await cursor_list_response(
        method,
        region='ap1',
        workspace='ws',
        endpoint='/api/audit/activity/',
        token='t',
        default_message='Failed to list',
        params={},
    )
    return result, method.await_count


@each_block
@pytest.mark.asyncio
async def test_a_cursor_walk_offers_no_retry_after_the_refusal(body):
    result, requests = await _walk(body)

    _assert_is(result, body)
    assert 'pagination' not in result
    assert requests == 2


@each_other
@pytest.mark.asyncio
async def test_a_cursor_walk_reports_where_another_refusal_stopped_it(body):
    result, _ = await _walk(body)

    pagination = result['pagination']
    assert isinstance(pagination, dict)
    assert pagination['stopped_because'] == 'upstream_error'


def _row(**fields: JsonValue) -> dict[str, JsonValue]:
    return {
        'id': 'cmd-1',
        'status': 'failed',
        'success': False,
        'result': 'partial output',
        'handled_at': '2026-04-03T03:00:01Z',
        **fields,
    }


async def _check(mock_http_client: MagicMock, row: JsonValue) -> Mapping[str, object]:
    mock_http_client.get.return_value = row
    return await check_command_status(
        command_id='cmd-1', workspace='testworkspace', region='ap1'
    )


@pytest.mark.asyncio
@pytest.mark.parametrize('handled_at', ['2026-04-03T03:00:01Z', None])
async def test_a_command_terminated_by_the_block_says_so_and_keeps_its_output(
    handled_at, mock_http_client: MagicMock, mock_token_manager
):
    row = _row(
        error_phase='terminated', denial_code='agent_blocked', handled_at=handled_at
    )

    result = await _check(mock_http_client, row)

    assert result['status'] == 'error'
    assert result['message'] == AGENT_BLOCK_TERMINATED_MESSAGE
    assert result['denial_code'] == 'agent_blocked'
    assert result['details'] == row


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'fields',
    [
        {'error_phase': 'terminated'},
        {'error_phase': 'terminated', 'denial_code': 'work_session_revoked'},
        {'error_phase': 'agent_timeout', 'denial_code': 'agent_blocked'},
        {'error_phase': ['terminated'], 'denial_code': ['agent_blocked']},
    ],
)
async def test_another_failed_command_keeps_its_result(
    fields, mock_http_client: MagicMock, mock_token_manager
):
    row = _row(**fields)

    result = await _check(mock_http_client, row)

    assert result['status'] == 'success'
    assert result['data'] == row
