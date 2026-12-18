"""Tests for Work Session pause guidance on commands."""

from unittest.mock import patch

import pytest

from tests.command_support import mock_http_client as mock_http_client
from tests.conftest import VALID_SERVER_ID
from tests.json_assertions import json_array, json_container, json_object, json_string
from tools.command_tools import (
    check_command_status,
    execute_command,
    execute_command_multi_server,
    list_commands,
)
from utils.types import JsonValue, ToolResponse


class TestWorkSessionPause:
    """A command row that paused its Work Session, or that the pause refused."""

    _PAUSED = 'The Work Session is paused. Stop: do not retry'
    session: dict[str, JsonValue]

    @pytest.mark.asyncio
    @pytest.mark.parametrize('status', ['active', 'paused', 'completed'])
    async def test_history_uses_visible_nested_session_without_another_request(
        self, status, mock_http_client, mock_token_manager
    ):
        session = {
            'id': '8e063801-18ab-4c8a-a23e-b06d81bc6df8',
            'title': 'Maintenance',
            'description': 'Check service status',
            'status': status,
            'assignee': None,
        }
        mock_http_client.get.return_value = {
            'count': 1,
            'results': [
                {
                    'id': 'cmd-history',
                    'status': 'rejected',
                    'denial_code': 'superseded_by_pause',
                    'work_session': session,
                }
            ],
        }

        result = await list_commands(workspace='testworkspace', region='ap1')

        entry = json_array(json_object(result['data'])['results'])[0]
        assert json_object(entry)['work_session'] == session
        assert json_object(entry)['work_session_id'] == session['id']
        assert json_object(entry)['work_session_status'] == status
        assert json_object(entry)['denial_code'] == 'superseded_by_pause'
        assert 'work_session_paused' not in json_container(entry)
        if status == 'paused':
            assert json_object(entry)['requires_human_approval'] is True
            assert json_string(json_object(entry)['next_action']).startswith(
                self._PAUSED
            )
        elif status == 'active':
            assert 'requires_human_approval' not in json_container(entry)
            assert 'next_action' not in json_container(entry)
        else:
            assert (
                'stop polling' in json_string(json_object(entry)['next_action']).lower()
            )
        mock_http_client.get.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_trigger_uses_nested_current_state_before_a_forbidden_lookup(
        self, mock_http_client, mock_token_manager
    ):
        self.session = {'error': 'Forbidden', 'status_code': 403}
        session = {
            'id': 'ws-1',
            'title': 'Maintenance',
            'description': 'Check service status',
            'status': 'paused',
            'assignee': None,
        }

        result = await self._check(
            status='awaiting_approval', work_session_paused=True, work_session=session
        )

        assert result['work_session_status'] == 'paused'
        assert result['requires_human_approval'] is True
        assert self._PAUSED in json_string(result['next_action'])
        mock_http_client.get.assert_not_awaited()

    @pytest.fixture(autouse=True)
    def current_session(self, mock_http_client):
        self.session = {
            'status': 'paused',
            'paused_at': '2026-11-20T07:00:00Z',
        }

        async def get(*, endpoint, **kwargs):
            if endpoint.startswith('/api/work-sessions/sessions/'):
                return self.session
            return mock_http_client.get.return_value

        mock_http_client.get.side_effect = get

    @staticmethod
    async def _check(**fields: object) -> ToolResponse:
        row = {
            'id': 'cmd-p1',
            'handled_at': None,
            'work_session_id': 'ws-1',
            **fields,
        }
        with patch('tools.command.results._get_command_result', return_value=row):
            return await check_command_status(
                command_id='cmd-p1', workspace='testworkspace', region='ap1'
            )

    @pytest.mark.asyncio
    async def test_the_denial_that_paused_the_session_says_so(
        self, mock_http_client, mock_token_manager
    ):
        result = await self._check(
            status='rejected', work_session_paused=True, work_session_id='ws-1'
        )

        assert result['status'] == 'error'
        assert result['work_session_paused'] is True
        assert result['work_session_id'] == 'ws-1'
        assert json_string(result['next_action']).startswith(self._PAUSED)
        assert 'paused' in json_string(result['message'])

    @pytest.mark.asyncio
    @pytest.mark.parametrize('session_status', ['paused', 'expired', None])
    async def test_cancelled_command_keeps_its_result(
        self, session_status, mock_http_client, mock_token_manager
    ):
        paused_at = self.session['paused_at']
        self.session = (
            {'status': session_status, 'paused_at': paused_at}
            if session_status
            else {'error': 'Forbidden', 'status_code': 403}
        )

        result = await self._check(
            status='cancelled', denial_code='cancelled', work_session_paused=True
        )

        assert result['status'] == 'error'
        assert result['message'] == 'Command was cancelled and did not run.'
        assert result['next_action'] == (
            'Tell the user. Do not resubmit it unless the user asks for '
            'the command again.'
        )
        assert json_object(result['details'])['status'] == 'cancelled'
        assert 'requires_human_approval' not in result
        assert result['work_session_paused'] is True
        assert result['work_session_id'] == 'ws-1'
        assert result['work_session_status'] == session_status
        if session_status == 'paused':
            assert result['work_session_paused_at'] == paused_at

    @pytest.mark.asyncio
    async def test_the_hold_that_paused_the_session_says_so(
        self, mock_http_client, mock_token_manager
    ):
        result = await self._check(
            status='awaiting_approval', work_session_paused=True, work_session_id='ws-1'
        )

        assert result['status'] == 'pending_approval'
        assert result['work_session_paused'] is True
        assert result['work_session_id'] == 'ws-1'
        assert self._PAUSED in json_string(result['next_action'])

    @pytest.mark.asyncio
    @pytest.mark.parametrize('code', ['session_paused', 'superseded_by_pause'])
    async def test_a_pause_denial_code_is_kept_with_the_stop_guidance(
        self, code, mock_http_client, mock_token_manager
    ):
        result = await self._check(
            status='rejected', denial_code=code, work_session_id='ws-1'
        )

        assert result['status'] == 'error'
        assert result['denial_code'] == code
        assert result['work_session_id'] == 'ws-1'
        assert json_string(result['next_action']).startswith(self._PAUSED)
        assert 'work_session_paused' not in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize('status', ['rejected', 'awaiting_approval'])
    async def test_an_unmarked_row_keeps_todays_result(
        self, status, mock_http_client, mock_token_manager
    ):
        baseline = await self._check(status=status)

        result = await self._check(status=status, work_session_paused=False)

        assert {k: v for k, v in result.items() if k != 'details'} == {
            k: v for k, v in baseline.items() if k != 'details'
        }

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'fields',
        [
            {'work_session_paused': True},
            {'denial_code': 'session_paused'},
            {'denial_code': 'superseded_by_pause'},
        ],
    )
    async def test_pause_errors_require_human_approval(
        self, fields, mock_http_client, mock_token_manager
    ):
        result = await self._check(status='rejected', **fields)

        assert result['status'] == 'error'
        assert result['requires_human_approval'] is True

    @pytest.mark.asyncio
    @pytest.mark.parametrize('parallel', [True, False])
    @pytest.mark.parametrize('as_list', [True, False])
    @pytest.mark.parametrize(
        'fields',
        [
            {'work_session_paused': True},
            {'denial_code': 'session_paused'},
            {'denial_code': 'superseded_by_pause'},
        ],
    )
    async def test_multi_server_pause_rows_carry_stop_guidance(
        self, fields, parallel, as_list, mock_http_client, mock_token_manager
    ):
        row = {
            'id': 'cmd-p1',
            'status': 'rejected',
            'work_session_id': 'ws-1',
            **fields,
        }
        submitted = [row] if as_list else row
        mock_http_client.post.return_value = submitted

        result = await execute_command_multi_server(
            server_ids=[VALID_SERVER_ID],
            command='ls',
            workspace='testworkspace',
            region='ap1',
            parallel=parallel,
        )

        entry = json_object(result['deploy_shell_results'])[VALID_SERVER_ID]
        assert json_object(entry)['command_id'] == 'cmd-p1'
        assert json_object(entry)['data'] == submitted
        assert json_object(entry)['work_session_id'] == 'ws-1'
        assert json_object(entry)['requires_human_approval'] is True
        assert json_string(json_object(entry)['next_action']).startswith(self._PAUSED)
        for key, value in fields.items():
            assert json_object(entry)[key] == value

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'fields',
        [
            {'work_session_paused': True},
            {'denial_code': 'session_paused'},
            {'denial_code': 'superseded_by_pause'},
        ],
    )
    async def test_history_pause_rows_carry_stop_guidance(
        self, fields, mock_http_client, mock_token_manager
    ):
        ordinary = {'id': 'cmd-ordinary', 'status': 'rejected'}
        mock_http_client.get.return_value = {
            'count': 2,
            'results': [
                {
                    'id': 'cmd-p1',
                    'status': 'rejected',
                    'work_session_id': 'ws-1',
                    **fields,
                },
                ordinary.copy(),
            ],
        }

        result = await list_commands(workspace='testworkspace', region='ap1')

        entry, unchanged = json_array(json_object(result['data'])['results'])
        assert json_object(entry)['status'] == 'rejected'
        assert json_object(entry)['work_session_id'] == 'ws-1'
        assert json_object(entry)['requires_human_approval'] is True
        assert json_string(json_object(entry)['next_action']).startswith(self._PAUSED)
        assert json_object(unchanged)['id'] == ordinary['id']
        assert json_object(unchanged)['status'] == ordinary['status']
        assert json_object(unchanged)['rejection_hint']
        assert {
            'work_session_paused',
            'denial_code',
            'work_session_id',
            'requires_human_approval',
            'next_action',
        }.isdisjoint(json_object(unchanged))

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'fields',
        [{'work_session_paused': True}, {'denial_code': 'superseded_by_pause'}],
    )
    async def test_resumed_command_keeps_history_without_pause_guidance(
        self, fields, mock_http_client, mock_token_manager
    ):
        self.session['status'] = 'active'

        result = await self._check(status='rejected', **fields)

        assert result['work_session_status'] == 'active'
        for key, value in fields.items():
            assert result[key] == value
        assert 'requires_human_approval' not in result
        assert 'next_action' not in result
        assert 'is paused' not in json_string(result['message'])

    @pytest.mark.asyncio
    async def test_resumed_history_preserves_pause_evidence(
        self, mock_http_client, mock_token_manager
    ):
        self.session['status'] = 'active'
        mock_http_client.get.return_value = {
            'results': [
                {
                    'id': 'cmd-p1',
                    'status': 'rejected',
                    'work_session_id': 'ws-1',
                    'work_session_paused': True,
                    'denial_code': 'superseded_by_pause',
                }
            ]
        }

        result = await list_commands(workspace='testworkspace', region='ap1')

        entry = json_array(json_object(result['data'])['results'])[0]
        assert json_object(entry)['work_session_paused'] is True
        assert json_object(entry)['denial_code'] == 'superseded_by_pause'
        assert json_object(entry)['work_session_status'] == 'active'
        assert 'requires_human_approval' not in json_container(entry)
        assert 'next_action' not in json_container(entry)

    @pytest.mark.asyncio
    @pytest.mark.parametrize('status', ['awaiting_approval', 'queued'])
    async def test_paused_delivery_requires_approval_and_resume(
        self, status, mock_http_client, mock_token_manager
    ):
        result = await self._check(status=status, work_session_paused=True)

        assert result['work_session_status'] == 'paused'
        assert result['requires_human_approval'] is True
        assert (
            'Approval recorded while paused does not release the command'
            in json_string(result['message'])
        )
        assert 'Resume does not approve' in json_string(result['next_action'])
        assert 'runs automatically' not in json_string(result['message'])

    @pytest.mark.asyncio
    async def test_unknown_session_status_does_not_claim_a_current_pause(
        self, mock_http_client, mock_token_manager
    ):
        self.session = {'error': 'Forbidden', 'status_code': 403}

        result = await self._check(status='rejected', work_session_paused=True)

        assert result['work_session_paused'] is True
        assert result['work_session_status'] is None
        assert 'requires_human_approval' not in result
        assert 'Check work_session_get' in json_string(result['next_action'])
        assert 'is paused' not in json_string(result['message'])

    @pytest.mark.asyncio
    @pytest.mark.parametrize('wait', [True, False])
    async def test_approved_command_waits_for_resume_without_resubmitting(
        self, wait, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {'id': 'cmd-p1'}
        row = {
            'id': 'cmd-p1',
            'status': 'queued',
            'work_session_paused': True,
            'work_session_id': 'ws-1',
        }
        mock_http_client.get.return_value = row
        if not wait:
            mock_http_client.post.return_value = row

        result = await execute_command(
            server_id=VALID_SERVER_ID,
            command='ls',
            workspace='testworkspace',
            region='ap1',
            wait=wait,
        )

        assert result['work_session_status'] == 'paused'
        assert result['requires_human_approval'] is True
        assert 'delivery waits for both approval and Resume' in json_string(
            result['message']
        )
        assert mock_http_client.post.call_count == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize('session_status', ['completed', 'revoked', 'expired'])
    @pytest.mark.parametrize('command_status', ['awaiting_approval', 'queued'])
    async def test_terminal_session_stops_command_polling(
        self, session_status, command_status, mock_http_client, mock_token_manager
    ):
        self.session['status'] = session_status

        result = await self._check(status=command_status, work_session_paused=True)

        assert result['work_session_status'] == session_status
        assert 'stop polling' in json_string(result['next_action']).lower()
        assert session_status in json_string(result['message'])
        assert 'requires_human_approval' not in result
        assert 'runs automatically' not in json_string(result['message'])
        assert result['status'] == 'success'
        assert json_object(result['data'])['status'] == command_status
        assert 'category' not in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize('lane', [None, 'assignee'])
    async def test_unverified_session_does_not_promise_approval_releases_a_hold(
        self, lane, mock_http_client, mock_token_manager
    ):
        self.session = {'error': 'Forbidden'}

        result = await self._check(
            status='awaiting_approval', work_session_paused=True, approval_lane=lane
        )

        assert result['work_session_status'] is None
        assert 'could not be verified' in json_string(result['message'])
        assert 'delivery also waits for Resume' in json_string(result['message'])
        assert 'runs automatically' not in json_string(result['message'])
        assert 'Check work_session_get' in json_string(result['next_action'])

    @pytest.mark.asyncio
    @pytest.mark.parametrize('session_status', ['expired', None])
    async def test_wait_returns_terminal_or_unknown_session_guidance(
        self, session_status, mock_http_client, mock_token_manager
    ):
        self.session = (
            {'status': session_status} if session_status else {'error': 'Forbidden'}
        )
        mock_http_client.post.return_value = {'id': 'cmd-p1'}
        mock_http_client.get.return_value = {
            'id': 'cmd-p1',
            'status': 'queued',
            'work_session_id': 'ws-1',
            'work_session_paused': True,
        }

        result = await execute_command(
            server_id=VALID_SERVER_ID,
            command='ls',
            workspace='testworkspace',
            region='ap1',
            timeout=1,
        )

        assert result['work_session_status'] == session_status
        if session_status:
            assert 'stop polling' in json_string(result['next_action']).lower()
        else:
            assert 'Check work_session_get' in json_string(result['next_action'])
        assert mock_http_client.get.call_count == 2
        assert mock_http_client.post.call_count == 1
