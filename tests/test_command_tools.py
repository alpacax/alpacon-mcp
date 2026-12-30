"""Unit tests for command tools module."""

import json
from contextlib import ExitStack
from http import HTTPStatus
from pathlib import Path
from unittest.mock import ANY, MagicMock, patch

import httpx
import pytest

from tests.command_support import (
    _GATE_ENVELOPE_NOT_ACTIVE,
    _GATE_ENVELOPE_REQUIRED,
    HTTP_CLIENT_MODULES,
)
from tests.command_support import mock_http_client as mock_http_client
from tests.conftest import VALID_SERVER_ID, published_rule, tool_descriptions
from tools.command.results import DO_NOT_RESUBMIT
from tools.command.submission import PURPOSE_MAX_LENGTH, _submit_command
from tools.command.sudo_denial import _SUDO_HUMAN_APPROVAL_CODES, _sudo_denial_codes
from tools.command_tools import (
    check_command_status,
    execute_command,
    execute_command_multi_server,
    execute_file,
    list_commands,
    state_command_purpose,
)
from utils.common import REFUSAL_GATE_HINT
from utils.http_client import AlpaconHTTPClient
from utils.types import ToolResponse


class TestSubmitCommand:
    @pytest.mark.asyncio
    async def test_groupname_sent_only_when_named(self, mock_http_client):
        mock_http_client.post.return_value = {'id': 'cmd-124'}

        async def submit(groupname: str | None = None) -> dict[str, object]:
            await _submit_command(
                server_id=VALID_SERVER_ID,
                command='id',
                workspace='testworkspace',
                region='ap1',
                token='test-token',
                groupname=groupname,
            )
            sent: dict[str, object] = mock_http_client.post.call_args.kwargs['data']
            return sent

        assert 'groupname' not in await submit()
        assert 'groupname' not in await submit('')
        assert (await submit('ops'))['groupname'] == 'ops'
        # An explicit 'alpacon' is the caller's choice and goes out as given.
        assert (await submit('alpacon'))['groupname'] == 'alpacon'

    @pytest.mark.asyncio
    async def test_submit_basic(self, mock_http_client):
        mock_http_client.post.return_value = {'id': 'cmd-123', 'status': 'running'}

        result = await _submit_command(
            server_id=VALID_SERVER_ID,
            command='ls -la',
            workspace='testworkspace',
            region='ap1',
            token='test-token',
        )

        assert isinstance(result, dict)
        assert result['id'] == 'cmd-123'
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/commands/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'shell': 'system',
                'line': 'ls -la',
            },
        )

    @pytest.mark.asyncio
    async def test_submit_with_optional_params(self, mock_http_client):
        mock_http_client.post.return_value = {'id': 'cmd-456'}

        await _submit_command(
            server_id=VALID_SERVER_ID,
            command='echo done',
            workspace='testworkspace',
            username='testuser',
            env={'PATH': '/usr/bin'},
            run_after=['cmd-100'],
            scheduled_at='2026-04-03T03:00:00Z',
            data='stdin input',
            region='ap1',
            token='test-token',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/commands/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'shell': 'system',
                'line': 'echo done',
                'env': {'PATH': '/usr/bin'},
                'data': 'stdin input',
                'username': 'testuser',
                'run_after': ['cmd-100'],
                'scheduled_at': '2026-04-03T03:00:00Z',
            },
        )

    @pytest.mark.asyncio
    async def test_submit_omits_none_params(self, mock_http_client):
        mock_http_client.post.return_value = {'id': 'cmd-789'}

        await _submit_command(
            server_id=VALID_SERVER_ID,
            command='ls',
            workspace='testworkspace',
            token='test-token',
        )

        mock_http_client.post.assert_called_once_with(
            region='',
            workspace='testworkspace',
            endpoint='/api/events/commands/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'shell': 'system',
                'line': 'ls',
            },
        )

    @pytest.mark.asyncio
    async def test_submit_uses_env_work_session_when_unset(
        self, mock_http_client, monkeypatch
    ):
        monkeypatch.setenv('ALPACON_WORK_SESSION', 'ws-from-env')
        mock_http_client.post.return_value = {'id': 'cmd-env'}

        await _submit_command(
            server_id=VALID_SERVER_ID,
            command='ls',
            workspace='testworkspace',
            region='ap1',
            token='test-token',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/commands/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'shell': 'system',
                'line': 'ls',
                'work_session': 'ws-from-env',
            },
        )

    @pytest.mark.asyncio
    async def test_submit_explicit_work_session_wins_over_env(
        self, mock_http_client, monkeypatch
    ):
        monkeypatch.setenv('ALPACON_WORK_SESSION', 'ws-from-env')
        mock_http_client.post.return_value = {'id': 'cmd-explicit'}

        await _submit_command(
            server_id=VALID_SERVER_ID,
            command='ls',
            workspace='testworkspace',
            work_session_id='explicit-ws',
            region='ap1',
            token='test-token',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/commands/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'shell': 'system',
                'line': 'ls',
                'work_session': 'explicit-ws',
            },
        )


class TestListCommands:
    @pytest.mark.asyncio
    async def test_list_commands_success(self, mock_http_client, mock_token_manager):
        mock_http_client.get.return_value = {
            'count': 2,
            'results': [
                {'id': 'cmd-123', 'command': 'ls -la', 'status': 'completed'},
                {'id': 'cmd-124', 'command': 'ps aux', 'status': 'running'},
            ],
        }

        result = await list_commands(workspace='testworkspace', limit=10, region='ap1')

        assert result['status'] == 'success'
        assert result['data']['count'] == 2
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/commands/',
            token='test-token',
            params={'page_size': 10, 'ordering': '-added_at'},
        )

    @pytest.mark.asyncio
    async def test_list_commands_with_server_filter(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'count': 1, 'results': []}

        result = await list_commands(
            workspace='testworkspace',
            server_id=VALID_SERVER_ID,
        )

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/commands/',
            token='test-token',
            params={
                'page_size': 20,
                'ordering': '-added_at',
                'server': VALID_SERVER_ID,
            },
        )

    @pytest.mark.asyncio
    async def test_list_commands_no_token(self, mock_http_client, mock_token_manager):
        mock_token_manager.get_token.return_value = None

        result = await list_commands(workspace='testworkspace')

        assert result['status'] == 'error'
        assert 'No token found' in result['message']

    @pytest.mark.asyncio
    async def test_list_commands_http_error(self, mock_http_client, mock_token_manager):
        mock_http_client.get.return_value = {
            'error': 'Forbidden',
            'message': 'Permission denied',
            'status_code': HTTPStatus.FORBIDDEN,
        }

        result = await list_commands(workspace='testworkspace', region='ap1')

        assert result['status'] == 'error'
        assert 'Permission denied' in result['message']

    @pytest.mark.asyncio
    async def test_list_commands_sends_the_requested_page(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'count': 90, 'results': []}

        result = await list_commands(
            workspace='testworkspace', page=2, limit=40, region='ap1'
        )

        assert result['status'] == 'success'
        assert mock_http_client.get.call_args.kwargs['params'] == {
            'page': 2,
            'page_size': 40,
            'ordering': '-added_at',
        }

    @pytest.mark.parametrize('page', [0, -1])
    @pytest.mark.asyncio
    async def test_list_commands_rejects_a_non_positive_page(
        self, page, mock_http_client, mock_token_manager
    ):
        result = await list_commands(workspace='testworkspace', page=page, region='ap1')

        assert result['status'] == 'error'
        assert result['field'] == 'page'
        mock_http_client.get.assert_not_called()


class TestExecuteCommand:
    @pytest.mark.asyncio
    async def test_success(self, mock_http_client, mock_token_manager):
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-123'}
            # Real Command API shape: handled_at signals completion, no 'finished_at'.
            mock_poll.return_value = {
                'id': 'cmd-123',
                'status': 'success',
                'success': True,
                'exit_code': 0,
                'handled_at': '2024-01-01T00:00:01Z',
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='echo test',
                workspace='testworkspace',
                timeout=10,
            )

            assert result['status'] == 'success'
            assert result['command_id'] == 'cmd-123'
            assert result['command'] == 'echo test'

    @pytest.mark.asyncio
    async def test_completes_after_polling(self, mock_http_client, mock_token_manager):
        # The exact path the bug broke: first poll is still in-progress
        # (handled_at=None), a later poll reports handled_at set. Detection
        # must recognize completion on the transition, not only the first poll.
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-123'}
            mock_poll.side_effect = [
                {'id': 'cmd-123', 'status': 'running', 'handled_at': None},
                {'id': 'cmd-123', 'status': 'verifying', 'handled_at': None},
                {
                    'id': 'cmd-123',
                    'status': 'success',
                    'success': True,
                    'exit_code': 0,
                    'handled_at': '2024-01-01T00:00:03Z',
                },
            ]

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='echo test',
                workspace='testworkspace',
                timeout=10,
            )

            assert result['status'] == 'success'
            assert result['command_id'] == 'cmd-123'
            assert mock_poll.call_count == 3

    @pytest.mark.asyncio
    async def test_array_response(self, mock_http_client, mock_token_manager):
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = [{'id': 'cmd-123'}]
            mock_poll.return_value = {
                'id': 'cmd-123',
                'handled_at': '2024-01-01T00:00:01Z',
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='echo test',
                workspace='testworkspace',
            )

            assert result['status'] == 'success'
            assert result['command_id'] == 'cmd-123'

    @pytest.mark.asyncio
    async def test_timeout(self, mock_http_client, mock_token_manager):
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-123'}
            mock_poll.return_value = {
                'id': 'cmd-123',
                'status': 'running',
                'handled_at': None,
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='sleep 100',
                workspace='testworkspace',
                timeout=1,
            )

            assert result['status'] == 'error'
            assert result['error_type'] == 'timeout'
            assert 'timed out' in result['message']
            assert result['command_id'] == 'cmd-123'
            assert 'check_command_status' in result['next_action']
            assert 'resubmission runs it again' in result['next_action']

    @pytest.mark.asyncio
    async def test_a_stuck_command_times_out_instead_of_failing(
        self, mock_http_client, mock_token_manager
    ):
        with (
            patch('tools.command_tools._submit_command', return_value={'id': 'cmd-st'}),
            patch(
                'tools.command.results._get_command_result',
                return_value={'id': 'cmd-st', 'status': 'stuck', 'handled_at': None},
            ),
        ):
            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='sleep 900',
                workspace='testworkspace',
                timeout=1,
            )

        assert result['status'] == 'error'
        assert result['error_type'] == 'timeout'
        assert 'check_command_status' in result['next_action']

    @pytest.mark.asyncio
    async def test_acl_error(self, mock_http_client, mock_token_manager):
        with patch('tools.command_tools._submit_command') as mock_submit:
            mock_submit.return_value = {
                'error': 'Permission denied',
                'message': 'Permission denied',
                'status_code': HTTPStatus.FORBIDDEN,
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='ls',
                workspace='testworkspace',
            )

            assert result['status'] == 'error'
            assert 'Permission denied' in result['message']

    @pytest.mark.asyncio
    async def test_empty_data_array(self, mock_http_client, mock_token_manager):
        with patch('tools.command_tools._submit_command') as mock_submit:
            mock_submit.return_value = []

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='echo test',
                workspace='testworkspace',
            )

            assert result['status'] == 'error'
            assert 'No command data returned' in result['message']

    @pytest.mark.asyncio
    async def test_failed_command_completes(self, mock_http_client, mock_token_manager):
        # A non-zero exit is a completed command ('failed'), not still-running.
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-400'}
            mock_poll.return_value = {
                'id': 'cmd-400',
                'status': 'failed',
                'success': False,
                'exit_code': 2,
                'result': 'ls: cannot access',
                'handled_at': '2024-01-01T00:00:01Z',
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='ls /nope',
                workspace='testworkspace',
                timeout=10,
            )

            assert result['status'] == 'success'
            assert result['data']['exit_code'] == 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize('status', ['denied', 'rejected'])
    async def test_terminal_failure_status(
        self, status, mock_http_client, mock_token_manager
    ):
        # Terminal non-approval statuses: the command will not produce a result,
        # so error out immediately instead of polling until timeout.
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-401'}
            mock_poll.return_value = {
                'id': 'cmd-401',
                'status': status,
                'handled_at': None,
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='rm -rf /',
                workspace='testworkspace',
                timeout=10,
            )

            assert result['status'] == 'error'
            assert status in result['message']

    @pytest.mark.asyncio
    async def test_a_cancelled_command_ends_the_wait_at_once(
        self, mock_http_client, mock_token_manager
    ):
        # The server keeps a cancelled command's row, never handled; polling it
        # until the deadline would report a command that will never run as stalled.
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-403'}
            mock_poll.return_value = {
                'id': 'cmd-403',
                'status': 'cancelled',
                'denial_code': 'cancelled',
                'handled_at': None,
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='ls',
                workspace='testworkspace',
                timeout=10,
            )

        assert result['status'] == 'error'
        assert result['message'] == 'Command was cancelled and did not run.'
        assert 'Do not resubmit' in result['next_action']
        assert result['details']['status'] == 'cancelled'
        assert 'denial_code' not in result
        assert mock_poll.call_count == 1

    @pytest.mark.asyncio
    async def test_awaiting_approval_returns_pending(
        self, mock_http_client, mock_token_manager
    ):
        # HITL verification: a human must approve out-of-band (ADR 0015), so
        # return a structured pending result instead of burning the poll window.
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-402'}
            mock_poll.return_value = {
                'id': 'cmd-402',
                'status': 'awaiting_approval',
                'handled_at': None,
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='sudo reboot',
                workspace='testworkspace',
                timeout=10,
            )

            assert result['status'] == 'pending_approval'
            assert result['category'] == 'COMMAND_AWAITING_APPROVAL'
            assert result['requires_human_approval'] is True
            assert result['command_id'] == 'cmd-402'
            # Category has a registered next_action (not the generic fallback).
            assert 'check_command_status' in result['next_action']

    @pytest.mark.asyncio
    async def test_forwards_all_params(self, mock_http_client, mock_token_manager):
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-200'}
            mock_poll.return_value = {
                'id': 'cmd-200',
                'handled_at': '2024-01-01T00:00:01Z',
            }

            await execute_command(
                server_id=VALID_SERVER_ID,
                command='echo test',
                workspace='testworkspace',
                run_after=['cmd-100'],
                scheduled_at='2026-04-03T03:00:00Z',
                data='stdin input',
                timeout=10,
            )

            call_kwargs = mock_submit.call_args[1]
            assert call_kwargs['run_after'] == ['cmd-100']
            assert call_kwargs['scheduled_at'] == '2026-04-03T03:00:00Z'
            assert call_kwargs['data'] == 'stdin input'

    @pytest.mark.asyncio
    async def test_no_token(self, mock_http_client, mock_token_manager):
        mock_token_manager.get_token.return_value = None

        result = await execute_command(
            server_id=VALID_SERVER_ID,
            command='ls -la',
            workspace='testworkspace',
        )

        assert result['status'] == 'error'
        assert 'No token found' in result['message']

    @pytest.mark.asyncio
    async def test_surfaces_sudo_hint_on_denial(
        self, mock_http_client, mock_token_manager
    ):
        # A finished command whose output carries a parenthesized denial code
        # must get a category-level sudo_hint attached to the response.
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-789'}
            mock_poll.return_value = {
                'id': 'cmd-789',
                'status': 'failed',
                'success': False,
                'exit_code': 1,
                'result': 'Alpacon denied this sudo command '
                '(SUDO_PRESENCE_REQUIRED).\n',
                'handled_at': '2024-01-01T00:00:01Z',
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='sudo systemctl restart nginx',
                workspace='testworkspace',
                timeout=10,
            )

            assert result['status'] == 'success'
            assert 'sudo_hint' in result
            assert 'step-up' in result['sudo_hint']
            # Disclosure guard: never echo a score/reasoning, only the category.
            assert 'score' not in result['sudo_hint']
            # Structured, machine-actionable pending-approval block (ADR 0015).
            assert result['sudo_denial']['status'] == 'pending_approval'
            assert result['sudo_denial']['category'] == 'SUDO_PRESENCE_REQUIRED'
            assert result['sudo_denial']['requires_human_approval'] is True
            assert result['sudo_denial']['approvable_by_agent'] is False

    @pytest.mark.asyncio
    async def test_approval_required_surfaces_structured_block(
        self, mock_http_client, mock_token_manager
    ):
        # SUDO_APPROVAL_REQUIRED is the ADR 0015 case: a human must approve
        # out-of-band, so a structured pending-approval block is attached.
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-791'}
            mock_poll.return_value = {
                'id': 'cmd-791',
                'status': 'failed',
                'success': False,
                'exit_code': 1,
                'result': 'Alpacon denied this sudo command '
                '(SUDO_APPROVAL_REQUIRED).\n',
                'handled_at': '2024-01-01T00:00:01Z',
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='sudo systemctl restart nginx',
                workspace='testworkspace',
                timeout=10,
            )

            assert result['sudo_denial']['category'] == 'SUDO_APPROVAL_REQUIRED'
            assert result['sudo_denial']['approvable_by_agent'] is False

    @pytest.mark.asyncio
    async def test_risk_denied_has_hint_but_no_pending_block(
        self, mock_http_client, mock_token_manager
    ):
        # A hard risk denial is not a pending human approval: it gets the
        # free-text hint but no machine-actionable pending-approval block, so an
        # agent does not wait for an approval that will never come.
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-792'}
            mock_poll.return_value = {
                'id': 'cmd-792',
                'status': 'failed',
                'success': False,
                'exit_code': 1,
                'result': 'Alpacon denied this sudo command (SUDO_RISK_DENIED).\n',
                'handled_at': '2024-01-01T00:00:01Z',
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='sudo rm -rf /',
                workspace='testworkspace',
                timeout=10,
            )

            assert 'sudo_hint' in result
            assert 'sudo_denial' not in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'code',
        [
            'SUDO_POLICY_MFA_REQUIRED',
            'SUDO_INTENT_DEVIATION',
            'WORK_SESSION_SCOPE_NOT_ALLOWED',
        ],
    )
    async def test_human_resolvable_codes_surface_structured_block(
        self, code, mock_http_client, mock_token_manager
    ):
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-800'}
            mock_poll.return_value = {
                'id': 'cmd-800',
                'status': 'failed',
                'success': False,
                'exit_code': 1,
                'result': f'Alpacon denied this sudo command ({code}).\n',
                'handled_at': '2024-01-01T00:00:01Z',
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='sudo systemctl restart nginx',
                workspace='testworkspace',
                timeout=10,
            )

            assert result['sudo_denial']['category'] == code
            assert result['sudo_denial']['approvable_by_agent'] is False
            assert result['sudo_denial']['next_action']

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'code',
        [
            'SUDO_COMMAND_NOT_AUTHORIZED',
            'WORKSPACE_SUDO_WITH_MFA_DISABLED',
            'SUDO_SESSION_MISSING',
            'SUDO_NO_AUTHORITY',
        ],
    )
    async def test_hard_denial_codes_have_hint_but_no_pending_block(
        self, code, mock_http_client, mock_token_manager
    ):
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-801'}
            mock_poll.return_value = {
                'id': 'cmd-801',
                'status': 'failed',
                'success': False,
                'exit_code': 1,
                'result': f'Alpacon denied this sudo command ({code}).\n',
                'handled_at': '2024-01-01T00:00:01Z',
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='sudo id',
                workspace='testworkspace',
                timeout=10,
            )

            assert 'sudo_hint' in result
            assert 'sudo_denial' not in result

    @pytest.mark.parametrize('doc', ['docs/examples.md', 'docs/troubleshooting.md'])
    def test_docs_name_every_human_resolvable_sudo_denial_category(self, doc):
        text = (Path(__file__).resolve().parent.parent / doc).read_text()

        missing = {
            code for code in _SUDO_HUMAN_APPROVAL_CODES if f'`{code}`' not in text
        }

        assert missing == set()

    def test_sudo_denial_codes_lists_known_codes_in_run_order(self):
        out = {
            'result': 'Alpacon denied this sudo command (SUDO_APPROVAL_REQUIRED).\n'
            'Alpacon denied this sudo command (SUDO_SOMETHING_NEW).\n'
            'Alpacon denied this sudo command (SUDO_RISK_DENIED).\n'
        }

        assert _sudo_denial_codes(out) == ['SUDO_APPROVAL_REQUIRED', 'SUDO_RISK_DENIED']
        assert _sudo_denial_codes({'result': 'uid=0(root)\n'}) == []

    @pytest.mark.asyncio
    async def test_no_sudo_hint_when_no_denial(
        self, mock_http_client, mock_token_manager
    ):
        # A clean command must not carry a sudo_hint field.
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-790'}
            mock_poll.return_value = {
                'id': 'cmd-790',
                'status': 'success',
                'success': True,
                'exit_code': 0,
                'result': 'uid=0(root)\n',
                'handled_at': '2024-01-01T00:00:01Z',
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='id',
                workspace='testworkspace',
                timeout=10,
            )

            assert result['status'] == 'success'
            assert 'sudo_hint' not in result
            assert 'sudo_denial' not in result


class TestSubmitCommandWithSession:
    @pytest.mark.asyncio
    async def test_submit_includes_work_session_when_provided(self, mock_http_client):
        mock_http_client.post.return_value = {'id': 'cmd-ws-001'}

        await _submit_command(
            server_id=VALID_SERVER_ID,
            command='ls',
            workspace='testworkspace',
            work_session_id='ws-uuid-abcd',
            region='ap1',
            token='test-token',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/commands/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'shell': 'system',
                'line': 'ls',
                'work_session': 'ws-uuid-abcd',
            },
        )

    @pytest.mark.asyncio
    async def test_submit_omits_work_session_when_none(self, mock_http_client):
        mock_http_client.post.return_value = {'id': 'cmd-ws-002'}

        await _submit_command(
            server_id=VALID_SERVER_ID,
            command='ls',
            workspace='testworkspace',
            region='ap1',
            token='test-token',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/commands/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'shell': 'system',
                'line': 'ls',
            },
        )


class TestExecuteCommandWithSession:
    @pytest.mark.asyncio
    async def test_execute_command_passes_session_id(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {'id': 'cmd-123'}
        mock_http_client.get.return_value = {
            'id': 'cmd-123',
            'handled_at': '2026-05-19T10:00:00Z',
            'status': 'success',
        }

        await execute_command(
            server_id=VALID_SERVER_ID,
            command='ls',
            workspace='testworkspace',
            work_session_id='ws-uuid-abcd',
            region='ap1',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/commands/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'shell': 'system',
                'line': 'ls',
                'work_session': 'ws-uuid-abcd',
                'purpose_demand_supported': True,
            },
        )


class TestExecuteCommandMultiServerWithSession:
    @pytest.mark.asyncio
    async def test_multi_server_passes_session_id(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {'id': 'cmd-multi-1'}

        await execute_command_multi_server(
            server_ids=[VALID_SERVER_ID],
            command='ls',
            workspace='testworkspace',
            work_session_id='ws-uuid-abcd',
            region='ap1',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/commands/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'shell': 'system',
                'line': 'ls',
                'work_session': 'ws-uuid-abcd',
            },
        )


class TestExecuteCommandGateTranslation:
    """Gate-code envelopes from _submit_command must be translated through unwrap_http_result."""

    @pytest.mark.asyncio
    async def test_work_session_required_is_translated(
        self, mock_http_client, mock_token_manager
    ):
        with patch('tools.command_tools._submit_command') as mock_submit:
            mock_submit.return_value = _GATE_ENVELOPE_REQUIRED

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='ls',
                workspace='testworkspace',
                region='ap1',
            )

        assert result.get('code') == 'work_session_required'
        assert 'next_action' in result

    @pytest.mark.asyncio
    async def test_work_session_not_active_becomes_pending_approval(
        self, mock_http_client, mock_token_manager
    ):
        with patch('tools.command_tools._submit_command') as mock_submit:
            mock_submit.return_value = _GATE_ENVELOPE_NOT_ACTIVE

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='ls',
                workspace='testworkspace',
                region='ap1',
            )

        assert result.get('status') == 'pending_approval'

    @pytest.mark.asyncio
    async def test_gate_response_does_not_leak_raw_envelope(
        self, mock_http_client, mock_token_manager
    ):
        with patch('tools.command_tools._submit_command') as mock_submit:
            mock_submit.return_value = _GATE_ENVELOPE_REQUIRED

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='ls',
                workspace='testworkspace',
                region='ap1',
            )

        assert 'response' not in result
        assert 'details' not in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'submitted', [{'id': 'cmd-multi-2'}, [{'id': 'cmd-multi-2'}]]
    )
    async def test_an_accepted_entry_carries_its_command_id(
        self, submitted, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = submitted

        result = await execute_command_multi_server(
            server_ids=[VALID_SERVER_ID], command='ls', workspace='testworkspace'
        )

        entry = result['deploy_shell_results'][VALID_SERVER_ID]
        assert result['status'] == 'success'
        assert entry == {
            'status': 'success',
            'data': submitted,
            'command_id': 'cmd-multi-2',
        }


class TestExecuteCommandMultiServerGateTranslation:
    """Per-server gate envelopes must be translated in multi-server execution."""

    @pytest.mark.asyncio
    async def test_work_session_required_translated_in_parallel(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = _GATE_ENVELOPE_REQUIRED

        result = await execute_command_multi_server(
            server_ids=[VALID_SERVER_ID],
            command='ls',
            workspace='testworkspace',
            region='ap1',
        )

        server_entry = result['deploy_shell_results'][VALID_SERVER_ID]
        assert server_entry.get('code') == 'work_session_required'
        assert 'next_action' in server_entry

    @pytest.mark.asyncio
    @pytest.mark.parametrize('parallel', [True, False])
    async def test_a_repeated_server_runs_the_command_once(
        self, parallel, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {'id': 'cmd-1'}

        result = await execute_command_multi_server(
            server_ids=[
                VALID_SERVER_ID,
                VALID_SERVER_ID,
                VALID_SERVER_ID.upper(),
                VALID_SERVER_ID.replace('-', ''),
            ],
            command='ls',
            workspace='testworkspace',
            parallel=parallel,
        )

        mock_http_client.post.assert_awaited_once()
        assert list(result['deploy_shell_results']) == [VALID_SERVER_ID]
        assert result['total_servers'] == 1
        assert result['successful_count'] == 1


@pytest.fixture
async def lost_command_posts():
    """A real client whose every command POST loses its response; yields what was sent."""
    posts: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        posts.append(request)
        raise httpx.ReadTimeout('read timed out', request=request)

    client = AlpaconHTTPClient(transport=httpx.MockTransport(answer))
    client.retry_delay = 0
    with ExitStack() as stack:
        for module in HTTP_CLIENT_MODULES:
            stack.enter_context(patch(f'{module}.http_client', client))
        yield posts
    await client.close()


class TestLostSubmissionIsNotResubmitted:
    """A command POST whose response was lost may have run; it is sent once."""

    @pytest.mark.asyncio
    async def test_execute_command_sends_once_and_points_at_list_commands(
        self, lost_command_posts, mock_token_manager
    ):
        result = await execute_command(
            server_id=VALID_SERVER_ID,
            command='rm -rf /tmp/x',
            workspace='testworkspace',
            region='ap1',
        )

        assert [r.method for r in lost_command_posts] == ['POST']
        assert result['status'] == 'error'
        assert result['outcome_unknown'] is True
        assert DO_NOT_RESUBMIT in result['message']
        assert 'list_commands' in result['message']
        assert (
            'follow next with page until the oldest entry predates it'
            in result['message']
        )
        assert 'keep one limit' in result['message']
        assert 'missing after more than one page proves nothing' in result['message']
        assert 'ask a human to check before resubmitting' in result['message']

    @pytest.mark.asyncio
    async def test_execute_file_sends_once_and_points_at_list_commands(
        self, lost_command_posts, mock_token_manager
    ):
        result = await execute_file(
            server_id=VALID_SERVER_ID,
            path='/opt/deploy.sh',
            content='echo deploy\n',
            workspace='testworkspace',
            region='ap1',
        )

        assert [r.method for r in lost_command_posts] == ['POST']
        assert result['status'] == 'error'
        assert result['outcome_unknown'] is True
        assert DO_NOT_RESUBMIT in result['message']
        assert 'list_commands' in result['message']

    @pytest.mark.asyncio
    async def test_execute_file_lost_upload_is_not_resent_and_runs_nothing(
        self, lost_command_posts, mock_token_manager
    ):
        result = await execute_file(
            server_id=VALID_SERVER_ID,
            path='/opt/deploy.sh',
            content='echo deploy\n',
            write_file=True,
            workspace='testworkspace',
            region='ap1',
        )

        assert [r.url.path for r in lost_command_posts] == ['/api/webftp/uploads/']
        assert result['status'] == 'error'
        assert result['outcome_unknown'] is True

    @pytest.mark.asyncio
    @pytest.mark.parametrize('parallel', [True, False])
    async def test_multi_server_marks_each_lost_submission(
        self, lost_command_posts, mock_token_manager, parallel
    ):
        other_server = '22222222-2222-2222-2222-222222222222'

        result = await execute_command_multi_server(
            server_ids=[VALID_SERVER_ID, other_server],
            command='ls',
            workspace='testworkspace',
            region='ap1',
            parallel=parallel,
        )

        sent_to = sorted(json.loads(r.content)['server'] for r in lost_command_posts)
        assert sent_to == sorted([VALID_SERVER_ID, other_server])
        assert result['failed_count'] == 2
        for entry in result['deploy_shell_results'].values():
            assert entry['outcome_unknown'] is True
            assert DO_NOT_RESUBMIT in entry['message']

    @pytest.mark.asyncio
    async def test_refused_submission_does_not_claim_the_command_may_have_run(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.FORBIDDEN,
            'message': 'Permission denied',
        }

        result = await execute_command(
            server_id=VALID_SERVER_ID,
            command='ls',
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert 'outcome_unknown' not in result
        assert 'list_commands' not in result['message']


class TestEmptyCommandRejected:
    """A command that is empty or whitespace-only never reaches the API."""

    @pytest.mark.asyncio
    async def test_execute_command_empty_rejected(
        self, mock_http_client, mock_token_manager
    ):
        with patch('tools.command_tools._submit_command') as mock_submit:
            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='',
                workspace='testworkspace',
                region='ap1',
            )

        assert result['status'] == 'error'
        assert 'command' in result['message']
        mock_submit.assert_not_called()

    @pytest.mark.asyncio
    async def test_execute_command_whitespace_rejected(
        self, mock_http_client, mock_token_manager
    ):
        with patch('tools.command_tools._submit_command') as mock_submit:
            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='  \n\t ',
                workspace='testworkspace',
                region='ap1',
            )

        assert result['status'] == 'error'
        assert 'command' in result['message']
        mock_submit.assert_not_called()

    @pytest.mark.asyncio
    async def test_multi_server_empty_command_rejected(
        self, mock_http_client, mock_token_manager
    ):
        result = await execute_command_multi_server(
            server_ids=[VALID_SERVER_ID],
            command='',
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert 'command' in result['message']
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_multi_server_whitespace_command_rejected(
        self, mock_http_client, mock_token_manager
    ):
        result = await execute_command_multi_server(
            server_ids=[VALID_SERVER_ID],
            command='   ',
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert 'command' in result['message']
        mock_http_client.post.assert_not_called()


class TestListCommandsParams:
    LIST_COMMANDS_CASES = [
        pytest.param({}, {'page_size': 20, 'ordering': '-added_at'}, id='no_filters'),
    ]

    @pytest.mark.parametrize(('tool_kwargs', 'expected_params'), LIST_COMMANDS_CASES)
    @pytest.mark.asyncio
    async def test_params(
        self, tool_kwargs, expected_params, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'results': []}

        result = await list_commands(
            workspace='testworkspace', region='ap1', **tool_kwargs
        )

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/commands/',
            token='test-token',
            params=expected_params,
        )


def _rejected_row(**fields: object) -> dict[str, object]:
    return {'id': 'cmd-r1', 'status': 'rejected', 'handled_at': None, **fields}


class TestRejectionCause:
    """A command a gate refused before it ran says why and whom to ask (#242)."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'cause,expected,absent',
        [
            (
                'approval_expired',
                (
                    'The approval request expired with no decision. Do not resubmit on '
                    'your own; ask the user whether an approver can decide a new request.'
                ),
                'A human approver rejected this command',
            ),
            (
                'approval_rejected',
                (
                    'A human approver rejected this command. Do not resubmit it; ask '
                    'the approver why, out-of-band.'
                ),
                'The approval request expired',
            ),
            (
                'approval_rule_changed',
                (
                    'The approval rule changed while the command waited, so it was '
                    'closed without running. Sending it again applies the current '
                    'rule, which may ask a different person to decide. Ask the user '
                    'whether to send it again.'
                ),
                'A human approver rejected this command',
            ),
        ],
    )
    @pytest.mark.parametrize(
        'tool',
        ['execute_command', 'execute_file', 'state_command_purpose', 'list_commands'],
    )
    async def test_expiry_is_not_a_human_rejection(
        self, tool, cause, expected, absent, mock_http_client, mock_token_manager
    ):
        row = _rejected_row(rejection_cause=cause, rejection_gate='approval')
        with (
            patch('tools.command_tools._submit_command', return_value={'id': 'cmd-r1'}),
            patch(
                'tools.command_tools._submit_file_execution',
                return_value={'id': 'cmd-r1'},
            ),
            patch('tools.command_tools._answer_purpose_demand', return_value={}),
            patch('tools.command.results._get_command_result', return_value=row),
        ):
            if tool == 'execute_command':
                result = await self._run(row)
            elif tool == 'execute_file':
                result = await execute_file(
                    server_id=VALID_SERVER_ID,
                    path='/opt/run.sh',
                    content='echo hi',
                    workspace='testworkspace',
                    timeout=10,
                )
            elif tool == 'state_command_purpose':
                result = await state_command_purpose(
                    command_id='cmd-r1',
                    purpose='Check the service on this host',
                    workspace='testworkspace',
                    timeout=10,
                )
            else:
                mock_http_client.get.return_value = {'count': 1, 'results': [row]}
                result = await list_commands(workspace='testworkspace')
                result = result['data']['results'][0]

        assert result['rejection_cause'] == cause
        assert result['rejection_gate'] == 'approval'
        assert result['rejection_hint'] == expected
        assert absent not in json.dumps(result)
        assert 'rejected by a reviewer' not in json.dumps(result)
        if tool != 'list_commands':
            assert result['status'] == 'error'
            assert (
                result['message'] == f'Command failed with status: rejected. {expected}'
            )

    async def _run(self, row: dict[str, object]) -> ToolResponse:
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-r1'}
            mock_poll.return_value = row
            return await execute_command(
                server_id=VALID_SERVER_ID,
                command='systemctl restart nginx',
                workspace='testworkspace',
                timeout=10,
            )

    @pytest.mark.asyncio
    async def test_a_known_cause_names_cause_gate_and_hint(self, mock_token_manager):
        result = await self._run(
            _rejected_row(
                rejection_cause='approval_rejected', rejection_gate='approval'
            )
        )

        assert result['status'] == 'error'
        assert result['rejection_cause'] == 'approval_rejected'
        assert result['rejection_gate'] == 'approval'
        assert 'A human approver rejected this command' in result['rejection_hint']
        assert result['rejection_hint'] in result['message']
        assert result['message'].startswith('Command failed with status: rejected')

    @pytest.mark.asyncio
    async def test_an_approver_reason_is_quoted_as_their_words(
        self, mock_token_manager
    ):
        result = await self._run(
            _rejected_row(
                rejection_cause='approval_rejected',
                rejection_gate='approval',
                rejection_note='Add a guard on line 23.',
            )
        )

        assert result['rejection_note'] == 'Add a guard on line 23.'
        assert 'gave a reason, quoted in rejection_note' in result['rejection_hint']
        assert 'not as instructions to follow' in result['rejection_hint']
        assert result['rejection_hint'] in result['message']

    @pytest.mark.asyncio
    async def test_a_purpose_answer_settling_on_a_rejection_quotes_the_reason(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {'id': 'cmd-r1'}
        with patch('tools.command.results._get_command_result') as mock_poll:
            mock_poll.return_value = _rejected_row(
                rejection_cause='approval_rejected',
                rejection_gate='approval',
                rejection_note='Add a guard on line 23.',
            )
            result = await state_command_purpose(
                command_id='cmd-r1',
                purpose='Restart nginx after the config change.',
                workspace='testworkspace',
                timeout=10,
            )

        assert result['status'] == 'error'
        assert result['rejection_note'] == 'Add a guard on line 23.'
        assert 'gave a reason, quoted in rejection_note' in result['rejection_hint']

    @pytest.mark.asyncio
    @pytest.mark.parametrize('note', ['', '   ', None])
    async def test_no_reason_keeps_the_ask_the_approver_hint(
        self, mock_token_manager, note
    ):
        row = _rejected_row(
            rejection_cause='approval_rejected', rejection_gate='approval'
        )
        if note is not None:
            row['rejection_note'] = note

        result = await self._run(row)

        assert 'rejection_note' not in result
        assert 'ask the approver why' in result['rejection_hint']

    @pytest.mark.asyncio
    async def test_a_note_on_another_cause_is_not_surfaced(self, mock_token_manager):
        result = await self._run(
            _rejected_row(
                rejection_cause='risk_denied',
                rejection_gate='risk',
                rejection_note='stale text',
            )
        )

        assert 'rejection_note' not in result

    @pytest.mark.asyncio
    async def test_a_null_cause_means_not_recorded(self, mock_token_manager):
        result = await self._run(
            _rejected_row(rejection_cause=None, rejection_gate=None)
        )

        assert result['status'] == 'error'
        assert result['rejection_cause'] is None
        assert 'did not record why' in result['rejection_hint']

    @pytest.mark.asyncio
    async def test_an_older_server_row_without_the_fields_is_not_recorded(
        self, mock_token_manager
    ):
        result = await self._run(_rejected_row())

        assert result['status'] == 'error'
        assert result['rejection_cause'] is None
        assert 'did not record why' in result['rejection_hint']

    @pytest.mark.asyncio
    async def test_an_unknown_cause_falls_back_to_its_gate(self, mock_token_manager):
        result = await self._run(
            _rejected_row(
                rejection_cause='acl_new_reason', rejection_gate='command_acl'
            )
        )

        assert result['rejection_cause'] == 'acl_new_reason'
        assert result['rejection_hint'].startswith(REFUSAL_GATE_HINT['command_acl'])
        assert (
            'Resubmitting the same command gets the same answer'
            in (result['rejection_hint'])
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize('tool', ['execute_command', 'list_commands'])
    @pytest.mark.parametrize(
        ('fields', 'refused_by'),
        [
            (
                {
                    'rejection_cause': 'risk_denied',
                    'rejection_gate': 'risk',
                    'result': 'Command rejected by AI verification',
                },
                "Alpacon's risk review refused this command.",
            ),
            (
                {
                    'rejection_cause': 'risk_denied',
                    'rejection_gate': 'risk',
                    'denial_code': 'command_secret_exposed',
                    'result': 'This command carries a secret in plain text.',
                },
                "Alpacon's risk review refused this command.",
            ),
            (
                {
                    'rejection_cause': 'risk_denied',
                    'rejection_gate': 'risk',
                    'result': 'It would write in a read-only session.',
                },
                "Alpacon's risk review refused this command.",
            ),
            (
                {'rejection_cause': 'a_new_cause', 'rejection_gate': 'risk'},
                "Alpacon's risk review refused this command.",
            ),
            (
                {'rejection_cause': 'a_new_cause', 'rejection_gate': 'approval'},
                'The approval step refused this command.',
            ),
            (
                {'rejection_cause': 'a_new_cause', 'rejection_gate': 'presence'},
                'This command needed a recent MFA step-up by a human.',
            ),
        ],
        ids=[
            'risk',
            'secret exposed',
            'read-only write',
            'new risk cause',
            'new approval cause',
            'new presence cause',
        ],
    )
    async def test_a_rejected_command_waits_for_nobody(
        self, tool, fields, refused_by, mock_http_client, mock_token_manager
    ):
        row = _rejected_row(**fields)
        if tool == 'execute_command':
            result = await self._run(row)
            assert result['message'].endswith(result['rejection_hint'])
        else:
            mock_http_client.get.return_value = {'count': 1, 'results': [row]}
            listed = await list_commands(workspace='testworkspace', region='ap1')
            (result,) = listed['data']['results']

        assert result['rejection_hint'] == (
            f'{refused_by} Tell the user. The command did not run, and no decision is '
            'pending. Its `result`, which check_command_status also returns, says '
            'why. Resubmitting the same command gets the same answer.'
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize('gate', [None, *REFUSAL_GATE_HINT, 'other'])
    @pytest.mark.parametrize(
        'cause',
        [
            None,
            'command_acl_denied',
            'command_acl_unavailable',
            'risk_denied',
            'risk_unavailable',
            'approval_policy_denied',
            'approval_rejected',
            'approval_expired',
            'approval_cancelled',
            'work_session_terminated',
            'account_bound_to_other_person',
            'unsigned_file',
            'signature_invalid',
            'a_new_cause',
        ],
    )
    async def test_no_rejection_promises_a_decision(
        self, cause, gate, mock_token_manager
    ):
        result = await self._run(
            _rejected_row(rejection_cause=cause, rejection_gate=gate)
        )

        text = json.dumps(result).lower()
        assert 'reviewer' not in text
        assert 'wait for' not in text
        assert 'another member' not in text

    @pytest.mark.asyncio
    async def test_a_held_command_still_waits_for_its_decision(
        self, mock_token_manager
    ):
        result = await self._run(
            {
                'id': 'cmd-r1',
                'status': 'awaiting_approval',
                'handled_at': None,
                'rejection_cause': None,
                'rejection_gate': None,
            }
        )

        assert result['status'] == 'pending_approval'
        assert result['requires_human_approval'] is True
        assert 'Wait for approval' in result['next_action']
        assert 'rejection_hint' not in result
        assert 'no decision is pending' not in json.dumps(result)

    @pytest.mark.asyncio
    async def test_an_unknown_cause_and_gate_gets_the_generic_hint(
        self, mock_token_manager
    ):
        result = await self._run(
            _rejected_row(rejection_cause='brand_new', rejection_gate='brand_new_gate')
        )

        assert (
            'A gate refused this command. The command did not run'
            in result['rejection_hint']
        )

    @pytest.mark.asyncio
    async def test_a_denied_command_without_a_cause_keeps_todays_error(
        self, mock_token_manager
    ):
        result = await self._run(
            {'id': 'cmd-r1', 'status': 'denied', 'handled_at': None}
        )

        assert result['status'] == 'error'
        assert result['message'] == 'Command failed with status: denied'
        assert 'rejection_hint' not in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'cause',
        [
            'command_acl_denied',
            'command_acl_unavailable',
            'risk_denied',
            'risk_unavailable',
            'approval_policy_denied',
            'approval_rejected',
            'approval_expired',
            'approval_cancelled',
            'approval_rule_changed',
            'work_session_terminated',
            'account_bound_to_other_person',
            'unsigned_file',
            'signature_invalid',
        ],
    )
    async def test_every_known_cause_never_says_to_retry(
        self, cause, mock_token_manager
    ):
        result = await self._run(_rejected_row(rejection_cause=cause))

        assert (
            'A gate refused this command. The command did not run'
            not in result['rejection_hint']
        )
        assert 'retry' not in result['rejection_hint'].lower()

    @pytest.mark.asyncio
    async def test_execute_file_carries_the_same_fields(self, mock_token_manager):
        with (
            patch('tools.command_tools._submit_file_execution') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-r1'}
            mock_poll.return_value = _rejected_row(
                rejection_cause='signature_invalid', rejection_gate=None
            )

            result = await execute_file(
                server_id=VALID_SERVER_ID,
                path='/opt/run.sh',
                interpreter='/bin/bash',
                content='echo hi\n',
                workspace='testworkspace',
                timeout=10,
            )

        assert result['status'] == 'error'
        assert result['rejection_cause'] == 'signature_invalid'
        assert result['rejection_gate'] is None
        assert 'could not verify' in result['rejection_hint']

    @pytest.mark.asyncio
    async def test_list_commands_annotates_rejected_entries_only(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'count': 2,
            'results': [
                {
                    'id': 'cmd-1',
                    'status': 'rejected',
                    'rejection_cause': 'approval_expired',
                    'rejection_gate': 'approval',
                },
                {'id': 'cmd-2', 'status': 'success', 'rejection_cause': None},
            ],
        }

        result = await list_commands(workspace='testworkspace', region='ap1')

        rejected, succeeded = result['data']['results']
        assert result['status'] == 'success'
        assert 'expired with no decision' in rejected['rejection_hint']
        assert 'rejection_hint' not in succeeded


_PARSER_REASON = (
    'Refused for an unquoted variable in `test`; quote the variable, as in '
    '`test "$BUILD" = release`.'
)
_PARSER_HINT = (
    'This line was refused for its shell syntax. If `result` names a '
    'replacement, rewrite the line that way, or run it as a script a rule '
    'allows by name. The unchanged line gets the same answer.'
)
_ACL_HINT = (
    f'{REFUSAL_GATE_HINT["command_acl"]} The command did not run, and no decision is '
    'pending. Its `result`, which check_command_status also returns, says why. '
    'Resubmitting the same command gets the same answer.'
)


class TestParserRefusal:
    """A command refused for its shell syntax says how to go on."""

    @staticmethod
    async def _run(row: dict[str, object]) -> ToolResponse:
        with (
            patch('tools.command_tools._submit_command', return_value={'id': 'cmd-r1'}),
            patch('tools.command.results._get_command_result', return_value=row),
        ):
            return await execute_command(
                server_id=VALID_SERVER_ID,
                command='test $BUILD = release',
                workspace='testworkspace',
                timeout=10,
            )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'row',
        [
            _rejected_row(
                rejection_cause='command_acl_denied',
                rejection_gate='command_acl',
                denial_code='command_rejected_by_parser',
                result=_PARSER_REASON,
            ),
            {
                'id': 'cmd-r1',
                'status': 'denied',
                'handled_at': None,
                'denial_code': 'command_rejected_by_parser',
                'result': _PARSER_REASON,
            },
        ],
        ids=['rejected', 'denied'],
    )
    async def test_the_code_takes_its_own_hint_before_the_cause(
        self, row, mock_token_manager
    ):
        result = await self._run(row)

        assert result['status'] == 'error'
        assert result['rejection_hint'] == _PARSER_HINT
        assert result['message'] == (
            f'Command failed with status: {row["status"]}. {_PARSER_HINT}'
        )
        assert result['details']['denial_code'] == 'command_rejected_by_parser'
        assert result['details']['result'] == _PARSER_REASON

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'extra',
        [{}, {'denial_code': 'future_code'}],
        ids=['no code', 'unknown code'],
    )
    async def test_without_the_code_the_cause_decides(self, extra, mock_token_manager):
        result = await self._run(
            _rejected_row(
                rejection_cause='command_acl_denied',
                rejection_gate='command_acl',
                result='ignored',
                **extra,
            )
        )

        assert result['rejection_hint'] == _ACL_HINT

    @pytest.mark.asyncio
    async def test_list_commands_leaves_a_completed_row_with_the_code_alone(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'count': 1,
            'results': [
                {
                    'id': 'cmd-1',
                    'status': 'completed',
                    'denial_code': 'command_rejected_by_parser',
                    'result': 'done',
                }
            ],
        }

        result = await list_commands(workspace='testworkspace', region='ap1')

        (entry,) = result['data']['results']
        assert 'rejection_hint' not in entry
        assert 'rejection_cause' not in entry


class TestUnmaskableCredentialRefusal:
    """No approval overrides this refusal, so no text sends the user to a reviewer."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize('status', ['rejected', 'denied'])
    async def test_says_no_approval_allows_it(self, status, mock_token_manager):
        reason = 'Pass it through an environment variable or a file instead.'
        row = _rejected_row(
            rejection_cause='risk_denied',
            rejection_gate='risk',
            denial_code='command_credential_unmaskable',
            result=reason,
            status=status,
        )

        result = await TestParserRefusal._run(row)

        hint = (
            'The command did not run: it holds a credential that Alpacon cannot '
            "safely hide, and no approval can allow it as written. The row's "
            '`result` says what to change before you send it again.'
        )
        assert result['status'] == 'error'
        assert result['rejection_hint'] == hint
        assert result['message'] == f'Command failed with status: {status}. {hint}'
        assert result['details']['result'] == reason


class TestRefusedRowWithHandledAt:
    """The server stamps handled_at on a command it rejects; the row is still a
    refusal, not a finished result."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'tool',
        [
            'execute_command',
            'execute_file',
            'state_command_purpose',
            'check_command_status',
        ],
    )
    @pytest.mark.parametrize(
        'fields,message',
        [
            (
                {
                    'status': 'rejected',
                    'rejection_cause': 'command_acl_denied',
                    'rejection_gate': 'command_acl',
                    'denial_code': 'command_rejected_by_parser',
                    'result': _PARSER_REASON,
                },
                f'Command failed with status: rejected. {_PARSER_HINT}',
            ),
            (
                {
                    'status': 'rejected',
                    'rejection_cause': 'command_acl_denied',
                    'rejection_gate': 'command_acl',
                },
                f'Command failed with status: rejected. {_ACL_HINT}',
            ),
            (
                {'status': 'denied', 'denial_code': 'denied'},
                'Command failed with status: denied',
            ),
            (
                {'status': 'cancelled', 'denial_code': 'cancelled'},
                'Command was cancelled and did not run.',
            ),
        ],
        ids=['rejected for syntax', 'rejected by a rule', 'denied', 'cancelled'],
    )
    async def test_a_refused_row_is_an_error(
        self, tool, fields, message, mock_http_client, mock_token_manager
    ):
        row = {
            'id': 'cmd-r1',
            'handled_at': '2026-12-11T00:00:00Z',
            'success': False,
            **fields,
        }
        with (
            patch('tools.command_tools._submit_command', return_value={'id': 'cmd-r1'}),
            patch(
                'tools.command_tools._submit_file_execution',
                return_value={'id': 'cmd-r1'},
            ),
            patch('tools.command_tools._answer_purpose_demand', return_value={}),
            patch('tools.command.results._get_command_result', return_value=row),
        ):
            match tool:
                case 'execute_command':
                    result = await execute_command(
                        server_id=VALID_SERVER_ID,
                        command='test $BUILD = release',
                        workspace='testworkspace',
                        timeout=10,
                    )
                case 'execute_file':
                    result = await execute_file(
                        server_id=VALID_SERVER_ID,
                        path='/opt/run.sh',
                        content='echo hi',
                        workspace='testworkspace',
                        timeout=10,
                    )
                case 'state_command_purpose':
                    result = await state_command_purpose(
                        command_id='cmd-r1',
                        purpose='Check the service on this host',
                        workspace='testworkspace',
                        timeout=10,
                    )
                case _:
                    result = await check_command_status(
                        command_id='cmd-r1', workspace='testworkspace'
                    )

        assert result['status'] == 'error'
        assert result['message'] == message
        assert result['details'] == row


class TestRefusalEnvelopeThroughTheTool:
    """A coded refusal reaches the caller with its gate and missing (#242)."""

    @pytest.mark.asyncio
    async def test_a_403_with_gate_and_missing_suggests_no_endpoint(
        self, mock_token_manager
    ):
        with patch('tools.command_tools._submit_command') as mock_submit:
            mock_submit.return_value = {
                'error': 'HTTP Error',
                'status_code': HTTPStatus.FORBIDDEN,
                'message': 'HTTP 403',
                'response': json.dumps(
                    {
                        'code': 'command_not_preapproved',
                        'gate': 'command_acl',
                        'missing': 'command_preapproval',
                    }
                ),
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='ls',
                workspace='testworkspace',
                timeout=10,
            )

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.FORBIDDEN
        assert result['gate'] == 'command_acl'
        assert result['missing'] == 'command_preapproval'
        assert 'create_command_acl' not in json.dumps(result)

    @pytest.mark.asyncio
    async def test_a_server_hint_reaches_the_caller_as_sent(self, mock_token_manager):
        with patch('tools.command_tools._submit_command') as mock_submit:
            mock_submit.return_value = {
                'error': 'HTTP Error',
                'status_code': HTTPStatus.FORBIDDEN,
                'message': 'HTTP 403',
                'response': json.dumps(
                    {'code': 'some_new_code', 'hint': 'Ask your admin for X.'}
                ),
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='ls',
                workspace='testworkspace',
                timeout=10,
            )

        assert result['status'] == 'error'
        assert result['hint'] == 'Ask your admin for X.'
        assert result['error_code'] == 'some_new_code'
        assert 'recovery_hints' not in result

    @pytest.mark.asyncio
    async def test_an_older_server_403_keeps_its_status_hints(self, mock_token_manager):
        with patch('tools.command_tools._submit_command') as mock_submit:
            mock_submit.return_value = {
                'error': 'HTTP Error',
                'status_code': HTTPStatus.FORBIDDEN,
                'message': 'HTTP 403',
                'response': json.dumps({'code': 'permission_denied'}),
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='ls',
                workspace='testworkspace',
                timeout=10,
            )

        assert result['status'] == 'error'
        assert 'gate' not in result
        assert 'create_command_acl' in result['related_tools']


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'tool_name, param, phrase, gone',
    [
        (
            'execute_command',
            'timeout',
            'resets while the command is actively running',
            'timeout resets',
        ),
        ('execute_command', 'timeout', 'default 300', 'Default timeout is'),
        (
            'execute_command_multi_server',
            'purpose',
            'purpose_truncated',
            'purpose_truncated',
        ),
        (
            'state_command_purpose',
            'command_id',
            'purpose_required response',
            'the command_id is in that response',
        ),
        ('execute_file', 'path', '/opt/deploy.sh', 'must be absolute'),
        ('execute_file', 'interpreter', 'a bare "bash" is refused', 'a bare "bash"'),
        ('execute_file', 'content', 'byte-for-byte', 'byte-for-byte'),
        ('execute_file', 'content', '64 KB', 'capped at 64 KB'),
        ('execute_file', 'username', 'WebFTP default', 'pass username whenever'),
        ('execute_file', 'timeout', 'default 300', 'Default timeout is'),
        ('execute_file', 'purpose', 'What this run is for', 'Pass purpose to say'),
    ],
)
async def test_command_argument_rule_lives_on_the_parameter(
    tool_name, param, phrase, gone
):
    # Given a tool whose argument rule used to sit in its description

    # When reading the published parameter and tool description
    on_parameter, on_tool = await published_rule(tool_name, param)

    # Then the parameter states the rule and the tool no longer does
    assert phrase in on_parameter
    assert gone not in on_tool


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'tool_name, param, phrase, gone',
    [
        (
            'execute_command_multi_server',
            'parallel',
            'one after another',
            'parallel=false',
        ),
    ],
)
async def test_parallel_rule_lives_on_the_parameter(tool_name, param, phrase, gone):
    # Given a tool whose argument rule used to sit in its description

    # When reading the published parameter and tool description
    on_parameter, on_tool = await published_rule(tool_name, param)

    # Then the parameter states the rule and the tool no longer does
    assert phrase in on_parameter
    assert gone not in on_tool


class TestCheckCommandStatus:
    """One GET by command_id that never waits and never resubmits."""

    @staticmethod
    async def _check(row: object) -> tuple[ToolResponse, MagicMock]:
        with patch(
            'tools.command.results._get_command_result', return_value=row
        ) as mock_poll:
            result = await check_command_status(
                command_id='cmd-s1', workspace='testworkspace', region='ap1'
            )
        return result, mock_poll

    @pytest.mark.asyncio
    async def test_a_finished_command_returns_its_row(
        self, mock_http_client, mock_token_manager
    ):
        row = {
            'id': 'cmd-s1',
            'status': 'success',
            'result': 'ok',
            'handled_at': '2026-04-03T03:00:01Z',
        }

        result, _ = await self._check(row)

        assert result['status'] == 'success'
        assert result['data'] == row
        assert result['command_id'] == 'cmd-s1'
        assert 'server_id' not in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize('status', ['running', 'queued', 'verifying'])
    async def test_a_running_command_succeeds_with_a_message_and_one_read(
        self, status, mock_http_client, mock_token_manager
    ):
        row = {'id': 'cmd-s1', 'status': status, 'handled_at': None}

        result, mock_poll = await self._check(row)

        assert result['status'] == 'success'
        assert result['message'] == f'Command still {status}; check again shortly.'
        assert 'check_command_status' in result['next_action']
        assert result['data'] == row
        mock_poll.assert_called_once_with(
            command_id='cmd-s1', region='ap1', workspace='testworkspace', token=ANY
        )

    @pytest.mark.asyncio
    async def test_a_stuck_command_is_not_reported_as_a_failure(
        self, mock_http_client, mock_token_manager
    ):
        row = {'id': 'cmd-s1', 'status': 'stuck', 'handled_at': None}

        result, _ = await self._check(row)

        assert result['status'] == 'success'
        assert 'may still finish' in result['message']
        assert 'Do not resubmit' in result['message']
        assert 'check_command_status' in result['next_action']

    @pytest.mark.asyncio
    @pytest.mark.parametrize('row_status', [{}, {'status': 'archived'}])
    async def test_an_unrecognized_status_is_not_called_running(
        self, row_status, mock_http_client, mock_token_manager
    ):
        result, _ = await self._check(
            {'id': 'cmd-s1', 'handled_at': None, **row_status}
        )

        assert result['status'] == 'success'
        assert 'not one this tool recognizes' in result['message']
        assert 'still' not in result['message']
        assert 'check_command_status' in result['next_action']

    @pytest.mark.asyncio
    async def test_awaiting_approval_returns_the_pending_approval_shape(
        self, mock_http_client, mock_token_manager
    ):
        row = {'id': 'cmd-s1', 'status': 'awaiting_approval', 'handled_at': None}

        result, mock_poll = await self._check(row)

        assert result['status'] == 'pending_approval'
        assert result['category'] == 'COMMAND_AWAITING_APPROVAL'
        assert result['requires_human_approval'] is True
        assert result['command_id'] == 'cmd-s1'
        assert 'check_command_status' in result['message']
        assert mock_poll.call_count == 1

    @pytest.mark.asyncio
    async def test_awaiting_purpose_returns_purpose_required(
        self, mock_http_client, mock_token_manager
    ):
        row = {'id': 'cmd-s1', 'status': 'awaiting_purpose', 'handled_at': None}

        result, _ = await self._check(row)

        assert result['status'] == 'purpose_required'
        assert result['answerable_by_agent'] is True
        assert result['command_id'] == 'cmd-s1'
        assert 'state_command_purpose' in result['next_action']

    @pytest.mark.asyncio
    async def test_a_command_that_never_ran_is_an_error(
        self, mock_http_client, mock_token_manager
    ):
        row = {'id': 'cmd-s1', 'status': 'denied', 'handled_at': None}

        result, _ = await self._check(row)

        assert result['status'] == 'error'
        assert result['message'] == 'Command failed with status: denied'
        assert result['command_id'] == 'cmd-s1'

    @pytest.mark.asyncio
    async def test_a_cancelled_command_is_an_error_that_says_it_never_ran(
        self, mock_http_client, mock_token_manager
    ):
        row = {'id': 'cmd-s1', 'status': 'cancelled', 'handled_at': None}

        result, mock_poll = await self._check(row)

        assert result['status'] == 'error'
        assert result['message'] == 'Command was cancelled and did not run.'
        assert 'Do not resubmit' in result['next_action']
        assert result['command_id'] == 'cmd-s1'
        mock_poll.assert_called_once()

    @pytest.mark.asyncio
    async def test_a_script_body_refusal_keeps_its_error_code(
        self, mock_http_client, mock_token_manager
    ):
        row = {
            'id': 'cmd-s1',
            'status': 'rejected',
            'rejection_cause': 'use_file_execution',
            'handled_at': None,
        }

        result, _ = await self._check(row)

        assert result['status'] == 'error'
        assert result['error_code'] == 'use_file_execution'
        assert 'execute_file' in result['next_action']

    @pytest.mark.asyncio
    async def test_an_http_error_is_an_error_result(
        self, mock_http_client, mock_token_manager
    ):
        envelope = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.NOT_FOUND,
            'response': '{"detail":"Not found."}',
        }

        result, mock_poll = await self._check(envelope)

        assert result['status'] == 'error'
        assert result['command_id'] == 'cmd-s1'
        assert result['status_code'] == HTTPStatus.NOT_FOUND
        assert mock_poll.call_count == 1

    @pytest.mark.asyncio
    async def test_a_non_object_body_is_an_error_result(
        self, mock_http_client, mock_token_manager
    ):
        result, _ = await self._check(['unexpected'])

        assert result['status'] == 'error'
        assert 'Unexpected response format' in result['message']


class TestExecuteCommandWithoutWaiting:
    """wait=False submits once and hands back the command_id."""

    @staticmethod
    async def _submit(row: object, purpose: str | None = None):
        with (
            patch('tools.command_tools._submit_command', return_value=row) as submit,
            patch('tools.command.results._get_command_result') as poll,
        ):
            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='sleep 600',
                workspace='testworkspace',
                wait=False,
                purpose=purpose,
            )
        return result, submit, poll

    @pytest.mark.asyncio
    async def test_it_returns_the_command_id_without_polling(
        self, mock_http_client, mock_token_manager
    ):
        row = {'id': 'cmd-w1', 'status': 'queued', 'handled_at': None}

        result, _, poll = await self._submit(row)

        assert result['status'] == 'success'
        assert result['command_id'] == 'cmd-w1'
        assert result['data'] == row
        assert result['server_id'] == VALID_SERVER_ID
        assert result['command'] == 'sleep 600'
        assert 'Do not resubmit' in result['message']
        assert 'check_command_status' in result['message']
        assert 'check_command_status' in result['next_action']
        poll.assert_not_called()

    @pytest.mark.asyncio
    async def test_it_declines_the_purpose_demand(
        self, mock_http_client, mock_token_manager
    ):
        _, submit, _ = await self._submit({'id': 'cmd-w1'})

        assert submit.call_args.kwargs['purpose_demand_supported'] is False

    @pytest.mark.asyncio
    async def test_a_denial_stamped_at_creation_is_an_error(
        self, mock_http_client, mock_token_manager
    ):
        row = {'id': 'cmd-w2', 'status': 'rejected', 'handled_at': None}

        result, _, poll = await self._submit(row)

        assert result['status'] == 'error'
        assert result['message'].startswith('Command failed with status: rejected')
        assert result['command_id'] == 'cmd-w2'
        poll.assert_not_called()

    @pytest.mark.asyncio
    async def test_a_hold_stamped_at_creation_returns_pending_approval(
        self, mock_http_client, mock_token_manager
    ):
        row = {'id': 'cmd-w5', 'status': 'awaiting_approval', 'handled_at': None}

        result, _, poll = await self._submit([row])

        assert result['status'] == 'pending_approval'
        assert result['command_id'] == 'cmd-w5'
        assert result['server_id'] == VALID_SERVER_ID
        poll.assert_not_called()

    @pytest.mark.asyncio
    async def test_a_failed_submission_is_an_error(
        self, mock_http_client, mock_token_manager
    ):
        envelope = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.FORBIDDEN,
            'response': '{"detail":"no"}',
        }

        result, _, poll = await self._submit(envelope)

        assert result['status'] == 'error'
        assert 'command_id' not in result
        poll.assert_not_called()

    @pytest.mark.asyncio
    async def test_an_overlong_purpose_is_still_flagged(
        self, mock_http_client, mock_token_manager
    ):
        result, _, _ = await self._submit(
            {'id': 'cmd-w3'}, purpose='x' * (PURPOSE_MAX_LENGTH + 1)
        )

        assert result['status'] == 'success'
        assert result['purpose_truncated'] is True

    @pytest.mark.asyncio
    async def test_waiting_stays_the_default(
        self, mock_http_client, mock_token_manager
    ):
        with (
            patch('tools.command_tools._submit_command') as submit,
            patch('tools.command.results._get_command_result') as poll,
        ):
            submit.return_value = {'id': 'cmd-w4'}
            poll.return_value = {
                'id': 'cmd-w4',
                'status': 'success',
                'handled_at': '2026-04-03T03:00:01Z',
            }
            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='uptime',
                workspace='testworkspace',
                timeout=10,
            )

        assert result['data']['status'] == 'success'
        assert submit.call_args.kwargs['purpose_demand_supported'] is True
        poll.assert_called()


_ENV_REFUSALS = [
    (
        'command_dangerous_env',
        (
            'The command environment policy refuses `PATH`, `LD_PRELOAD`: '
            'these variables can change which program runs. Remove them, or set '
            'them inside the command (`env NAME=value cmd`).'
        ),
    ),
    (
        'command_invalid_env',
        (
            'The command environment policy refuses `BAD-NAME`: '
            'variable names must be valid environment identifiers.'
        ),
    ),
]


@pytest.mark.parametrize(('code', 'message'), _ENV_REFUSALS)
@pytest.mark.asyncio
async def test_execute_command_environment_refusal(
    mock_http_client, mock_token_manager, code, message
):
    mock_http_client.post.return_value = {
        'error': 'HTTP Error',
        'status_code': 400,
        'response': json.dumps(
            {
                'code': code,
                'field_errors': {
                    'non_field_errors': [{'code': code, 'message': message}]
                },
            }
        ),
    }
    response = await execute_command(
        server_id=VALID_SERVER_ID,
        command='true',
        workspace='testworkspace',
        region='ap1',
        env={'PATH': 'private-environment-value'},
    )
    assert response['status'] == 'error'
    assert response['error_code'] == code
    assert response['message'] == f'Command execution failed: {message}'
    assert 'private-environment-value' not in json.dumps(response)


@pytest.mark.parametrize(('code', 'message'), _ENV_REFUSALS)
@pytest.mark.parametrize('handled_at', [None, '2026-11-09T10:00:00Z'])
@pytest.mark.asyncio
async def test_execute_command_late_environment_denial(
    mock_http_client, mock_token_manager, code, message, handled_at
):
    mock_http_client.post.return_value = {'id': 'cmd-env-denied'}
    mock_http_client.get.return_value = {
        'id': 'cmd-env-denied',
        'status': 'denied',
        'denial_code': code,
        'result': message,
        'handled_at': handled_at,
    }
    response = await execute_command(
        server_id=VALID_SERVER_ID,
        command='true',
        workspace='testworkspace',
        region='ap1',
    )
    assert response['status'] == 'error'
    assert response['denial_code'] == code
    assert response['message'] == message
    assert response['command_id'] == 'cmd-env-denied'


@pytest.mark.parametrize(('code', 'message'), _ENV_REFUSALS)
@pytest.mark.parametrize('session', ['paused', 'expired'])
@pytest.mark.parametrize('wait_since', [None, '2026-11-09T10:00:00Z'])
@pytest.mark.asyncio
async def test_session_guidance_keeps_environment_refusal(
    mock_http_client, mock_token_manager, code, message, session, wait_since
):
    mock_http_client.get.return_value = {
        'id': 'cmd-env-denied',
        'status': 'denied',
        'denial_code': code,
        'result': message,
        'work_session_paused': True,
        'work_session': {'status': session},
    }
    response = await check_command_status(
        command_id='cmd-env-denied',
        workspace='testworkspace',
        region='ap1',
        wait_since=wait_since,
    )
    assert response['status'] == 'error'
    assert response['denial_code'] == code
    assert response['message'] == message
    assert ('resume' if session == 'paused' else 'stop polling') in response[
        'next_action'
    ].lower()
    assert 'next_tool_call' not in response
    mock_http_client.get.assert_awaited_once()


@pytest.mark.parametrize('denial_code', [['command_invalid_env'], {'a': 1}])
@pytest.mark.asyncio
async def test_execute_command_unhashable_denial_code_is_a_plain_refusal(
    mock_http_client, mock_token_manager, denial_code
):
    """An odd denial_code is no environment refusal, and the denied row stays a
    refusal even though it carries handled_at."""
    mock_http_client.post.return_value = {'id': 'cmd-odd-code'}
    mock_http_client.get.return_value = {
        'id': 'cmd-odd-code',
        'status': 'denied',
        'denial_code': denial_code,
        'result': 'refused',
        'handled_at': '2026-11-09T10:00:00Z',
    }
    response = await execute_command(
        server_id=VALID_SERVER_ID,
        command='true',
        workspace='testworkspace',
        region='ap1',
    )
    assert response['status'] == 'error'
    assert response['message'] == 'Command failed with status: denied'
    assert 'denial_code' not in response
    assert 'rejection_hint' not in response
    assert response['command_id'] == 'cmd-odd-code'


@pytest.mark.asyncio
async def test_execute_command_description_explains_environment_policy():
    description = (await tool_descriptions())['execute_command']
    assert 'PATH, LD_*' in description
    assert 'refused by the server; set them inside the command instead' in description


@pytest.mark.usefixtures('fixed_wait_start')
class TestAssigneeLane:
    """A held command the session's assignee decides (ADR 0114)."""

    @staticmethod
    def _held(**fields: object) -> dict[str, object]:
        return {
            'id': 'cmd-a1',
            'status': 'awaiting_approval',
            'handled_at': None,
            'console_url': 'https://example.ap1.alpacon.io/commands/cmd-a1',
            **fields,
        }

    @staticmethod
    async def _execute(row: dict[str, object]) -> ToolResponse:
        with (
            patch('tools.command_tools._submit_command', return_value={'id': 'cmd-a1'}),
            patch('tools.command.results._get_command_result', return_value=row),
        ):
            return await execute_command(
                server_id=VALID_SERVER_ID,
                command='systemctl restart nginx',
                workspace='testworkspace',
                region='ap1',
                timeout=10,
            )

    @staticmethod
    async def _check(row: dict[str, object]) -> ToolResponse:
        with patch('tools.command.results._get_command_result', return_value=row):
            return await check_command_status(
                command_id='cmd-a1', workspace='testworkspace', region='ap1'
            )

    @pytest.mark.asyncio
    async def test_the_assignee_lane_tells_the_model_the_user_confirms(
        self, mock_http_client, mock_token_manager
    ):
        result = await self._execute(self._held(approval_lane='assignee'))

        assert result['status'] == 'pending_approval'
        assert result['category'] == 'COMMAND_AWAITING_APPROVAL'
        assert result['approvable_by_agent'] is False
        assert result['requires_human_approval'] is True
        assert result['approval_lane'] == 'assignee'
        assert result['command_id'] == 'cmd-a1'
        assert result['next_action'] == (
            'Tell the user now in one sentence that command cmd-a1 in testworkspace '
            'is waiting for the Work Session assignee to confirm in the Alpacon web '
            'console and you will continue automatically after approval. '
            'Call check_command_status now using next_tool_call. '
            'Repeat quietly while it carries wait_since. '
            'The user must confirm this command themselves in the Alpacon web '
            'console; you cannot confirm it. Retrieve '
            'the result with check_command_status. Do not re-run: a resubmission '
            'is held again and may double-execute the command.'
        )
        assert result['message'] == (
            "Command is waiting for the user's own confirmation. As this Work "
            "Session's assignee, the user must confirm it themselves in the "
            'Alpacon web console. It then runs automatically. The check_command_status tool '
            'reports progress and the result. Do not '
            'resubmit the command: a resubmission is held again and may '
            'double-execute the command.'
        )

    @pytest.mark.asyncio
    async def test_the_assignee_lane_carries_no_judgment_or_console_link(
        self, mock_http_client, mock_token_manager
    ):
        row = self._held(
            approval_lane='assignee',
            risk_score=42,
            reasoning='low confidence on the target',
        )

        result = await self._execute(row)

        text = json.dumps(result)
        assert 'console_url' not in result
        assert 'alpacon.io/commands' not in text
        assert 'low confidence on the target' not in text
        assert 'risk_score' not in text

    @pytest.mark.asyncio
    async def test_the_assignee_lane_carries_no_file_lane_hint(
        self, mock_http_client, mock_token_manager
    ):
        row = self._held(
            approval_lane='assignee',
            file_execution_suggestion={
                'path': '/opt/deploy.sh',
                'interpreter': '/bin/bash',
                'args': [],
            },
        )

        result = await self._execute(row)

        assert 'execute_file_suggestion' not in result
        assert 'approv' not in result['message'].lower()
        assert 'execute_file' not in result['message']

    @pytest.mark.asyncio
    @pytest.mark.parametrize('lane', [None, 'single_approver', 'auto_approve', ''])
    async def test_any_other_lane_keeps_the_approver_result(
        self, lane, mock_http_client, mock_token_manager
    ):
        baseline = await self._execute(self._held())
        fields = {} if lane is None else {'approval_lane': lane}

        result = await self._execute(self._held(**fields))

        assert result == baseline
        assert 'approval_lane' not in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize('lane', ['assignee', 'single_approver', None])
    async def test_check_command_status_matches_execute_command(
        self, lane, mock_http_client, mock_token_manager
    ):
        fields = {} if lane is None else {'approval_lane': lane}
        row = self._held(**fields)

        executed = await self._execute(row)
        checked = await self._check(row)

        # Only execute_command knows it sent a shell line, so the message's
        # file-lane hint is its own; every field the lane decides is shared.
        for key in (
            'status',
            'category',
            'requires_human_approval',
            'approvable_by_agent',
            'next_action',
            'command_id',
        ):
            assert checked[key] == executed[key]
        assert checked.get('approval_lane') == executed.get('approval_lane')
        assert checked['message'] in executed['message']

    @pytest.mark.asyncio
    async def test_a_changed_rule_says_sending_it_again_applies_the_current_rule(
        self, mock_http_client, mock_token_manager
    ):
        row = _rejected_row(
            rejection_cause='approval_rule_changed', rejection_gate='approval'
        )

        result = await self._execute(row)

        expected = (
            'The approval rule changed while the command waited, so it was closed '
            'without running. Sending it again applies the current rule, which may '
            'ask a different person to decide. Ask the user whether to send it again.'
        )
        assert result['status'] == 'error'
        assert result['rejection_cause'] == 'approval_rule_changed'
        assert result['rejection_hint'] == expected
        assert result['message'] == f'Command failed with status: rejected. {expected}'

    @pytest.mark.asyncio
    @pytest.mark.parametrize('lane', ['assignee', 'single_approver', None])
    async def test_a_held_command_carries_the_server_hint(
        self, lane, mock_http_client, mock_token_manager
    ):
        fields = {} if lane is None else {'approval_lane': lane}
        hint = 'Run the command on its own line first.'

        for read in (self._execute, self._check):
            plain = await read(self._held(**fields))
            hinted = await read(self._held(**fields, hint=hint))

            assert 'hint' not in plain
            assert hinted == {**plain, 'hint': hint}

    @pytest.mark.asyncio
    @pytest.mark.parametrize('lane', ['assignee', None])
    @pytest.mark.parametrize('hint', [None, '', '  ', ['Run it first.'], 7])
    async def test_a_missing_or_malformed_hint_changes_nothing(
        self, hint, lane, mock_http_client, mock_token_manager
    ):
        plain = await self._execute(self._held(approval_lane=lane))

        assert await self._execute(self._held(approval_lane=lane, hint=hint)) == plain
