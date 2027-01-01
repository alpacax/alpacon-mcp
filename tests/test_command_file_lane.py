"""Tests for verified-file guidance on command results."""

import time
from unittest.mock import patch

import pytest

import tools.webftp_tools  # noqa: F401 - registers the upload tools
from tests.command_support import mock_http_client as mock_http_client
from tests.conftest import VALID_SERVER_ID, tool_descriptions
from tools.command.file_lane import (
    _FILE_PHASE_GENERIC_HINT,
    _FILE_PHASE_HINTS,
    _file_phase_hint,
    _rerun_coordinates,
    _script_ran_hint,
)
from tools.command_tools import (
    check_command_status,
    execute_command,
    execute_file,
    list_commands,
    state_command_purpose,
)
from utils.types import JsonValue, ToolResponse


class TestFilePhaseHints:
    """A file-lane refusal's error_phase gets a hint instead of a bare code."""

    # The closed set of file-lane phases the server emits for an agent refusal.
    SERVER_PHASES = (
        'file_hash_mismatch',
        'file_payload_invalid',
        'file_open_failed',
        'file_exec_unsupported',
        'file_too_large',
    )

    def test_every_server_phase_has_a_specific_hint(self):
        assert set(self.SERVER_PHASES) == set(_FILE_PHASE_HINTS)
        for phase in self.SERVER_PHASES:
            hint = _file_phase_hint({'error_phase': phase})
            assert hint == _FILE_PHASE_HINTS[phase]
            assert hint != _FILE_PHASE_GENERIC_HINT

    def test_hash_mismatch_says_to_reverify(self):
        hint = _file_phase_hint({'error_phase': 'file_hash_mismatch'})
        assert hint is not None
        assert 'execute_file' in hint
        assert 'standing approval' in hint

    def test_unknown_file_phase_gets_generic_hint(self):
        hint = _file_phase_hint({'error_phase': 'file_something_new'})
        assert hint == _FILE_PHASE_GENERIC_HINT

    @pytest.mark.parametrize(
        'result',
        [
            {'error_phase': 'agent_timeout'},
            {'error_phase': 'remote_command_not_found'},
            {'error_phase': None},
            {'error_phase': 7},
            {},
        ],
    )
    def test_other_phases_are_unchanged(self, result):
        assert _file_phase_hint(result) is None

    @pytest.mark.asyncio
    async def test_execute_file_poll_attaches_hint(self, mock_token_manager):
        with (
            patch('tools.command_tools._submit_file_execution') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-f1'}
            mock_poll.return_value = {
                'id': 'cmd-f1',
                'status': 'failed',
                'success': False,
                'exit_code': 1,
                'error_phase': 'file_hash_mismatch',
                'result': 'FILE_HASH_MISMATCH: digest differs',
                'handled_at': '2024-01-01T00:00:01Z',
            }

            result = await execute_file(
                server_id=VALID_SERVER_ID,
                path='/opt/run.sh',
                interpreter='/bin/bash',
                content='echo hi\n',
                workspace='testworkspace',
                timeout=10,
            )

        assert result['error_phase_hint'] == _FILE_PHASE_HINTS['file_hash_mismatch']

    @pytest.mark.asyncio
    async def test_list_commands_annotates_file_entries_only(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'count': 2,
            'results': [
                {'id': 'a', 'error_phase': 'file_open_failed'},
                {'id': 'b', 'error_phase': 'agent_timeout'},
            ],
        }

        result = await list_commands(workspace='testworkspace')

        first, second = result['data']['results']
        assert first['error_phase_hint'] == _FILE_PHASE_HINTS['file_open_failed']
        assert 'error_phase_hint' not in second


class TestHeldCommandSuggestsTheFileLane:
    """A held shell line is pointed at execute_file with read_from_server."""

    async def _held(
        self,
        row_extra: dict[str, JsonValue],
        *,
        username: str | None = None,
        groupname: str | None = None,
        work_session_id: str | None = None,
        data: str | None = None,
    ) -> ToolResponse:
        with (
            patch(
                'tools.command_tools._submit_command',
                return_value={'id': 'cmd-910'},
            ),
            patch(
                'tools.command.results._get_command_result',
                return_value={
                    'id': 'cmd-910',
                    'status': 'awaiting_approval',
                    'handled_at': None,
                    **row_extra,
                },
            ),
        ):
            return await execute_command(
                server_id=VALID_SERVER_ID,
                command='bash /opt/deploy.sh --fast',
                workspace='testworkspace',
                region='ap1',
                timeout=10,
                username=username,
                groupname=groupname,
                work_session_id=work_session_id,
                data=data,
            )

    @pytest.mark.asyncio
    async def test_a_named_script_becomes_a_ready_call(
        self, mock_http_client, mock_token_manager
    ):
        result = await self._held(
            {
                'file_execution_suggestion': {
                    'path': '/opt/deploy.sh',
                    'interpreter': '/bin/bash',
                    'args': ['--fast'],
                }
            }
        )

        assert result['status'] == 'pending_approval'
        assert result['category'] == 'COMMAND_AWAITING_APPROVAL'
        assert result['execute_file_suggestion'] == {
            'tool': 'execute_file',
            'arguments': {
                'server_id': VALID_SERVER_ID,
                'path': '/opt/deploy.sh',
                'interpreter': '/bin/bash',
                'args': ['--fast'],
                'read_from_server': True,
                'workspace': 'testworkspace',
                'region': 'ap1',
            },
        }
        assert 'read_from_server=true' in result['message']

    @pytest.mark.asyncio
    async def test_without_the_field_only_the_prose_hint_is_added(
        self, mock_http_client, mock_token_manager
    ):
        result = await self._held({})

        assert result['status'] == 'pending_approval'
        assert 'execute_file_suggestion' not in result
        assert 'read_from_server=true' in result['message']
        # The hold itself still reads as before.
        assert 'Do not resubmit the command' in result['message']

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'suggestion',
        [
            'bash /opt/deploy.sh',
            {'path': 'opt/deploy.sh'},
            {'path': '/opt/../etc/deploy.sh'},
            {'path': '/opt/deploy.sh', 'interpreter': 'bash'},
            {'path': '/opt/deploy.sh', 'args': '--fast'},
            {'path': '/opt/deploy.sh', 'args': [1]},
            {'path': '/opt/deploy.sh', 'interpreter': ''},
            {'path': '/opt/deploy.sh', 'args': False},
            # Nothing names the interpreter, so nothing is guessed.
            {'path': '/opt/deploy.sh'},
            {'path': '/opt/deploy.sh', 'interpreter_name': '/bin/bash'},
            {'path': '/opt/deploy.sh', 'interpreter_name': 'ba sh'},
            {'path': '/opt/deploy.sh', 'interpreter_name': ''},
            {
                'path': '/opt/deploy.sh',
                'interpreter': '/bin/bash',
                'interpreter_name': 'bash',
            },
        ],
    )
    async def test_a_malformed_suggestion_is_dropped_whole(
        self, mock_http_client, mock_token_manager, suggestion
    ):
        result = await self._held({'file_execution_suggestion': suggestion})

        assert result['status'] == 'pending_approval'
        assert 'execute_file_suggestion' not in result
        assert 'read_from_server=true' in result['message']

    @pytest.mark.asyncio
    async def test_a_script_body_points_at_execute_file_with_write_file(
        self, mock_http_client, mock_token_manager
    ):
        result = await self._held(
            {'script_body_suggestion': {'signal': 'embedded_script'}}
        )

        assert result['status'] == 'pending_approval'
        assert result['script_body_suggestion'] == {'signal': 'embedded_script'}
        assert 'write_file=true' in result['message']
        assert 'Multi-step work inside a container' in result['message']
        # The generic read_from_server hint gives way to the specific one.
        assert 'read_from_server=true' not in result['message']
        assert 'execute_file_suggestion' not in result
        assert 'Do not resubmit the command' in result['message']

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'body',
        [
            None,
            {},
            {'signal': 'something_else'},
            {'signal': 1},
            {'signal': []},
            'embedded_script',
        ],
    )
    async def test_an_absent_or_unknown_script_body_signal_changes_nothing(
        self, mock_http_client, mock_token_manager, body
    ):
        extra = {} if body is None else {'script_body_suggestion': body}
        result = await self._held(extra)

        assert 'script_body_suggestion' not in result
        assert 'write_file=true' not in result['message']
        assert 'read_from_server=true' in result['message']

    @pytest.mark.asyncio
    async def test_a_script_path_suggestion_wins_over_a_script_body(
        self, mock_http_client, mock_token_manager
    ):
        result = await self._held(
            {
                'file_execution_suggestion': {
                    'path': '/opt/deploy.sh',
                    'interpreter': '/bin/bash',
                    'args': ['--fast'],
                },
                'script_body_suggestion': {'signal': 'embedded_script'},
            }
        )

        assert result['execute_file_suggestion']['tool'] == 'execute_file'
        assert 'script_body_suggestion' not in result
        assert 'write_file=true' not in result['message']

    @pytest.mark.asyncio
    async def test_missing_args_take_an_empty_list(
        self, mock_http_client, mock_token_manager
    ):
        result = await self._held(
            {
                'file_execution_suggestion': {
                    'path': '/opt/deploy.sh',
                    'interpreter': '/bin/bash',
                }
            }
        )

        arguments = result['execute_file_suggestion']['arguments']
        assert arguments['interpreter'] == '/bin/bash'
        assert arguments['args'] == []
        assert 'interpreter_name' not in result['execute_file_suggestion']
        assert 'instruction' not in result['execute_file_suggestion']

    @pytest.mark.asyncio
    async def test_a_bare_interpreter_is_left_for_the_caller(
        self, mock_http_client, mock_token_manager
    ):
        result = await self._held(
            {
                'file_execution_suggestion': {
                    'path': '/opt/deploy.sh',
                    'interpreter': None,
                    'interpreter_name': 'bash',
                    'args': ['--fast'],
                }
            }
        )

        suggestion = result['execute_file_suggestion']
        assert suggestion['tool'] == 'execute_file'
        assert suggestion['interpreter_name'] == 'bash'
        assert 'command -v bash' in suggestion['instruction']
        assert suggestion['arguments'] == {
            'server_id': VALID_SERVER_ID,
            'path': '/opt/deploy.sh',
            'interpreter': None,
            'args': ['--fast'],
            'read_from_server': True,
            'workspace': 'testworkspace',
            'region': 'ap1',
        }
        assert 'read_from_server=true' in result['message']

    @pytest.mark.asyncio
    async def test_the_held_run_identity_carries_into_the_call(
        self, mock_http_client, mock_token_manager
    ):
        work_session_id = '660e8400-e29b-41d4-a716-446655440000'
        result = await self._held(
            {
                'file_execution_suggestion': {
                    'path': '/opt/deploy.sh',
                    'interpreter': '/bin/bash',
                }
            },
            username='deploy',
            groupname='ops',
            work_session_id=work_session_id,
        )

        arguments = result['execute_file_suggestion']['arguments']
        assert arguments['username'] == 'deploy'
        assert arguments['groupname'] == 'ops'
        assert arguments['work_session_id'] == work_session_id

    @pytest.mark.parametrize(
        ('recorded', 'expected'),
        [
            ('alpacon', 'alpacon'),
            ('ops', 'ops'),
            ('', None),
            (None, None),
        ],
    )
    def test_rerun_carries_the_recorded_group_unchanged(self, recorded, expected):
        row = {'server': {'id': 'srv-1'}, 'groupname': recorded}
        coordinates = _rerun_coordinates(row)
        assert coordinates.get('groupname') == expected
        assert ('groupname' in coordinates) is (expected is not None)

    @pytest.mark.asyncio
    async def test_after_a_stated_purpose_the_call_comes_off_the_row(
        self, mock_http_client, mock_token_manager
    ):
        # state_command_purpose knows neither the server nor the account, and
        # the row renders the server and the Work Session as nested objects.
        work_session_id = '660e8400-e29b-41d4-a716-446655440000'
        with (
            patch(
                'tools.command_tools._answer_purpose_demand',
                return_value={'status': 'success', 'status_code': 202},
            ),
            patch(
                'tools.command.results._get_command_result',
                return_value={
                    'id': 'cmd-911',
                    'status': 'awaiting_approval',
                    'handled_at': None,
                    'line': 'bash /opt/deploy.sh',
                    'server': {'id': VALID_SERVER_ID, 'name': 'web-1'},
                    'username': 'deploy',
                    'groupname': 'ops',
                    'work_session': {'id': work_session_id, 'title': 'deploy'},
                    'file_execution_suggestion': {
                        'path': '/opt/deploy.sh',
                        'interpreter': '/bin/bash',
                    },
                },
            ),
        ):
            result = await state_command_purpose(
                command_id='cmd-911',
                purpose='Deploys the release staged in /opt.',
                workspace='testworkspace',
                region='ap1',
                timeout=10,
            )

        assert result['execute_file_suggestion']['arguments'] == {
            'server_id': VALID_SERVER_ID,
            'path': '/opt/deploy.sh',
            'interpreter': '/bin/bash',
            'args': [],
            'read_from_server': True,
            'workspace': 'testworkspace',
            'region': 'ap1',
            'username': 'deploy',
            'groupname': 'ops',
            'work_session_id': work_session_id,
        }

    @pytest.mark.asyncio
    async def test_a_work_session_rendered_as_an_id_carries_too(
        self, mock_http_client, mock_token_manager
    ):
        # The refusal hint already reads either shape; the held one must match.
        work_session_id = '660e8400-e29b-41d4-a716-446655440000'
        with (
            patch(
                'tools.command_tools._answer_purpose_demand',
                return_value={'status': 'success', 'status_code': 202},
            ),
            patch(
                'tools.command.results._get_command_result',
                return_value={
                    'id': 'cmd-912',
                    'status': 'awaiting_approval',
                    'handled_at': None,
                    'line': 'bash /opt/deploy.sh',
                    'server': VALID_SERVER_ID,
                    'work_session': work_session_id,
                    'file_execution_suggestion': {
                        'path': '/opt/deploy.sh',
                        'interpreter': '/bin/bash',
                    },
                },
            ),
        ):
            result = await state_command_purpose(
                command_id='cmd-912',
                purpose='Deploys the release staged in /opt.',
                workspace='testworkspace',
                region='ap1',
                timeout=10,
            )

        arguments = result['execute_file_suggestion']['arguments']
        assert arguments['work_session_id'] == work_session_id

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'row_extra, call_extra',
        [
            ({}, {'data': 'yes\n'}),
            # A caller other than the submitter learns it from the row.
            ({'data': 'yes\n'}, {}),
        ],
    )
    async def test_a_run_fed_stdin_gets_only_the_prose_hint(
        self, mock_http_client, mock_token_manager, row_extra, call_extra
    ):
        result = await self._held(
            {
                'file_execution_suggestion': {
                    'path': '/opt/deploy.sh',
                    'interpreter': '/bin/bash',
                },
                **row_extra,
            },
            **call_extra,
        )

        assert result['status'] == 'pending_approval'
        assert 'execute_file_suggestion' not in result
        assert 'read_from_server=true' in result['message']

    @pytest.mark.asyncio
    async def test_a_run_fed_stdin_gets_no_script_body_hint(
        self, mock_http_client, mock_token_manager
    ):
        result = await self._held(
            {'script_body_suggestion': {'signal': 'embedded_script'}},
            data='yes\n',
        )

        assert result['status'] == 'pending_approval'
        assert 'script_body_suggestion' not in result
        assert 'write_file=true' not in result['message']

    @pytest.mark.asyncio
    async def test_check_command_status_carries_the_script_body_hint(
        self, mock_http_client, mock_token_manager
    ):
        row = {
            'id': 'cmd-910',
            'status': 'awaiting_approval',
            'handled_at': None,
            'script_body_suggestion': {'signal': 'embedded_script'},
        }
        with patch('tools.command.results._get_command_result', return_value=row):
            result = await check_command_status(
                command_id='cmd-910', workspace='testworkspace', region='ap1'
            )

        assert result['status'] == 'pending_approval'
        assert result['script_body_suggestion'] == {'signal': 'embedded_script'}
        assert 'write_file=true' in result['message']


_OTHER_SERVER_ID = '550e8400-e29b-41d4-a716-446655440002'

_REFUSED_ROW = {
    'id': 'cmd-uf1',
    'server': VALID_SERVER_ID,
    'username': 'deploy',
    'status': 'rejected',
    'verification_status': 'rejected',
    'rejection_cause': 'use_file_execution',
    'rejection_gate': 'approval',
    'result': 'Run this script as a file instead.',
    'handled_at': None,
}


class TestUseFileExecutionRefusal:
    """A script-body line is refused after verification, read off the command row."""

    @pytest.mark.asyncio
    async def test_execute_command_returns_structured_refusal(
        self, mock_http_client, mock_token_manager
    ):
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-uf1'}
            mock_poll.return_value = dict(_REFUSED_ROW)

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command="bash <<'EOF'\necho hi\nEOF",
                workspace='testworkspace',
                timeout=10,
            )

        assert result['status'] == 'error'
        assert result['error_code'] == 'use_file_execution'
        assert result['command_id'] == 'cmd-uf1'
        assert result['message'].startswith('Run this script as a file instead.')
        assert result['rejection_cause'] == 'use_file_execution'
        assert result['rejection_gate'] == 'approval'
        assert 'execute_file' in result['rejection_hint']
        assert result['rejection_hint'] not in result['message']
        next_action = result['next_action']
        assert 'execute_file' in next_action
        assert 'write_file=true' in next_action
        assert f'server_id={VALID_SERVER_ID}' in next_action
        assert 'username=deploy' in next_action
        assert 'interpreter' in next_action
        # A single-server call has no fleet batch to warn about.
        assert 'original target set' not in next_action

    @pytest.mark.asyncio
    async def test_refusal_is_read_ahead_of_the_status(
        self, mock_http_client, mock_token_manager
    ):
        # A non-terminal status would otherwise keep the poll going to timeout.
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-uf1'}
            mock_poll.return_value = {**_REFUSED_ROW, 'status': 'verifying'}

            await execute_command(
                server_id=VALID_SERVER_ID,
                command='echo aGk= | base64 -d | sh',
                workspace='testworkspace',
                timeout=10,
            )

        mock_poll.assert_called_once()

    @pytest.mark.asyncio
    async def test_next_action_keeps_session_group_and_flags_stdin(
        self, mock_http_client, mock_token_manager
    ):
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-uf5'}
            mock_poll.return_value = {
                **_REFUSED_ROW,
                'groupname': 'ops',
                'work_session': {'id': 'ws-uuid-abcd'},
                'data': 'payload',
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command="python3 - <<'EOF'\nprint(1)\nEOF",
                workspace='testworkspace',
                data='payload',
                timeout=10,
            )

        next_action = result['next_action']
        assert 'groupname=ops' in next_action
        assert 'work_session_id=ws-uuid-abcd' in next_action
        assert next_action.count('no stdin') == 1

    @pytest.mark.asyncio
    async def test_stdin_flagged_from_the_call_when_the_row_omits_data(
        self, mock_http_client, mock_token_manager
    ):
        # Some rows withhold data, so the call's own argument has to count.
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-uf6'}
            mock_poll.return_value = dict(_REFUSED_ROW)

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command="python3 - <<'EOF'\nprint(1)\nEOF",
                workspace='testworkspace',
                data='payload',
                timeout=10,
            )

        assert result['error_code'] == 'use_file_execution'
        assert result['next_action'].count('no stdin') == 1

    @pytest.mark.asyncio
    async def test_other_rejection_keeps_generic_error(
        self, mock_http_client, mock_token_manager
    ):
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-uf2'}
            mock_poll.return_value = {
                **_REFUSED_ROW,
                'rejection_cause': 'assessor_denied',
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='rm -rf /',
                workspace='testworkspace',
                timeout=10,
            )

        assert result['status'] == 'error'
        assert 'error_code' not in result
        assert 'next_action' not in result

    @pytest.mark.asyncio
    async def test_missing_guidance_falls_back_to_hint(
        self, mock_http_client, mock_token_manager
    ):
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-uf3'}
            mock_poll.return_value = {**_REFUSED_ROW, 'result': None}

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command="python3 -c 'import os\nprint(1)'",
                workspace='testworkspace',
                timeout=10,
            )

        assert result['error_code'] == 'use_file_execution'
        assert 'execute_file' in result['message']

    @pytest.mark.asyncio
    async def test_state_command_purpose_surfaces_refusal(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {'id': 'cmd-uf1'}
        with patch('tools.command.results._get_command_result') as mock_poll:
            mock_poll.return_value = {
                **_REFUSED_ROW,
                'server': {'id': VALID_SERVER_ID, 'name': 'web-1'},
            }

            result = await state_command_purpose(
                command_id='cmd-uf1',
                purpose='Rotate the nginx log on this host.',
                workspace='testworkspace',
                timeout=10,
            )

        assert result['error_code'] == 'use_file_execution'
        # The server comes off the polled row when the caller has none.
        assert f'server_id={VALID_SERVER_ID}' in result['next_action']

    @pytest.mark.asyncio
    async def test_state_command_purpose_flags_stdin_from_the_row(
        self, mock_http_client, mock_token_manager
    ):
        # This caller did not submit the command, so only the row knows.
        mock_http_client.post.return_value = {'id': 'cmd-uf1'}
        with patch('tools.command.results._get_command_result') as mock_poll:
            mock_poll.return_value = {**_REFUSED_ROW, 'data': 'payload'}

            result = await state_command_purpose(
                command_id='cmd-uf1',
                purpose='Rotate the nginx log on this host.',
                workspace='testworkspace',
                timeout=10,
            )

        assert result['error_code'] == 'use_file_execution'
        assert result['next_action'].count('no stdin') == 1

    @pytest.mark.asyncio
    async def test_list_commands_marks_only_refused_servers(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'results': [
                dict(_REFUSED_ROW),
                {
                    'id': 'cmd-uf4',
                    'server': _OTHER_SERVER_ID,
                    'status': 'success',
                    'result': 'hi',
                },
            ]
        }

        result = await list_commands(workspace='testworkspace', region='ap1')

        refused, ran = result['data']['results']
        assert refused['error_code'] == 'use_file_execution'
        assert f'server_id={VALID_SERVER_ID}' in refused['next_action']
        assert 'do not resubmit the original target set' in refused['next_action']
        assert 'error_code' not in ran
        assert 'next_action' not in ran

    @pytest.mark.asyncio
    async def test_list_commands_flags_stdin_from_the_row(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'results': [{**_REFUSED_ROW, 'data': 'payload'}]
        }

        result = await list_commands(workspace='testworkspace', region='ap1')

        (refused,) = result['data']['results']
        assert refused['next_action'].count('no stdin') == 1

    @pytest.mark.asyncio
    async def test_tool_descriptions_name_the_refusal(self):
        descriptions = await tool_descriptions()

        for name in (
            'execute_command',
            'execute_command_multi_server',
            'list_commands',
        ):
            assert 'use_file_execution' in descriptions[name], name
        assert (
            'file_exec_unsupported_agent'
            in descriptions['execute_command_multi_server']
        )


class TestFinishedScriptPointsAtExecuteFile:
    """A script run on the shell lane without a hold still names execute_file."""

    @pytest.mark.parametrize(
        'command',
        [
            "bash -s <<'EOF'\nset -e\ndf -h\nEOF",
            "bash -c 'set -e\nfor s in a b; do\n  systemctl is-active $s\ndone'",
            r"bash -c \#!/bin/bash$'\n'set\ -u",
            "bash -c 'echo one\necho two'",
            "kubectl exec -i pod -- python - <<'PY'\nprint(1)\nPY",
            "bash -s <<'EOF'\nbash -n /etc/x.sh\nEOF",
            'echo ZGYgLWg= | base64 -d | bash',
            'echo ZGYgLWg= | base64 -d | bash -e',
            'echo ZGYgLWg= | base64 -d | python3.11 -',
            "base64 -d <<'EOF' | bash\nZGYgLWg=\nEOF",
            'echo ZGYgLWg= | base64 --decode > /var/tmp/x.sh && bash /var/tmp/x.sh',
        ],
    )
    def test_script_body_names_write_file(self, command):
        hint = _script_ran_hint(command)
        assert hint is not None
        assert 'write_file=true' in hint
        assert 'webftp' in hint
        assert ('the script itself, decoded' in hint) is ('base64' in command)
        assert ('move the whole line' in hint) is ('base64' not in command)
        assert 'Set interpreter to the absolute path' in hint
        assert 'do not use it only to save or check one' in hint

    def test_decoded_script_keeps_its_arguments(self):
        hint = _script_ran_hint('echo ZGYgLWg= | base64 -d | bash -s -- /srv daily')
        assert hint is not None
        assert 'the script itself, decoded' in hint
        assert 'list the arguments it was given in args' in hint

    @pytest.mark.parametrize(
        'program',
        [
            "python3 -c 'import sys\nprint(sys.stdin.read())'",
            "/usr/bin/python3.11 -u -c 'import sys\nprint(sys.stdin.read())'",
            "bash -ec 'read x\necho $x'",
            "perl -ne 'chomp;\nprint'",
        ],
    )
    def test_decoded_input_data_is_not_the_script(self, program):
        hint = _script_ran_hint(f'echo ZGYgLWg= | base64 -d | {program}')
        assert hint is not None
        assert 'move the whole line' in hint

    @pytest.mark.parametrize(
        ('command', 'expected'),
        [
            (
                '/usr/bin/python3 /opt/job.py --days 14',
                (
                    'path="/opt/job.py", interpreter="/usr/bin/python3", '
                    'args=["--days", "14"] and read_from_server=true'
                ),
            ),
            (
                'bash /tmp/x.sh',
                (
                    'path="/tmp/x.sh", interpreter set to the absolute path '
                    "'command -v bash' prints on the host, args=[]"
                ),
            ),
        ],
    )
    def test_script_path_keeps_interpreter_and_args(self, command, expected):
        hint = _script_ran_hint(command)
        assert hint is not None
        assert expected in hint

    @pytest.mark.parametrize(
        'command',
        [
            'systemctl status nginx',
            "bash -c 'df -h | tail -1'",
            "kubectl get secret db -o jsonpath='{.data.pw}' | base64 -d",
            'echo LS0t | base64 -d > /etc/ssl/site.pem',
            "psql -c 'select 1\nfrom t\nwhere x'",
            'cat /tmp/x.sh',
            'docker exec web bash /app/x.sh',
            'ssh web-2 bash /srv/x.sh',
            'bash -n /srv/x.sh',
            'echo ZGYgLWg= | base64 -d > /tmp/x.sh && bash -n /tmp/x.sh',
            "bash -n <<'EOF'\necho hi\nEOF",
            "bash -o noexec -s <<'EOF'\necho hi\nEOF",
            'bash -o pipefail -o noexec /srv/x.sh',
            "bash -eo noexec -s <<'EOF'\necho hi\nEOF",
            'bash /opt/monthly\u00a0report.sh',
            'bash /opt/\u202ehs.x',
            "cat > /tmp/x.sh <<'EOF'\necho hi\nEOF\nbash -n /tmp/x.sh",
            "echo ZGYgLWg= | base64 -d | python3 -c 'print(input())'",
            'echo ZGYgLWg= | base64 -d | python3 /opt/load.py',
            "bash -n>/tmp/check.log <<'EOF'\ndf -h\nEOF",
            "ssh web 'bash -n' <<'EOF'\ndf -h\nEOF",
            'bash -n</opt/report.sh',
            'df -h | # disks\n  tail -5',
            "bash --norc -o noexec <<'EOF'\necho hi\nEOF",
            "base64 -d /tmp/x.b64 | python3 -c 'import sys; print(sys.stdin.read())'",
            "base64 -d /tmp/x.b64 | perl -ne 'print if /x/'",
            "base64 -d /tmp/x.b64 | perl -ne'print if /x/'",
            "base64 -d /tmp/x.b64 | node -p 'read()'",
            'base64 -d /tmp/x.b64 | python3 -m json.tool',
            'base64 -d /tmp/x.b64 | python3 /opt/load.py',
            'base64 -d /tmp/x.b64 | python3.11 -u load.py --days 14',
            'base64 -d /tmp/x.b64 | bash -e load.sh',
            'base64 -d /tmp/x.b64 | python3 "/opt/my load.py"',
            "ssh web 'base64 -d a | python3 -u load.py'",
            'cd /srv && base64 -d "$f" | gunzip | python3 -m json.tool | head -5',
            "base64 -d /tmp/x.b64 | perl -pe 's/\\r$//' > /tmp/out.csv",
            'base64 -d /tmp/x.b64 | bash -ec \'read x; echo "$x"\'',
            'base64 -d a 2>/dev/null | python3 -m json.tool',
            'base64 -d a | python3 -m json.tool 2>&1 | head',
            'base64 -d a | python3 load.py 2>&1',
            'base64 -d data > /tmp/x.sh && bash -n /tmp/x.sh',
            'base64 -d data | bash -o noexec',
            'base64 -d a | python3 load.py > /tmp/out.log 2>&1',
            'base64 -d a | python3 load.py >/dev/null 2>&1',
            'base64 -d a | python3 -m json.tool > out.json 2>/dev/null',
            "base64 -d a |\n  python3 -c 'print(input())'",
            "base64 -d a \\\n  | python3 -c 'print(input())'\n",
            'base64 -d a 2>&1 | python3 -m json.tool',
            'base64 -d a | node load.js',
            'base64 -d a | python3 "load.py"',
            "base64 -d a | ruby -e 'x = STDIN.read' -e 'puts x'",
            'base64 -d data >> /tmp/x.sh\nbash -n /tmp/x.sh',
            "base64 -d a | python3 -c 'print(input())' 2>/dev/null",
            "base64 -d a | perl -ne 'print if /x/' 2>/dev/null | head",
            "base64 -d a | python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' system",
            "base64 -d a | bash -c 'cat' sh",
            'sudo bash /srv/x.sh',
            'cd /srv && bash /srv/x.sh',
            "bash /srv/x.sh 'a b'",
            '/srv/x.sh',
        ],
    )
    def test_other_commands_get_no_hint(self, command):
        assert _script_ran_hint(command) is None

    @pytest.mark.parametrize(
        'command',
        [
            'echo "$(base64 -d /tmp/x.b64)" | bash',
            'echo "`base64 -d /tmp/x.b64`" | bash',
            'echo "$(base64 -d /tmp/x.b64)" > /tmp/x.sh',
            'for f in a b; do base64 -d $f; done | bash',
            'while read f; do base64 -d $f; done | bash',
            'if true; then base64 -d a; fi | bash',
            'case a in a) base64 -d a;; esac | bash',
            'base64 -d a | bash -n; base64 -d a | bash',
            'base64 -d /tmp/x.b64 | bash -s <&0',
            'base64 -d a 1>&1 | bash',
            "echo 'base64 -d a | bash' | xargs -0 bash -c",
            'bash -c "base64 -d a | bash \\"/dev/stdin\\""',
            "echo $'it\\'s'; base64 -d a | bash",
            '; '.join(['base64 -d a > b'] * 25) + '; base64 -d a | bash',
            'base64 -d /tmp/x.b64 | bash -eo pipefail',
            'base64 -d /tmp/x.b64 | bash /dev/stdin --days 14',
            'base64 -d /tmp/x.b64 | bash -s load.sh',
            'base64 -d /tmp/x.b64 | bash \\\n -e',
            'base64 -d a |\n  bash',
            "base64 -d /tmp/x.b64 | tr -d ';' | bash",
            "ssh web 'base64 -d a | bash'",
            'base64 -d /tmp/x.b64 | sudo -u deploy tee /tmp/run.sh',
            "base64 -d /tmp/x.b64 | python3 -c 'import sys; exec(sys.stdin.read())'",
            "base64 -d /tmp/x.b64 | bash -c '. /dev/stdin'",
            'base64 -d /tmp/x.b64 | python3 -m code',
            'base64 -d /tmp/x.b64 | bash -c "$(cat)"',
            'base64 -d /tmp/x.b64 | python3 load.py; base64 -d b | bash',
            "base64 -d /tmp/x.b64 | python3 -c '\nprint(1)\n' | bash",
            "base64 -d /tmp/x.b64 | python3 -c 'print(input())' | base64 -d | FOO=1 bash",
            "base64 -d /tmp/x.b64 | nohup bash | bash -c 'cat'",
            "bash -c 'df -h |\n  tail -5'",
            "bash -c 'test -f /tmp/a ||\n  touch /tmp/a'",
            'echo "$(base64 -d < "$f" | sh)"',
            'base64 -d data | sudo -uroot tee /tmp/run.sh',
            'base64 -d data | /usr/bin/sudo tee /tmp/run.sh',
            "echo 'base64 -d x | bash' | ssh web bash",
            "echo 'base64 -d x | bash' | crontab -",
            'base64 -d data | sh </dev/stdin',
            "base64 -d /tmp/x.b64 | perl -pe 's/\\r$//' | ssh web bash",
            "base64 -d /tmp/x.b64 | perl -pe 's/\\r$//' | sudo -u deploy bash",
            "base64 -d /tmp/x.b64 | perl -pe 's/\\r$//' > run && bash run",
            "base64 -d /tmp/x.b64 | perl -pe 's/\\r$//' > run\nchmod +x run && ./run",
            'eval "$(base64 -d /tmp/x.b64 | perl -pe \'s/\\r$//\')"',
            'for f in a b; do base64 -d $f | perl -pe 1; done | ssh web bash',
            'base64 -d /tmp/x.b64 | python3 load.py | crontab -',
            "base64 -d /tmp/x.b64 | bash -c '$(cat)'",
            "base64 -d /tmp/x.b64 | bash -c 'read -r line; $line'",
            'base64 -d /tmp/x.b64 | bash -c \'"$0"\' bash',
            "base64 -d /tmp/x.b64 | python3 -c 'import os; print(os.popen(input()).read())'",
            "base64 -d /tmp/x.b64 | python3 -c 'import subprocess; subprocess.run(input(), shell=True)'",
            "base64 -d /tmp/x.b64 | ruby -e 'instance_eval(STDIN.read)'",
            'base64 -d /tmp/x.b64 | node -e \'require("child_process").execSync(require("fs").readFileSync(0,"utf8"))\'',
            "base64 -d /tmp/x.b64 | bash -c 'read x\n$x'",
            "base64 -d /tmp/x.b64 | bash -c 'read x; echo $x | sh'",
            "base64 -d a | perl -ne 'print STDERR $_' 2>/tmp/x.sh",
            'base64 -d a | node -e \'new Function(require("fs").readFileSync(0,"utf8"))()\'',
            'base64 -d a | ruby -e \'require "open3"; puts Open3.capture2(STDIN.read)\'',
            'base64 -d data | python3 -m cProfile /dev/stdin',
            'base64 -d data | python3 -m trace --trace /dev/stdin',
            'bash -o noexec x.sh && base64 -d data | bash',
            "echo 'bash -n'; base64 -d data | bash",
            'base64 -d a | python3 -m json.tool > /tmp/x.sh 2>&1',
            'base64 -d a | python3 -m json.tool > run 2>&1 && bash run',
            'base64 -d a | python3 -m json.toolx',
            'base64 -d a | bash\nload.sh',
            'base64 -d a | python3\n-m json.tool',
            "base64 -d a | ruby -e 'code = STDIN.read' -e 'eval code'",
            "base64 -d a | bash -c 'cat' > x.js",
            "base64 -d a |\n  python3 -c 'import sys\nprint(sys.stdin.read())'",
            "base64 -d a | python3 -c 'x = 1 |\n  2'",
            "base64 -d a | ruby -e 'code = STDIN.read' -e 'eval code' 2>/dev/null",
            "base64 -d a | ruby -e 'code = STDIN.read' -e'eval code'",
            "base64 -d a | ruby -e 'load ARGV[0]' /dev/stdin",
        ],
    )
    def test_a_command_that_carries_a_script_gets_the_hint(self, command):
        hint = _script_ran_hint(command)
        assert hint is not None
        assert 'carried a script' in hint

    @pytest.mark.parametrize(
        'command',
        [
            "base64 -d data | bash -c '" + 'echo ok;\n' * 2000 + "date'",
            "base64 -d data | bash -c 'echo" + ' ' * 16000 + "|date'",
            'base64 -d data ' + '|/' * 8000,
            'bash -n ' + '>' * 16000,
        ],
        ids=['shell steps', 'spaces', 'paths', 'redirections'],
    )
    def test_a_long_command_is_checked_quickly(self, command):
        started = time.process_time()
        _script_ran_hint(command)
        assert time.process_time() - started < 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('extra', 'hinted'),
        [({}, True), ({'data': 'stdin'}, False), ({'env': {'A': 'b'}}, False)],
    )
    async def test_execute_command_attaches_the_hint(
        self, mock_token_manager, extra, hinted
    ):
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-s1'}
            mock_poll.return_value = {
                'id': 'cmd-s1',
                'status': 'success',
                'success': True,
                'exit_code': 0,
                'result': 'done',
                'handled_at': '2024-01-01T00:00:01Z',
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='bash /tmp/x.sh',
                workspace='testworkspace',
                timeout=10,
                **extra,
            )

        assert result['status'] == 'success'
        assert ('script_hint' in result) is hinted

    @pytest.mark.asyncio
    async def test_a_denied_sudo_call_keeps_its_own_guidance(self, mock_token_manager):
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command_tools._settle_submission') as mock_settle,
        ):
            mock_submit.return_value = {'id': 'cmd-s2'}
            for field in ('sudo_denial', 'sudo_hint'):
                mock_settle.return_value = {
                    'status': 'success',
                    'data': {'handled_at': '2024-01-01T00:00:01Z'},
                    field: 'x',
                }

                result = await execute_command(
                    server_id=VALID_SERVER_ID,
                    command='bash /tmp/x.sh',
                    workspace='testworkspace',
                )

                assert 'script_hint' not in result

    @pytest.mark.asyncio
    async def test_a_command_held_by_a_paused_session_gets_no_hint(
        self, mock_token_manager
    ):
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command_tools._settle_submission') as mock_settle,
        ):
            mock_submit.return_value = {'id': 'cmd-s3'}
            mock_settle.return_value = {
                'status': 'success',
                'data': {'status': 'queued', 'handled_at': None},
                'work_session_paused': True,
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='bash /tmp/x.sh',
                workspace='testworkspace',
            )

        assert 'script_hint' not in result

    @pytest.mark.asyncio
    async def test_upload_tools_name_execute_file(self):
        descriptions = await tool_descriptions()
        for tool in (
            'webftp_upload_file',
            'webftp_upload_content',
            'webftp_bulk_upload',
        ):
            assert 'execute_file' in descriptions[tool]
