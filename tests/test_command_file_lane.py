"""Tests for verified-file guidance on command results."""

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
            "ssh web 'base64 -d /tmp/d | python3 -E'",
            'echo ZGYgLWg= | base64 -d | python3.11 -',
            'echo ZGYgLWg= | base64 -d | bash -s -- 3</tmp/f',
            'echo ZGYgLWg= | base64 -d | bash -seuo pipefail -- staging',
            'echo ZGYgLWg= | base64 -d | bash -e>/tmp/check.log 2>&1',
            'echo ZGYgLWg= | base64 -d | node -p --no-warnings',
            'echo ZGYgLWg= | base64 -d | bash # run deployment',
            'echo ZGYgLWg= | base64 -d | bash 2>/dev/null -e',
            'echo ZGYgLWg= | base64 -d | node -p>/tmp/result.txt',
            'echo ZGYgLWg= | base64 -d | bash >/tmp/out>/tmp/result.txt',
            "ssh web 'base64 -d /tmp/d | node -p' > /tmp/result.txt",
            "ssh web 'base64 -d /tmp/d | python3 -u' | tee /tmp/log",
            "echo ZGYgLWg= | base64 -d | python3 -W 'ignore::DeprecationWarning' -",
            'echo ZGYgLWg= | base64 -d | bash -eo pipefail',
            'echo ZGYgLWg= | base64 -d | bash /dev/stdin --days 14',
            'echo ZGYgLWg= | base64 -d | bash --noprofile --norc',
            'echo ZGYgLWg= | base64 -d | python3 -X utf8=1 -',
            'echo ZGYgLWg= | base64 -d | node -p',
            'echo ZGYgLWg= | base64 -d | gunzip > /tmp/x.sh',
            'echo ZGYgLWg= | base64 -d | sudo /usr/bin/tee /tmp/x.sh',
            "base64 -d <<'EOF' | bash\nZGYgLWg=\nEOF",
            "base64 -d <<'EOF' | bash -e>/tmp/check.log 2>&1\nZGYgLWg=\nEOF",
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
            'echo ZGYgLWg= | base64 -d | bash -eo pipefail -- staging',
            'echo ZGYgLWg= | base64 -d | bash -n>/tmp/check.log 2>&1',
            "base64 -d <<'EOF' | bash -n>/tmp/check.log 2>&1\nZGYgLWg=\nEOF",
            "bash -n>/tmp/check.log <<'EOF'\ndf -h\nEOF",
            "ssh web 'bash -n' <<'EOF'\ndf -h\nEOF",
            'bash -n</opt/report.sh',
            'echo ZGYgLWg= | base64 -d | bash - load',
            'echo ZGYgLWg= | base64 -d | perl -c',
            'echo ZGYgLWg= | base64 -d | python3 2>/dev/null -m json.tool',
            'echo ZGYgLWg= | base64 -d | python3 >/tmp/out 2>&1 load.py',
            'echo ZGYgLWg= | base64 -d | node --eval=1',
            'echo ZGYgLWg= | base64 -d | bash < /opt/run',
            'echo ZGYgLWg= | base64 -d | bash -- load',
            "echo ZGYgLWg= | base64 -d | bash -o pipefail -c 'cat'",
            "echo ZGYgLWg= | base64 -d | python3 -W ignore -c 'print(input())'",
            'echo ZGYgLWg= | base64 -d | python3 -m json.tool',
            'echo ZGYgLWg= | base64 -d | bash -e load',
            'echo ZGYgLWg= | base64 -d | python3 "/opt/my load.py"',
            "echo ZGYgLWg= | base64 -d | perl -ne'print if /x/'",
            'echo ZGYgLWg= | base64 -d | perl -W load.pl',
            'echo ZGYgLWg= | base64 -d | python3 render.py > /tmp/result.py',
            "echo ZGYgLWg= | base64 -d | python3 -c 'print(input())' | bash",
            "echo ZGYgLWg= | base64 -d |\n  python3 -c 'print(input())'",
            "echo ZGYgLWg= | base64 -d | node -p '\n  read()\n'",
            'df -h | # disks\n  tail -5',
            "echo ZGYgLWg= | base64 -d | python3 2>/dev/null -c 'print(input())'",
            "echo ZGYgLWg= | base64 -d | bash -sc 'tr a-z A-Z'",
            'echo ZGYgLWg= | base64 -d | node --eval=process.stdin',
            "echo ZGYgLWg= | base64 -d | grep ';' | python3 render.py",
            'base64 -d /tmp/x.b64 | tee /dev/null # from run.sh',
            'base64 -d /tmp/x.b64 | bash -e</dev/null',
            'base64 -d /tmp/x.b64 | sudo -u deploy bash /srv/load.sh',
            "bash --norc -o noexec <<'EOF'\necho hi\nEOF",
            'echo ready # base64 -d /tmp/x.b64 | sudo -u deploy bash',
            "printf '%s\\n' 'base64 -d /tmp/x.b64 | sudo -u deploy bash'",
            'ssh web \'echo "base64 -d /tmp/x.b64 | bash"\'',
            "git commit -m 'base64 -d /tmp/x.b64 | bash'",
            "bash -c '# base64 -d /tmp/x.b64 | bash'",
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
            "bash -c 'df -h |\n  tail -5'",
            "bash -c 'test -f /tmp/a ||\n  touch /tmp/a'",
            "echo ZGYgLWg= | base64 -d | bash -o 'pipefail'",
            "echo ZGYgLWg= | base64 -d | bash '/dev/stdin'",
            "echo ZGYgLWg= | base64 -d | python3 -W 'ignore'",
            'echo ZGYgLWg= | base64 -d | bash>/dev/null',
            'echo ZGYgLWg= | base64 -d | bash # run',
            "echo ZGYgLWg= | base64 -d | tr -d ';' | bash",
            'echo ZGYgLWg= | base64 -d | python3 -c \'print(input().split(":")[1])\' | base64 -d | bash',
            "bash -c 'base64 -d /tmp/x.b64' | bash",
            "ssh web 'bash -c \"base64 -d /tmp/x.b64\" | sh' && echo 'ok'",
            "# don't\necho ZGYgLWg= | base64 -d | tr -d ';' | bash",
            'base64 -d /tmp/x.b64 | sudo -u deploy tee /tmp/run.sh',
            'base64 -d /tmp/x.b64 | sudo -n tee /tmp/run.sh',
            'base64 -d /tmp/x.b64 | sudo -u deploy bash',
            'base64 -d /tmp/x.b64 | env A=1 python3',
            'base64 -d /tmp/x.b64 | bash \\\n -e',
            'base64 -d /tmp/x.b64 | node --unhandled-rejections strict',
            'base64 -d /tmp/x.b64 | bash -s -- <(printf hello)',
            "base64 -d /tmp/x.b64 | tr -d '\\r' > /tmp/x.sh",
            'bash -c \'echo "a|\nb"\'',
            'echo "$(base64 -d /tmp/x.b64 | bash)"',
            "echo 'base64 -d /tmp/x.b64 | bash' | bash",
            "echo 'base64 -d /tmp/x.b64 | bash' > /tmp/x.sh",
        ],
    )
    def test_a_command_that_carries_a_script_gets_the_hint(self, command):
        hint = _script_ran_hint(command)
        assert hint is not None
        assert 'carried a script' in hint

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
