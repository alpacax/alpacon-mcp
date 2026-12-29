"""Tests for submitting and running verified files."""

from unittest.mock import patch

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from server import mcp
from tests.command_support import (
    _FILE_SCRIPT,
    _GATE_ENVELOPE_NOT_ACTIVE,
    _file_exec_envelope,
)
from tests.command_support import mock_http_client as mock_http_client
from tests.conftest import VALID_SERVER_ID, tool_descriptions
from tools.command.host_file import FILE_CONTENT_MAX_BYTES
from tools.command.submission import PURPOSE_MAX_LENGTH, _submit_file_execution
from tools.command_tools import FILE_REUSE_DAYS_MAX, FILE_REUSE_DAYS_MIN, execute_file
from utils.common import (
    FILE_EXEC_INLINE_CREDENTIAL_HINT,
    FILE_EXEC_REFUSAL_HINTS,
    INLINE_CREDENTIAL_HINT,
)

_FILE_EXEC_CODES = frozenset(
    {
        'file_exec_unsupported_agent',
        'file_exec_assessor_disabled',
        'file_exec_invalid_path',
        'file_exec_content_too_large',
        'file_exec_empty_content',
        'file_exec_line_too_long',
        'file_exec_invalid_reuse_days',
        'file_exec_reuse_exceeds_max',
    }
)


class TestSubmitFileExecution:
    """The body the file lane (ADR 0053) puts on the wire."""

    @pytest.mark.asyncio
    async def test_body_selects_the_file_lane_and_names_nothing_else(
        self, mock_http_client
    ):
        mock_http_client.post.return_value = {'id': 'cmd-700'}

        await _submit_file_execution(
            server_id=VALID_SERVER_ID,
            path='/opt/deploy.sh',
            content=_FILE_SCRIPT,
            workspace='testworkspace',
            interpreter='/bin/bash',
            args=['--fast', ''],
            username='root',
            groupname='root',
            region='ap1',
            token='test-token',
        )

        # The server refuses line and data on key presence (an empty string
        # included) and a non-empty env, so the keys the other lane needs must
        # be absent here rather than blank; shell is the server's to set.
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/commands/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'groupname': 'root',
                'file': {
                    'path': '/opt/deploy.sh',
                    'interpreter': '/bin/bash',
                    'args': ['--fast', ''],
                    'content': _FILE_SCRIPT,
                },
                'username': 'root',
            },
        )

    @pytest.mark.asyncio
    async def test_groupname_absent_when_unnamed(self, mock_http_client):
        mock_http_client.post.return_value = {'id': 'cmd-702'}

        await _submit_file_execution(
            server_id=VALID_SERVER_ID,
            path='/opt/deploy.sh',
            content=_FILE_SCRIPT,
            workspace='testworkspace',
            region='ap1',
            token='test-token',
        )

        assert 'groupname' not in mock_http_client.post.call_args.kwargs['data']

    @pytest.mark.asyncio
    async def test_content_travels_byte_for_byte(self, mock_http_client):
        # Trailing newline, CRLF, tabs, trailing spaces, non-ASCII: every one
        # of these is bytes the on-disk file carries and the agent hashes.
        content = '#!/bin/sh\r\n\techo "héllo"   \r\n\n\n'
        mock_http_client.post.return_value = {'id': 'cmd-701'}

        await _submit_file_execution(
            server_id=VALID_SERVER_ID,
            path='/opt/deploy.sh',
            content=content,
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
                'file': {
                    'path': '/opt/deploy.sh',
                    'interpreter': '/bin/bash',
                    'args': [],
                    'content': content,
                },
            },
        )

    @pytest.mark.asyncio
    async def test_args_default_to_an_empty_list_and_interpreter_to_bash(
        self, mock_http_client
    ):
        mock_http_client.post.return_value = {'id': 'cmd-702'}

        await _submit_file_execution(
            server_id=VALID_SERVER_ID,
            path='/opt/deploy.sh',
            content=_FILE_SCRIPT,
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
                'file': {
                    'path': '/opt/deploy.sh',
                    'interpreter': '/bin/bash',
                    'args': [],
                    'content': _FILE_SCRIPT,
                },
            },
        )

    @pytest.mark.asyncio
    async def test_requester_fields_ride_the_file_lane_unchanged(
        self, mock_http_client
    ):
        mock_http_client.post.return_value = {'id': 'cmd-703'}

        await _submit_file_execution(
            server_id=VALID_SERVER_ID,
            path='/opt/deploy.sh',
            content=_FILE_SCRIPT,
            workspace='testworkspace',
            run_after=['cmd-100'],
            scheduled_at='2026-09-10T03:00:00Z',
            work_session_id='ws-1',
            purpose='  The release tag moved; redeploy picks it up.  ',
            purpose_demand_supported=True,
            region='ap1',
            token='test-token',
        )

        # The same rules as the shell lane: a purpose is stripped and capped,
        # and the capability flag is sent only when asked for.
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/commands/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'file': {
                    'path': '/opt/deploy.sh',
                    'interpreter': '/bin/bash',
                    'args': [],
                    'content': _FILE_SCRIPT,
                },
                'run_after': ['cmd-100'],
                'scheduled_at': '2026-09-10T03:00:00Z',
                'work_session': 'ws-1',
                'purpose': 'The release tag moved; redeploy picks it up.',
                'purpose_demand_supported': True,
            },
        )

    @pytest.mark.asyncio
    async def test_blank_purpose_is_unstated_on_the_file_lane_too(
        self, mock_http_client
    ):
        mock_http_client.post.return_value = {'id': 'cmd-704'}

        await _submit_file_execution(
            server_id=VALID_SERVER_ID,
            path='/opt/deploy.sh',
            content=_FILE_SCRIPT,
            workspace='testworkspace',
            purpose='   ',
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
                'file': {
                    'path': '/opt/deploy.sh',
                    'interpreter': '/bin/bash',
                    'args': [],
                    'content': _FILE_SCRIPT,
                },
            },
        )

    @pytest.mark.asyncio
    async def test_reuse_days_rides_inside_the_file_object(self, mock_http_client):
        mock_http_client.post.return_value = {'id': 'cmd-705'}

        await _submit_file_execution(
            server_id=VALID_SERVER_ID,
            path='/opt/deploy.sh',
            content=_FILE_SCRIPT,
            workspace='testworkspace',
            reuse_days=30,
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
                'file': {
                    'path': '/opt/deploy.sh',
                    'interpreter': '/bin/bash',
                    'args': [],
                    'content': _FILE_SCRIPT,
                    'reuse_days': 30,
                },
            },
        )

    @pytest.mark.asyncio
    async def test_no_reuse_days_leaves_the_body_as_it_was(self, mock_http_client):
        # A server that predates the field never sees the key, and a run with no
        # proposal sends nothing rather than null.
        mock_http_client.post.return_value = {'id': 'cmd-706'}

        await _submit_file_execution(
            server_id=VALID_SERVER_ID,
            path='/opt/deploy.sh',
            content=_FILE_SCRIPT,
            workspace='testworkspace',
            reuse_days=None,
            region='ap1',
            token='test-token',
        )

        sent = mock_http_client.post.call_args.kwargs['data']
        assert sent['file'] == {
            'path': '/opt/deploy.sh',
            'interpreter': '/bin/bash',
            'args': [],
            'content': _FILE_SCRIPT,
        }
        assert 'reuse_days' not in sent


class TestExecuteFileLocalValidation:
    """What execute_file refuses before spending a round trip."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'field, override',
        [
            ('path', {'path': 'opt/deploy.sh'}),
            ('interpreter', {'interpreter': 'bash'}),
            ('interpreter', {'interpreter': 'usr/bin/python3'}),
        ],
    )
    async def test_relative_path_or_interpreter_is_refused_locally(
        self, mock_http_client, mock_token_manager, field, override
    ):
        kwargs: dict[str, str] = {
            'path': '/opt/deploy.sh',
            'interpreter': '/bin/bash',
            **override,
        }

        result = await execute_file(
            server_id=VALID_SERVER_ID,
            content=_FILE_SCRIPT,
            workspace='testworkspace',
            region='ap1',
            path=kwargs['path'],
            interpreter=kwargs['interpreter'],
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'file_exec_invalid_path'
        assert result['field'] == field
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_empty_content_is_refused_locally(
        self, mock_http_client, mock_token_manager
    ):
        result = await execute_file(
            server_id=VALID_SERVER_ID,
            path='/opt/deploy.sh',
            content='',
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'file_exec_empty_content'
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_whitespace_only_content_is_bytes_not_blank(
        self, mock_http_client, mock_token_manager
    ):
        # The shell lane treats a whitespace command as empty; this lane never
        # strips, so a newline is content the host file may well carry.
        with patch('tools.command_tools._submit_file_execution') as mock_submit:
            mock_submit.return_value = _file_exec_envelope('file_exec_empty_content')

            await execute_file(
                server_id=VALID_SERVER_ID,
                path='/opt/deploy.sh',
                content='\n',
                workspace='testworkspace',
                region='ap1',
            )

        assert mock_submit.call_args.kwargs['content'] == '\n'

    @pytest.mark.asyncio
    async def test_content_over_the_ceiling_is_refused_locally(
        self, mock_http_client, mock_token_manager
    ):
        result = await execute_file(
            server_id=VALID_SERVER_ID,
            path='/opt/deploy.sh',
            content='a' * (FILE_CONTENT_MAX_BYTES + 1),
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'file_exec_content_too_large'
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_ceiling_is_measured_in_utf8_bytes_not_characters(
        self, mock_http_client, mock_token_manager
    ):
        # 21846 three-byte characters are 65538 bytes: under the cap by
        # character count, over it by the measure the server uses.
        result = await execute_file(
            server_id=VALID_SERVER_ID,
            path='/opt/deploy.sh',
            content='가' * 21846,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['error_code'] == 'file_exec_content_too_large'
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_content_exactly_at_the_ceiling_goes_out(
        self, mock_http_client, mock_token_manager
    ):
        with patch('tools.command_tools._submit_file_execution') as mock_submit:
            mock_submit.return_value = _file_exec_envelope('file_exec_line_too_long')

            await execute_file(
                server_id=VALID_SERVER_ID,
                path='/opt/deploy.sh',
                content='a' * FILE_CONTENT_MAX_BYTES,
                workspace='testworkspace',
                region='ap1',
            )

        mock_submit.assert_called_once()

    @pytest.mark.asyncio
    async def test_local_refusal_reads_like_the_servers(
        self, mock_http_client, mock_token_manager
    ):
        result = await execute_file(
            server_id=VALID_SERVER_ID,
            path='deploy.sh',
            content=_FILE_SCRIPT,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['message'] == FILE_EXEC_REFUSAL_HINTS['file_exec_invalid_path']
        assert result['server_id'] == VALID_SERVER_ID
        # The same echo a server-side refusal carries, so the error shape does
        # not depend on which side caught the problem.
        assert result['file'] == {
            'path': 'deploy.sh',
            'interpreter': '/bin/bash',
            'args': [],
        }

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'reuse_days',
        [
            0,
            -1,
            FILE_REUSE_DAYS_MIN - 1,
            FILE_REUSE_DAYS_MAX + 1,
            1000,
        ],
    )
    async def test_reuse_days_outside_the_contract_is_refused_locally(
        self, mock_http_client, mock_token_manager, reuse_days
    ):
        result = await execute_file(
            server_id=VALID_SERVER_ID,
            path='/opt/deploy.sh',
            content=_FILE_SCRIPT,
            workspace='testworkspace',
            reuse_days=reuse_days,
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'file_exec_invalid_reuse_days'
        assert (
            result['message'] == FILE_EXEC_REFUSAL_HINTS['file_exec_invalid_reuse_days']
        )
        assert result['file']['path'] == '/opt/deploy.sh'
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize('reuse_days', [1.5, 30.0, True, '30'])
    async def test_a_non_integer_reuse_days_is_refused_by_the_sdk(
        self, mock_http_client, mock_token_manager, reuse_days
    ):
        # Through the SDK, as a client calls it: lax validation would coerce
        # True to 1 and '30' to 30 before the tool body ever saw them.
        with patch('tools.command_tools._submit_file_execution') as mock_submit:
            with pytest.raises(ToolError):
                await mcp.call_tool(
                    'execute_file',
                    {
                        'server_id': VALID_SERVER_ID,
                        'path': '/opt/deploy.sh',
                        'content': _FILE_SCRIPT,
                        'workspace': 'testworkspace',
                        'reuse_days': reuse_days,
                        'region': 'ap1',
                    },
                )

        mock_submit.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize('reuse_days', [FILE_REUSE_DAYS_MIN, FILE_REUSE_DAYS_MAX])
    async def test_reuse_days_at_the_bounds_goes_out(
        self, mock_http_client, mock_token_manager, reuse_days
    ):
        with patch('tools.command_tools._submit_file_execution') as mock_submit:
            mock_submit.return_value = _file_exec_envelope('file_exec_line_too_long')

            await execute_file(
                server_id=VALID_SERVER_ID,
                path='/opt/deploy.sh',
                content=_FILE_SCRIPT,
                workspace='testworkspace',
                reuse_days=reuse_days,
                region='ap1',
            )

        assert mock_submit.call_args.kwargs['reuse_days'] == reuse_days

    @pytest.mark.asyncio
    async def test_absolute_but_traversing_path_names_the_real_reason(
        self, mock_http_client, mock_token_manager
    ):
        result = await execute_file(
            server_id=VALID_SERVER_ID,
            path='/opt/../etc/deploy.sh',
            content=_FILE_SCRIPT,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['error_code'] == 'file_exec_invalid_path'
        assert 'absolute but contains' in result['message']
        assert result['field'] == 'path'
        mock_http_client.post.assert_not_called()


class TestExecuteFileRefusalRendering:
    """A file-lane 400 comes back as something to act on, never to wait on."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'code, keyword',
        [
            ('file_exec_unsupported_agent', '2.8.3'),
            ('file_exec_assessor_disabled', 'AI review'),
            ('file_exec_invalid_path', 'absolute'),
            ('file_exec_content_too_large', '64 KB'),
            ('file_exec_empty_content', 'empty'),
            ('file_exec_line_too_long', 'args'),
            ('file_exec_invalid_reuse_days', '1 to 366'),
            ('file_exec_reuse_exceeds_max', 'shorter duration'),
        ],
    )
    async def test_server_refusal_carries_its_code_and_hint(
        self, mock_http_client, mock_token_manager, code, keyword
    ):
        with patch('tools.command_tools._submit_file_execution') as mock_submit:
            mock_submit.return_value = _file_exec_envelope(code)

            result = await execute_file(
                server_id=VALID_SERVER_ID,
                path='/opt/deploy.sh',
                content=_FILE_SCRIPT,
                workspace='testworkspace',
                region='ap1',
            )

        assert result['status'] == 'error'
        assert result['error_code'] == code
        assert keyword in result['message']
        # No request exists behind any of these; a pending shape would tell the
        # agent to wait for a human who was never asked.
        assert 'requires_human_approval' not in result
        assert result['file']['path'] == '/opt/deploy.sh'

    def test_every_refusal_code_has_a_hint(self):
        assert set(FILE_EXEC_REFUSAL_HINTS) == _FILE_EXEC_CODES

    def test_unsupported_agent_hint_separates_old_agent_from_platform(self):
        # One code covers two cases with different fixes: an old agent is
        # upgraded, a platform build without the lane is not helped by one.
        hint = FILE_EXEC_REFUSAL_HINTS['file_exec_unsupported_agent']

        assert 'older than 2.8.3' in hint
        assert 'upgrade_agent' in hint
        assert 'already runs 2.8.3 or newer' in hint
        assert 'upgrading does not help' in hint
        assert 'execute_command' in hint

    @pytest.mark.asyncio
    async def test_inline_credential_hint_keeps_the_caller_on_the_file_lane(
        self, mock_http_client, mock_token_manager
    ):
        # The shell lane's hint says "move it into env"; env is refused here,
        # and the script is what the reviewer reads, so the hint must not
        # steer the caller onto the unreviewed lane.
        with patch('tools.command_tools._submit_file_execution') as mock_submit:
            mock_submit.return_value = _file_exec_envelope('command_inline_credential')

            result = await execute_file(
                server_id=VALID_SERVER_ID,
                path='/opt/deploy.sh',
                content=_FILE_SCRIPT,
                workspace='testworkspace',
                region='ap1',
            )

        assert result['error_code'] == 'command_inline_credential'
        assert INLINE_CREDENTIAL_HINT not in result['message']
        assert result['message'].endswith(FILE_EXEC_INLINE_CREDENTIAL_HINT)

    @pytest.mark.asyncio
    @pytest.mark.parametrize('write_file', [True, False])
    @pytest.mark.parametrize(
        ('code', 'says_copy'),
        [
            ('command_credential_unmaskable', True),
            ('command_secret_exposed', True),
            ('command_inline_credential', True),  # refused at submission: no row
            (None, False),
        ],
    )
    async def test_a_secret_refusal_names_the_copy_it_wrote(
        self, code, says_copy, write_file, mock_http_client, mock_token_manager
    ):
        inline = code == 'command_inline_credential'
        row = {
            'id': 'cmd-1',
            'status': 'rejected',
            'rejection_cause': 'risk_denied',
            'rejection_gate': 'risk',
            'denial_code': code,
            'result': 'The script holds a secret.',
        }
        with (
            patch(
                'tools.command_tools._submit_file_execution',
                return_value=_file_exec_envelope(code) if inline else {'id': 'cmd-1'},
            ),
            patch('tools.command_tools._write_file_to_host', return_value=None),
            patch('tools.command.results._get_command_result', return_value=row),
        ):
            result = await execute_file(
                server_id=VALID_SERVER_ID,
                path='/opt/deploy.sh',
                content=_FILE_SCRIPT,
                write_file=write_file,
                workspace='testworkspace',
                region='ap1',
            )

        assert result['status'] == 'error'
        copy = (
            'The copy this call wrote is still at /opt/deploy.sh on the host. If the '
            'script holds the secret, pass the corrected content with overwrite=true '
            'to replace that copy, or delete it.'
        )
        assert (result.get('next_action') == copy) is (says_copy and write_file)

    @pytest.mark.asyncio
    async def test_a_secret_refusal_keeps_what_next_action_said(
        self, mock_http_client, mock_token_manager
    ):
        settled = {
            'status': 'error',
            'message': 'refused',
            'next_action': 'A person resumes the session.',
            'details': {'denial_code': 'command_secret_exposed'},
        }
        with (
            patch('tools.command_tools._submit_file_execution', return_value={}),
            patch('tools.command_tools._write_file_to_host', return_value=None),
            patch('tools.command_tools._settle_submission', return_value=settled),
        ):
            result = await execute_file(
                server_id=VALID_SERVER_ID,
                path='/opt/deploy.sh',
                content=_FILE_SCRIPT,
                write_file=True,
                workspace='testworkspace',
                region='ap1',
            )

        assert result['next_action'].startswith(
            'A person resumes the session. The copy this call wrote'
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize('write_file', [True, False])
    @pytest.mark.parametrize('status', ['held', 'success'])
    async def test_a_held_run_says_the_script_is_already_written(
        self, status, write_file, mock_http_client, mock_token_manager
    ):
        settled = {'status': status, 'next_action': 'Tell the user.'}
        with (
            patch('tools.command_tools._submit_file_execution', return_value={}),
            patch('tools.command_tools._write_file_to_host', return_value=None),
            patch('tools.command_tools._settle_submission', return_value=settled),
        ):
            result = await execute_file(
                server_id=VALID_SERVER_ID,
                path='/opt/deploy.sh',
                content=_FILE_SCRIPT,
                write_file=write_file,
                workspace='testworkspace',
                region='ap1',
            )

        assert result['next_action'].startswith('Tell the user.')
        says = 'leave out write_file and overwrite' in result['next_action']
        assert says is (write_file and status == 'held')
        assert ('/opt/deploy.sh' in result['next_action']) is says

    @pytest.mark.asyncio
    async def test_work_session_gate_is_translated_on_the_file_lane(
        self, mock_http_client, mock_token_manager
    ):
        # The lanes share what happens after the POST, gate translation included.
        with patch('tools.command_tools._submit_file_execution') as mock_submit:
            mock_submit.return_value = _GATE_ENVELOPE_NOT_ACTIVE

            result = await execute_file(
                server_id=VALID_SERVER_ID,
                path='/opt/deploy.sh',
                content=_FILE_SCRIPT,
                workspace='testworkspace',
                region='ap1',
            )

        assert result['status'] == 'pending_approval'


class TestExecuteFileRun:
    """The wait and the answer, on the same path the shell lane takes."""

    @pytest.mark.asyncio
    async def test_success_echoes_the_file_but_not_its_content(
        self, mock_http_client, mock_token_manager
    ):
        with (
            patch('tools.command_tools._submit_file_execution') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-710'}
            mock_poll.return_value = {
                'id': 'cmd-710',
                'status': 'success',
                'shell': 'file',
                'line': '/bin/bash /opt/deploy.sh --fast',
                'exit_code': 0,
                'handled_at': '2026-09-09T00:00:01Z',
            }

            result = await execute_file(
                server_id=VALID_SERVER_ID,
                path='/opt/deploy.sh',
                content=_FILE_SCRIPT,
                args=['--fast'],
                workspace='testworkspace',
                region='ap1',
                timeout=10,
            )

        assert result['status'] == 'success'
        assert result['command_id'] == 'cmd-710'
        assert result['server_id'] == VALID_SERVER_ID
        assert result['file'] == {
            'path': '/opt/deploy.sh',
            'interpreter': '/bin/bash',
            'args': ['--fast'],
        }
        # The polled row carries the server-rendered line; echoing a command
        # or shell this lane never chose would be misleading metadata.
        assert 'command' not in result
        assert 'shell' not in result

    @pytest.mark.asyncio
    async def test_declares_demand_support_only_when_it_will_wait(
        self, mock_http_client, mock_token_manager
    ):
        with patch('tools.command_tools._submit_file_execution') as mock_submit:
            mock_submit.return_value = _file_exec_envelope('file_exec_empty_content')

            await execute_file(
                server_id=VALID_SERVER_ID,
                path='/opt/deploy.sh',
                content=_FILE_SCRIPT,
                workspace='testworkspace',
                region='ap1',
            )
            # Rebound each time: mypy keeps the narrowed literal across the await.
            supported = mock_submit.call_args.kwargs['purpose_demand_supported']
            assert supported is True

            await execute_file(
                server_id=VALID_SERVER_ID,
                path='/opt/deploy.sh',
                content=_FILE_SCRIPT,
                workspace='testworkspace',
                scheduled_at='2026-09-10T03:00:00Z',
                region='ap1',
            )
            supported = mock_submit.call_args.kwargs['purpose_demand_supported']
            assert supported is False

            await execute_file(
                server_id=VALID_SERVER_ID,
                path='/opt/deploy.sh',
                content=_FILE_SCRIPT,
                workspace='testworkspace',
                run_after=['cmd-700'],
                region='ap1',
            )
            supported = mock_submit.call_args.kwargs['purpose_demand_supported']
            assert supported is False

    @pytest.mark.asyncio
    async def test_truncated_purpose_is_reported(
        self, mock_http_client, mock_token_manager
    ):
        with (
            patch('tools.command_tools._submit_file_execution') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-711'}
            mock_poll.return_value = {
                'id': 'cmd-711',
                'status': 'success',
                'handled_at': '2026-09-09T00:00:01Z',
            }

            result = await execute_file(
                server_id=VALID_SERVER_ID,
                path='/opt/deploy.sh',
                content=_FILE_SCRIPT,
                workspace='testworkspace',
                purpose='x' * (PURPOSE_MAX_LENGTH + 1),
                region='ap1',
                timeout=10,
            )

        assert result['purpose_truncated'] is True


class TestExecuteFileRegistration:
    """The published tool is what teaches a model to take this lane."""

    @pytest.mark.asyncio
    async def test_schema_has_no_shell_lane_fields(self):
        tools = {t.name: t for t in await mcp.list_tools()}
        schema = tools['execute_file'].input_schema

        properties = schema['properties']
        for forbidden in ('line', 'command', 'data', 'env', 'shell', 'kwargs'):
            assert forbidden not in properties
        assert set(schema['required']) == {'server_id', 'path', 'workspace'}
        assert properties['interpreter']['default'] == '/bin/bash'
        for shared in ('username', 'groupname', 'run_after', 'scheduled_at'):
            assert shared in properties
        for shared in ('timeout', 'work_session_id', 'purpose', 'region'):
            assert shared in properties

    @pytest.mark.asyncio
    async def test_reuse_days_is_published_as_optional(self):
        tools = {t.name: t for t in await mcp.list_tools()}
        schema = tools['execute_file'].input_schema

        assert 'reuse_days' in schema['properties']
        assert 'reuse_days' not in schema['required']
        assert schema['properties']['reuse_days'].get('default') is None

    @pytest.mark.asyncio
    async def test_description_states_the_lane_semantics(self):
        descriptions = await tool_descriptions()
        text = descriptions['execute_file']

        # Only what a client depends on: the on-disk contract, the cross-
        # reference, the codes and the agent floor. Wording is free to move.
        assert 'must already exist' in text
        assert 'never shipped to the host' in text
        assert 'execute_command' in text
        for code in _FILE_EXEC_CODES:
            assert code in text
        assert '2.8.3' in text
        assert 'Windows' in text
        assert 'file_exec_reuse_exceeds_max' in text
        assert 'Standing approvals always expire' not in text

    @pytest.mark.asyncio
    async def test_reuse_days_parameter_states_the_proposal_rules(self):
        tools = {t.name: t for t in await mcp.list_tools()}

        reuse = tools['execute_file'].input_schema['properties']['reuse_days']

        # The approver only opts in or not, and omitting reuse_days still lets
        # an opted-in grant reach the ceiling, so neither may read otherwise.
        text = reuse['description']
        assert 'proposal' in text
        assert 'the approver cannot choose another period' in text
        assert 'Standing approvals always expire' in text
        assert 'default 90' in text
        assert 'never a longer one' in text
        assert 'Omitting it proposes no duration' in text
        assert 'never expires' not in text

    @pytest.mark.asyncio
    async def test_execute_command_points_scripts_at_execute_file(self):
        descriptions = await tool_descriptions()
        text = descriptions['execute_command']

        assert 'execute_file' in text
        assert 'heredoc' in text
