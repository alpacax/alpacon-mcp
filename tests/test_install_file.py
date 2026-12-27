"""Tests for install_file."""

import hashlib
import json
import logging
from collections.abc import Iterator
from unittest.mock import AsyncMock, patch

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from server import mcp
from tests.command_support import _file_exec_envelope
from tests.command_support import mock_http_client as mock_http_client
from tests.conftest import VALID_SERVER_ID, tool_descriptions
from tools.command.host_file import FILE_CONTENT_MAX_BYTES
from tools.command.written_file import add_key_file_advice
from tools.command_tools import check_command_status, execute_file, install_file
from utils import mfa_step_up
from utils.common import (
    INLINE_CREDENTIAL_HINT,
    INSTALL_FILE_INLINE_CREDENTIAL_HINT,
    INSTALL_FILE_REFUSAL_HINTS,
)
from utils.error_handler import MfaStepUpRequired
from utils.mfa_link import MFALink
from utils.types import JsonValue, ToolResponse

_SOURCE = '/home/alice/backup.sh'
_TARGET = '/usr/local/bin/backup.sh'
_CONTENT = '#!/bin/sh\r\necho é marker\n'
_KEY = '-----BEGIN PRIVATE KEY-----\nYWJj\n-----END PRIVATE KEY-----'
_CODES = (
    'install_file_request_invalid',
    'install_file_content_mismatch',
    'install_file_content_too_large',
    'install_file_content_not_text',
    'install_file_unsupported_agent',
)


def _line(content: bytes, mode: str = '755') -> str:
    return (
        'sudo /usr/bin/alpamon install-file --sha256 '
        f'{hashlib.sha256(content).hexdigest()} --mode {mode} '
        f'--owner root --group root {_SOURCE} {_TARGET}'
    )


async def _install(**overrides):
    arguments = {
        'server_id': VALID_SERVER_ID,
        'source': _SOURCE,
        'target': _TARGET,
        'mode': '755',
        'workspace': 'testworkspace',
        'region': 'ap1',
        **overrides,
    }
    return await install_file(**arguments)


class _Host:
    """The API calls an install makes, in order, over a stubbed host."""

    def __init__(self, client):
        self.steps: list[str] = []
        self.bodies: dict[str, dict[str, JsonValue]] = {}
        self.submitted: JsonValue = [{'id': 'cmd-1'}]
        self.row: dict[str, JsonValue] = {
            'status': 'success',
            'handled_at': 'now',
            'result': 'Wrote',
        }
        self.trigger: JsonValue = {}
        self.transfer: JsonValue | Exception = {'success': True}
        self.on_host = b''
        self.refused: JsonValue | Exception = None
        self.refuses = ''
        self.put = AsyncMock(return_value=None)
        client.post.side_effect = self._post
        client.get.side_effect = self._get

    async def _post(
        self, *, endpoint: str, data: dict[str, JsonValue], **_: object
    ) -> JsonValue:
        name = endpoint.strip('/').rsplit('/', 1)[-1]
        self.steps.append(name)
        self.bodies[name] = data
        if self.refuses == ('commands' if name == 'commands' else 'transfer'):
            return self._answer(self.refused)
        if name == 'commands':
            return self.submitted
        key = 'upload_url' if name == 'uploads' else 'download_url'
        return {'id': 'tr-1', 'command': 'cmd-tr', key: 'https://files.example/x'}

    def _answer(self, answer: JsonValue | Exception) -> JsonValue:
        if isinstance(answer, Exception):
            mfa_step_up.note_sent('POST /api/webftp/uploads/')
            mfa_step_up.record('command')
            raise answer
        return answer

    async def _get(self, *, endpoint: str, **_: object) -> JsonValue:
        if endpoint.endswith('/upload/'):
            return self.trigger
        if endpoint.endswith('/status/'):
            return self._answer(self.transfer)
        if endpoint == '/api/events/commands/cmd-1/':
            # The server repeats the content on the command's own row.
            submitted = self.bodies['commands']
            return {
                'id': 'cmd-1',
                'line': submitted.get('line'),
                'file_content': submitted.get('file_content'),
                **self.row,
            }
        return {'status': 'success', 'success': True, 'handled_at': 'now'}

    async def fetch(self, _url: str, limit: int) -> bytes:
        return self.on_host[: limit + 1]


@pytest.fixture
def host(mock_http_client, mock_token_manager, fake_clock) -> Iterator[_Host]:
    host = _Host(mock_http_client)
    with (
        patch('tools.command.host_file._put_to_s3', host.put),
        patch('tools.command.host_file._get_capped', host.fetch),
    ):
        yield host


def _denied(code: str) -> dict[str, JsonValue]:
    return {
        'status': 'failed',
        'exit_code': 1,
        'result': f'Alpacon denied this sudo command ({code}).\n',
    }


class TestSubmission:
    @pytest.mark.asyncio
    async def test_install_replaces_the_target(self):
        tools = {tool.name: tool for tool in await mcp.list_tools()}
        annotations = tools['install_file'].annotations
        assert annotations is not None
        assert annotations.destructive_hint is True

    @pytest.mark.asyncio
    @pytest.mark.parametrize('stage', ['submit', 'success', 'awaiting_approval'])
    async def test_older_server_reports_no_content(self, host, stage):
        if stage == 'submit':
            host.submitted = [{'id': 'cmd-1', 'file_content': None}]
        else:
            host.row.update(file_content=None, status=stage)
            if stage == 'awaiting_approval':
                host.row['handled_at'] = None

        result = await _install(content=_CONTENT)

        assert 'approver did not see the file content' in json.dumps(result)
        assert 'file_content' not in json.dumps(result)
        assert 'marker' not in json.dumps(result)

    @pytest.mark.asyncio
    async def test_writes_the_content_then_submits_the_line_with_it(self, host):
        result = await _install(
            content=_CONTENT, username='alice', work_session_id='ws-1', purpose='cron'
        )

        assert host.steps == ['uploads', 'commands']
        assert host.bodies['uploads']['path'] == _SOURCE
        assert host.bodies['uploads']['allow_overwrite'] is False
        host.put.assert_awaited_once_with('https://files.example/x', _CONTENT.encode())
        assert host.bodies['commands'] == {
            'server': VALID_SERVER_ID,
            'shell': 'system',
            'line': _line(_CONTENT.encode()),
            'file_content': _CONTENT,
            'username': 'alice',
            'work_session': 'ws-1',
            'purpose': 'cron',
            'purpose_demand_supported': True,
        }
        assert result['status'] == 'success'
        assert result['install'] == {
            'source': _SOURCE,
            'target': _TARGET,
            'mode': '755',
            'owner': 'root',
            'group': 'root',
        }

    @pytest.mark.asyncio
    @pytest.mark.parametrize('on_host', [_CONTENT.encode(), b''])
    async def test_without_content_uses_the_file_on_the_host(self, host, on_host):
        host.on_host = on_host

        await _install()

        assert host.steps == ['downloads', 'commands']
        host.put.assert_not_awaited()
        assert host.bodies['commands']['line'] == _line(on_host)
        assert host.bodies['commands']['file_content'] == on_host.decode()

    @pytest.mark.asyncio
    async def test_an_empty_string_writes_an_empty_file(self, host):
        result = await _install(content='')
        assert 'warning' not in result['install']

        host.put.assert_awaited_once_with('https://files.example/x', b'')
        assert host.bodies['commands']['file_content'] == ''

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('row', 'refused', 'advised'),
        [
            ({'success': True, 'exit_code': 0}, None, False),
            ({'success': False, 'exit_code': 1}, None, True),
            ({'status': 'failed', 'exit_code': 1}, None, True),
            (_denied('SUDO_APPROVAL_REQUIRED'), None, False),
            ({'status': 'awaiting_approval', 'handled_at': None}, None, False),
            ({}, 'command_inline_credential', True),
            ({}, 'work_session_required', False),
        ],
    )
    async def test_an_existing_source_is_left_as_it_is(
        self, host, row, refused, advised
    ):
        host.transfer = {'success': False, 'message': f'{_SOURCE} already exists.'}
        host.row.update(row)
        if refused:
            host.refuses = 'commands'
            host.refused = _file_exec_envelope(refused)

        result = await _install(content=_CONTENT)

        assert host.steps == ['uploads', 'commands']
        assert host.bodies['commands']['line'] == _line(_CONTENT.encode())
        assert host.bodies['commands']['file_content'] == _CONTENT
        assert result['install']['existing_source_used'] is True
        text = str(result.get('next_action'))
        assert ('check whose file it is before you pass overwrite=true' in text) is (
            advised
        )
        assert 'The copy this call wrote' not in text

    @pytest.mark.asyncio
    async def test_an_old_agent_with_an_existing_source_gets_no_unchecked_install(
        self, host
    ):
        host.transfer = {'success': False, 'message': f'{_SOURCE} already exists.'}
        host.refuses = 'commands'
        host.refused = _file_exec_envelope('install_file_unsupported_agent')

        result = await _install(content=_CONTENT)

        assert 'sudo install' not in json.dumps(result)
        assert 'Upgrade it' in result['message']
        assert 'check its content first' in result['message']

    @pytest.mark.asyncio
    async def test_a_call_after_the_approval_keeps_a_changed_source(self, host):
        host.row.update(_denied('SUDO_APPROVAL_REQUIRED'))

        first = await _install(content=_CONTENT, overwrite=True)

        written = host.bodies['uploads']
        assert written['allow_overwrite'] is True
        assert 'pass the same content and leave out overwrite.' in first['next_action']

        host.transfer = {'success': False, 'message': f'{_SOURCE} already exists.'}
        await _install(content=_CONTENT)

        assert host.bodies['uploads']['allow_overwrite'] is False
        assert host.bodies['commands']['line'] == _line(_CONTENT.encode())

    @pytest.mark.asyncio
    async def test_a_sudo_scope_denial_names_every_scope(self, host):
        host.row.update(_denied('WORK_SESSION_SCOPE_NOT_ALLOWED'))

        result = await _install(content=_CONTENT)

        assert '"command", "webftp" and "sudo" scopes' in result['next_action']

    @pytest.mark.asyncio
    async def test_a_source_that_exists_despite_overwrite_is_a_failure(self, host):
        host.transfer = {'success': False, 'message': f'{_SOURCE} already exists.'}

        result = await _install(content=_CONTENT, overwrite=True)

        assert result['error_code'] == 'file_write_failed'
        assert host.steps == ['uploads']


class TestLocalRefusals:
    @pytest.mark.asyncio
    @pytest.mark.parametrize('field', ['source', 'target'])
    async def test_directory_ending_in_two_dots(self, host, field):
        result = await _install(content=_CONTENT, **{field: '/srv/archive../file'})

        assert result.get('error_code') == 'install_file_request_invalid'
        assert field in result['message']
        assert 'absolute path' in result['message']
        assert 'ending in ..' in result['message']
        assert host.steps == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('arguments', 'named'),
        [
            ({'source': 'home/a'}, 'source'),
            ({'source': '/home/a b'}, 'source'),
            ({'target': '/etc/a\n'}, 'target'),
            ({'target': '/srv/../etc/a'}, 'target'),
            ({'target': '//etc/a'}, 'target'),
            ({'target': '/etc/'}, 'target'),
            ({'target': '/proc/a'}, 'target'),
            ({'target': '/etc/$a'}, 'target'),
            ({'target': _SOURCE}, 'different paths'),
            ({'target': _SOURCE, 'content': None}, 'different paths'),
            ({'target': '/etc/' + 'a' * 1900}, 'too long together'),
            ({'mode': '4755'}, 'mode'),
            ({'mode': 'u+x'}, 'mode'),
            ({'owner': 'root:root'}, 'owner'),
            ({'owner': ''}, 'owner'),
            ({'group': '4294967295'}, 'group'),
        ],
    )
    async def test_a_value_the_line_cannot_carry(self, host, arguments, named):
        result = await _install(**{'content': _CONTENT, **arguments})

        assert result['error_code'] == 'install_file_request_invalid'
        assert named in result['message']
        assert host.steps == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'arguments',
        [
            {'mode': '0644', 'owner': '0', 'group': 'www-data'},
            {'target': '/etc/systemd/system/app@.service'},
        ],
    )
    async def test_values_the_line_can_carry(self, host, arguments):
        assert (await _install(content=_CONTENT, **arguments))['status'] == 'success'

    @pytest.mark.asyncio
    async def test_content_over_the_ceiling(self, host):
        result = await _install(content='é' * (FILE_CONTENT_MAX_BYTES // 2) + 'a')

        assert result['error_code'] == 'install_file_content_too_large'
        assert 'Split the file' in result['message']
        assert 'sudo install' not in result['message']
        assert host.steps == []

    @pytest.mark.asyncio
    async def test_content_at_the_ceiling(self, host):
        result = await _install(content='é' * (FILE_CONTENT_MAX_BYTES // 2))

        assert result['status'] == 'success'

    @pytest.mark.asyncio
    @pytest.mark.parametrize('character', ['\x00', '\x1b', '\x7f', '\x9b'])
    async def test_content_that_is_not_text(self, host, character):
        content = f'marker{character}'

        result = await _install(content=content)

        assert result['error_code'] == 'install_file_content_not_text'
        assert 'Remove the control character' in result['message']
        assert 'execute_command' not in result['message']
        assert 'install-file' not in result['message']
        assert 'marker' not in json.dumps(result)
        assert host.steps == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('on_host', 'code'),
        [
            (b'\xff\xfe', 'install_file_content_not_text'),
            (b'marker\xff', 'install_file_content_not_text'),
            (b'a' * (FILE_CONTENT_MAX_BYTES + 1), 'install_file_content_too_large'),
        ],
    )
    async def test_a_file_on_the_host_is_checked_too(self, host, on_host, code):
        host.on_host = on_host

        result = await _install()

        assert result['error_code'] == code
        assert host.steps == ['downloads']
        if code == 'install_file_content_not_text':
            assert 'Save the file as UTF-8' in result['message']
            assert 'execute_command' not in result['message']
            assert 'install-file' not in result['message']


class TestServerRefusals:
    def test_every_code_has_a_hint(self):
        assert set(INSTALL_FILE_REFUSAL_HINTS) == set(_CODES)

    @pytest.mark.asyncio
    @pytest.mark.parametrize('code', _CODES)
    async def test_a_refusal_says_what_to_do(self, host, code):
        host.submitted = _file_exec_envelope(code)

        result = await _install(content=_CONTENT)

        assert result['status'] == 'error'
        assert result['error_code'] == code
        assert INSTALL_FILE_REFUSAL_HINTS[code] in result['message']
        assert 'sudo install' not in result['message']
        assert 'execute_command' not in result['message']
        assert 'marker' not in json.dumps(result)

    @pytest.mark.asyncio
    async def test_a_credential_in_the_file(self, host):
        host.submitted = _file_exec_envelope('command_inline_credential')

        result = await _install(content=_CONTENT)

        assert INLINE_CREDENTIAL_HINT not in result['message']
        assert result['message'].endswith(INSTALL_FILE_INLINE_CREDENTIAL_HINT)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'content',
        [
            '#!/bin/sh\npassword=example\n',
            _CONTENT,
            _KEY + '\n# comment',
            _KEY + '\n' + _KEY,
            '-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n' + _KEY,
            _KEY.replace('END PRIVATE', 'END RSA PRIVATE'),
            _KEY.replace('YWJj', 'Label: example text\n\nYWJj'),
            _KEY.replace(
                'YWJj', 'Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,not-hex\n\nYWJj'
            ),
            _KEY.replace('YWJj', 'Proc-Type: 4,ENCRYPTED\n\nYWJj'),
            _KEY.replace('YWJj', 'invalid!'),
            _KEY.replace('YWJj', 'YWJj===='),
            _KEY.replace('YWJj', ''),
            _KEY.replace('YWJj', 'YWJj\n# comment'),
            _KEY.replace('YWJj', 'YWJj\nLabel: value'),
        ],
    )
    async def test_separate_secret_file(self, host, content):
        host.row.update(
            status='rejected',
            rejection_cause='risk_denied',
            rejection_gate='risk',
            denial_code='command_credential_unmaskable',
        )

        result = await _install(content=content)

        assert result['next_action'] == (
            f'The copy this call wrote is still at {_SOURCE} on the host. '
            'Take the secret out of the file. Keep it in a separate file and refer to it.'
        )
        assert 'execute_command' not in json.dumps(result)
        assert content not in result['next_action']
        assert 'password=example' not in json.dumps(result)
        assert 'YWJj' not in json.dumps(result)

    @pytest.mark.asyncio
    @pytest.mark.parametrize('code', ['command_credential_unmaskable', 'a_newer_code'])
    @pytest.mark.parametrize(
        ('arguments', 'transfer', 'about_the_copy'),
        [
            (
                {'content': _KEY, 'overwrite': True},
                {'success': True},
                f'The copy this call wrote is still at {_SOURCE} on the host. ',
            ),
            (
                {'content': _KEY + '\n'},
                {'success': False, 'message': f'{_SOURCE} already exists.'},
                f'The file already at {_SOURCE} was left as it is. ',
            ),
            ({}, {'success': True}, ''),
        ],
        ids=['written', 'existing source', 'read from the host'],
    )
    async def test_a_file_that_is_itself_a_key(
        self, host, arguments, transfer, about_the_copy, code
    ):
        host.on_host = (
            _KEY.replace('PRIVATE KEY', 'RSA PRIVATE KEY')
            .replace(
                'YWJj',
                'Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\n\nYWJj\nZGVm',
            )
            .replace('\n', '\r\n')
            .encode()
        )
        host.transfer = transfer
        host.row.update(
            {
                'status': 'rejected',
                'rejection_cause': 'risk_denied',
                'rejection_gate': 'risk',
                'denial_code': code,
                'result': 'This file may have a private key.',
            }
        )

        result = await _install(**arguments)

        assert result['status'] == 'error'
        assert 'YWJj' not in json.dumps(result)
        content = arguments['content'].encode() if arguments else host.on_host
        if code == 'command_credential_unmaskable':
            assert result['next_action'] == (
                f'{about_the_copy}Install the key through execute_command as the same '
                f'account with `{_line(content)}`. The approver then sees only the '
                "command and the file's SHA-256, not its content. Once the key is "
                'installed, delete your uploaded copy.'
            )
            assert 'reviewer' not in json.dumps(result)
        else:
            assert 'execute_command' not in json.dumps(result)

    def test_advice_without_content(self):
        response: ToolResponse = {
            'details': {'denial_code': 'command_credential_unmaskable'}
        }
        add_key_file_advice(response, 'sudo LINE', None, _SOURCE, None)
        assert response['next_action'] == (
            'Take the secret out of the file. Keep it in a separate file and refer to it.'
        )


class TestWorkSessionRefusals:
    @pytest.mark.asyncio
    @pytest.mark.parametrize('content', [_CONTENT, None])
    @pytest.mark.parametrize('refuses', ['transfer', 'commands'])
    @pytest.mark.parametrize(
        ('code', 'names_scopes'),
        [
            ('work_session_required', True),
            ('work_session_scope_not_allowed', True),
            ('work_session_expired', True),
            ('work_session_server_not_allowed', True),
            ('work_session_assignee_mismatch', True),
            ('work_session_not_active', False),
        ],
    )
    async def test_a_new_session_is_asked_for_with_every_scope(
        self, host, content, refuses, code, names_scopes
    ):
        host.refuses = refuses
        host.refused = _file_exec_envelope(code)

        result = await _install(content=content)

        scopes = '"command", "webftp" and "sudo" scopes'
        assert (scopes in str(result.get('next_action'))) is names_scopes
        if refuses == 'transfer':
            host.put.assert_not_awaited()
            assert 'commands' not in host.steps


_RUN_AGAIN = 'pass the same content and leave out write_file and overwrite'
_REPLACE_SECRET = 'pass the corrected content with overwrite=true to replace that copy'


class TestRefusedAfterTheWrite:
    """next_action says what a further call leaves out: for a script the write, for an
    install overwrite. Without overwrite, an install needs only the same call again."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize('tool', ['install_file', 'execute_file'])
    async def test_a_secret_refusal_never_recommends_the_same_content(self, host, tool):
        host.row.update(
            status='rejected',
            rejection_cause='risk_denied',
            denial_code='command_secret_exposed',
        )

        result = await self._call(tool, write=True, overwrite=True)

        assert result['next_action'].count(_REPLACE_SECRET) == 1
        assert 'same content' not in result['next_action']

    @pytest.mark.asyncio
    @pytest.mark.parametrize('tool', ['install_file', 'execute_file'])
    @pytest.mark.parametrize('stage', ['submission', 'termination', 'transfer'])
    async def test_a_blocked_agent_gets_no_retry(self, host, tool, stage):
        if stage == 'termination':
            host.row.update(error_phase='terminated', denial_code='agent_blocked')
        else:
            refusal = {
                **_file_exec_envelope('agent_blocked'),
                'status_code': 403,
            }
            if stage == 'transfer':
                host.transfer = refusal
            else:
                host.submitted = refusal

        result = await self._call(tool, write=True, overwrite=True)

        assert result['status'] == 'error'
        assert 'agent_blocked' in (result.get('error_code'), result.get('denial_code'))
        assert 'next_action' not in result
        warning = 'may be at' if stage == 'transfer' else 'is still at'
        assert f'{warning} {_SOURCE} on the host' in result['message']

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('tool', 'overwrite'),
        [('install_file', False), ('install_file', True), ('execute_file', True)],
    )
    @pytest.mark.parametrize(
        ('refused', 'row', 'status', 'retry'),
        [
            ('work_session_required', {}, None, True),
            ('work_session_scope_not_allowed', {}, None, True),
            ('work_session_not_active', {}, None, True),
            ('command_inline_credential', {}, 'error', False),
            ('install_file_unsupported_agent', {}, 'error', True),
            ('file_exec_unsupported_agent', {}, 'error', True),
            ('a_code_of_a_newer_server', {}, 'error', True),
            ({'error': 'Timeout', 'outcome_unknown': True}, {}, 'error', False),
            (MfaStepUpRequired('command'), {}, 'mfa_required', True),
            (None, _denied('SUDO_APPROVAL_REQUIRED'), 'success', True),
            (None, _denied('SUDO_RISK_DENIED'), 'success', False),
            (
                None,
                {**_denied('SUDO_APPROVAL_REQUIRED'), 'sudo_grant_status': 'rejected'},
                'success',
                False,
            ),
            (
                None,
                {
                    **_denied('SUDO_APPROVAL_REQUIRED'),
                    'sudo_grant_status': 'pending_approval',
                },
                'success',
                False,
            ),
            (
                None,
                {
                    **_denied('SUDO_APPROVAL_REQUIRED'),
                    'sudo_grant_status': 'authorized',
                },
                'success',
                True,
            ),
            (
                None,
                {'status': 'rejected', 'rejection_cause': 'approval_rejected'},
                'error',
                False,
            ),
            (None, {'status': 'rejected'}, 'error', False),
            (None, {'status': 'cancelled', 'handled_at': None}, 'error', False),
            (
                None,
                {'status': 'awaiting_purpose', 'handled_at': None},
                'purpose_required',
                False,
            ),
            (
                None,
                {'status': 'awaiting_approval', 'handled_at': None},
                'pending_approval',
                False,
            ),
            (None, {'status': 'queued', 'handled_at': None}, 'error', False),
            (None, {'error': 'Timeout'}, 'error', False),
            ('unreadable', {}, 'error', False),
        ],
    )
    async def test_says_what_to_do_with_the_file(
        self, host, tool, overwrite, refused, row, status, retry
    ):
        host.row.update(row)
        if refused == 'unreadable':
            host.submitted = ['no command']
        elif refused is not None:
            host.refuses = 'commands'
            host.refused = (
                _file_exec_envelope(refused) if isinstance(refused, str) else refused
            )

        with (
            patch(
                'utils.mfa_step_up.fetch_mfa_link',
                AsyncMock(return_value=MFALink('https://example.com/mfa')),
            ),
            patch(
                'utils.decorators.http_client.get',
                AsyncMock(
                    return_value={'risk_band_pending': True, 'status': 'pending'}
                ),
            ),
        ):
            timeout = 0 if row.get('status') == 'queued' else 300
            result = await self._call(
                tool, write=True, timeout=timeout, overwrite=overwrite
            )

        assert host.steps == ['uploads', 'commands']
        if status is not None:
            assert result['status'] == status
        text = str(result.get('message' if status == 'mfa_required' else 'next_action'))
        if refused == 'command_inline_credential':
            advice = _REPLACE_SECRET
        elif not retry:
            assert 'pass the same content' not in json.dumps(result)
            return
        elif tool == 'execute_file':
            advice = _RUN_AGAIN
        elif overwrite:
            advice = 'pass the same content and leave out overwrite.'
        else:
            assert 'This call already wrote' not in text
            assert 'overwrite' not in text
            return
        assert text.count(advice) == 1
        assert _SOURCE in text

    @pytest.mark.asyncio
    @pytest.mark.parametrize('tool', ['install_file', 'execute_file'])
    @pytest.mark.parametrize(
        ('trigger', 'transfer', 'code', 'unclear'),
        [
            ({'error': 'Timeout'}, None, 'file_write_failed', True),
            (
                {'error': 'HTTP Error', 'status_code': 502},
                None,
                'file_write_failed',
                True,
            ),
            (
                {'error': 'HTTP Error', 'status_code': 403},
                None,
                'file_write_failed',
                False,
            ),
            ({}, {'error': 'Timeout'}, 'file_write_failed', True),
            ({}, _file_exec_envelope('work_session_not_active'), None, True),
            ({}, MfaStepUpRequired('webftp'), None, True),
            ({}, {'success': 'yes'}, 'file_write_failed', True),
            ({}, {'success': None}, 'file_write_timeout', True),
            (
                {},
                {'success': False, 'message': 'disk full'},
                'file_write_failed',
                False,
            ),
        ],
    )
    async def test_says_the_file_may_be_there_after_an_unclear_write(
        self, host, tool, trigger, transfer, code, unclear
    ):
        host.trigger = trigger
        host.transfer = transfer

        with (
            patch(
                'utils.mfa_step_up.fetch_mfa_link',
                AsyncMock(return_value=MFALink('https://example.com/mfa')),
            ),
            patch(
                'utils.decorators.http_client.get',
                AsyncMock(
                    return_value={'risk_band_pending': True, 'status': 'pending'}
                ),
            ),
        ):
            result = await self._call(tool, write=True)

        assert host.steps == ['uploads']
        assert result.get('error_code') == code
        field = 'message' if result['status'] == 'mfa_required' else 'next_action'
        advice = (
            f'The file may be at {_SOURCE} on the host. If it holds a secret, check'
        )
        assert str(result.get(field)).count(advice) == unclear

    @pytest.mark.asyncio
    @pytest.mark.parametrize('tool', ['install_file', 'execute_file'])
    async def test_is_silent_about_a_file_the_call_did_not_write(self, host, tool):
        host.on_host = _CONTENT.encode()
        host.refuses = 'commands'
        host.refused = _file_exec_envelope('command_inline_credential')

        result = await self._call(tool, write=False)

        assert host.steps == ['downloads', 'commands']
        assert 'next_action' not in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize('tool', ['install_file', 'execute_file'])
    @pytest.mark.parametrize('row', [{'status': 'failed', 'exit_code': 1}, {}])
    async def test_is_silent_once_the_command_ran(self, host, tool, row):
        host.row.update(row)

        assert 'next_action' not in await self._call(tool, write=True)

    @pytest.mark.asyncio
    @pytest.mark.parametrize('tool', ['install_file', 'execute_file'])
    @pytest.mark.parametrize('write', [True, False])
    async def test_a_refused_transfer_gets_the_hints_of_a_transfer(
        self, host, tool, write
    ):
        host.refuses = 'transfer'
        host.refused = {'error': 'HTTP Error', 'status_code': 403}

        result = await self._call(tool, write=write)

        assert result['related_tools'] == ['list_file_acls', 'create_file_acl']

    @pytest.mark.asyncio
    async def test_a_failed_install_keeps_the_file(self, host):
        host.row.update({'success': False, 'exit_code': 1})

        result = await self._call('install_file', write=True, overwrite=True)

        assert 'pass the same content' not in json.dumps(result)

    async def _call(self, tool, *, write, timeout=300, overwrite=False):
        if tool == 'install_file':
            return await _install(
                content=_CONTENT if write else None,
                overwrite=overwrite,
                work_session_id='550e8400-e29b-41d4-a716-446655440000',
                timeout=timeout,
            )
        return await execute_file(
            server_id=VALID_SERVER_ID,
            path=_SOURCE,
            workspace='testworkspace',
            region='ap1',
            work_session_id='550e8400-e29b-41d4-a716-446655440000',
            timeout=timeout,
            **(
                {'content': _CONTENT, 'write_file': True, 'overwrite': overwrite}
                if write
                else {'read_from_server': True}
            ),
        )


class TestContentStaysOut:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'row',
        [
            {},
            {'status': 'awaiting_approval', 'handled_at': None},
            {'status': 'failed', 'exit_code': 1, 'result': 'no'},
        ],
    )
    async def test_of_every_answer_and_the_log(self, host, row, caplog):
        host.row.update(row)

        with caplog.at_level(logging.DEBUG):
            installed = await _install(content=_CONTENT)
            read = await check_command_status(
                command_id='cmd-1', workspace='testworkspace', region='ap1'
            )

        assert host.bodies['commands']['file_content'] == _CONTENT
        for text in (json.dumps([installed, read]), caplog.text):
            assert 'marker' not in text
            assert 'file_content' not in text
            assert 'approver did not see' not in text


@pytest.mark.asyncio
async def test_mode_is_text_so_its_digits_survive(host):
    with pytest.raises(ToolError):
        await mcp.call_tool(
            'install_file',
            {
                'server_id': VALID_SERVER_ID,
                'source': _SOURCE,
                'target': _TARGET,
                'mode': 644,
                'content': _CONTENT,
                'workspace': 'testworkspace',
            },
        )
    assert host.steps == []


@pytest.mark.asyncio
async def test_description_stays_short():
    assert len((await tool_descriptions())['install_file']) < 1000
