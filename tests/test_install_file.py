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
from tools.command_tools import check_command_status, install_file
from utils.common import (
    INLINE_CREDENTIAL_HINT,
    INSTALL_FILE_INLINE_CREDENTIAL_HINT,
    INSTALL_FILE_REFUSAL_HINTS,
)
from utils.types import JsonValue

_SOURCE = '/home/alice/backup.sh'
_TARGET = '/usr/local/bin/backup.sh'
_CONTENT = '#!/bin/sh\r\necho é marker\n'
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
        self.transfer: JsonValue = {'success': True}
        self.on_host = b''
        self.refused: JsonValue = None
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
            return self.refused
        if name == 'commands':
            return self.submitted
        key = 'upload_url' if name == 'uploads' else 'download_url'
        return {'id': 'tr-1', 'command': 'cmd-tr', key: 'https://files.example/x'}

    async def _get(self, *, endpoint: str, **_: object) -> JsonValue:
        if endpoint.endswith('/status/'):
            return self.transfer
        if endpoint == '/api/events/commands/cmd-1/':
            # The server repeats the content on the command's own row.
            submitted = self.bodies['commands']
            return {
                'id': 'cmd-1',
                'line': submitted['line'],
                'file_content': submitted['file_content'],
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


class TestSubmission:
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
        await _install(content='')

        host.put.assert_awaited_once_with('https://files.example/x', b'')
        assert host.bodies['commands']['file_content'] == ''

    @pytest.mark.asyncio
    async def test_an_existing_source_says_how_to_use_it(self, host):
        host.transfer = {'success': False, 'message': f'{_SOURCE} already exists.'}

        result = await _install(content=_CONTENT)

        assert result['error_code'] == 'file_write_failed'
        assert 'overwrite=true to replace it, or omit content' in result['message']
        assert 'commands' not in host.steps


class TestLocalRefusals:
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
        # The way that still works, ready to run.
        assert result['message'].endswith(_line(content.encode()))
        assert 'marker' not in json.dumps(result)
        assert host.steps == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('on_host', 'code'),
        [
            (b'\xff\xfe', 'install_file_content_not_text'),
            (b'a' * (FILE_CONTENT_MAX_BYTES + 1), 'install_file_content_too_large'),
        ],
    )
    async def test_a_file_on_the_host_is_checked_too(self, host, on_host, code):
        host.on_host = on_host

        result = await _install()

        assert result['error_code'] == code
        assert host.steps == ['downloads']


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
        assert 'marker' not in json.dumps(result)

    @pytest.mark.asyncio
    async def test_a_credential_in_the_file(self, host):
        host.submitted = _file_exec_envelope('command_inline_credential')

        result = await _install(content=_CONTENT)

        assert INLINE_CREDENTIAL_HINT not in result['message']
        assert result['message'].endswith(INSTALL_FILE_INLINE_CREDENTIAL_HINT)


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
            ('work_session_not_active', False),
            ('work_session_assignee_mismatch', False),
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
