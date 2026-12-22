"""Unit tests for the command pre-approval ledger tools, against a stubbed ledger."""

import importlib
import json
import os
import re
import subprocess
import sys
from http import HTTPStatus
from pathlib import Path
from unittest.mock import DEFAULT, AsyncMock, MagicMock, patch

import pytest

import server
from tests.conftest import http_client_fixture
from tests.json_assertions import json_array, json_object, json_string
from tools import resources as res
from tools.ledger_tools import (
    disable_ledger_entry,
    get_ledger_capability,
    list_ledger_admins,
    list_ledger_entries,
    revoke_ledger_admin,
    revoke_ledger_entries,
    revoke_ledger_entry,
)
from tools.security_tools import _command_acl_list_note, _command_acl_moved_note
from utils import declared_agent
from utils.common import RefusalRendering, unwrap_http_result
from utils.ledger_auth import (
    AUTHORIZATION_REQUIRED,
    LedgerAuthorizer,
    LedgerTarget,
    _CachedToken,
)
from utils.recovery_hints import get_recovery_hints

WORKSPACE_ID = '1111aaaa-2222-bbbb-3333-cccc4444dddd'  # letters, so .upper() differs
ENTRY_ID = '7e3984de-49ab-4cc6-bcdf-21fbd35858b8'
SECOND_ENTRY_ID = 'a1b2c3d4-e5f6-7890-abcd-ef1234567890'
SERVICE_TOKEN_ID = '550e8400-e29b-41d4-a716-446655440001'
LEDGER = 'https://alpacon.ai/api/acl/'
REMOVED_LEDGER_TOOLS = {
    'issue_ledger_entries',
    'enable_ledger_entry',
    'grant_ledger_admin',
}

AI_ENV = {
    'auth0': {
        'method': 'auth0',
        'client_id': 'cli-client',
        'domain': 'auth.example.com',
        'audience': 'https://alpacon.io/',
        'schema_name': 'testworkspace',
        'workspace_id': WORKSPACE_ID,
    },
    'language': 'en',
    'command_acl_surface': 'ai',
}

PENDING = {
    'status': AUTHORIZATION_REQUIRED,
    'message': 'sign in',
    'verification_uri_complete': 'https://auth.example.com/activate?user_code=X',
    'verification_uri': 'https://auth.example.com/activate',
    'user_code': 'X',
    'expires_in': 900,
    'requires_human_action': True,
}

UNAUTHORIZED_BODY = {'detail': 'Invalid token audience.'}
UNAUTHORIZED_ENVELOPE = {
    'error': 'HTTP Error',
    'status_code': HTTPStatus.UNAUTHORIZED,
    'message': 'Unauthorized',
    'response': json.dumps(UNAUTHORIZED_BODY),
}

OTHER_WORKSPACE_ID = '99999999-8888-7777-6666-555555555555'
_ENTRY_URL = re.compile(r'/api/acl/(?:entries|admins)/(?P<id>[^/]+)/$')

mock_http_client = http_client_fixture('tools.ledger_tools')


def answer_entry_reads(owners: dict[str, str] | None = None):
    """A `request` side effect that answers a read of one entry or admin grant,
    owned by `owners[id]` (this workspace by default); any other call returns the
    mock's `return_value`."""

    def answer(method, url, **kwargs):
        match = _ENTRY_URL.search(url)
        if method != 'GET' or match is None:
            return DEFAULT
        entry_id = match['id']
        return {
            'id': entry_id,
            'workspace_id': (owners or {}).get(entry_id, WORKSPACE_ID),
            'command_pattern': 'uptime',
        }

    return answer


def changes(mock_http_client):
    """Every ledger request that is not a read."""
    return [c for c in mock_http_client.request.call_args_list if c.args[0] != 'GET']


@pytest.fixture
def ledger(mock_http_client, mock_token_manager, monkeypatch):
    """A workspace on the `ai` surface whose ledger token is already authorized."""
    monkeypatch.delenv('ALPACON_MCP_LEDGER_URL', raising=False)
    monkeypatch.setenv('ALPACON_MCP_TRANSPORT', 'stdio')
    mock_http_client.get.return_value = AI_ENV
    mock_http_client.request = AsyncMock(
        return_value={'ok': True}, side_effect=answer_entry_reads()
    )
    authorizer = MagicMock()
    authorizer.token_for = AsyncMock(return_value='ledger-jwt')
    with patch('tools.ledger_tools.ledger_authorizer', authorizer):
        yield mock_http_client, authorizer


def _request(mock_http_client):
    call = mock_http_client.request.call_args
    return call.args[0], call.args[1], call.kwargs


class TestSurface:
    @pytest.mark.asyncio
    async def test_reads_the_surface_from_the_auth_env(self, ledger):
        client, _ = ledger

        await list_ledger_entries(workspace='testworkspace', region='ap1')

        client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/auth/env/',
            token='test-token',
            params={'client': 'cli'},
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'env',
        [
            {**AI_ENV, 'command_acl_surface': 'upstream'},
            # A server that predates the ledger does not send the field.
            {k: v for k, v in AI_ENV.items() if k != 'command_acl_surface'},
        ],
    )
    async def test_upstream_points_to_the_command_acl_tools(self, ledger, env):
        client, _ = ledger
        client.get.return_value = env

        result = await list_ledger_entries(workspace='testworkspace', region='ap1')

        assert result['status'] == 'error'
        assert result['command_acl_surface'] == 'upstream'
        assert 'create_command_acl' in json_string(result['message'])
        client.request.assert_not_called()

    @pytest.mark.asyncio
    async def test_capability_on_upstream_is_a_success(self, ledger):
        client, authorizer = ledger
        client.get.return_value = {**AI_ENV, 'command_acl_surface': 'upstream'}

        result = await get_ledger_capability(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        assert result['command_acl_surface'] == 'upstream'
        assert 'list_command_acls' in json_string(result['message'])
        authorizer.token_for.assert_not_called()

    @pytest.mark.asyncio
    async def test_capability_in_remote_mode_is_refused(self, ledger):
        _, authorizer = ledger
        with patch('tools.ledger_tools.is_auth_enabled', return_value=True):
            result = await get_ledger_capability(
                workspace='testworkspace', region='ap1'
            )

        assert result['status'] == 'error'
        assert result['command_acl_surface'] == 'ai'
        authorizer.token_for.assert_not_called()

    @pytest.mark.asyncio
    async def test_a_workspace_without_auth0_is_refused(self, ledger):
        client, authorizer = ledger
        client.get.return_value = {
            'auth0': {'method': 'local'},
            'command_acl_surface': 'ai',
        }

        result = await list_ledger_admins(workspace='testworkspace', region='ap1')

        assert result['status'] == 'error'
        assert 'Auth0' in json_string(result['message'])
        authorizer.token_for.assert_not_called()

    @pytest.mark.asyncio
    async def test_an_auth_env_failure_passes_through(self, ledger):
        client, _ = ledger
        client.get.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.NOT_FOUND,
            'message': 'Not found',
        }

        result = await list_ledger_entries(workspace='testworkspace', region='ap1')

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.NOT_FOUND
        client.request.assert_not_called()


TARGET = LedgerTarget(
    domain='auth.example.com',
    client_id='cli-client',
    org_name='testworkspace',
    workspace_id=WORKSPACE_ID,
)


class TestStdioOnly:
    """A network transport may share one process, and so one sign-in cache,
    between callers; the ledger tools must refuse there before touching it."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize('cached', [True, False])
    @pytest.mark.parametrize('transport', ['streamable-http', None])
    async def test_a_network_or_unknown_transport_never_reaches_the_cache(
        self, mock_http_client, mock_token_manager, monkeypatch, cached, transport
    ):
        monkeypatch.delenv('ALPACON_MCP_AUTH_ENABLED', raising=False)
        if transport is None:
            monkeypatch.delenv('ALPACON_MCP_TRANSPORT', raising=False)
        else:
            monkeypatch.setenv('ALPACON_MCP_TRANSPORT', transport)
        mock_http_client.get.return_value = AI_ENV
        mock_http_client.request = AsyncMock()
        authorizer = LedgerAuthorizer()
        if cached:
            # Another caller of the same process signed in first.
            authorizer._tokens[TARGET.key] = _CachedToken('first-person', 1e12)
        spy = AsyncMock(wraps=authorizer.token_for)

        with (
            patch('tools.ledger_tools.ledger_authorizer', authorizer),
            patch.object(authorizer, 'token_for', spy),
        ):
            listed = await list_ledger_entries(workspace='testworkspace', region='ap1')
            capability = await get_ledger_capability(
                workspace='testworkspace', region='ap1'
            )

        for result in (listed, capability):
            assert result['status'] == 'error'
            assert 'stdio MCP server' in json_string(result['message'])
            assert 'Pre-approved commands' in json_string(result['message'])
        spy.assert_not_called()
        mock_http_client.request.assert_not_called()

    @pytest.mark.parametrize(
        ('transport', 'registered'), [('streamable-http', False), ('stdio', True)]
    )
    def test_the_toolset_is_registered_on_stdio_only(
        self, monkeypatch, transport, registered
    ):
        imported: list[str] = []
        real_import = importlib.import_module
        handed: dict[str, set[str]] = {}

        def spy(name, *args, **kwargs):
            imported.append(name)
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(importlib, 'import_module', spy)
        monkeypatch.setattr(res, 'register_resources', lambda m: handed.update(m=m))
        monkeypatch.setenv('ALPACON_MCP_TRANSPORT', 'restored-on-teardown')
        monkeypatch.delenv('ALPACON_MCP_AUTH_ENABLED', raising=False)
        monkeypatch.setattr(declared_agent, '_environment_fallback', False)

        server.prepare(transport, toolsets='ledger')

        assert ('tools.ledger_tools' in imported) is registered
        assert ('ledger_tools' in handed['m']) is registered


class TestAuthorization:
    @pytest.mark.asyncio
    async def test_authorization_required_is_returned_without_a_ledger_call(
        self, ledger
    ):
        client, authorizer = ledger
        authorizer.token_for.return_value = PENDING

        result = await list_ledger_entries(workspace='testworkspace', region='ap1')

        assert result['status'] == AUTHORIZATION_REQUIRED
        assert (
            result['verification_uri_complete'] == PENDING['verification_uri_complete']
        )
        assert result['workspace'] == 'testworkspace'
        assert result['region'] == 'ap1'
        client.request.assert_not_called()

    @pytest.mark.asyncio
    async def test_the_target_is_the_workspace_org(self, ledger):
        _, authorizer = ledger

        await list_ledger_entries(workspace='testworkspace', region='ap1')

        authorizer.token_for.assert_awaited_once_with(
            LedgerTarget(
                domain='auth.example.com',
                client_id='cli-client',
                org_name='testworkspace',
                workspace_id=WORKSPACE_ID,
            )
        )

    @pytest.mark.asyncio
    async def test_a_ledger_401_forgets_the_token_and_asks_again(self, ledger):
        client, authorizer = ledger
        authorizer.has_token.return_value = True  # cached by an earlier call
        authorizer.token_for.side_effect = ['ledger-jwt', PENDING]
        client.request.return_value = UNAUTHORIZED_ENVELOPE

        result = await list_ledger_entries(workspace='testworkspace', region='ap1')

        authorizer.forget.assert_called_once()
        assert authorizer.token_for.await_count == 2
        assert result['status'] == AUTHORIZATION_REQUIRED
        assert result['detail'] == UNAUTHORIZED_BODY

    @pytest.mark.asyncio
    async def test_a_401_on_a_token_this_call_obtained_does_not_loop(self, ledger):
        """A token the ledger refuses right after sign-in (a wrong audience,
        say) would be refused again; another link would only repeat that."""
        client, authorizer = ledger
        authorizer.has_token.return_value = False  # issued by this call's poll
        client.request.return_value = UNAUTHORIZED_ENVELOPE

        result = await list_ledger_entries(workspace='testworkspace', region='ap1')

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.UNAUTHORIZED
        assert 'ALPACON_MCP_LEDGER_AUDIENCE' in json_string(result['message'])
        assert result['detail'] == UNAUTHORIZED_BODY
        assert result['workspace'] == 'testworkspace'
        authorizer.forget.assert_called_once()
        authorizer.token_for.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_a_ledger_error_carries_its_detail(self, ledger):
        client, _ = ledger
        body = {'workspace_id': ['This account does not administer that workspace.']}
        client.request.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.BAD_REQUEST,
            'message': "Client error '400 Bad Request'",
            'response': json.dumps(body),
        }

        result = await list_ledger_entries(workspace='testworkspace', region='ap1')

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.BAD_REQUEST
        assert result['detail'] == body

    @pytest.mark.asyncio
    async def test_a_non_json_error_has_no_detail(self, ledger):
        client, _ = ledger
        client.request.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.FORBIDDEN,
            'message': 'Forbidden',
            'response': '<html>',
        }

        result = await list_ledger_entries(workspace='testworkspace', region='ap1')

        assert result['status'] == 'error'
        assert 'detail' not in result

    @pytest.mark.asyncio
    async def test_a_ledger_refusal_keeps_its_legacy_result(self, ledger) -> None:
        client, _ = ledger
        body = {
            'code': 'permission_denied',
            'hint': 'Ask a ledger administrator.',
            'reason_class': 'execution_order',
            'next_step': {
                'kind': 'wait_for_command',
                'command': ENTRY_ID,
                'status_path': '/api/events/commands/7e3984de-49ab-4cc6-bcdf-21fbd35858b8/',
            },
        }
        client.request.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.FORBIDDEN,
            'response': json.dumps(body),
        }

        with patch('server.tool_accepts_arguments', return_value=True):
            result = await list_ledger_entries(workspace='testworkspace', region='ap1')

        assert result == {
            'status': 'error',
            'status_code': HTTPStatus.FORBIDDEN,
            'error_code': 'permission_denied',
            'message': 'Failed to list command pre-approval ledger entries. Ask a ledger administrator.',
            'hint': 'Ask a ledger administrator.',
            'region': 'ap1',
            'workspace': 'testworkspace',
            'detail': body,
        }
        assert client.request.await_count == 1
        assert client.get.await_count == 1


class TestCapability:
    @pytest.mark.asyncio
    async def test_reports_admin_of_this_workspace(self, ledger):
        client, _ = ledger
        client.request.return_value = {
            'is_ledger_admin': True,
            'workspace_ids': [WORKSPACE_ID],
        }

        result = await get_ledger_capability(workspace='testworkspace', region='ap1')

        assert _request(client)[:2] == ('GET', f'{LEDGER}me/')
        assert result['status'] == 'success'
        assert result['command_acl_surface'] == 'ai'
        assert result['is_ledger_admin'] is True
        assert result['administers_workspace'] is True
        assert result['workspace_id'] == WORKSPACE_ID

    @pytest.mark.asyncio
    async def test_an_admin_elsewhere_does_not_administer_this_workspace(self, ledger):
        client, _ = ledger
        client.request.return_value = {
            'is_ledger_admin': True,
            'workspace_ids': [SECOND_ENTRY_ID],
        }

        result = await get_ledger_capability(workspace='testworkspace', region='ap1')

        assert result['is_ledger_admin'] is True
        assert result['administers_workspace'] is False

    @pytest.mark.asyncio
    async def test_non_iterable_workspace_ids_return_an_error(self, ledger):
        client, _ = ledger
        client.request.return_value = {'is_ledger_admin': True, 'workspace_ids': 1}

        result = await get_ledger_capability(workspace='testworkspace', region='ap1')

        assert result['status'] == 'error'
        assert result['message'] == (
            "Failed in get_ledger_capability: 'int' object is not iterable"
        )

    @pytest.mark.asyncio
    async def test_authorization_required_passes_through(self, ledger):
        _, authorizer = ledger
        authorizer.token_for.return_value = PENDING

        result = await get_ledger_capability(workspace='testworkspace', region='ap1')

        assert result['status'] == AUTHORIZATION_REQUIRED


class TestEntries:
    @pytest.mark.asyncio
    async def test_list_preserves_optional_syntax_hint(self, ledger):
        client, _ = ledger
        client.request.side_effect = None
        client.request.return_value = {
            'results': [
                {'command_pattern': 'date && id', 'syntax_hint': 'Use one command.'},
                {'command_pattern': 'date'},
            ]
        }

        result = await list_ledger_entries(workspace='testworkspace', region='ap1')

        rows = json_array(json_object(result['data'])['results'])
        marked, unmarked = map(json_object, rows)
        assert marked['syntax_hint'] == 'Use one command.'
        assert 'syntax_hint' not in unmarked

    @pytest.mark.asyncio
    async def test_list_names_the_workspace_and_filters(self, ledger):
        client, _ = ledger

        result = await list_ledger_entries(
            workspace='testworkspace',
            region='ap1',
            principal_type='service_token',
            principal_id=SERVICE_TOKEN_ID,
            page=2,
            page_size=50,
        )

        method, url, kwargs = _request(client)
        assert (method, url) == ('GET', f'{LEDGER}entries/')
        assert kwargs['token'] == 'ledger-jwt'
        assert kwargs['params'] == {
            'workspace_id': WORKSPACE_ID,
            'principal_type': 'service_token',
            'principal_id': SERVICE_TOKEN_ID,
            'page': 2,
            'page_size': 50,
        }
        assert result['status'] == 'success'
        assert result['data'] == {'ok': True}

    @pytest.mark.asyncio
    async def test_the_ledger_url_can_be_overridden(self, ledger, monkeypatch):
        client, _ = ledger
        monkeypatch.setenv('ALPACON_MCP_LEDGER_URL', 'https://ledger.test/')

        await list_ledger_entries(workspace='testworkspace', region='ap1')

        assert _request(client)[1] == 'https://ledger.test/api/acl/entries/'

    @pytest.mark.asyncio
    async def test_list_still_filters_by_api_token(self, ledger):
        client, _ = ledger

        result = await list_ledger_entries(
            workspace='testworkspace', region='ap1', principal_type='api_token'
        )

        assert result['status'] == 'success'
        assert _request(client)[2]['params']['principal_type'] == 'api_token'

    @pytest.mark.asyncio
    async def test_revoke_one(self, ledger):
        client, _ = ledger
        client.request.return_value = {'status': 'success', 'status_code': 204}

        result = await revoke_ledger_entry(
            workspace='testworkspace', region='ap1', entry_id=ENTRY_ID
        )

        assert _request(client)[:2] == ('DELETE', f'{LEDGER}entries/{ENTRY_ID}/')
        assert result['status'] == 'success'
        assert result['entry_id'] == ENTRY_ID

    @pytest.mark.asyncio
    async def test_revoke_rejects_a_path_escaping_id(self, ledger):
        client, _ = ledger

        result = await revoke_ledger_entry(
            workspace='testworkspace', region='ap1', entry_id='../admins'
        )

        assert result['status'] == 'error'
        client.request.assert_not_called()

    @pytest.mark.asyncio
    async def test_revoke_several(self, ledger):
        client, _ = ledger
        client.request.return_value = {'revoked': 2}

        result = await revoke_ledger_entries(
            workspace='testworkspace',
            region='ap1',
            entry_ids=[ENTRY_ID, SECOND_ENTRY_ID],
        )

        method, url, kwargs = _request(client)
        assert (method, url) == ('POST', f'{LEDGER}entries/bulk/delete/')
        assert kwargs['json_data'] == {'ids': [ENTRY_ID, SECOND_ENTRY_ID]}
        assert result['data'] == {'revoked': 2}

    @pytest.mark.asyncio
    async def test_revoke_several_refuses_an_empty_list(self, ledger):
        client, _ = ledger

        result = await revoke_ledger_entries(
            workspace='testworkspace', region='ap1', entry_ids=[]
        )

        assert result['status'] == 'error'
        client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_revoke_several_refuses_an_oversized_list(self, ledger):
        client, _ = ledger

        result = await revoke_ledger_entries(
            workspace='testworkspace', region='ap1', entry_ids=[ENTRY_ID] * 201
        )

        assert result['status'] == 'error'
        client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_disable(self, ledger):
        client, _ = ledger

        result = await disable_ledger_entry(
            workspace='testworkspace', region='ap1', entry_id=ENTRY_ID
        )

        method, url, kwargs = _request(client)
        assert (method, url) == ('POST', f'{LEDGER}entries/{ENTRY_ID}/disable/')
        assert kwargs['json_data'] is None
        assert result['status'] == 'success'
        assert result['entry_id'] == ENTRY_ID


class TestEntriesOfAnotherWorkspace:
    """The ledger finds an id in every workspace the caller administers, so a
    change by id is checked against the named workspace before it is sent."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('tool', 'method', 'suffix'),
        [
            (revoke_ledger_entry, 'DELETE', ''),
            (disable_ledger_entry, 'POST', 'disable/'),
        ],
    )
    async def test_an_entry_here_is_read_then_changed(
        self, ledger, tool, method, suffix
    ):
        client, _ = ledger

        result = await tool(workspace='testworkspace', region='ap1', entry_id=ENTRY_ID)

        calls = [c.args[:2] for c in client.request.call_args_list]
        assert calls == [
            ('GET', f'{LEDGER}entries/{ENTRY_ID}/'),
            (method, f'{LEDGER}entries/{ENTRY_ID}/{suffix}'),
        ]
        assert result['status'] == 'success'

    @pytest.mark.asyncio
    @pytest.mark.parametrize('tool', [revoke_ledger_entry, disable_ledger_entry])
    async def test_an_entry_of_another_workspace_is_refused(self, ledger, tool):
        client, _ = ledger
        client.request.side_effect = answer_entry_reads({ENTRY_ID: OTHER_WORKSPACE_ID})

        result = await tool(workspace='testworkspace', region='ap1', entry_id=ENTRY_ID)

        assert result['status'] == 'error'
        assert 'another workspace' in result['message']
        assert ENTRY_ID in result['message']
        assert result['entry_id'] == ENTRY_ID
        assert result['workspace'] == 'testworkspace'
        assert changes(client) == []

    @pytest.mark.asyncio
    async def test_the_workspace_id_is_compared_without_case(self, ledger):
        client, _ = ledger
        client.request.side_effect = answer_entry_reads(
            {ENTRY_ID: WORKSPACE_ID.upper()}
        )

        result = await revoke_ledger_entry(
            workspace='testworkspace', region='ap1', entry_id=ENTRY_ID
        )

        assert result['status'] == 'success'
        assert len(changes(client)) == 1

    @pytest.mark.asyncio
    async def test_an_entry_without_a_workspace_is_refused(self, ledger):
        client, _ = ledger
        client.request.side_effect = None
        client.request.return_value = {'id': ENTRY_ID}

        result = await revoke_ledger_entry(
            workspace='testworkspace', region='ap1', entry_id=ENTRY_ID
        )

        assert result['status'] == 'error'
        assert 'did not say which workspace' in json_string(result['message'])
        assert changes(client) == []

    @pytest.mark.asyncio
    async def test_a_failed_read_changes_nothing(self, ledger):
        client, _ = ledger
        client.request.side_effect = None
        client.request.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.NOT_FOUND,
            'message': 'Not found',
            'response': json.dumps({'detail': 'Not found.'}),
        }

        result = await disable_ledger_entry(
            workspace='testworkspace', region='ap1', entry_id=ENTRY_ID
        )

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.NOT_FOUND
        assert result['detail'] == {'detail': 'Not found.'}
        assert result['entry_id'] == ENTRY_ID
        assert changes(client) == []

    @pytest.mark.asyncio
    async def test_bulk_revoke_reads_every_entry_first(self, ledger):
        client, _ = ledger
        client.request.return_value = {'revoked': 2}

        result = await revoke_ledger_entries(
            workspace='testworkspace',
            region='ap1',
            entry_ids=[ENTRY_ID, SECOND_ENTRY_ID],
        )

        calls = [c.args[:2] for c in client.request.call_args_list]
        assert calls == [
            ('GET', f'{LEDGER}entries/{ENTRY_ID}/'),
            ('GET', f'{LEDGER}entries/{SECOND_ENTRY_ID}/'),
            ('POST', f'{LEDGER}entries/bulk/delete/'),
        ]
        assert result['data'] == {'revoked': 2}

    @pytest.mark.asyncio
    async def test_bulk_revoke_with_one_entry_elsewhere_revokes_none(self, ledger):
        client, _ = ledger
        client.request.side_effect = answer_entry_reads(
            {SECOND_ENTRY_ID: OTHER_WORKSPACE_ID}
        )

        result = await revoke_ledger_entries(
            workspace='testworkspace',
            region='ap1',
            entry_ids=[ENTRY_ID, SECOND_ENTRY_ID],
        )

        assert result['status'] == 'error'
        assert SECOND_ENTRY_ID in json_string(result['message'])
        assert 'nothing was revoked' in json_string(result['message']).lower()
        assert changes(client) == []

    @pytest.mark.asyncio
    async def test_bulk_revoke_with_one_failed_read_revokes_none(self, ledger):
        client, _ = ledger
        reads = answer_entry_reads()

        def answer(method, url, **kwargs):
            if url.endswith(f'entries/{SECOND_ENTRY_ID}/'):
                return {
                    'error': 'HTTP Error',
                    'status_code': HTTPStatus.NOT_FOUND,
                    'response': '{"detail": "Not found."}',
                }
            return reads(method, url, **kwargs)

        client.request.side_effect = answer

        result = await revoke_ledger_entries(
            workspace='testworkspace',
            region='ap1',
            entry_ids=[ENTRY_ID, SECOND_ENTRY_ID],
        )

        assert result['status'] == 'error'
        assert result['entry_id'] == SECOND_ENTRY_ID
        assert changes(client) == []

    @pytest.mark.asyncio
    async def test_bulk_revoke_refuses_an_id_that_escapes_the_path(self, ledger):
        client, _ = ledger

        result = await revoke_ledger_entries(
            workspace='testworkspace',
            region='ap1',
            entry_ids=[ENTRY_ID, '../admins/x'],
        )

        assert result['status'] == 'error'
        assert 'entry_ids[1]' in json.dumps(result)
        client.request.assert_not_called()


class TestLedgerUrl:
    """The ledger token is a bearer credential: it goes over https only, or plain
    http to this machine."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'url',
        [
            'http://ledger.example.com',
            'http://10.0.0.5:8400',
            'ftp://ledger.example.com',
            'ledger.example.com',
            'https://',
        ],
    )
    async def test_a_url_the_token_must_not_reach_is_refused_before_sign_in(
        self, ledger, monkeypatch, url
    ):
        client, authorizer = ledger
        monkeypatch.setenv('ALPACON_MCP_LEDGER_URL', url)

        result = await revoke_ledger_entry(
            workspace='testworkspace', region='ap1', entry_id=ENTRY_ID
        )

        assert result['status'] == 'error'
        assert 'ALPACON_MCP_LEDGER_URL' in json_string(result['message'])
        assert result['workspace'] == 'testworkspace'
        authorizer.token_for.assert_not_called()
        client.request.assert_not_called()

    @pytest.mark.asyncio
    async def test_capability_is_refused_too(self, ledger, monkeypatch):
        client, authorizer = ledger
        monkeypatch.setenv('ALPACON_MCP_LEDGER_URL', 'http://ledger.example.com')

        result = await get_ledger_capability(workspace='testworkspace', region='ap1')

        assert result['status'] == 'error'
        assert 'https' in json_string(result['message'])
        authorizer.token_for.assert_not_called()
        client.request.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'url',
        [
            'https://ledger.example.com/',
            'HTTPS://ledger.example.com',
            'http://localhost:8400',
            'http://127.0.0.1:8400/',
            'http://[::1]:8400',
        ],
    )
    async def test_https_or_loopback_http_is_used(self, ledger, monkeypatch, url):
        client, _ = ledger
        monkeypatch.setenv('ALPACON_MCP_LEDGER_URL', url)

        result = await list_ledger_entries(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        client.request.assert_called_once()
        assert client.request.call_args.args[1].startswith(url.rstrip('/'))


class TestAdmins:
    @pytest.mark.asyncio
    async def test_list(self, ledger):
        client, _ = ledger

        result = await list_ledger_admins(
            workspace='testworkspace', region='ap1', page=1, page_size=20
        )

        assert result['status'] == 'success'
        method, url, kwargs = _request(client)
        assert (method, url) == ('GET', f'{LEDGER}admins/')
        assert kwargs['params'] == {
            'workspace_id': WORKSPACE_ID,
            'page': 1,
            'page_size': 20,
        }

    @pytest.mark.asyncio
    async def test_revoke(self, ledger):
        client, _ = ledger
        admin_id = SECOND_ENTRY_ID

        result = await revoke_ledger_admin(
            workspace='testworkspace', region='ap1', admin_id=admin_id
        )

        calls = [c.args[:2] for c in client.request.call_args_list]
        assert calls == [
            ('GET', f'{LEDGER}admins/{admin_id}/'),
            ('DELETE', f'{LEDGER}admins/{admin_id}/'),
        ]
        assert result['admin_id'] == admin_id

    @pytest.mark.asyncio
    async def test_revoke_refuses_an_admin_of_another_workspace(self, ledger):
        client, _ = ledger
        admin_id = SECOND_ENTRY_ID
        client.request.side_effect = answer_entry_reads({admin_id: OTHER_WORKSPACE_ID})

        result = await revoke_ledger_admin(
            workspace='testworkspace', region='ap1', admin_id=admin_id
        )

        assert result['status'] == 'error'
        assert 'another workspace' in json_string(result['message'])
        assert result['admin_id'] == admin_id
        assert changes(client) == []


@pytest.mark.parametrize('transport', ['stdio', 'streamable-http'])
def test_published_ledger_tool_surface(transport: str, tmp_path: Path) -> None:
    # Tool registration happens at import time, so each transport needs a fresh process.
    config = tmp_path / 'token.json'
    config.write_text('{}')
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(('ALPACON_', 'AUTH0_'))
    }
    env.update(
        ALPACON_MCP_AUTH_ENABLED='true' if transport == 'streamable-http' else '',
        ALPACON_MCP_CONFIG_FILE=str(config),
        ALPACON_MCP_REMOTE_LEDGER='true',
        AUTH0_ALPACON_DOMAIN='example.us.auth0.com',
        AUTH0_ALPACON_LOGIN_CLIENT_ID='test-client-id',
    )
    listing = subprocess.run(  # noqa: S603
        [
            sys.executable,
            '-c',
            (
                'import asyncio, json, sys, server\n'
                'server.prepare(sys.argv[1])\n'
                'print(json.dumps([t.model_dump(mode="json", by_alias=True) '
                'for t in asyncio.run(server.mcp.list_tools())]))'
            ),
            transport,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    tools = json.loads(listing.stdout)
    names = {tool['name'] for tool in tools}
    for name in ('list_command_acls', 'list_ledger_entries'):
        description = next(
            tool['description'] for tool in tools if tool['name'] == name
        )
        assert 'syntax_hint' in description
        assert 'refuse to save' in description
        assert 'never means the command is allowed' in description
    disable_description = next(
        tool['description'] for tool in tools if tool['name'] == 'disable_ledger_entry'
    )
    assert 'For a service token entry' in disable_description
    assert {
        'get_ledger_capability',
        'list_ledger_entries',
        'disable_ledger_entry',
        'revoke_ledger_entry',
        'revoke_ledger_entries',
        'list_ledger_admins',
        'revoke_ledger_admin',
    } <= names
    references = {
        tool['name']: sorted(
            name for name in REMOVED_LEDGER_TOOLS if name in json.dumps(tool)
        )
        for tool in tools
        if tool['name'] not in REMOVED_LEDGER_TOOLS
    }
    assert {
        'registered': sorted(names & REMOVED_LEDGER_TOOLS),
        'referenced': {name: hits for name, hits in references.items() if hits},
    } == {'registered': [], 'referenced': {}}


class TestTransportAwarePointers:
    """Only a server that registers the ledger tools may point to them, so nothing
    returned on another transport may tell the caller to use them."""

    MOVED = {
        'error': 'HTTP Error',
        'status_code': HTTPStatus.METHOD_NOT_ALLOWED,
        'message': "Client error '405 Method Not Allowed'",
        'response': '{"code": "command_acl_moved"}',
    }

    @pytest.mark.parametrize(
        ('transport', 'named'),
        [('stdio', True), ('streamable-http', True), ('streamable-http', False)],
    )
    def test_command_acl_moved_hint(
        self, monkeypatch, ledger_tool_selection, transport, named
    ):
        ledger_tool_selection(named)
        monkeypatch.setenv('ALPACON_MCP_TRANSPORT', transport)
        monkeypatch.setenv('ALPACON_MCP_AUTH_ENABLED', 'true')
        monkeypatch.setenv('ALPACON_MCP_REMOTE_LEDGER', 'true' if named else '')

        result = unwrap_http_result(self.MOVED, default_message='failed')

        assert result is not None
        assert 'web console' in json_string(result['message'])
        assert (
            "For a personal API token, follow the workspace's command approval policy."
            in json_string(result['message'])
        )
        assert not any(
            name in json_string(result['message']) for name in REMOVED_LEDGER_TOOLS
        )
        assert ('revoke_ledger_entry' in json_string(result['message'])) is named
        for detail in ('command pattern', 'service token', 'servers', 'account'):
            assert detail in json_string(result['message'])

    @pytest.mark.parametrize(
        ('transport', 'named'),
        [('stdio', True), ('streamable-http', True), ('streamable-http', False)],
    )
    def test_recovery_hints(self, monkeypatch, ledger_tool_selection, transport, named):
        ledger_tool_selection(named)
        monkeypatch.setenv('ALPACON_MCP_TRANSPORT', transport)
        monkeypatch.setenv('ALPACON_MCP_AUTH_ENABLED', 'true')
        monkeypatch.setenv('ALPACON_MCP_REMOTE_LEDGER', 'true' if named else '')

        hints = get_recovery_hints(
            HTTPStatus.FORBIDDEN, 'command ACL denied', tool_name='execute_command'
        )

        assert 'list_command_acls' in hints['related_tools']
        assert REMOVED_LEDGER_TOOLS.isdisjoint(hints['related_tools'])
        assert ('get_ledger_capability' in hints['related_tools']) is named
        assert ('list_ledger_entries' in hints['related_tools']) is named
        text = ' '.join(hints['recovery_hints'])
        assert 'web console' in text
        assert 'For a service token,' in text
        assert 'For a personal API token,' in text
        assert not any(name in text for name in REMOVED_LEDGER_TOOLS)
        for detail in ('command pattern', 'service token', 'servers', 'account'):
            assert detail in text

    @pytest.mark.parametrize('selected', [True, False])
    def test_command_acl_revocation_hint(
        self, monkeypatch, ledger_tool_selection, selected
    ):
        monkeypatch.setenv('ALPACON_MCP_TRANSPORT', 'stdio')
        ledger_tool_selection(selected)

        response = unwrap_http_result(
            self.MOVED,
            RefusalRendering(command_acl_delete=True),
            default_message='failed',
        )

        assert response is not None
        guidance = response['message']
        assert 'For a service token entry' in json_string(guidance)
        assert 'older personal API token entry' in json_string(guidance)
        assert 'revoke_ledger_entry with the ledger entry ID' in json_string(guidance)
        assert (
            'MCP server with the ledger tools enabled' in json_string(guidance)
        ) is not selected

    @pytest.mark.parametrize('stdio', [True, False])
    def test_command_acl_tool_notes(self, stdio):
        moved = _command_acl_moved_note(stdio)
        revoked = _command_acl_moved_note(stdio, delete=True)
        listed = _command_acl_list_note(stdio)

        assert 'web console' in moved
        assert 'For a personal API token,' in moved
        assert not any(name in moved for name in REMOVED_LEDGER_TOOLS)
        assert ('revoke_ledger_entry' in moved) is stdio
        assert 'For a service token entry' in revoked
        assert 'revoke_ledger_entry with the ledger entry ID' in revoked
        assert ('list_ledger_entries' in listed) is stdio
        assert ('web console' in listed) is not stdio
