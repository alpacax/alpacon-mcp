"""Unit tests for server tools: listing, details, and notes."""

import inspect
from http import HTTPStatus

import pytest

from tests.conftest import (
    HTTP_ERROR_ENVELOPE,
    http_client_fixture,
    published_rule,
)
from tests.json_assertions import json_array, json_container, json_object, json_string
from tools.server_tools import (
    create_registration_token,
    create_server_note,
    delete_registration_token,
    delete_server_note,
    get_collection_profile,
    get_registration_guide,
    get_server,
    get_server_note,
    list_registration_tokens,
    list_server_notes,
    list_servers,
    star_server,
    unregister_server,
    update_server,
    update_server_note,
)
from utils.common import INLINE_CREDENTIAL_HINT

SERVER_ID = '550e8400-e29b-41d4-a716-446655440123'
SECOND_SERVER_ID = '550e8400-e29b-41d4-a716-446655440456'
MISSING_SERVER_ID = '99999999-9999-9999-9999-999999999999'
MENTIONED_USER_ID = '550e8400-e29b-41d4-a716-446655440999'
REGISTRATION_TOKEN_ID = 'a1b2c3d4-e5f6-7890-abcd-ef1234567890'
GROUP_ID = '11111111-1111-1111-1111-111111111111'
SECOND_GROUP_ID = '22222222-2222-2222-2222-222222222222'

mock_http_client = http_client_fixture('tools.server_tools')


@pytest.fixture
def sample_server():
    """Sample server data for testing."""
    return {
        'id': SERVER_ID,
        'name': 'web-server-01',
        'ip': '192.168.1.10',
        'status': 'running',
        'os': 'Ubuntu 20.04',
        'cpu': 2,
        'memory': 4096,
        'storage': 50,
        'created_at': '2024-01-01T00:00:00Z',
        'tags': {'env': 'production', 'cloud:region': 'us-east-1'},
    }


@pytest.fixture
def sample_servers_list():
    """Sample servers list response for testing."""
    return {
        'count': 5,
        'next': None,
        'previous': None,
        'results': [
            {
                'id': SERVER_ID,
                'name': 'web-server-01',
                'ip': '192.168.1.10',
                'status': 'running',
                'os': 'Ubuntu 20.04',
                'tags': {'env': 'production', 'cloud:region': 'us-east-1'},
            },
            {
                'id': SECOND_SERVER_ID,
                'name': 'db-server-01',
                'ip': '192.168.1.11',
                'status': 'running',
                'os': 'Ubuntu 20.04',
                'tags': {},
            },
        ],
    }


@pytest.fixture
def sample_server_notes():
    """Sample server notes response for testing."""
    return {
        'count': 3,
        'results': [
            {
                'id': 'note-123',
                'title': 'Maintenance Schedule',
                'content': 'Weekly maintenance on Sundays 2 AM UTC',
                'created_at': '2024-01-01T00:00:00Z',
                'updated_at': '2024-01-01T00:00:00Z',
            },
            {
                'id': 'note-456',
                'title': 'SSL Certificate',
                'content': 'SSL certificate expires on 2024-12-31',
                'created_at': '2024-01-02T00:00:00Z',
                'updated_at': '2024-01-02T00:00:00Z',
            },
        ],
    }


class TestListServers:
    @pytest.mark.asyncio
    async def test_list_servers_success(
        self, mock_http_client, mock_token_manager, sample_servers_list
    ):
        mock_http_client.get.return_value = sample_servers_list

        result = await list_servers(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        assert result['data'] == sample_servers_list
        servers = json_array(json_object(result['data'])['results'])
        assert len(servers) == 2
        assert (
            json_object(json_object(servers[0])['tags'])['cloud:region'] == 'us-east-1'
        )
        assert json_object(servers[1])['tags'] == {}

        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/servers/servers/',
            token='test-token',
            params={},
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('tags', 'query'),
        [
            (['env:production'], 'env:production'),
            (['empty:'], 'empty:'),
            (
                ['env:production', 'cloud:region:us-east-1'],
                'env:production,cloud:region:us-east-1',
            ),
        ],
    )
    async def test_list_servers_sends_one_tag_parameter(
        self, mock_http_client, mock_token_manager, tags, query
    ):
        mock_http_client.get.return_value = {'count': 0, 'results': []}

        result = await list_servers(
            workspace='testworkspace', tags=tags, page=2, page_size=10
        )

        assert result['status'] == 'success'
        assert mock_http_client.get.call_args.kwargs['params'] == {
            'tag': query,
            'page': 2,
            'page_size': 10,
        }

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'tags', [[], ['env'], [':prod'], ['cloud:region:'], ['env:prod', 'team:a,b']]
    )
    async def test_list_servers_rejects_invalid_tags(
        self, mock_http_client, mock_token_manager, tags
    ):
        result = await list_servers(workspace='testworkspace', tags=tags)

        assert result['error_code'] == 'validation'
        assert result['field'] == 'tags'
        mock_http_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_list_servers_describes_tag_filter(self):
        parameter, description = await published_rule('list_servers', 'tags')

        assert 'key:value' in parameter
        assert 'tags as a key-value map ({} if untagged)' in description
        assert 'tag=env:prod,cloud:region:us1' in description
        assert 'requires a server that supports colons in filter keys' in description
        assert 'Older servers split at the first colon' in description
        assert 'key cloud with value region:us1' in description

    @pytest.mark.asyncio
    async def test_list_servers_pagination(
        self, mock_http_client, mock_token_manager, sample_servers_list
    ):
        mock_http_client.get.return_value = sample_servers_list

        result = await list_servers(
            workspace='testworkspace', region='ap1', page=2, page_size=100
        )

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/servers/servers/',
            token='test-token',
            params={'page': 2, 'page_size': 100},
        )

    @pytest.mark.asyncio
    async def test_list_servers_no_token(self, mock_http_client, mock_token_manager):
        mock_token_manager.get_token.return_value = None

        result = await list_servers(workspace='testworkspace')

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])
        mock_http_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_list_servers_different_region(
        self, mock_http_client, mock_token_manager, sample_servers_list
    ):
        mock_http_client.get.return_value = sample_servers_list

        result = await list_servers(workspace='testworkspace', region='us1')

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='us1',
            workspace='testworkspace',
            endpoint='/api/servers/servers/',
            token='test-token',
            params={},
        )

    @pytest.mark.asyncio
    async def test_list_servers_error_keeps_status_code_and_message(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.FORBIDDEN,
            'message': "Client error '403 Forbidden'",
            'response': '{"detail":"You do not have permission."}',
        }

        result = await list_servers(workspace='testworkspace', region='ap1')

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.FORBIDDEN
        assert result['message'] == "Client error '403 Forbidden'"
        assert result['region'] == 'ap1'
        assert result['workspace'] == 'testworkspace'

    @pytest.mark.asyncio
    async def test_list_servers_surfaces_upstream_error_code(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.BAD_REQUEST,
            'message': "Client error '400 Bad Request'",
            'response': '{"code":"some_server_code"}',
        }

        result = await list_servers(workspace='testworkspace')

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.BAD_REQUEST
        assert result['error_code'] == 'some_server_code'

    @pytest.mark.asyncio
    async def test_list_servers_surfaces_work_session_gate_code(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.FORBIDDEN,
            'message': "Client error '403 Forbidden'",
            'response': '{"code":"work_session_required"}',
        }

        result = await list_servers(workspace='testworkspace')

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.FORBIDDEN
        assert result['code'] == 'work_session_required'
        assert result['next_action']

    @pytest.mark.asyncio
    async def test_list_servers_appends_hint_for_hinted_error_code(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.BAD_REQUEST,
            'message': "Client error '400 Bad Request'",
            'response': '{"code":"command_inline_credential"}',
        }

        result = await list_servers(workspace='testworkspace')

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.BAD_REQUEST
        assert result['error_code'] == 'command_inline_credential'
        assert json_string(result['message']).startswith(
            "Client error '400 Bad Request'"
        )
        assert json_string(result['message']).endswith(INLINE_CREDENTIAL_HINT)

    @pytest.mark.asyncio
    async def test_list_servers_returns_plan_limit_shape_on_402(
        self, mock_http_client, mock_token_manager
    ):
        next_path = '/api/workspaces/workspaces/ws-1/entitlements/'
        mock_http_client.get.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.PAYMENT_REQUIRED,
            'message': "Client error '402 Payment Required'",
            'response': (
                '{"code":"server_limit_exceeded","gate":"plan","axis":"server",'
                f'"next":"{next_path}"}}'
            ),
        }

        result = await list_servers(workspace='testworkspace', region='ap1')

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.PAYMENT_REQUIRED
        assert result['error_code'] == 'server_limit_exceeded'
        assert result['gate'] == 'plan'
        assert result['axis'] == 'server'
        assert result['next'] == next_path
        assert result['requires_human_approval'] is False
        assert result['next_action']

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'body',
        ['{"code":"work_session_required"}', '{"code":"some_server_code"}'],
    )
    async def test_list_servers_error_fields_match_get_server(
        self, mock_http_client, mock_token_manager, body
    ):
        mock_http_client.get.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.FORBIDDEN,
            'message': "Client error '403 Forbidden'",
            'response': body,
        }

        listed = await list_servers(workspace='testworkspace')
        fetched = await get_server(server_id=SERVER_ID, workspace='testworkspace')

        assert set(listed) == set(fetched) - {'server_id'}


class TestGetServer:
    @pytest.mark.asyncio
    async def test_get_server_success(
        self, mock_http_client, mock_token_manager, sample_server
    ):
        mock_http_client.get.return_value = sample_server

        result = await get_server(server_id=SERVER_ID, workspace='testworkspace')

        assert result['status'] == 'success'
        assert result['data'] == sample_server
        assert json_object(result['data'])['tags'] == {
            'env': 'production',
            'cloud:region': 'us-east-1',
        }
        assert result['server_id'] == SERVER_ID

        # Must address the server directly: the list endpoint ignores an 'id'
        # filter and would return the first server of the default ordering.
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/servers/servers/{SERVER_ID}/',
            token='test-token',
        )

    @pytest.mark.asyncio
    async def test_get_server_no_token(self, mock_http_client, mock_token_manager):
        mock_token_manager.get_token.return_value = None

        result = await get_server(server_id=SERVER_ID, workspace='testworkspace')

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])
        mock_http_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_get_server_not_found(self, mock_http_client, mock_token_manager):
        mock_http_client.get.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.NOT_FOUND,
            'message': 'Not found.',
            'response': '{"detail":"Not found."}',
        }

        result = await get_server(
            server_id=MISSING_SERVER_ID, workspace='testworkspace'
        )

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.NOT_FOUND
        assert result['server_id'] == MISSING_SERVER_ID

    @pytest.mark.asyncio
    async def test_get_server_different_region(
        self, mock_http_client, mock_token_manager, sample_server
    ):
        mock_http_client.get.return_value = sample_server

        result = await get_server(
            server_id=SERVER_ID,
            workspace='testworkspace',
            region='us1',
        )

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='us1',
            workspace='testworkspace',
            endpoint=f'/api/servers/servers/{SERVER_ID}/',
            token='test-token',
        )


class TestGetCollectionProfile:
    @pytest.mark.asyncio
    async def test_get_collection_profile_success(
        self, mock_http_client, mock_token_manager
    ):
        profile = {
            'enabled': True,
            'core': [
                {
                    'name': 'disk-usage',
                    'interval_s': 300,
                    'last_sample_at': '2026-09-16T00:00:00Z',
                    'collected': True,
                    'scope': None,
                    'reason': None,
                    'latest': [
                        {
                            'device': 'sda1',
                            'mount_point': '/',
                            'used_percent': 42.0,
                            'used': 1000,
                            'total': 2000,
                            'sampled_at': '2026-09-16T00:00:00Z',
                            'agent_volume': True,
                        }
                    ],
                }
            ],
            'metrics': [
                {
                    'name': 'cpu-usage',
                    'interval_s': 60,
                    'last_sample_at': '2026-09-16T00:00:00Z',
                    'collected': True,
                    'scope': None,
                    'reason': None,
                    'retention_days': 30,
                }
            ],
            'not_collected': [
                {
                    'name': 'network-traffic',
                    'reason': 'extension_not_enabled',
                    'unlocked_by': 'metrics',
                }
            ],
        }
        mock_http_client.get.return_value = profile

        result = await get_collection_profile(
            server_id=SERVER_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['data'] == profile
        assert result['server_id'] == SERVER_ID
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/servers/servers/{SERVER_ID}/collection-profile/',
            token='test-token',
        )

    @pytest.mark.asyncio
    async def test_get_collection_profile_no_token(
        self, mock_http_client, mock_token_manager
    ):
        mock_token_manager.get_token.return_value = None

        result = await get_collection_profile(
            server_id=SERVER_ID, workspace='testworkspace'
        )

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])
        mock_http_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_get_collection_profile_http_error(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = HTTP_ERROR_ENVELOPE

        result = await get_collection_profile(
            server_id=SERVER_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result['server_id'] == SERVER_ID


class TestServerNotes:
    @pytest.mark.asyncio
    async def test_list_server_notes_success(
        self, mock_http_client, mock_token_manager, sample_server_notes
    ):
        mock_http_client.get.return_value = sample_server_notes

        result = await list_server_notes(server_id=SERVER_ID, workspace='testworkspace')

        assert result['status'] == 'success'
        assert result['data'] == sample_server_notes
        assert len(json_container(json_object(result['data'])['results'])) == 2

        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/servers/notes/',
            token='test-token',
            params={'server': SERVER_ID},
        )

    @pytest.mark.asyncio
    async def test_list_server_notes_http_error_envelope(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = HTTP_ERROR_ENVELOPE

        result = await list_server_notes(
            server_id=SERVER_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert json_string(result['message']).startswith('Failed to ')
        assert result['status_code'] == HTTP_ERROR_ENVELOPE['status_code']
        assert result['server_id'] == SERVER_ID
        assert result['region'] == 'ap1'
        assert result['workspace'] == 'testworkspace'

    @pytest.mark.asyncio
    async def test_list_server_notes_no_token(
        self, mock_http_client, mock_token_manager
    ):
        mock_token_manager.get_token.return_value = None

        result = await list_server_notes(server_id=SERVER_ID, workspace='testworkspace')

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])
        mock_http_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_create_note_sends_no_title(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {'id': 'note-1'}

        await create_server_note(
            server_id=SERVER_ID,
            content='This is a new note about the server',
            workspace='testworkspace',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/servers/notes/',
            token='test-token',
            data={
                'server': SERVER_ID,
                'content': 'This is a new note about the server',
            },
        )

    @pytest.mark.asyncio
    async def test_create_note_adds_the_optional_fields_when_given(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {'id': 'note-1'}

        await create_server_note(
            server_id=SERVER_ID,
            content='pinned note',
            workspace='testworkspace',
            private=True,
            pinned=True,
            mentioned_users=[MENTIONED_USER_ID],
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/servers/notes/',
            token='test-token',
            data={
                'server': SERVER_ID,
                'content': 'pinned note',
                'private': True,
                'pinned': True,
                'mentioned_users': [MENTIONED_USER_ID],
            },
        )

    @pytest.mark.asyncio
    async def test_create_server_note_http_error_envelope(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = HTTP_ERROR_ENVELOPE

        result = await create_server_note(
            server_id=SERVER_ID,
            content='This is a new note about the server',
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert json_string(result['message']).startswith('Failed to ')
        assert result['status_code'] == HTTP_ERROR_ENVELOPE['status_code']
        assert result['server_id'] == SERVER_ID
        assert result['region'] == 'ap1'
        assert result['workspace'] == 'testworkspace'

    @pytest.mark.asyncio
    async def test_create_server_note_no_token(
        self, mock_http_client, mock_token_manager
    ):
        mock_token_manager.get_token.return_value = None

        result = await create_server_note(
            server_id=SERVER_ID,
            content='This is a new note about the server',
            workspace='testworkspace',
        )

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_list_server_notes_sends_page_and_page_size_as_params(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'count': 40, 'results': []}

        result = await list_server_notes(
            server_id=SERVER_ID, workspace='testworkspace', page=2, page_size=20
        )

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/servers/notes/',
            token='test-token',
            params={'page': 2, 'page_size': 20, 'server': SERVER_ID},
        )

    @pytest.mark.parametrize('page_size', [0, -1])
    @pytest.mark.asyncio
    async def test_list_server_notes_rejects_a_non_positive_page_size(
        self, page_size, mock_http_client, mock_token_manager
    ):
        result = await list_server_notes(
            server_id=SERVER_ID, workspace='testworkspace', page_size=page_size
        )

        assert result['status'] == 'error'
        assert result['field'] == 'page_size'
        mock_http_client.get.assert_not_called()


class TestParameterValidation:
    @pytest.mark.asyncio
    async def test_special_characters_in_workspace(
        self, mock_http_client, mock_token_manager, sample_servers_list
    ):
        mock_http_client.get.return_value = sample_servers_list

        result = await list_servers(workspace='test-workspace_123', region='ap1')

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='test-workspace_123',
            endpoint='/api/servers/servers/',
            token='test-token',
            params={},
        )

    @pytest.mark.asyncio
    async def test_note_content_at_the_server_limit(
        self, mock_http_client, mock_token_manager
    ):
        """Note content is capped at 512 characters by the Note model."""
        long_content = 'x' * 512
        created_note = {
            'id': 'note-789',
            'content': long_content,
            'created_at': '2024-01-03T00:00:00Z',
            'updated_at': '2024-01-03T00:00:00Z',
        }
        mock_http_client.post.return_value = created_note

        result = await create_server_note(
            server_id=SERVER_ID,
            content=long_content,
            workspace='testworkspace',
        )

        assert result['status'] == 'success'
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/servers/notes/',
            token='test-token',
            data={
                'server': SERVER_ID,
                'content': long_content,
            },
        )

    @pytest.mark.asyncio
    async def test_note_content_over_the_limit_is_rejected_before_calling(
        self, mock_http_client, mock_token_manager
    ):
        result = await create_server_note(
            server_id=SERVER_ID,
            content='x' * 513,
            workspace='testworkspace',
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'content'
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_update_note_content_over_the_limit_is_rejected(
        self, mock_http_client, mock_token_manager
    ):
        result = await update_server_note(
            note_id='note-789',
            content='x' * 513,
            workspace='testworkspace',
        )

        assert result['status'] == 'error'
        assert result['field'] == 'content'
        mock_http_client.patch.assert_not_called()


class TestRegionHandling:
    @pytest.mark.asyncio
    async def test_all_supported_regions(
        self, mock_http_client, mock_token_manager, sample_servers_list
    ):
        mock_http_client.get.return_value = sample_servers_list
        regions = ['ap1', 'us1', 'dev']

        for region in regions:
            result = await list_servers(workspace='testworkspace', region=region)

            assert result['status'] == 'success'

        assert mock_http_client.get.call_count == len(regions)

        mock_http_client.get.assert_called_with(
            region='dev',
            workspace='testworkspace',
            endpoint='/api/servers/servers/',
            token='test-token',
            params={},
        )


class TestServerNoteCRUD:
    @pytest.mark.asyncio
    async def test_get_server_note_success(self, mock_http_client, mock_token_manager):
        """Returns single note detail by ID."""
        mock_http_client.get.return_value = {
            'id': 'note-1',
            'title': 'Maintenance',
            'content': 'Sundays 2 AM UTC',
        }

        result = await get_server_note(
            note_id='note-1', workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        assert json_object(result['data'])['id'] == 'note-1'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/servers/notes/note-1/',
            token='test-token',
        )

    @pytest.mark.asyncio
    async def test_update_note_sends_only_the_writable_fields(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.patch.return_value = {'id': 'note-1'}

        result = await update_server_note(
            note_id='note-1',
            workspace='testworkspace',
            content='edited',
            pinned=True,
        )

        assert result['status'] == 'success'
        mock_http_client.patch.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/servers/notes/note-1/',
            token='test-token',
            data={'content': 'edited', 'pinned': True},
        )

    def test_update_note_no_longer_accepts_title(self):
        # update_server_note takes **kwargs, so a dead argument is swallowed
        # rather than rejected; assert on the signature instead.
        assert 'title' not in inspect.signature(update_server_note).parameters

    @pytest.mark.asyncio
    async def test_update_note_with_no_fields_is_a_validation_error(
        self, mock_http_client, mock_token_manager
    ):
        result = await update_server_note(note_id='note-1', workspace='testworkspace')

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'payload'
        assert (
            'At least one of content, private or pinned must be provided.'
            in json_string(result['suggestion'])
        )
        mock_http_client.patch.assert_not_called()

    @pytest.mark.asyncio
    async def test_delete_server_note_success(
        self, mock_http_client, mock_token_manager
    ):
        """Deletes note by ID."""
        mock_http_client.delete.return_value = {}

        result = await delete_server_note(
            note_id='note-1', workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        mock_http_client.delete.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/servers/notes/note-1/',
            token='test-token',
        )


class TestUpdateServer:
    @pytest.mark.asyncio
    async def test_update_server_success(self, mock_http_client, mock_token_manager):
        """Updates server fields via PATCH and returns updated data."""
        updated_server = {
            'id': SERVER_ID,
            'name': 'renamed-server',
        }
        mock_http_client.patch.return_value = updated_server

        result = await update_server(
            server_id=SERVER_ID,
            workspace='testworkspace',
            name='renamed-server',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['data'] == updated_server
        mock_http_client.patch.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/servers/servers/{SERVER_ID}/',
            token='test-token',
            data={'name': 'renamed-server'},
        )

    @pytest.mark.asyncio
    async def test_update_server_no_token(self, mock_http_client, mock_token_manager):
        """Returns error when token is missing."""
        mock_token_manager.get_token.return_value = None

        result = await update_server(
            server_id=SERVER_ID,
            workspace='testworkspace',
            name='renamed-server',
        )

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])
        mock_http_client.patch.assert_not_called()

    @pytest.mark.asyncio
    async def test_update_server_no_fields_returns_error(
        self, mock_http_client, mock_token_manager
    ):
        """Returns error when no update fields are provided and makes no API call."""
        result = await update_server(
            server_id=SERVER_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'payload'
        assert (
            'At least one of name, description or offline_alert_enabled must be '
            'provided.' in json_string(result['suggestion'])
        )
        mock_http_client.patch.assert_not_called()

    @pytest.mark.asyncio
    async def test_update_server_partial_fields(
        self, mock_http_client, mock_token_manager
    ):
        """Only provided fields are sent in PATCH body."""
        mock_http_client.patch.return_value = {
            'id': SERVER_ID,
            'description': 'Updated description',
        }

        await update_server(
            server_id=SERVER_ID,
            workspace='testworkspace',
            description='Updated description',
            region='ap1',
        )

        mock_http_client.patch.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/servers/servers/{SERVER_ID}/',
            token='test-token',
            data={'description': 'Updated description'},
        )

    @pytest.mark.asyncio
    async def test_update_server_both_fields(
        self, mock_http_client, mock_token_manager
    ):
        """Both name and description are sent in PATCH body when provided together."""
        mock_http_client.patch.return_value = {
            'id': SERVER_ID,
            'name': 'renamed-server',
            'description': 'Updated description',
        }

        await update_server(
            server_id=SERVER_ID,
            workspace='testworkspace',
            name='renamed-server',
            description='Updated description',
            region='ap1',
        )

        mock_http_client.patch.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/servers/servers/{SERVER_ID}/',
            token='test-token',
            data={
                'name': 'renamed-server',
                'description': 'Updated description',
            },
        )

    @pytest.mark.asyncio
    async def test_update_server_sends_offline_alert_enabled(
        self, mock_http_client, mock_token_manager
    ):
        """offline_alert_enabled is sent alone, alongside name/description if given."""
        mock_http_client.patch.return_value = {
            'id': SERVER_ID,
            'offline_alert_enabled': False,
        }

        await update_server(
            server_id=SERVER_ID,
            workspace='testworkspace',
            offline_alert_enabled=False,
            region='ap1',
        )

        mock_http_client.patch.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/servers/servers/{SERVER_ID}/',
            token='test-token',
            data={'offline_alert_enabled': False},
        )

    @pytest.mark.asyncio
    async def test_update_server_offline_alert_enabled_false_is_not_dropped(
        self, mock_http_client, mock_token_manager
    ):
        """False must forward as a field, not be dropped by a truthy check."""
        mock_http_client.patch.return_value = {
            'id': 'x',
            'offline_alert_enabled': False,
        }

        await update_server(
            server_id=SERVER_ID,
            workspace='testworkspace',
            name='renamed-server',
            offline_alert_enabled=False,
            region='ap1',
        )

        sent_data = mock_http_client.patch.call_args.kwargs['data']
        assert sent_data == {
            'name': 'renamed-server',
            'offline_alert_enabled': False,
        }


class TestUnregisterServer:
    @pytest.mark.asyncio
    async def test_unregister_server_success(
        self, mock_http_client, mock_token_manager
    ):
        """Unregisters by UUID; auto defaults to false, matching the server's own default."""
        mock_http_client.delete.return_value = {}

        result = await unregister_server(
            server_id=SERVER_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'success'
        mock_http_client.delete.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/servers/servers/{SERVER_ID}/',
            token='test-token',
            params={'auto': False, 'purge_provisioned_accounts': False},
        )

    @pytest.mark.asyncio
    async def test_unregister_server_no_token(
        self, mock_http_client, mock_token_manager
    ):
        """Returns error when token is missing."""
        mock_token_manager.get_token.return_value = None

        result = await unregister_server(
            server_id=SERVER_ID,
            workspace='testworkspace',
        )

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])
        mock_http_client.delete.assert_not_called()

    @pytest.mark.asyncio
    async def test_unregister_server_forwards_purge_and_auto_true(
        self, mock_http_client, mock_token_manager
    ):
        """Both flags are caller-controlled and both reach the query string."""
        mock_http_client.delete.return_value = {}

        await unregister_server(
            server_id=SERVER_ID,
            workspace='testworkspace',
            region='ap1',
            auto=True,
            purge_provisioned_accounts=True,
        )

        mock_http_client.delete.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/servers/servers/{SERVER_ID}/',
            token='test-token',
            params={'auto': True, 'purge_provisioned_accounts': True},
        )


class TestStarServer:
    @pytest.mark.asyncio
    async def test_star_server_success(self, mock_http_client, mock_token_manager):
        """Posts to star endpoint with status flag and returns success."""
        mock_http_client.post.return_value = {'status': True}

        result = await star_server(
            server_id=SERVER_ID,
            status=True,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'success'
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/servers/servers/{SERVER_ID}/star/',
            token='test-token',
            data={'status': True},
        )

    @pytest.mark.asyncio
    async def test_star_server_no_token(self, mock_http_client, mock_token_manager):
        """Returns error when token is missing."""
        mock_token_manager.get_token.return_value = None

        result = await star_server(
            server_id=SERVER_ID,
            status=True,
            workspace='testworkspace',
        )

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])
        mock_http_client.post.assert_not_called()


class TestListRegistrationTokens:
    @pytest.mark.asyncio
    async def test_list_registration_tokens_success(
        self, mock_http_client, mock_token_manager
    ):
        """Returns paginated list of registration tokens."""
        token_list = {
            'count': 2,
            'results': [
                {'id': 'tok-1', 'name': 'prod-token'},
                {'id': 'tok-2', 'name': 'staging-token'},
            ],
        }
        mock_http_client.get.return_value = token_list

        result = await list_registration_tokens(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        assert result['data'] == token_list
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/servers/registration-tokens/',
            token='test-token',
            params={},
        )

    @pytest.mark.asyncio
    async def test_list_registration_tokens_pagination(
        self, mock_http_client, mock_token_manager
    ):
        """Passes page and page_size params to the API."""
        mock_http_client.get.return_value = {'count': 0, 'results': []}

        await list_registration_tokens(
            workspace='testworkspace', region='ap1', page=2, page_size=5
        )

        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/servers/registration-tokens/',
            token='test-token',
            params={'page': 2, 'page_size': 5},
        )

    @pytest.mark.asyncio
    async def test_list_registration_tokens_no_token(
        self, mock_http_client, mock_token_manager
    ):
        """Returns error when token is missing."""
        mock_token_manager.get_token.return_value = None

        result = await list_registration_tokens(workspace='testworkspace')

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])
        mock_http_client.get.assert_not_called()


class TestCreateRegistrationToken:
    @pytest.mark.asyncio
    async def test_create_registration_token_success(
        self, mock_http_client, mock_token_manager
    ):
        """Creates a registration token with required name."""
        created_token = {'id': 'tok-123', 'name': 'my-token', 'key': 'abc123xyz'}
        mock_http_client.post.return_value = created_token

        result = await create_registration_token(
            workspace='testworkspace', name='my-token', region='ap1'
        )

        assert result['status'] == 'success'
        assert result['data'] == created_token
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/servers/registration-tokens/',
            token='test-token',
            data={'name': 'my-token'},
        )

    @pytest.mark.asyncio
    async def test_create_registration_token_with_description(
        self, mock_http_client, mock_token_manager
    ):
        """Includes description in POST body when provided."""
        mock_http_client.post.return_value = {
            'id': 'tok-123',
            'name': 'my-token',
            'description': 'For production servers',
        }

        result = await create_registration_token(
            workspace='testworkspace',
            name='my-token',
            description='For production servers',
            region='ap1',
        )

        assert result['status'] == 'success'
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/servers/registration-tokens/',
            token='test-token',
            data={
                'name': 'my-token',
                'description': 'For production servers',
            },
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize('allowed_groups', [[GROUP_ID, SECOND_GROUP_ID], []])
    async def test_create_registration_token_sends_allowed_groups_as_given(
        self, mock_http_client, mock_token_manager, allowed_groups
    ):
        """An explicit empty list is sent too, for the server to judge."""
        mock_http_client.post.return_value = {'id': 'tok-123', 'name': 'my-token'}

        result = await create_registration_token(
            workspace='testworkspace',
            name='my-token',
            allowed_groups=allowed_groups,
            region='ap1',
        )

        assert result['status'] == 'success'
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/servers/registration-tokens/',
            token='test-token',
            data={'name': 'my-token', 'allowed_groups': allowed_groups},
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'allowed_groups, refused',
        [
            (['web-admins'], 'web-admins'),
            ([GROUP_ID, 'web-admins'], 'web-admins'),
            ([GROUP_ID, ''], ''),
        ],
    )
    async def test_create_registration_token_refuses_a_malformed_group_id(
        self, mock_http_client, mock_token_manager, allowed_groups, refused
    ):
        result = await create_registration_token(
            workspace='testworkspace',
            name='my-token',
            allowed_groups=allowed_groups,
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'allowed_groups'
        assert result['value'] == refused
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_create_registration_token_reports_the_no_access_path_refusal(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.BAD_REQUEST,
            'response': '{"code":"registration_token_no_access_path"}',
        }

        result = await create_registration_token(
            workspace='testworkspace', name='my-token', allowed_groups=[], region='ap1'
        )

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.BAD_REQUEST
        assert result['error_code'] == 'registration_token_no_access_path'

    @pytest.mark.asyncio
    async def test_create_registration_token_no_token(
        self, mock_http_client, mock_token_manager
    ):
        """Returns error when auth token is missing."""
        mock_token_manager.get_token.return_value = None

        result = await create_registration_token(
            workspace='testworkspace', name='my-token'
        )

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])
        mock_http_client.post.assert_not_called()


class TestDeleteRegistrationToken:
    @pytest.mark.asyncio
    async def test_delete_registration_token_success(
        self, mock_http_client, mock_token_manager
    ):
        """Deletes registration token by ID."""
        mock_http_client.delete.return_value = {}

        result = await delete_registration_token(
            token_id=REGISTRATION_TOKEN_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'success'
        mock_http_client.delete.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/servers/registration-tokens/{REGISTRATION_TOKEN_ID}/',
            token='test-token',
        )

    @pytest.mark.asyncio
    async def test_delete_registration_token_no_token(
        self, mock_http_client, mock_token_manager
    ):
        """Returns error when auth token is missing."""
        mock_token_manager.get_token.return_value = None

        result = await delete_registration_token(
            token_id=REGISTRATION_TOKEN_ID, workspace='testworkspace'
        )

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])
        mock_http_client.delete.assert_not_called()

    @pytest.mark.asyncio
    async def test_delete_registration_token_invalid_token_id(
        self, mock_http_client, mock_token_manager
    ):
        """Returns validation error when token_id is not a valid UUID."""
        result = await delete_registration_token(
            token_id='not-a-uuid',
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'token_id'
        mock_http_client.delete.assert_not_called()


class TestGetRegistrationGuide:
    @pytest.mark.asyncio
    async def test_get_registration_guide_success(
        self, mock_http_client, mock_token_manager
    ):
        """Returns installation guide for the specified platform and token."""
        guide = {
            'platform': 'debian',
            'install_commands': ['curl -s https://install.sh | bash'],
            'register_command': "sudo alpamon register --token '<REGISTRATION_TOKEN>'",
        }
        mock_http_client.post.return_value = guide

        result = await get_registration_guide(
            workspace='testworkspace',
            platform='debian',
            token_id=REGISTRATION_TOKEN_ID,
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['data'] == guide
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/servers/registration-methods/token-install/guide/',
            token='test-token',
            data={
                'platform': 'debian',
                'registration_token': REGISTRATION_TOKEN_ID,
            },
            params={'response_type': 'json'},
        )

    @pytest.mark.asyncio
    async def test_get_registration_guide_with_server_name(
        self, mock_http_client, mock_token_manager
    ):
        """Includes server_name in POST body when provided."""
        mock_http_client.post.return_value = {
            'platform': 'rhel',
            'install_commands': [],
        }

        await get_registration_guide(
            workspace='testworkspace',
            platform='rhel',
            token_id=REGISTRATION_TOKEN_ID,
            server_name='my-new-server',
            region='ap1',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/servers/registration-methods/token-install/guide/',
            token='test-token',
            data={
                'platform': 'rhel',
                'registration_token': REGISTRATION_TOKEN_ID,
                'server_name': 'my-new-server',
            },
            params={'response_type': 'json'},
        )

    @pytest.mark.asyncio
    async def test_get_registration_guide_no_token(
        self, mock_http_client, mock_token_manager
    ):
        """Returns error when auth token is missing."""
        mock_token_manager.get_token.return_value = None

        result = await get_registration_guide(
            workspace='testworkspace',
            platform='debian',
            token_id=REGISTRATION_TOKEN_ID,
        )

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_get_registration_guide_invalid_token_id(
        self, mock_http_client, mock_token_manager
    ):
        """Returns validation error when token_id is not a valid UUID."""
        result = await get_registration_guide(
            workspace='testworkspace',
            platform='debian',
            token_id='not-a-uuid',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'token_id'
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_get_registration_guide_suse(
        self, mock_http_client, mock_token_manager
    ):
        """Passes the suse platform through to the API."""
        mock_http_client.post.return_value = {
            'platform': 'suse',
            'install_commands': [],
        }

        result = await get_registration_guide(
            workspace='testworkspace',
            platform='suse',
            token_id=REGISTRATION_TOKEN_ID,
            region='ap1',
        )

        assert result['status'] == 'success'
        # The server offers suse on token-install only, not on ansible.
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/servers/registration-methods/token-install/guide/',
            token='test-token',
            data={
                'platform': 'suse',
                'registration_token': REGISTRATION_TOKEN_ID,
            },
            params={'response_type': 'json'},
        )

    @pytest.mark.asyncio
    async def test_description_lists_every_valid_platform(self):
        """A client reading only the tool schema must see every platform."""
        description, on_tool = await published_rule(
            'get_registration_guide', 'platform'
        )

        assert 'One of "darwin", "debian", "rhel", "suse", "windows".' == description
        assert '"darwin"' not in on_tool

    @pytest.mark.asyncio
    async def test_get_registration_guide_invalid_platform(
        self, mock_http_client, mock_token_manager
    ):
        """Returns validation error when platform is unsupported."""
        result = await get_registration_guide(
            workspace='testworkspace',
            platform='solaris',
            token_id=REGISTRATION_TOKEN_ID,
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'platform'
        mock_http_client.post.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'tool_name, param, phrase, gone',
    [
        ('list_servers', 'page_size', 'up to 100', 'max 100'),
        ('create_server_note', 'content', '512 characters', 'capped at'),
        ('create_server_note', 'pinned', 'three pinned notes', 'three pinned notes'),
        ('restart_agent', 'force', 'tears that live work down', 'force=True'),
        ('upgrade_agent', 'force', 'tears that live work down', 'force=True'),
        (
            'update_server',
            'offline_alert_enabled',
            'agent credential',
            'agent credential',
        ),
        (
            'unregister_server',
            'auto',
            'SERVER_CANNOT_BE_DELETED',
            'SERVER_CANNOT_BE_DELETED',
        ),
        (
            'unregister_server',
            'purge_provisioned_accounts',
            'already-disconnected',
            'already-disconnected',
        ),
        ('star_server', 'status', 'unpins', '`status=True`'),
    ],
)
async def test_server_argument_rule_lives_on_the_parameter(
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
        ('get_registration_guide', 'platform', '"darwin"', 'must be one of'),
        ('get_registration_guide', 'server_name', 'Pre-names', 'pre-name'),
    ],
)
async def test_registration_guide_argument_rule_lives_on_the_parameter(
    tool_name, param, phrase, gone
):
    # Given a tool whose argument rule used to sit in its description

    # When reading the published parameter and tool description
    on_parameter, on_tool = await published_rule(tool_name, param)

    # Then the parameter states the rule and the tool no longer does
    assert phrase in on_parameter
    assert gone not in on_tool


@pytest.mark.asyncio
async def test_allowed_groups_guidance_is_published():
    on_parameter, on_tool = await published_rule(
        'create_registration_token', 'allowed_groups'
    )

    assert 'non-admin must name at least one group' in on_parameter
    assert 'list_iam_groups' in on_parameter
    assert '`permissions.update` is true' in on_parameter
    assert '`api_token_scope_missing`, ask the user' in on_parameter
    assert 'ask the user which one' in on_tool


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
