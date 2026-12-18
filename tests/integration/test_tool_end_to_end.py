"""Tool end-to-end tests: decorator chain, HTTP client and MockTransport, then parsing.
Realistic API payloads must produce correct success and error responses.
"""

import json
from http import HTTPStatus
from unittest.mock import patch

import httpx
import pytest
from mcp.server.mcpserver.exceptions import ToolError

from server import mcp
from tests.json_assertions import json_array, json_container, json_object, json_string
from tools.command.results import DO_NOT_RESUBMIT
from tools.command_tools import execute_command
from tools.events_tools import list_events
from tools.iam_tools import (
    create_iam_user,
    delete_iam_user,
    list_iam_users,
    update_iam_user,
)
from tools.metrics_tools import get_cpu_usage, get_server_metrics_summary
from tools.server_tools import (
    create_server_note,
    get_server,
    list_servers,
)
from tools.system_info_tools import get_server_overview
from utils import request_signal
from utils.http_client import http_client

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]

SERVER_ID = '550e8400-e29b-41d4-a716-446655440001'
USER_ID = '550e8400-e29b-41d4-a716-446655440002'
MISSING_SERVER_ID = '99999999-9999-9999-9999-999999999999'


@pytest.fixture
def iam_delete_250_response() -> httpx.Response:
    """Alpacon 2.50.0 DELETE /api/iam/users/{id}/.

    DeleteHomeQuerySerializer: "archive_home = serializers.BooleanField(default=False)".
    Query parameter description: "Archive the home directory when deleting the user."
    UserViewSet.destroy declares "responses={204: None, 400: HOME_PURGE_REMOVED_RESPONSE}".
    The view calls "instance.delete(archive_home=archive_home)".
    """
    return httpx.Response(HTTPStatus.NO_CONTENT)


class TestServerToolsEndToEnd:
    """End-to-end tests for server management tools."""

    async def test_list_servers(
        self, patched_http_client, mock_token_for_integration, sample_api_responses
    ):
        """list_servers returns paginated server list through full path."""
        api_data = sample_api_responses()

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(HTTPStatus.OK, json=api_data['servers_list'])

        patched_http_client.set_handler(handler)

        result = await list_servers(workspace='production', region='ap1')

        assert result['status'] == 'success'
        assert json_object(result['data'])['count'] == 2
        assert len(json_container(json_object(result['data'])['results'])) == 2
        assert result['region'] == 'ap1'
        assert result['workspace'] == 'production'

    async def test_get_server_found(
        self, patched_http_client, mock_token_for_integration, sample_api_responses
    ):
        """get_server returns server details when found."""
        api_data = sample_api_responses()

        def handler(request: httpx.Request) -> httpx.Response:
            # The server must be addressed by URL path, not a list filter
            assert request.url.path.endswith(f'/api/servers/servers/{SERVER_ID}/')
            return httpx.Response(HTTPStatus.OK, json=api_data['server_detail'])

        patched_http_client.set_handler(handler)

        result = await get_server(
            server_id=SERVER_ID, workspace='production', region='ap1'
        )

        assert result['status'] == 'success'
        assert json_object(result['data'])['name'] == 'web-server-01'
        assert result['server_id'] == SERVER_ID

    async def test_get_server_not_found(
        self, patched_http_client, mock_token_for_integration, sample_api_responses
    ):
        """get_server returns error when server not found."""
        api_data = sample_api_responses()

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                HTTPStatus.NOT_FOUND, json=api_data['server_not_found']
            )

        patched_http_client.set_handler(handler)

        result = await get_server(
            server_id=MISSING_SERVER_ID,
            workspace='production',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.NOT_FOUND
        assert result['server_id'] == MISSING_SERVER_ID

    async def test_create_server_note_post_body(
        self, patched_http_client, mock_token_for_integration, sample_api_responses
    ):
        """create_server_note sends correct POST body and returns success."""
        api_data = sample_api_responses()
        captured_body = {}

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content)
            captured_body.update(body)
            return httpx.Response(
                HTTPStatus.CREATED, json=api_data['server_note_created']
            )

        patched_http_client.set_handler(handler)

        result = await create_server_note(
            server_id=SERVER_ID,
            content='Test content',
            workspace='production',
            region='ap1',
            pinned=True,
        )

        assert result['status'] == 'success'
        assert json_object(result['data'])['id'] == 'note-001'

        # Verify the POST body
        assert captured_body['server'] == SERVER_ID
        assert captured_body['content'] == 'Test content'
        assert captured_body['pinned'] is True
        assert 'title' not in captured_body


class TestIAMToolsEndToEnd:
    """End-to-end tests for IAM CRUD operations."""

    async def test_list_iam_users(
        self, patched_http_client, mock_token_for_integration, sample_api_responses
    ):
        """list_iam_users returns user list through full path."""
        api_data = sample_api_responses()

        def handler(request: httpx.Request) -> httpx.Response:
            assert '/api/iam/users/' in str(request.url)
            return httpx.Response(HTTPStatus.OK, json=api_data['iam_users_list'])

        patched_http_client.set_handler(handler)

        result = await list_iam_users(workspace='production', region='ap1')

        assert result['status'] == 'success'
        assert json_object(result['data'])['count'] == 1
        assert (
            json_object(json_array(json_object(result['data'])['results'])[0])[
                'username'
            ]
            == 'testuser'
        )

    async def test_create_iam_user(
        self, patched_http_client, mock_token_for_integration, sample_api_responses
    ):
        """create_iam_user sends correct POST and returns created user."""
        api_data = sample_api_responses()
        captured_body = {}

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content)
            captured_body.update(body)
            return httpx.Response(HTTPStatus.CREATED, json=api_data['iam_user_created'])

        patched_http_client.set_handler(handler)

        result = await create_iam_user(
            username='newuser',
            email='new@example.com',
            workspace='production',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert json_object(result['data'])['username'] == 'newuser'
        assert captured_body['username'] == 'newuser'
        assert captured_body['email'] == 'new@example.com'

    async def test_update_iam_user(
        self, patched_http_client, mock_token_for_integration, sample_api_responses
    ):
        """update_iam_user sends PATCH with only changed fields."""
        api_data = sample_api_responses()
        captured_body = {}
        captured_method = []

        def handler(request: httpx.Request) -> httpx.Response:
            captured_method.append(request.method)
            body = json.loads(request.content)
            captured_body.update(body)
            return httpx.Response(HTTPStatus.OK, json=api_data['iam_user_updated'])

        patched_http_client.set_handler(handler)

        result = await update_iam_user(
            user_id=USER_ID,
            workspace='production',
            email='updated@example.com',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert json_object(result['data'])['email'] == 'updated@example.com'
        assert captured_method[0] == 'PATCH'
        assert captured_body == {'email': 'updated@example.com'}

    @pytest.mark.parametrize(
        ('arguments', 'expected_query'),
        [
            pytest.param({}, b'', id='default'),
            pytest.param({'archive_home': False}, b'', id='false'),
            pytest.param({'archive_home': True}, b'archive_home=true', id='true'),
        ],
    )
    async def test_delete_iam_user(
        self,
        patched_http_client,
        mock_token_for_integration,
        arguments,
        expected_query,
        iam_delete_250_response: httpx.Response,
    ):
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.method == 'DELETE'
            assert request.url.path == f'/api/iam/users/{USER_ID}/'
            assert request.url.query == expected_query
            assert request.content == b''
            return iam_delete_250_response

        patched_http_client.set_handler(handler)

        result = await delete_iam_user(
            user_id=USER_ID, workspace='production', region='ap1', **arguments
        )

        assert result['status'] == 'success'

    @pytest.mark.parametrize(
        ('arguments', 'refusal_hint'),
        [
            pytest.param({}, {}, id='without-archive'),
            pytest.param(
                {'archive_home': True},
                {
                    'hint': 'Only a person signed in can do this; an API or '
                    'service token cannot. Sign in to the CLI or the web console, then retry.'
                },
                id='with-archive-and-upstream-hint',
            ),
        ],
    )
    async def test_delete_iam_user_requires_signed_in_session(
        self, patched_http_client, mock_token_for_integration, arguments, refusal_hint
    ):
        """Alpacon 2.50.0 checks console access (iam/api/views.py:553) before
        parsing the query (iam/api/views.py:594). The guard refuses
        non-console credentials (iam/api/permissions.py:132).
        """

        def handler(request: httpx.Request) -> httpx.Response:
            assert request.method == 'DELETE'
            assert request.url.path == f'/api/iam/users/{USER_ID}/'
            return httpx.Response(
                HTTPStatus.FORBIDDEN,
                json={
                    'code': 'auth_session_principal_required',
                    'gate': 'presence',
                    **refusal_hint,
                },
            )

        patched_http_client.set_handler(handler)

        result = await delete_iam_user(
            user_id=USER_ID, workspace='production', region='ap1', **arguments
        )

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.FORBIDDEN
        assert result['error_code'] == 'auth_session_principal_required'
        assert 'requires a signed-in session' in json_string(result['message'])
        assert 'Use the Alpacon web console' in json_string(result['message'])
        assert 'CLI' not in json_string(result['message'])
        assert bool(result.get('hint')) == bool(refusal_hint)
        if 'hint' in result:
            assert result['hint'] == (
                'This action requires a signed-in session. Use the Alpacon web console.'
            )

    async def test_delete_iam_user_describes_host_archive_limits(self):
        tools = {tool.name: tool for tool in await mcp.list_tools()}
        description = tools['delete_iam_user'].description
        assert description is not None
        assert 'Alpacon 2.50.0' in description
        assert 'Alpamon 2.9.2' in description
        assert 'Debian- and RHEL-family Linux with openat2' in description
        assert 'leave the home in place' in description
        assert 'does not confirm host cleanup' in description

    @pytest.mark.parametrize('archive_home', ['false', 'true', 1])
    async def test_delete_iam_user_direct_call_rejects_non_boolean_archive_requests(
        self, patched_http_client, mock_token_for_integration, archive_home
    ):
        def handler(request: httpx.Request) -> httpx.Response:
            pytest.fail(f'Unexpected {request.method} to {request.url.path}')

        patched_http_client.set_handler(handler)

        result = await delete_iam_user(
            user_id=USER_ID,
            workspace='production',
            region='ap1',
            archive_home=archive_home,
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'archive_home'

    @pytest.mark.parametrize('archive_home', [1, 'yes'])
    async def test_delete_iam_user_rejects_non_boolean_archive_requests(
        self, patched_http_client, mock_token_for_integration, archive_home
    ):
        def handler(request: httpx.Request) -> httpx.Response:
            pytest.fail(f'Unexpected {request.method} to {request.url.path}')

        patched_http_client.set_handler(handler)

        with pytest.raises(ToolError, match='archive_home'):
            await mcp.call_tool(
                'delete_iam_user',
                {
                    'user_id': USER_ID,
                    'workspace': 'production',
                    'region': 'ap1',
                    'archive_home': archive_home,
                },
            )


class TestEventsEndToEnd:
    """End-to-end tests for events tools."""

    async def test_list_events(
        self, patched_http_client, mock_token_for_integration, sample_api_responses
    ):
        """list_events returns event list with correct parameters."""
        api_data = sample_api_responses()
        captured_params = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured_params.update(dict(request.url.params))
            return httpx.Response(HTTPStatus.OK, json=api_data['events_list'])

        patched_http_client.set_handler(handler)

        result = await list_events(workspace='production', region='ap1', limit=50)

        assert result['status'] == 'success'
        assert json_object(result['data'])['count'] == 2
        assert captured_params.get('page_size') == '50'
        assert captured_params.get('ordering') == '-added_at'


class TestMetricsEndToEnd:
    """End-to-end tests for metrics tools with metric parsing."""

    async def test_get_cpu_usage_with_parsing(
        self, patched_http_client, mock_token_for_integration, sample_api_responses
    ):
        """get_cpu_usage returns parsed CPU metrics through full path."""
        api_data = sample_api_responses()

        def handler(request: httpx.Request) -> httpx.Response:
            assert '/api/metrics/realtime/cpu/' in str(request.url)
            return httpx.Response(HTTPStatus.OK, json=api_data['cpu_metrics'])

        patched_http_client.set_handler(handler)

        result = await get_cpu_usage(
            server_id=SERVER_ID,
            workspace='production',
            start_date='2024-06-01T00:00:00Z',
            end_date='2024-06-02T00:00:00Z',
            region='ap1',
        )

        assert result['status'] == 'success'
        stats = json_object(result['data'])['statistics']
        assert json_object(stats)['available'] is True
        assert json_object(stats)['data_points'] == 3
        # Verify parsed values from the sample data: [25.5, 30.2, 45.8]
        assert json_object(json_object(stats)['raw_values'])['current'] == 45.8
        assert json_object(json_object(stats)['raw_values'])['min'] == 25.5
        assert json_object(json_object(stats)['raw_values'])['max'] == 45.8
        assert json_object(stats)['status'] == 'low'  # 45.8 < 50 falls in 'low' range


class TestSystemInfoEndToEnd:
    """End-to-end tests for the system information tools."""

    async def test_get_server_overview_fans_out_to_every_section(
        self, patched_http_client, mock_token_for_integration
    ):
        """Every section is filled over HTTP, not from a swallowed exception. A rejected
        argument becomes a per-section error under status success; mocks hide it.
        """
        requested = []

        def handler(request: httpx.Request) -> httpx.Response:
            requested.append(request.url.path)
            return httpx.Response(HTTPStatus.OK, json={'hostname': 'web-01'})

        patched_http_client.set_handler(handler)

        result = await get_server_overview(
            server_id=SERVER_ID, workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        sections = result['data']
        for key in (
            'system_info',
            'os_version',
            'system_time',
            'network_interfaces',
            'disk_info',
        ):
            assert 'error' not in json_container(json_object(sections)[key]), (
                f'{key}: {json_object(sections)[key]}'
            )
        assert requested, 'no request reached the transport'


class TestAuthVerificationUnavailable:
    """A 503 auth_verification_unavailable is retried and never read as a 401."""

    async def test_persistent_503_surfaces_error_code_and_hint(
        self, patched_http_client, mock_token_for_integration
    ):
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(
                HTTPStatus.SERVICE_UNAVAILABLE,
                json={'code': 'auth_verification_unavailable'},
            )

        patched_http_client.set_handler(handler)
        signal = request_signal.begin_request()

        try:
            result = await get_server(
                server_id=SERVER_ID, workspace='production', region='ap1'
            )
        finally:
            request_signal.end_request()

        assert calls == 3
        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.SERVICE_UNAVAILABLE
        assert result['error_code'] == 'auth_verification_unavailable'
        assert 'not rejected' in json_string(result['message'])
        assert 'Retry the call' in json_string(result['message'])
        assert any(
            'temporarily unavailable' in json_string(hint)
            for hint in json_array(result['recovery_hints'])
        )
        assert signal == {}

    async def test_503_never_reaches_the_upstream_401_handler(
        self, patched_http_client, mock_token_for_integration
    ):
        patched_http_client.set_handler(
            lambda request: httpx.Response(
                HTTPStatus.SERVICE_UNAVAILABLE,
                json={'code': 'auth_verification_unavailable'},
            )
        )

        with (
            patch.object(http_client, '_handle_upstream_401') as handle_401,
            patch('utils.request_signal.signal_upstream_auth_error') as signal,
        ):
            result = await get_server(
                server_id=SERVER_ID, workspace='production', region='ap1'
            )

        assert result['status_code'] == HTTPStatus.SERVICE_UNAVAILABLE
        assert result['error_code'] == 'auth_verification_unavailable'
        handle_401.assert_not_called()
        signal.assert_not_called()

    @pytest.mark.parametrize(
        'response',
        [
            httpx.Response(
                HTTPStatus.SERVICE_UNAVAILABLE,
                text='<html><body>503 Service Unavailable</body></html>',
            ),
            httpx.Response(HTTPStatus.SERVICE_UNAVAILABLE, json={'detail': 'boom'}),
            httpx.Response(HTTPStatus.SERVICE_UNAVAILABLE, json=['boom']),
            httpx.Response(HTTPStatus.SERVICE_UNAVAILABLE, json={'code': ''}),
            httpx.Response(HTTPStatus.SERVICE_UNAVAILABLE, json={'code': 7}),
            httpx.Response(HTTPStatus.SERVICE_UNAVAILABLE),
        ],
        ids=['html', 'json-no-code', 'json-array', 'empty-code', 'int-code', 'empty'],
    )
    async def test_uncoded_5xx_carries_neither_body_nor_error_code(
        self, patched_http_client, response
    ):
        patched_http_client.set_handler(lambda request: response)

        result = await http_client.get(
            region='ap1',
            workspace='production',
            endpoint='/api/servers/',
            token='test-token',
        )

        assert isinstance(result, dict)
        assert result['status_code'] == HTTPStatus.SERVICE_UNAVAILABLE
        assert 'error_code' not in result
        assert 'response' not in result

    async def test_coded_5xx_carries_only_the_error_code(self, patched_http_client):
        patched_http_client.set_handler(
            lambda request: httpx.Response(
                HTTPStatus.SERVICE_UNAVAILABLE,
                json={'code': 'auth_verification_unavailable', 'detail': 'secret'},
            )
        )

        result = await http_client.get(
            region='ap1',
            workspace='production',
            endpoint='/api/servers/',
            token='test-token',
        )

        assert isinstance(result, dict)
        assert result['status_code'] == HTTPStatus.SERVICE_UNAVAILABLE
        assert result['error_code'] == 'auth_verification_unavailable'
        assert 'response' not in result
        assert 'secret' not in str(result)

    async def test_503_then_200_succeeds(
        self, patched_http_client, mock_token_for_integration, sample_api_responses
    ):
        api_data = sample_api_responses()
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            if calls == 1:
                return httpx.Response(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    json={'code': 'auth_verification_unavailable'},
                )
            return httpx.Response(HTTPStatus.OK, json=api_data['server_detail'])

        patched_http_client.set_handler(handler)

        result = await get_server(
            server_id=SERVER_ID, workspace='production', region='ap1'
        )

        assert calls == 2
        assert result['status'] == 'success'
        assert json_object(result['data'])['name'] == 'web-server-01'

    async def test_metrics_summary_sections_carry_error_code_and_hint(
        self, patched_http_client, mock_token_for_integration
    ):
        patched_http_client.set_handler(
            lambda request: httpx.Response(
                HTTPStatus.SERVICE_UNAVAILABLE,
                json={'code': 'auth_verification_unavailable'},
            )
        )

        result = await get_server_metrics_summary(
            server_id=SERVER_ID, workspace='production', region='ap1'
        )

        metrics = json_object(result['data'])['metrics']
        for name in ('cpu', 'memory'):
            section = json_object(metrics)[name]
            assert json_object(section)['available'] is False
            assert json_object(section)['status_code'] == HTTPStatus.SERVICE_UNAVAILABLE
            assert json_object(section)['error_code'] == 'auth_verification_unavailable'
            assert 'not rejected' in json_string(json_object(section)['error'])

    async def test_metrics_summary_hides_the_body_of_an_uncoded_5xx(
        self, patched_http_client, mock_token_for_integration
    ):
        patched_http_client.set_handler(
            lambda request: httpx.Response(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                json={'detail': 'Traceback: secret-internal-detail'},
            )
        )

        result = await get_server_metrics_summary(
            server_id=SERVER_ID, workspace='production', region='ap1'
        )

        section = json_object(json_object(result['data'])['metrics'])['cpu']
        assert json_object(section)['available'] is False
        assert json_object(section)['status_code'] == HTTPStatus.INTERNAL_SERVER_ERROR
        assert 'error_code' not in json_container(section)
        assert 'secret-internal-detail' not in json_string(
            json_object(section)['error']
        )
        assert json_object(section)['error'] == 'Server error after 3 attempts'


class TestWriteThatMayHaveActed:
    """A POST that may have reached the server is reported once, never as worth retrying."""

    @pytest.mark.parametrize(
        'status', [HTTPStatus.INTERNAL_SERVER_ERROR, HTTPStatus.SERVICE_UNAVAILABLE]
    )
    async def test_command_server_error_carries_no_try_again_hint(
        self, patched_http_client, mock_token_for_integration, status
    ):
        posts: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            posts.append(request)
            return httpx.Response(status, json={})

        patched_http_client.set_handler(handler)

        result = await execute_command(
            server_id=SERVER_ID, command='ls', workspace='production', region='ap1'
        )

        assert len(posts) == 1
        assert result['status'] == 'error'
        assert result['status_code'] == status
        assert result['outcome_unknown'] is True
        assert DO_NOT_RESUBMIT in json_string(result['message'])
        hints = ' '.join(map(json_string, json_array(result.get('recovery_hints', []))))
        assert 'Try again' not in hints

    async def test_any_post_tool_exposes_outcome_unknown(
        self, patched_http_client, mock_token_for_integration
    ):
        posts: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            posts.append(request)
            raise httpx.ReadTimeout('read timed out', request=request)

        patched_http_client.set_handler(handler)

        result = await create_server_note(
            server_id=SERVER_ID, content='note', workspace='production', region='ap1'
        )

        assert len(posts) == 1
        assert result['status'] == 'error'
        assert result['outcome_unknown'] is True
        assert 'recovery_hints' not in result

    async def test_post_rejected_at_the_credential_check_is_retried(
        self, patched_http_client, mock_token_for_integration
    ):
        posts: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            posts.append(request)
            return httpx.Response(
                HTTPStatus.SERVICE_UNAVAILABLE,
                json={'code': 'auth_verification_unavailable'},
            )

        patched_http_client.set_handler(handler)

        result = await create_server_note(
            server_id=SERVER_ID, content='note', workspace='production', region='ap1'
        )

        assert len(posts) == 3
        assert result['status'] == 'error'
        assert result['error_code'] == 'auth_verification_unavailable'
        assert 'outcome_unknown' not in result
