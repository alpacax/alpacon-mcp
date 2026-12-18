"""Unit tests for workspace_tools: listing, current user, and security settings."""

import json
from http import HTTPStatus
from typing import cast
from unittest.mock import MagicMock, patch

import pytest
from mcp.types import CallToolResult

from server import mcp
from tests.conftest import HTTP_ERROR_ENVELOPE, http_client_fixture, published_rule
from tests.json_assertions import json_array, json_container, json_object, json_string
from tools.workspace_tools import (
    get_current_user,
    get_workspace_access_control,
    get_workspace_preferences,
    get_workspace_security,
    list_workspace_mfa_methods,
    list_workspaces,
    update_workspace_preferences,
)
from utils.error_handler import ServedRegion
from utils.token_manager import TokenManager

mock_http_client = http_client_fixture('tools.workspace_tools')


@pytest.fixture
def mock_token_manager():
    """Mock token manager for testing. workspace_tools imports get_token_manager at
    module top, so the mock is patched there.
    """
    mock_manager = MagicMock()
    mock_manager.get_all_tokens.return_value = {
        'ap1': {
            'production': {'token': 'token1'},
            'staging': {'token': 'token2'},
            'development': {'token': 'token3'},
        },
        'us1': {
            'backup': {'token': 'token4'},
            'disaster-recovery': {'token': 'token5'},
        },
    }
    # No pinned host override by default; list_workspaces falls back to the
    # derived {workspace}.{region}.alpacon.io host.
    mock_manager.get_base_url_override.return_value = None

    with patch('tools.workspace_tools.get_token_manager', return_value=mock_manager):
        yield mock_manager


class TestListWorkspaces:
    @pytest.mark.asyncio
    async def test_list_workspaces_success(self, mock_token_manager):
        result = await list_workspaces(region='ap1')

        # Verify response structure
        assert result['status'] == 'success'
        assert result['region'] == 'ap1'
        assert json_object(result['data'])['source'] == 'token_file'
        assert 'workspaces' in json_container(result['data'])
        # Local mode reads token.json, which the JWT claim filter never touches.
        assert json_object(result['data'])['unusable_entries'] == 0

        # Verify workspace data
        workspaces = json_object(result['data'])['workspaces']
        assert len(json_container(workspaces)) == 3  # production, staging, development

        # Check specific workspace details
        workspace_names = [
            json_object(ws)['workspace'] for ws in json_array(workspaces)
        ]
        assert 'production' in workspace_names
        assert 'staging' in workspace_names
        assert 'development' in workspace_names

        # Verify workspace structure
        production_ws = next(
            ws
            for ws in json_array(workspaces)
            if json_object(ws)['workspace'] == 'production'
        )
        assert json_object(production_ws)['region'] == 'ap1'
        assert json_object(production_ws)['has_token'] is True
        assert json_object(production_ws)['domain'] == 'production.ap1.alpacon.io'

        # Verify token manager was called
        mock_token_manager.get_all_tokens.assert_called_once()

    @pytest.mark.asyncio
    async def test_list_workspaces_different_region(self, mock_token_manager):
        result = await list_workspaces(region='us1')

        assert result['status'] == 'success'
        assert result['region'] == 'us1'

        workspaces = json_object(result['data'])['workspaces']
        assert len(json_container(workspaces)) == 2  # backup, disaster-recovery

        workspace_names = [
            json_object(ws)['workspace'] for ws in json_array(workspaces)
        ]
        assert 'backup' in workspace_names
        assert 'disaster-recovery' in workspace_names

        # Verify domain format
        backup_ws = next(
            ws
            for ws in json_array(workspaces)
            if json_object(ws)['workspace'] == 'backup'
        )
        assert json_object(backup_ws)['domain'] == 'backup.us1.alpacon.io'

    @pytest.mark.asyncio
    async def test_list_workspaces_empty_region(self, mock_token_manager):
        """A served region with nothing configured lists no workspaces."""
        mock_token_manager.get_all_tokens.return_value = {
            'ap1': {'production': {'token': 'token1'}}
        }

        result = await list_workspaces(region='us1')

        assert result['status'] == 'success'
        assert result['region'] == 'us1'
        assert json_object(result['data'])['workspaces'] == []

    @pytest.mark.asyncio
    async def test_list_workspaces_unknown_region_is_rejected(self, mock_token_manager):
        """An unserved region is a validation error, not an empty list.
        @mcp_tool_handler puts this tool behind the region gate, so a typo reads as one.
        """
        # An unserved region deliberately falls outside the published enum.
        result = await list_workspaces(region=cast(ServedRegion, 'nonexistent'))

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'region'

    @pytest.mark.asyncio
    async def test_list_workspaces_workspace_without_token(self, mock_token_manager):
        # Mock tokens with empty token value
        mock_token_manager.get_all_tokens.return_value = {
            'ap1': {
                'production': {'token': 'token1'},
                'staging': {'token': ''},  # Empty token
                'development': {},  # No token key
            }
        }

        result = await list_workspaces(region='ap1')

        assert result['status'] == 'success'
        workspaces = json_object(result['data'])['workspaces']

        # Find workspaces and check token status
        production_ws = next(
            ws
            for ws in json_array(workspaces)
            if json_object(ws)['workspace'] == 'production'
        )
        staging_ws = next(
            ws
            for ws in json_array(workspaces)
            if json_object(ws)['workspace'] == 'staging'
        )
        development_ws = next(
            ws
            for ws in json_array(workspaces)
            if json_object(ws)['workspace'] == 'development'
        )

        assert json_object(production_ws)['has_token'] is True
        assert json_object(staging_ws)['has_token'] is False
        assert json_object(development_ws)['has_token'] is False

    @pytest.mark.asyncio
    async def test_list_workspaces_reports_pinned_url_domain(
        self, tmp_path, monkeypatch
    ):
        """The reported domain resolves through get_base_url_override. A real
        TokenManager gives the host the same precedence and normalization as routing.
        """
        config_path = tmp_path / 'token.json'
        config_path.write_text(
            json.dumps(
                {
                    'us1': {
                        # Scheme-less with trailing slash: display must be normalized.
                        'acme': {'token': 'token1', 'url': 'acme.us1.alpacon.io/'},
                        # Bare string: derived host, unless the env var pins one.
                        'plain': 'bare-token',
                    }
                }
            )
        )
        monkeypatch.setenv(
            'ALPACON_MCP_US1_PLAIN_URL', 'https://pinned-by-env.us1.alpacon.io'
        )
        real_manager = TokenManager(config_file=str(config_path))

        with patch(
            'tools.workspace_tools.get_token_manager', return_value=real_manager
        ):
            result = await list_workspaces(region='us1')

        workspaces = json_object(result['data'])['workspaces']
        acme_ws = next(
            ws
            for ws in json_array(workspaces)
            if json_object(ws)['workspace'] == 'acme'
        )
        plain_ws = next(
            ws
            for ws in json_array(workspaces)
            if json_object(ws)['workspace'] == 'plain'
        )

        # Config URL is normalized exactly as http_client.get_base_url uses it.
        assert json_object(acme_ws)['domain'] == 'https://acme.us1.alpacon.io'
        assert json_object(acme_ws)['has_token'] is True
        # Env-var override applies to display too, even for bare-string entries.
        assert json_object(plain_ws)['domain'] == 'https://pinned-by-env.us1.alpacon.io'

    @pytest.mark.asyncio
    async def test_list_workspaces_skips_a_non_object_top_level_value(self, tmp_path):
        config_path = tmp_path / 'token.json'
        config_path.write_text(
            json.dumps({'ap1': {'production': 'token1'}, '_comment': 'edited by hand'})
        )
        real_manager = TokenManager(config_file=str(config_path))

        with patch(
            'tools.workspace_tools.get_token_manager', return_value=real_manager
        ):
            result = await list_workspaces()

        assert result['status'] == 'success'
        assert [
            json_object(ws)['workspace']
            for ws in json_array(json_object(result['data'])['workspaces'])
        ] == ['production']

    @pytest.mark.asyncio
    async def test_list_workspaces_malformed_token_file_returns_error_envelope(
        self, mock_token_manager
    ):
        """A failure inside the tool returns the standard error envelope."""
        mock_token_manager.get_all_tokens.return_value = ['ap1', 'us1']

        result = await list_workspaces()

        assert result['status'] == 'error'
        # The prefix is with_error_handling's, not a hand-written try/except.
        assert json_string(result['message']).startswith('Failed in list_workspaces:')
        assert "'list' object has no attribute 'items'" in json_string(
            result['message']
        )

    @pytest.mark.asyncio
    async def test_list_workspaces_default_region(self, mock_token_manager):
        result = await list_workspaces()

        assert result['status'] == 'success'
        assert result['region'] == 'all'
        assert json_object(result['data'])['source'] == 'token_file'

        workspaces = json_object(result['data'])['workspaces']
        # Should include all workspaces from all regions (3 + 2 = 5)
        assert len(json_container(workspaces)) == 5


@pytest.fixture
def jwt_mode():
    """Drive the tool through the decorator's remote/JWT branch.
    Both modules read is_auth_enabled, so patching one leaves the other in stdio mode.
    """
    with (
        patch('utils.decorators.is_auth_enabled', return_value=True),
        patch('utils.decorators._get_jwt_token', return_value='jwt-token'),
        patch('tools.workspace_tools.is_auth_enabled', return_value=True),
    ):
        yield


class TestListWorkspacesJwtMode:
    """Remote mode: the workspaces come out of the caller's own JWT."""

    @pytest.mark.asyncio
    async def test_lists_the_workspaces_the_jwt_carries(self, jwt_mode):
        """The tool reads the JWT the decorator injected, not one of its own."""
        with patch(
            'tools.workspace_tools.get_token_workspaces_with_dropped',
            return_value=(
                [{'schema_name': 'acme', 'region': 'ap1', 'auth0_id': 'org_1'}],
                0,
            ),
        ) as mock_get_workspaces:
            result = await list_workspaces()

        mock_get_workspaces.assert_called_once_with('jwt-token')
        assert result['status'] == 'success'
        assert json_object(result['data'])['source'] == 'jwt'
        assert json_object(result['data'])['workspaces'] == [
            {
                'workspace': 'acme',
                'region': 'ap1',
                'auth0_id': 'org_1',
                'domain': 'acme.ap1.alpacon.io',
            }
        ]

    @pytest.mark.asyncio
    async def test_region_filters_the_jwt_workspaces(self, jwt_mode):
        with patch(
            'tools.workspace_tools.get_token_workspaces_with_dropped',
            return_value=(
                [
                    {'schema_name': 'acme', 'region': 'ap1', 'auth0_id': 'org_1'},
                    {'schema_name': 'globex', 'region': 'us1', 'auth0_id': 'org_2'},
                ],
                0,
            ),
        ):
            result = await list_workspaces(region='us1')

        assert [
            json_object(ws)['workspace']
            for ws in json_array(json_object(result['data'])['workspaces'])
        ] == ['globex']
        assert result['region'] == 'us1'

    @pytest.mark.asyncio
    async def test_reports_the_claim_entries_it_could_not_use(self, jwt_mode):
        """A dropped entry is invisible otherwise: only the server log names it."""
        with patch(
            'tools.workspace_tools.get_token_workspaces_with_dropped',
            return_value=(
                [{'schema_name': 'acme', 'region': 'ap1', 'auth0_id': 'org_1'}],
                2,
            ),
        ):
            result = await list_workspaces()

        assert json_object(result['data'])['unusable_entries'] == 2
        assert len(json_container(json_object(result['data'])['workspaces'])) == 1

    @pytest.mark.asyncio
    async def test_a_region_filter_does_not_narrow_the_unusable_count(self, jwt_mode):
        """An entry dropped for naming no region cannot be attributed to one."""
        with patch(
            'tools.workspace_tools.get_token_workspaces_with_dropped',
            return_value=(
                [
                    {'schema_name': 'acme', 'region': 'ap1', 'auth0_id': 'org_1'},
                    {'schema_name': 'globex', 'region': 'us1', 'auth0_id': 'org_2'},
                ],
                1,
            ),
        ):
            result = await list_workspaces(region='us1')

        assert [
            json_object(ws)['workspace']
            for ws in json_array(json_object(result['data'])['workspaces'])
        ] == ['globex']
        assert json_object(result['data'])['unusable_entries'] == 1

    @pytest.mark.asyncio
    async def test_missing_jwt_is_rejected_before_the_tool_runs(self):
        with (
            patch('utils.decorators.is_auth_enabled', return_value=True),
            patch('utils.decorators._get_jwt_token', return_value=None),
            patch(
                'tools.workspace_tools.get_token_workspaces_with_dropped'
            ) as mock_get_workspaces,
        ):
            result = await list_workspaces()

        assert result['status'] == 'error'
        assert 'No JWT token found' in json_string(result['message'])
        mock_get_workspaces.assert_not_called()


@pytest.fixture
def mock_token():
    """Mock token manager for testing workspace settings tools."""
    with patch('utils.common.token_manager') as mock_manager:
        mock_manager.get_token.return_value = 'test-token'
        yield mock_manager


@pytest.fixture
def mock_jwt_token():
    """Mock token manager returning a JWT-shaped token. The security-settings tools
    stack @require_jwt_auth, which needs 3 dotted non-empty parts.
    """
    with patch('utils.common.token_manager') as mock_manager:
        mock_manager.get_token.return_value = 'header.payload.signature'
        yield mock_manager


class TestGetCurrentUser:
    @pytest.mark.asyncio
    async def test_get_current_user_success(self, mock_http_client, mock_token):
        """Returns current user info from /api/iam/users/-/."""
        mock_http_client.get.return_value = {
            'id': 'user-1',
            'username': 'alice',
            'email': 'alice@example.com',
            'role': 'staff',
        }

        result = await get_current_user(workspace='production', region='ap1')

        assert result['status'] == 'success'
        assert json_object(result['data'])['username'] == 'alice'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='production',
            endpoint='/api/iam/users/-/',
            token='test-token',
        )

    @pytest.mark.asyncio
    async def test_get_current_user_missing_workspace(self):
        """Missing workspace returns validation error."""
        result = await get_current_user(workspace='', region='ap1')

        assert result['status'] == 'error'
        assert 'workspace' in json_string(result['message']).lower()


class TestGetWorkspaceAccessControl:
    @pytest.mark.asyncio
    async def test_success(self, mock_http_client, mock_token):
        mock_http_client.get.return_value = {
            'sudo_access': 'allowed',
            'root_access': 'denied',
            'work_session_ttl': 3600,
        }

        result = await get_workspace_access_control(
            workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        assert json_object(result['data'])['work_session_ttl'] == 3600
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/workspaces/access-control/-/',
            token='test-token',
        )

    @pytest.mark.asyncio
    async def test_http_error(self, mock_http_client, mock_token):
        mock_http_client.get.return_value = HTTP_ERROR_ENVELOPE

        result = await get_workspace_access_control(
            workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'error'


class TestGetWorkspaceSecurity:
    @pytest.mark.asyncio
    async def test_success(self, mock_http_client, mock_jwt_token):
        mock_http_client.get.return_value = {
            'mfa_required': True,
            'allowed_mfa_methods': ['totp', 'webauthn'],
            'mfa_timeout': 900,
        }

        result = await get_workspace_security(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        assert json_object(result['data'])['mfa_required'] is True
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/workspaces/security/-/',
            token='header.payload.signature',
        )

    @pytest.mark.asyncio
    async def test_rejects_non_jwt_token(self, mock_http_client, mock_token):
        """A static API token (stdio mode) is rejected before any request; the
        upstream SecuritySettingsViewSet has no APITokenAuthentication."""
        result = await get_workspace_security(workspace='testworkspace', region='ap1')

        assert result['status'] == 'error'
        assert 'JWT' in json_string(result['message'])
        mock_http_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_not_available_on_premise_returns_clear_message(
        self, mock_http_client, mock_jwt_token
    ):
        """On-premise deployments 404 this SaaS-only route; report a clear reason."""
        mock_http_client.get.return_value = HTTP_ERROR_ENVELOPE

        result = await get_workspace_security(workspace='testworkspace', region='ap1')

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.NOT_FOUND
        assert 'not available on this deployment' in json_string(result['message'])

    @pytest.mark.asyncio
    async def test_other_http_error(self, mock_http_client, mock_jwt_token):
        mock_http_client.get.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.INTERNAL_SERVER_ERROR,
            'message': 'Internal server error',
        }

        result = await get_workspace_security(workspace='testworkspace', region='ap1')

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.INTERNAL_SERVER_ERROR
        assert 'not available on this deployment' not in json_string(result['message'])

    @pytest.mark.asyncio
    async def test_success_payload_with_status_code_404_is_not_misread(
        self, mock_http_client, mock_jwt_token
    ):
        """A success payload that happens to carry status_code 404 (no error key)
        must not trip the SaaS-only branch."""
        mock_http_client.get.return_value = {
            'mfa_required': True,
            'status_code': HTTPStatus.NOT_FOUND,
        }

        result = await get_workspace_security(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        assert json_object(result['data'])['status_code'] == HTTPStatus.NOT_FOUND


class TestListWorkspaceMfaMethods:
    @pytest.mark.asyncio
    async def test_success(self, mock_http_client, mock_jwt_token):
        mock_http_client.get.return_value = {
            'allowed_mfa_methods': ['totp'],
            'passkey_as_mfa': False,
        }

        result = await list_workspace_mfa_methods(
            workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        assert json_object(result['data'])['allowed_mfa_methods'] == ['totp']
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/workspaces/security/-/mfa-methods/',
            token='header.payload.signature',
        )

    @pytest.mark.asyncio
    async def test_rejects_non_jwt_token(self, mock_http_client, mock_token):
        """A static API token is rejected before any request, matching
        get_workspace_security (no APITokenAuthentication on the sub-route)."""
        result = await list_workspace_mfa_methods(
            workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'error'
        assert 'JWT' in json_string(result['message'])
        mock_http_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_not_available_on_premise_returns_clear_message(
        self, mock_http_client, mock_jwt_token
    ):
        """This mfa-methods sub-route shares the SaaS-only 404 guard, so on-premise
        deployments get the same clear reason as get_workspace_security."""
        mock_http_client.get.return_value = HTTP_ERROR_ENVELOPE

        result = await list_workspace_mfa_methods(
            workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.NOT_FOUND
        assert 'not available on this deployment' in json_string(result['message'])

    @pytest.mark.asyncio
    async def test_other_http_error(self, mock_http_client, mock_jwt_token):
        mock_http_client.get.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.INTERNAL_SERVER_ERROR,
            'message': 'Internal server error',
        }

        result = await list_workspace_mfa_methods(
            workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.INTERNAL_SERVER_ERROR
        assert 'not available on this deployment' not in json_string(result['message'])

    @pytest.mark.asyncio
    async def test_success_payload_with_status_code_404_is_not_misread(
        self, mock_http_client, mock_jwt_token
    ):
        """A success payload carrying status_code 404 (no error key) must not trip
        the shared SaaS-only branch."""
        mock_http_client.get.return_value = {
            'allowed_mfa_methods': ['totp'],
            'status_code': HTTPStatus.NOT_FOUND,
        }

        result = await list_workspace_mfa_methods(
            workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        assert json_object(result['data'])['allowed_mfa_methods'] == ['totp']


class TestGetWorkspacePreferences:
    @pytest.mark.asyncio
    async def test_success(self, mock_http_client, mock_token):
        mock_http_client.get.return_value = {
            'timezone': 'Asia/Seoul',
            'language': 'ko',
            'billing_email': 'billing@example.com',
        }

        result = await get_workspace_preferences(
            workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        assert json_object(result['data'])['timezone'] == 'Asia/Seoul'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/workspaces/preferences/-/',
            token='test-token',
        )

    @pytest.mark.asyncio
    async def test_http_error(self, mock_http_client, mock_token):
        mock_http_client.get.return_value = HTTP_ERROR_ENVELOPE

        result = await get_workspace_preferences(
            workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'error'

    @pytest.mark.asyncio
    async def test_agent_rollout_policy_and_deprecated_alias_both_pass_through(
        self, mock_http_client, mock_token
    ):
        # get_workspace_preferences does no read-side mapping of its own: the
        # server sends both fields for one release, and both must reach the
        # caller unchanged so a client already reading auto_agent_upgrade
        # keeps working while it migrates to agent_rollout_policy.
        mock_http_client.get.return_value = {
            'timezone': 'Asia/Seoul',
            'agent_rollout_policy': {
                'mode': 'latest',
                'window': {
                    'days': [0, 1, 2, 3, 4, 5, 6],
                    'start_hour': 0,
                    'length_hours': 24,
                    'timezone': 'UTC',
                },
            },
            'auto_agent_upgrade': True,
        }

        result = await get_workspace_preferences(
            workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        assert (
            json_object(json_object(result['data'])['agent_rollout_policy'])['mode']
            == 'latest'
        )
        assert json_object(result['data'])['auto_agent_upgrade'] is True


class TestUpdateWorkspacePreferences:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'extensions, code, phrase',
        [
            (['dns'], 'workspace_extension_requires_extension', 'send ip in the same'),
            (['firewall'], 'extension_not_available', 'no plan upgrade adds it'),
        ],
    )
    async def test_enabled_extensions_400_names_the_fix(
        self, mock_http_client, mock_token, extensions, code, phrase
    ):
        # Given a server that refuses the extension change without a hint
        mock_http_client.patch.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.BAD_REQUEST,
            'message': 'HTTP 400',
            'response': json.dumps({'code': code}),
        }

        # When sending the change it refuses
        result = await update_workspace_preferences(
            workspace='testworkspace', enabled_extensions=extensions, region='ap1'
        )

        # Then the error carries the code and a hint saying what to change
        assert result['status'] == 'error'
        assert result['error_code'] == code
        assert phrase in json_string(result['message'])

    def test_allowed_domains_is_not_in_tool_schema(self):
        tool = mcp._tool_manager.get_tool('update_workspace_preferences')
        assert tool is not None
        assert 'allowed_domains' not in tool.parameters['properties']

    @pytest.mark.asyncio
    async def test_sdk_drops_allowed_domains_and_sends_other_fields(
        self, mock_http_client, mock_token
    ):
        mock_http_client.patch.return_value = {'timezone': 'Asia/Seoul'}

        result = await mcp.call_tool(
            'update_workspace_preferences',
            {
                'workspace': 'testworkspace',
                'region': 'ap1',
                'timezone': 'Asia/Seoul',
                'allowed_domains': ['example.com'],
            },
        )

        assert isinstance(result, CallToolResult)
        assert result.structured_content is not None
        assert result.structured_content['status'] == 'success'
        mock_http_client.patch.assert_awaited_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/workspaces/preferences/-/',
            token='test-token',
            data={'timezone': 'Asia/Seoul'},
        )

    @pytest.mark.asyncio
    async def test_sdk_allowed_domains_alone_returns_no_update_data_error(
        self, mock_http_client, mock_token
    ):
        result = await mcp.call_tool(
            'update_workspace_preferences',
            {
                'workspace': 'testworkspace',
                'region': 'ap1',
                'allowed_domains': ['example.com'],
            },
        )

        assert isinstance(result, CallToolResult)
        assert result.structured_content is not None
        assert result.structured_content['status'] == 'error'
        assert result.structured_content['message'] == 'No update data provided'
        assert mock_http_client.mock_calls == []

    @pytest.mark.asyncio
    async def test_partial_update_only_sends_provided_fields(
        self, mock_http_client, mock_token
    ):
        mock_http_client.patch.return_value = {'timezone': 'Asia/Seoul'}

        result = await update_workspace_preferences(
            workspace='testworkspace',
            timezone='Asia/Seoul',
            region='ap1',
        )

        assert result['status'] == 'success'
        mock_http_client.patch.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/workspaces/preferences/-/',
            token='test-token',
            data={'timezone': 'Asia/Seoul'},
        )

    @pytest.mark.asyncio
    async def test_update_multiple_fields(self, mock_http_client, mock_token):
        mock_http_client.patch.return_value = {
            'timezone': 'Asia/Seoul',
            'agent_rollout_policy': {
                'mode': 'manual',
                'window': {
                    'days': [0, 1, 2, 3, 4, 5, 6],
                    'start_hour': 0,
                    'length_hours': 24,
                    'timezone': 'UTC',
                },
            },
            'enabled_extensions': ['metrics'],
        }

        result = await update_workspace_preferences(
            workspace='testworkspace',
            timezone='Asia/Seoul',
            agent_rollout_policy={'mode': 'manual'},
            enabled_extensions=['metrics'],
            region='ap1',
        )

        assert result['status'] == 'success'
        mock_http_client.patch.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/workspaces/preferences/-/',
            token='test-token',
            data={
                'timezone': 'Asia/Seoul',
                'enabled_extensions': ['metrics'],
                'agent_rollout_policy': {'mode': 'manual'},
            },
        )

    @pytest.mark.asyncio
    async def test_no_fields_provided_returns_error(self, mock_http_client, mock_token):
        result = await update_workspace_preferences(
            workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'error'
        assert result['region'] == 'ap1'
        assert result['workspace'] == 'testworkspace'
        mock_http_client.patch.assert_not_called()

    @pytest.mark.asyncio
    async def test_http_error(self, mock_http_client, mock_token):
        mock_http_client.patch.return_value = HTTP_ERROR_ENVELOPE

        result = await update_workspace_preferences(
            workspace='testworkspace', timezone='Asia/Seoul', region='ap1'
        )

        assert result['status'] == 'error'


class TestUpdateWorkspacePreferencesAgentRolloutPolicy:
    def test_policy_replaces_alias_in_tool_schema(self):
        tool = mcp._tool_manager.get_tool('update_workspace_preferences')
        assert tool is not None
        properties = tool.parameters['properties']
        assert 'agent_rollout_policy' in properties
        assert 'auto_agent_upgrade' not in properties

    @pytest.mark.asyncio
    async def test_full_policy_object_sent_as_is(self, mock_http_client, mock_token):
        mock_http_client.patch.return_value = {'agent_rollout_policy': {}}
        policy = {
            'mode': 'n_minus_1',
            'window': {
                'days': [0, 2, 4],
                'start_hour': 9,
                'length_hours': 8,
                'timezone': 'Asia/Seoul',
            },
        }

        result = await update_workspace_preferences(
            workspace='testworkspace', agent_rollout_policy=policy, region='ap1'
        )

        assert result['status'] == 'success'
        assert 'deprecation_note' not in result
        mock_http_client.patch.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/workspaces/preferences/-/',
            token='test-token',
            data={'agent_rollout_policy': policy},
        )

    @pytest.mark.asyncio
    async def test_partial_policy_object_only_names_given_keys(
        self, mock_http_client, mock_token
    ):
        mock_http_client.patch.return_value = {'agent_rollout_policy': {}}

        await update_workspace_preferences(
            workspace='testworkspace',
            agent_rollout_policy={'window': {'start_hour': 3}},
            region='ap1',
        )

        mock_http_client.patch.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/workspaces/preferences/-/',
            token='test-token',
            data={'agent_rollout_policy': {'window': {'start_hour': 3}}},
        )

    @pytest.mark.parametrize('mode', ['latest', 'manual', 'n_minus_1'])
    @pytest.mark.asyncio
    async def test_policy_mode_sent_without_alias(
        self, mock_http_client, mock_token, mode
    ):
        mock_http_client.patch.return_value = {'agent_rollout_policy': {'mode': mode}}

        result = await update_workspace_preferences(
            workspace='testworkspace', agent_rollout_policy={'mode': mode}, region='ap1'
        )

        assert result['status'] == 'success'
        assert 'deprecation_note' not in result
        assert mock_http_client.patch.call_args.kwargs['data'] == {
            'agent_rollout_policy': {'mode': mode}
        }

    @pytest.mark.parametrize(
        'policy',
        [
            'not-a-dict',
            {'mode': 'latest', 'unknown_key': True},
            {'mode': 'sometimes'},
            # Unhashable `mode` values: must not raise TypeError doing a
            # frozenset membership test, only a clean validation error.
            {'mode': ['latest']},
            {'mode': {'nested': 'latest'}},
            {'window': 'not-a-dict'},
            {'window': {'days': []}},
            {'window': {'days': [0, 0, 1]}},
            {'window': {'days': [7]}},
            {'window': {'days': [True]}},
            {'window': {'start_hour': -1}},
            {'window': {'start_hour': 24}},
            {'window': {'start_hour': True}},
            {'window': {'length_hours': 0}},
            {'window': {'length_hours': 25}},
            {'window': {'timezone': ''}},
            {'window': {'timezone': 'Not/AZone'}},
            {'window': {'timezone': 'x' * 65}},
            {'window': {'unknown_key': 1}},
        ],
    )
    @pytest.mark.asyncio
    async def test_invalid_policy_shapes_are_rejected_locally(
        self, mock_http_client, mock_token, policy
    ):
        result = await update_workspace_preferences(
            workspace='testworkspace', agent_rollout_policy=policy, region='ap1'
        )

        assert result['status'] == 'error'
        assert result['message']
        mock_http_client.patch.assert_not_called()

    @pytest.mark.asyncio
    async def test_valid_iana_timezone_is_accepted(self, mock_http_client, mock_token):
        mock_http_client.patch.return_value = {'agent_rollout_policy': {}}

        result = await update_workspace_preferences(
            workspace='testworkspace',
            agent_rollout_policy={'window': {'timezone': 'America/New_York'}},
            region='ap1',
        )

        assert result['status'] == 'success'
        mock_http_client.patch.assert_called_once()

    @pytest.mark.asyncio
    async def test_mode_unavailable_400_surfaces_as_readable_error(
        self, mock_http_client, mock_token
    ):
        mock_http_client.patch.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.BAD_REQUEST,
            'message': 'HTTP 400',
            'response': '{"code": "preferences_agent_rollout_mode_unavailable"}',
        }

        result = await update_workspace_preferences(
            workspace='testworkspace',
            agent_rollout_policy={'mode': 'n_minus_1'},
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'preferences_agent_rollout_mode_unavailable'
        assert 'pinned' in json_string(result['message'])

    @pytest.mark.asyncio
    async def test_window_days_invalid_400_surfaces_as_readable_error(
        self, mock_http_client, mock_token
    ):
        # A server-side refusal the local check does not itself raise for this
        # request still comes back readable, not a bare "400 Bad Request".
        mock_http_client.patch.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.BAD_REQUEST,
            'message': 'HTTP 400',
            'response': '{"code": "preferences_agent_rollout_window_days_invalid"}',
        }

        result = await update_workspace_preferences(
            workspace='testworkspace',
            agent_rollout_policy={'window': {'days': [1, 2, 3]}},
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'preferences_agent_rollout_window_days_invalid'
        assert 'window.days' in json_string(result['message'])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'tool_name, param, phrase, gone',
    [
        (
            'update_workspace_preferences',
            'agent_rollout_policy',
            'n_minus_1',
            'agent_rollout_policy controls',
        ),
        ('update_workspace_preferences', 'timezone', 'billing clock', 'billing clock'),
        (
            'update_workspace_preferences',
            'enabled_extensions',
            'REPLACES the whole list',
            'REPLACES',
        ),
        ('update_workspace_preferences', 'billing_email', 'SaaS deployments', 'SaaS'),
    ],
)
async def test_workspace_preference_rule_lives_on_the_parameter(
    tool_name, param, phrase, gone
):
    # Given a tool whose argument rule used to sit in its description

    # When reading the published parameter and tool description
    on_parameter, on_tool = await published_rule(tool_name, param)

    # Then the parameter states the rule and the tool no longer does
    assert phrase in on_parameter
    assert gone not in on_tool


@pytest.mark.asyncio
async def test_enabled_extensions_description_states_how_the_server_refuses_a_change():
    # Given the published enabled_extensions parameter

    # When reading its description
    on_parameter, _ = await published_rule(
        'update_workspace_preferences', 'enabled_extensions'
    )

    # Then it names the allowlist, plan and ip refusal codes, and drops the old 402 claim
    for code in (
        'extension_not_available',
        'workspace_enterprise_plan_required',
        'workspace_extension_plan_required',
        'workspace_extension_requires_extension',
    ):
        assert code in on_parameter
    assert 'newly added' in on_parameter
    assert 'never refused for the plan' in on_parameter
    assert 'narrow' not in on_parameter.lower()


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
