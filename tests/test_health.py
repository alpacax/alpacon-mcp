"""Tests for health check functionality."""

from unittest.mock import MagicMock, patch

import pytest

import server
from tests.json_assertions import json_container, json_object, json_string
from tools.health_tools import health_check
from utils.common import MCP_VERSION
from utils.health import get_health_info


@pytest.fixture
def mock_token_manager():
    """Mock token manager returning sanitized auth status."""
    mock_manager = MagicMock()
    mock_manager.get_auth_status.return_value = {
        'authenticated': True,
        'total_tokens': 3,
        'regions': [
            {'region': 'ap1', 'workspaces': ['prod', 'staging'], 'count': 2},
            {'region': 'us1', 'workspaces': ['backup'], 'count': 1},
        ],
        'config_dir': '/home/user/.alpacon-mcp',
        'token_file': '/home/user/.alpacon-mcp/token.json',
    }
    return mock_manager


@pytest.fixture
def mock_http_client():
    """Mock HTTP client with pool state."""
    mock_client = MagicMock()
    mock_client.pool_active = True
    return mock_client


@pytest.fixture
def _patched_health_local(mock_token_manager, mock_http_client):
    """Patch dependencies for local (stdio) mode health checks."""
    with (
        patch.dict('os.environ', {'ALPACON_MCP_AUTH_ENABLED': ''}, clear=False),
        patch(
            'utils.health.get_token_manager',
            return_value=mock_token_manager,
        ),
        patch('utils.health.http_client', mock_http_client),
    ):
        yield


@pytest.fixture
def _patched_health_remote(mock_http_client):
    """Patch dependencies for remote (streamable-http) mode health checks."""
    with (
        patch.dict('os.environ', {'ALPACON_MCP_AUTH_ENABLED': 'true'}, clear=False),
        patch('utils.health.http_client', mock_http_client),
    ):
        yield


class TestGetHealthInfoLocal:
    """Tests for get_health_info in local (stdio) mode."""

    @pytest.mark.asyncio
    async def test_returns_required_fields(self, _patched_health_local):
        """Health info must contain all required top-level keys."""

        result = await get_health_info()

        required_keys = {
            'status',
            'version',
            'uptime_seconds',
            'transport',
            'auth',
            'http_client',
        }
        assert required_keys.issubset(result.keys())

    @pytest.mark.asyncio
    async def test_status_is_ok(self, _patched_health_local):
        """Status field must always be 'ok'."""

        result = await get_health_info()

        assert result['status'] == 'ok'

    @pytest.mark.asyncio
    async def test_version_matches_mcp_version(self, _patched_health_local):
        """Version must match the MCP_VERSION constant."""

        result = await get_health_info()

        assert result['version'] == MCP_VERSION

    @pytest.mark.asyncio
    async def test_version_is_not_looked_up_per_request(self, _patched_health_local):
        """/health is the k8s probe target: it must not read .dist-info on every hit."""
        with patch('importlib.metadata.version') as mock_version:
            result = await get_health_info()

        mock_version.assert_not_called()
        assert result['version'] == MCP_VERSION

    @pytest.mark.asyncio
    async def test_uptime_is_positive(self, _patched_health_local):
        """Uptime must be a positive number."""

        result = await get_health_info()

        assert isinstance(result['uptime_seconds'], float)
        assert result['uptime_seconds'] >= 0

    @pytest.mark.asyncio
    async def test_local_auth_info(self, _patched_health_local):
        """Local mode auth must report token_file info without secrets."""

        result = await get_health_info()

        auth = result['auth']
        assert json_object(auth)['mode'] == 'token_file'
        assert json_object(auth)['authenticated'] is True
        assert json_object(auth)['total_tokens'] == 3
        assert json_object(auth)['regions_configured'] == 2

        # Must not contain paths or workspace names
        assert 'config_dir' not in json_container(auth)
        assert 'token_file' not in json_container(auth)
        assert 'regions' not in json_container(auth)

    @pytest.mark.asyncio
    async def test_http_client_info(self, _patched_health_local):
        """HTTP client section must report pool_active and nothing else."""

        result = await get_health_info()

        assert result['http_client'] == {'pool_active': True}

    @pytest.mark.asyncio
    async def test_http_client_no_pool(self, mock_token_manager):
        """HTTP client reports pool_active=False when no client exists."""
        mock_client = MagicMock()
        mock_client.pool_active = False

        with (
            patch.dict('os.environ', {'ALPACON_MCP_AUTH_ENABLED': ''}, clear=False),
            patch(
                'utils.health.get_token_manager',
                return_value=mock_token_manager,
            ),
            patch('utils.health.http_client', mock_client),
        ):
            result = await get_health_info()

        assert result['http_client'] == {'pool_active': False}


class TestGetHealthInfoRemote:
    """Tests for get_health_info in remote (streamable-http) mode."""

    @pytest.mark.asyncio
    async def test_remote_auth_info(self, _patched_health_remote):
        """Remote mode auth must report JWT mode without token.json info."""

        result = await get_health_info()

        auth = result['auth']
        assert json_object(auth)['mode'] == 'jwt'
        assert json_object(auth)['auth_required'] is True

        # Must NOT contain token_file-specific fields
        assert 'total_tokens' not in json_container(auth)
        assert 'regions_configured' not in json_container(auth)


class TestHealthCheckTool:
    """Tests for the health_check MCP tool (local mode only)."""

    @pytest.mark.asyncio
    async def test_health_check_tool_returns_success(self, _patched_health_local):
        """health_check tool must wrap health info in success response."""
        result = await health_check()

        assert result['status'] == 'success'
        assert 'data' in result
        assert json_object(result['data'])['status'] == 'ok'
        assert 'version' in json_object(result['data'])

    @pytest.mark.asyncio
    async def test_health_check_tool_no_params_required(self, _patched_health_local):
        """health_check tool must work with zero arguments."""
        # Should not raise
        result = await health_check()

        assert result['status'] == 'success'


class TestHealthCheckErrorShape:
    """A failure inside health_check returns the standard error envelope."""

    @pytest.mark.asyncio
    async def test_collection_failure_returns_error_envelope(self):
        """The raw @mcp.tool registration still owes the standard envelope."""
        with patch(
            'tools.health_tools.get_health_info',
            side_effect=AttributeError("'list' object has no attribute 'values'"),
        ):
            result = await health_check()

        assert result['status'] == 'error'
        assert json_string(result['message']).startswith('Failed in health_check:')
        assert "'list' object has no attribute 'values'" in json_string(
            result['message']
        )


class TestHealthCheckRemoteMode:
    """Tests verifying health_check tool works in remote (streamable-http) mode."""

    @pytest.mark.asyncio
    async def test_health_check_callable_in_remote_mode(self, _patched_health_remote):
        """health_check tool must work even when ALPACON_MCP_AUTH_ENABLED=true."""
        result = await health_check()

        assert result['status'] == 'success'
        assert json_object(result['data'])['status'] == 'ok'
        assert json_object(json_object(result['data'])['auth'])['mode'] == 'jwt'

    def test_server_module_imports_health_tools_unconditionally(self):
        """health_tools is always-on: no remote_mode or --toolsets value may drop it."""
        assert 'health_tools' in server.ALWAYS_ON_MODULES

        for remote_mode in (True, False):
            for toolsets in (None, 'servers'):
                modules = server._modules_to_load(toolsets, remote_mode=remote_mode)
                assert 'health_tools' in modules


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
