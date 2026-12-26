"""Constants, a stand-in MCP server and request helpers shared by the OAuth proxy tests."""

import base64
import json
from http import HTTPStatus
from unittest.mock import AsyncMock, MagicMock

import httpx
import jwt
import pytest
from starlette.applications import Starlette
from starlette.routing import Route
from starlette.testclient import TestClient

from utils.oauth import register_oauth_routes
from utils.oauth._http import _PKCE_CHALLENGE_METHOD
from utils.oauth._sealing import (
    _NONCE_COOKIE_PREFIX,
    _hash_nonce,
    _nonce_cookie_name,
    _sign_state,
    _verify_state,
)

# Test configuration constants
TEST_AUTH0_ALPACON_DOMAIN = 'test.us.auth0.com'
TEST_CLIENT_ID = 'test-client-id'
TEST_CLIENT_SECRET = 'test-client-secret'
TEST_RESOURCE_URL = 'https://mcp.test.alpacon.io'

# Redirect targets used across the state tests
TRUSTED_REDIRECT_URI = 'https://claude.ai/cb'
EVIL_REDIRECT_URI = 'https://evil.com/cb'

# Device ids the Auth0 action's validator accepts
DEVICE_ID = 'a' * 32
OTHER_DEVICE_ID = 'b' * 32

# An exp far enough ahead that a forged payload is never rejected as expired
FAR_FUTURE_EXP = 9999999999

LISTED_REDIRECT_URI = 'https://claude.ai/api/mcp/auth_callback'
EXEMPT_REDIRECT_URI = 'https://global.consent.azure-apim.net/redirect'
UNLISTED_PATH_URI = 'https://chatgpt.com/evil/path'
MALFORMED_REDIRECT_URI = 'https://[::1'  # urlparse raises ValueError: Invalid IPv6 URL

# Environment variables needed for OAuth config
OAUTH_ENV = {
    'AUTH0_ALPACON_DOMAIN': TEST_AUTH0_ALPACON_DOMAIN,
    'AUTH0_ALPACON_LOGIN_CLIENT_ID': TEST_CLIENT_ID,
    'AUTH0_ALPACON_LOGIN_CLIENT_SECRET': TEST_CLIENT_SECRET,
    'AUTH0_ALPACON_USER_AUDIENCE': 'https://alpacon.io/access/',
    'AUTH0_DOMAIN': '',
    'AUTH0_CLIENT_ID': '',
    'AUTH0_CLIENT_SECRET': '',
    'AUTH0_AUDIENCE': '',
    'AUTH0_MFA_AUDIENCE': '',
    'AUTH0_NAMESPACE': '',
    'ALPACON_MCP_AUTH_ENABLED': 'true',
    'ALPACON_MCP_RESOURCE_URL': TEST_RESOURCE_URL,
    # Pinned empty so a developer's exported redirect_uri settings cannot
    # invert the default-behavior assertions below.
    'ALLOWED_REDIRECT_URIS': '',
    'ALLOWED_REDIRECT_DOMAINS': '',
    'ALPACON_MCP_REDIRECT_URI_REPORT_ONLY': '',
}

REPORT_ONLY = {'ALPACON_MCP_REDIRECT_URI_REPORT_ONLY': 'true'}

_OTHER_DEVICES = 'You signed out other devices. Sign in again to approve this one.'
_DELIVERY_FAILURE = (
    'Please verify your email address. We could not send the verification email '
    'just now, so please try again shortly.'
)
_VERIFY_EMAIL_GUIDANCE = (
    "Your email address isn't verified yet. Verify it, then sign in to "
    'Alpacon again from your MCP client.'
)
AUTH0_DENIALS = [
    pytest.param(
        {'error_description': 'signed_out'},
        "You've been signed out. Sign in again in your browser, then sign in to "
        'Alpacon again from your MCP client.',
        id='signed_out',
    ),
    pytest.param(
        {'error_description': _OTHER_DEVICES},
        'You signed out other devices. Sign in again in your browser, then sign in '
        'to Alpacon again from your MCP client.',
        id='other_devices',
    ),
    pytest.param(
        {'error_description': _OTHER_DEVICES + ' More'},
        None,
        id='other_devices_suffix',
    ),
    pytest.param(
        {'error_description': 'Sign in with your original sign-in method.'},
        'This email is already used by another Alpacon account. Sign in again '
        'from your MCP client the way you first signed up, such as with Google '
        'or a password.',
        id='original_method',
    ),
    pytest.param(
        {'error_description': _DELIVERY_FAILURE},
        "We couldn't send the verification email. Sign in again from your MCP "
        'client shortly.',
        id='delivery_failure',
    ),
    pytest.param(
        {'error_description': _DELIVERY_FAILURE + ' '},
        _VERIFY_EMAIL_GUIDANCE,
        id='delivery_failure_trailing_space',
    ),
    pytest.param(
        {'error_description': 'Please verify your email address.'},
        _VERIFY_EMAIL_GUIDANCE,
        id='verify_email',
    ),
    pytest.param(
        {'error_description': 'Please verify your email address. a@example.com'},
        _VERIFY_EMAIL_GUIDANCE,
        id='verify_email_prefix',
    ),
    pytest.param(
        {'error_description': 'Please verify your email address'},
        None,
        id='verify_email_missing_period',
    ),
    pytest.param({'error_description': 'Signed_out'}, None, id='case'),
    pytest.param({'error_description': ' signed_out '}, None, id='whitespace'),
    pytest.param(
        {'error_description': 'signed_out later'}, None, id='signed_out_suffix'
    ),
    pytest.param(
        {'error_description': 'Sign in with your original sign-in method. More'},
        None,
        id='original_method_suffix',
    ),
    pytest.param(
        {'error_description': 'Sign in with your original sign-in method'},
        None,
        id='original_method_missing_period',
    ),
    pytest.param({'error_description': 'User denied'}, None, id='with_description'),
    pytest.param({}, None, id='without_description'),
]

# RFC 7636 appendix B's challenge—43 characters, so it clears the format check
PKCE_CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'

# Every non-exempt authorize request has to carry these
PKCE_PARAMS = {
    'code_challenge': PKCE_CHALLENGE,
    'code_challenge_method': _PKCE_CHALLENGE_METHOD,
}

# The nonce a browser is pretending to carry through the callback tests
TEST_NONCE = 'test-nonce-value'
TEST_NONCE_COOKIE = _nonce_cookie_name(_hash_nonce(TEST_NONCE))

# Set-Cookie assertions lowercase the whole header, so the name must match in kind
TEST_NONCE_SET_COOKIE = f'{TEST_NONCE_COOKIE.lower()}='


class MockMCPServer:
    """Stands in for the MCP server, collecting whatever register_oauth_routes registers."""

    def __init__(self):
        self.routes = []

    def custom_route(self, path, methods=None):
        def decorator(func):
            self.routes.append(Route(path, func, methods=methods))
            return func

        return decorator


def _browser_client() -> TestClient:
    """One cookie jar across requests, over https so it keeps __Host- cookies."""
    mock_server = MockMCPServer()
    register_oauth_routes(mock_server)
    return TestClient(
        Starlette(routes=mock_server.routes),
        base_url='https://testserver',
        raise_server_exceptions=False,
    )


def _forge_state_under_valid_signature():
    """A state whose payload was swapped out after signing, keeping the signature."""
    signed = _sign_state({'redirect_uri': TRUSTED_REDIRECT_URI})
    _, _, signature = signed.rpartition('.')
    forged = base64.urlsafe_b64encode(
        json.dumps({'redirect_uri': EVIL_REDIRECT_URI, 'exp': FAR_FUTURE_EXP}).encode()
    ).decode()
    return f'{forged}.{signature}'


def _access_token(**claims: object) -> str:
    """An access token for the configured API, unless `aud` says otherwise."""
    return jwt.encode(
        {'aud': OAUTH_ENV['AUTH0_ALPACON_USER_AUDIENCE'], **claims},
        'unverified-test-key-of-32-bytes!!',
        algorithm='HS256',
    )


def _mock_auth0_response(status_code=HTTPStatus.OK, json_data=None):
    """Create a mock httpx AsyncClient that returns the given response."""
    mock_client = AsyncMock()
    mock_resp = MagicMock()
    mock_resp.status_code = status_code
    mock_resp.json.return_value = json_data or {'access_token': _access_token()}
    mock_client.post.return_value = mock_resp
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=None)
    return mock_client


def _issued_nonce(response: httpx.Response) -> str:
    issued = {
        name: value
        for name, value in response.cookies.items()
        if name.startswith(f'{_NONCE_COOKIE_PREFIX}_')
    }
    assert len(issued) == 1
    [(name, nonce)] = issued.items()
    assert name == _nonce_cookie_name(_hash_nonce(nonce))
    return nonce


def _state_payload(state: str) -> dict[str, object]:
    """_verify_state on a state the test expects to verify."""
    payload = _verify_state(state)
    assert payload is not None
    return payload
