import importlib
import ipaddress
import os
import re
import signal
import sys
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from types import FrameType
from typing import Final, Literal, NoReturn
from urllib.parse import urlparse

from mcp.server import MCPServer
from mcp.server.apps import Apps
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse

from utils import local_signal
from utils.auth0_env import get_auth0_env
from utils.client_surfaces import bind_tool_call_round
from utils.common import (
    MCP_VERSION,
    is_auth_enabled,
    ledger_transport_supported,
    set_ledger_tools_selected,
)
from utils.declared_agent import capture_declared_agent, use_environment_fallback
from utils.env import parse_env_int
from utils.health import get_health_info
from utils.http_client import http_client
from utils.logger import get_logger, stop_log_listener
from utils.routes import RouteRegistry
from utils.token_manager import get_token_manager
from utils.ui_tools import hide_ui_tools

logger = get_logger('server')

SERVER_MIDDLEWARE = [capture_declared_agent, bind_tool_call_round]
# Remote only: stdio never serves an MCP App tool.
REMOTE_MIDDLEWARE = [*SERVER_MIDDLEWARE, hide_ui_tools]

TRANSPORT_STDIO: Final = 'stdio'
TRANSPORT_STREAMABLE_HTTP: Final = 'streamable-http'

Transport = Literal['stdio', 'streamable-http']
# run() serves stdio; streamable-http is composed by main_http.py instead.
ServedTransport = Literal['stdio']

DEFAULT_HOST = '127.0.0.1'
DEFAULT_PORT = 8237  # MCAR - MCP Alpacon Remote

_PORT = r'(?::([0-9]{1,5}|\*))?'
_AUTHORITY = re.compile(r'(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)' + _PORT)
# ASCII a browser keeps in an Origin host; `*` stays out so it never reads as a wildcard
_ORIGIN_AUTHORITY = re.compile(
    r'(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._~!$&\'()+;=`{}"-]+)' + _PORT
)
# WHATWG parses a host whose last label looks like this as IPv4
_IPV4_LAST_LABEL = re.compile(r'[0-9]+|0x[0-9a-f]*')
_DEFAULT_PORTS: dict[str, str] = {'http': '80', 'https': '443'}

# 1 MiB above the SDK default so a >3 MiB upload reaches webftp_upload_content's
# own check instead of failing as a bare HTTP 413 (see #144).
MAX_REQUEST_BODY_SIZE = 5 * 1024 * 1024

TOOLS_PACKAGE = 'tools'
TOOLSETS_ENV_VAR = 'ALPACON_MCP_TOOLSETS'
TOOLSETS_ALL = 'all'
TOOLSETS_HELP = (
    f'Comma-separated toolsets to register, '
    f'e.g. servers,commands,webftp (default: {TOOLSETS_ALL})'
)

# Local (stdio) mode can register a subset of these; remote loads all.
TOOLSET_REGISTRY: dict[str, str] = {
    'servers': 'server_tools',
    'commands': 'command_tools',
    'webftp': 'webftp_tools',
    'metrics': 'metrics_tools',
    'alerts': 'alert_tools',
    'events': 'events_tools',
    'system-info': 'system_info_tools',
    'iam': 'iam_tools',
    'security': 'security_tools',
    'audit': 'audit_tools',
    'approvals': 'approval_tools',
    'webhooks': 'webhook_tools',
    'certs': 'cert_tools',
    'tokens': 'token_tools',
    'ledger': 'ledger_tools',
}

# Remote mode only, so no toolset name selects them: Alpacon serves the MFA link and
# its completion to an Auth0 JWT alone, and an API token gets nothing from them.
MFA_MODULES: frozenset[str] = frozenset({'mfa_tools'})
ALL_TOOL_MODULES: frozenset[str] = frozenset(TOOLSET_REGISTRY.values()) | MFA_MODULES

# Served over stdio, and over streamable-http once ALPACON_MCP_REMOTE_LEDGER is
# on. stdio caches a person's sign-in in the process; remote mode carries it in
# each caller's own credential.
LEDGER_MODULES: frozenset[str] = frozenset({'ledger_tools'})

# Always registered; these names are accepted in --toolsets but select nothing.
# work_session_tools must stay: gate denials tell the agent to call work_session_*.
ALWAYS_ON: dict[str, str] = {
    'workspace': 'workspace_tools',
    'health': 'health_tools',
    'work-sessions': 'work_session_tools',
    'prompts': 'prompts',
}
ALWAYS_ON_MODULES: frozenset[str] = frozenset(ALWAYS_ON.values())
ALWAYS_ON_TOOLSET_NAMES: frozenset[str] = frozenset(ALWAYS_ON)


@asynccontextmanager
async def app_lifespan(app: MCPServer[None]) -> AsyncIterator[None]:
    """Lifespan: installs a SIGTERM handler on Unix; on shutdown closes the HTTP client
    and stops the log listener."""
    original_handler = None
    handler_installed = False

    # Install SIGTERM handler on Unix to reuse anyio's KeyboardInterrupt shutdown path
    if sys.platform != 'win32':
        try:
            original_handler = signal.signal(signal.SIGTERM, _sigterm_handler)
            handler_installed = True
            logger.info('SIGTERM handler installed')
        except Exception as e:
            logger.warning('Could not install SIGTERM handler: %s', e)

    logger.info('Application lifespan started')
    try:
        yield
    finally:
        logger.info('Application shutting down, cleaning up resources...')
        try:
            await http_client.close()
        except Exception as e:
            logger.error('Error during HTTP client cleanup: %s', e)

        if handler_installed:
            try:
                signal.signal(signal.SIGTERM, original_handler)
            except Exception as e:
                logger.warning('Could not restore SIGTERM handler: %s', e)

        logger.info('Graceful shutdown complete')

        # Last: the listener owns the file sink, so earlier lines would be dropped.
        try:
            stop_log_listener()
        except Exception as e:
            logger.warning('Could not stop log listener: %s', e)


def _sigterm_handler(signum: int, frame: FrameType | None) -> NoReturn:
    raise KeyboardInterrupt


def resolve_host() -> str:
    return os.getenv('ALPACON_MCP_HOST', DEFAULT_HOST)


def resolve_port() -> int:
    return parse_env_int(
        'ALPACON_MCP_PORT', os.getenv('ALPACON_MCP_PORT'), DEFAULT_PORT
    )


def _split_authority(
    authority: str, pattern: re.Pattern[str] = _AUTHORITY
) -> tuple[str, str | None] | None:
    """Split host[:port|:*] into host and port; None when it is not one."""
    match = pattern.fullmatch(authority)
    if not match:
        return None
    host, port = match.groups()
    if port not in (None, '*') and int(port) > 65535:
        return None
    if host.startswith('['):
        try:
            ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            return None
    return host, port


def _canonical_ip(host: str) -> str | None:
    """Host as a browser serializes it; a numeric last label makes it IPv4 (WHATWG)."""
    if host.startswith('['):
        address = ipaddress.IPv6Address(host[1:-1])
        if address.ipv4_mapped:  # Python prints these dotted, browsers in hex
            high, low = divmod(int(address.ipv4_mapped), 0x10000)
            return f'[::ffff:{high:x}:{low:x}]'
        return f'[{address}]'
    last_label = host.rstrip('.').rsplit('.', 1)[-1]
    if _IPV4_LAST_LABEL.fullmatch(last_label):
        try:
            return str(ipaddress.IPv4Address(host))
        except ValueError:
            return None
    return host


def _is_browser_origin(origin: str) -> bool:
    """True for a browser-serialized Origin or a trailing :* port pattern."""
    scheme, separator, authority = origin.partition('://')
    default_port = _DEFAULT_PORTS.get(scheme)
    parts = _split_authority(authority, _ORIGIN_AUTHORITY) if separator else None
    if default_port is None or parts is None:
        return False
    host, port = parts
    return (
        host == host.lower()
        and _canonical_ip(host) == host
        and port != default_port
        and (port in (None, '*') or port == str(int(port)))
    )


def resolve_transport_security() -> TransportSecuritySettings | None:
    allowed_hosts = [
        host.strip()
        for host in os.getenv('ALPACON_MCP_ALLOWED_HOSTS', '').split(',')
        if host.strip()
    ]
    if not allowed_hosts:
        return None
    for host in allowed_hosts:
        if _split_authority(host) is None:
            raise ValueError(f'Invalid ALPACON_MCP_ALLOWED_HOSTS entry: {host!r}')

    allowed_origins = [
        origin.strip()
        for origin in os.getenv('ALPACON_MCP_ALLOWED_ORIGINS', '').split(',')
        if origin.strip()
    ]
    for origin in allowed_origins:
        if not _is_browser_origin(origin):
            raise ValueError(f'Invalid ALPACON_MCP_ALLOWED_ORIGINS entry: {origin!r}')

    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )


def _create_mcp_server() -> MCPServer[None]:
    """Create the MCPServer; with ALPACON_MCP_AUTH_ENABLED=true it uses Auth0 JWT auth,
    and a bad AUTH0_DOMAIN or ALPACON_MCP_RESOURCE_URL raises RuntimeError."""
    auth_enabled = is_auth_enabled()

    if auth_enabled:
        # Local: only remote/JWT mode reaches this branch, so stdio startup does not pay the Auth0 verifier's import cost (30 ms, 50 modules).
        from mcp.server.auth.settings import AuthSettings
        from mcp.server.request_state import (
            AESGCMRequestStateCodec,
            RequestStateSecurity,
        )
        from pydantic import AnyHttpUrl

        from utils.auth import Auth0TokenVerifier
        from utils.oauth import request_state_key

        auth0_domain = get_auth0_env('AUTH0_ALPACON_DOMAIN', '')
        resource_url = os.getenv('ALPACON_MCP_RESOURCE_URL', 'https://mcp.alpacon.io')

        if not auth0_domain or not auth0_domain.strip():
            message = (
                'AUTH0_ALPACON_DOMAIN environment variable must be set when '
                'ALPACON_MCP_AUTH_ENABLED=true.'
            )
            logger.error(message)
            raise RuntimeError(message)

        if '://' in auth0_domain or '/' in auth0_domain:
            message = (
                'AUTH0_ALPACON_DOMAIN must be a bare domain such as '
                "'example.us.auth0.com', without scheme or path."
            )
            logger.error(message)
            raise RuntimeError(message)

        parsed_url = urlparse(resource_url)
        if parsed_url.scheme != 'https' or not parsed_url.netloc:
            message = (
                'ALPACON_MCP_RESOURCE_URL must be a valid HTTPS URL '
                "(e.g., 'https://mcp.alpacon.io'). "
                f'Got: {resource_url!r}'
            )
            logger.error(message)
            raise RuntimeError(message)
        resource_url = (
            f'{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}'.rstrip('/')
        )

        # Our own URL, not Auth0's: clients must discover our OAuth proxy, and
        # Auth0 has no Dynamic Client Registration outside Enterprise plans.
        issuer_url = resource_url.rstrip('/') + '/'  # RFC 8414 matches issuers exactly
        auth_settings = AuthSettings(
            issuer_url=AnyHttpUrl(issuer_url),
            resource_server_url=AnyHttpUrl(resource_url),
            # Auth0TokenVerifier checks the audience itself; the token's RFC 8707
            # resource indicator does not match resource_server_url yet (#267).
            validate_token_resource=False,
        )
        token_verifier = Auth0TokenVerifier()

        logger.info('Creating MCP server with JWT auth - domain: %s', auth0_domain)
        return MCPServer(
            'alpacon',
            version=MCP_VERSION,
            auth=auth_settings,
            token_verifier=token_verifier,
            request_state_security=RequestStateSecurity(
                codec=AESGCMRequestStateCodec([request_state_key()])
            ),
            extensions=[Apps()],
            lifespan=app_lifespan,
            middleware=REMOTE_MIDDLEWARE,
        )
    else:
        logger.info('Creating MCP server without auth (stdio mode)')
        return MCPServer(
            'alpacon',
            version=MCP_VERSION,
            lifespan=app_lifespan,
            middleware=SERVER_MIDDLEWARE,
        )


mcp = _create_mcp_server()


def tool_accepts_arguments(name: str, arguments: Mapping[str, object]) -> bool:
    # The published schema comes from the registered SDK argument model.
    tool = mcp._tool_manager.get_tool(name)
    if tool is None:
        return False
    try:
        tool.fn_metadata.arg_model.model_validate(arguments)
    except ValidationError:
        return False
    return True


class ToolsetError(ValueError):
    """Bad --toolsets/env input; a ValueError subclass so entry points do not swallow
    unrelated ones."""


def resolve_toolsets(toolsets: str | None) -> set[str]:
    """CLI arg > ALPACON_MCP_TOOLSETS env var > 'all'; unknown name -> ToolsetError."""
    raw = toolsets if toolsets is not None else os.getenv(TOOLSETS_ENV_VAR)
    # Registry keys are all lowercase, so normalize case for a friendlier match.
    names = [n.strip().lower() for n in raw.split(',') if n.strip()] if raw else []

    # Validate before the 'all' short-circuit so a typo alongside it still fails.
    unknown = [
        n
        for n in names
        if n != TOOLSETS_ALL
        and n not in TOOLSET_REGISTRY
        and n not in ALWAYS_ON_TOOLSET_NAMES
    ]
    if unknown:
        # Always-on names are valid input too, so list them here.
        valid = ', '.join(
            [*sorted(TOOLSET_REGISTRY), *sorted(ALWAYS_ON_TOOLSET_NAMES), TOOLSETS_ALL]
        )
        raise ToolsetError(
            f'Unknown toolset(s): {", ".join(unknown)}. Valid toolsets: {valid}'
        )

    if not names or TOOLSETS_ALL in names:
        return set(TOOLSET_REGISTRY.values())
    selected = {TOOLSET_REGISTRY[n] for n in names if n in TOOLSET_REGISTRY}
    if not selected:
        # Only always-on names were given; warn so an all-no-op selection isn't silent.
        logger.warning(
            'No functional toolsets selected (only always-on names given: %s); '
            'registering always-on tools only.',
            ', '.join(names),
        )
    return selected


def _modules_to_load(toolsets: str | None, remote_mode: bool) -> set[str]:
    """Remote mode loads every tool module and ignores toolsets; always-on modules are
    added in both modes."""
    if remote_mode:
        # main_http.py has no --toolsets flag; a shared .env is the likely source.
        requested = toolsets or os.getenv(TOOLSETS_ENV_VAR)
        if requested:
            logger.info(
                'Remote mode registers all tools; ignoring toolsets=%s', requested
            )
        enabled = set(ALL_TOOL_MODULES)
    else:
        enabled = resolve_toolsets(toolsets)
    return enabled | ALWAYS_ON_MODULES


def create_streamable_http_app(*, host: str) -> Starlette:
    """Build the streamable-http ASGI app with environment transport security;
    host must match the bind address for the SDK's default protection."""
    if not is_auth_enabled() or mcp.settings.auth is None:
        raise RuntimeError(
            'The streamable-http app requires ALPACON_MCP_AUTH_ENABLED=true; '
            'run alpacon-mcp-http.'
        )
    return mcp.streamable_http_app(
        host=host,
        transport_security=resolve_transport_security(),
        json_response=True,
        stateless_http=True,
        max_request_body_size=MAX_REQUEST_BODY_SIZE,
    )


def resource_metadata_url() -> str:
    resource_url = os.getenv('ALPACON_MCP_RESOURCE_URL', 'https://mcp.alpacon.io')
    return f'{resource_url.rstrip("/")}/.well-known/oauth-protected-resource'


def _register_http_health_endpoint() -> None:
    """Register /health for streamable-http outside auth, for liveness and readiness
    probes."""
    routes: RouteRegistry = mcp

    @routes.custom_route('/health', methods=['GET'])
    async def health_endpoint(request: Request) -> JSONResponse:
        health = await get_health_info()
        return JSONResponse(
            health,
            headers={
                'Cache-Control': 'no-store',
                'Pragma': 'no-cache',
                'Expires': '0',
            },
        )


def prepare(
    transport: Transport,
    config_file: str | None = None,
    toolsets: str | None = None,
) -> None:
    """Set up a transport: OAuth routes (remote mode, needs AUTH0_CLIENT_ID), /health
    for streamable-http, tool modules and resources."""
    logger.info('Starting MCP server with transport: %s', transport)

    # Set transport type for health check reporting
    os.environ['ALPACON_MCP_TRANSPORT'] = transport
    # Only a stdio server is the agent's child and inherits its environment.
    use_environment_fallback(transport == TRANSPORT_STDIO)

    # Importing this module already created the shared token manager from the default
    # discovery, so the variable alone would come too late.
    named_file = config_file or ''
    if named_file.strip():  # a blank value names no file
        logger.info('Using config file: %s', named_file)
        os.environ['ALPACON_MCP_CONFIG_FILE'] = named_file
        get_token_manager().use_token_file(named_file)
    else:
        logger.info('No config file specified, using default config discovery')

    remote_mode = is_auth_enabled()

    if remote_mode:
        # Remote (streamable-http) mode: register OAuth routes
        auth0_client_id = get_auth0_env('AUTH0_ALPACON_LOGIN_CLIENT_ID', '')
        if not auth0_client_id:
            raise RuntimeError(
                'AUTH0_ALPACON_LOGIN_CLIENT_ID environment variable is required when '
                'ALPACON_MCP_AUTH_ENABLED=true.'
            )

        from utils.oauth import register_oauth_routes

        register_oauth_routes(mcp)
        logger.info('Remote mode: OAuth routes registered')

    if transport == TRANSPORT_STREAMABLE_HTTP:
        # Register the HTTP /health endpoint (bypasses auth)
        _register_http_health_endpoint()
        logger.info('HTTP /health endpoint registered for transport: %s', transport)

    # Import triggers registration: @mcp_tool_handler runs at import time.
    modules = _modules_to_load(toolsets, remote_mode)
    if not ledger_transport_supported() and modules & LEDGER_MODULES:
        logger.info(
            'Not registering ledger modules on %s: %s',
            transport,
            ', '.join(sorted(modules & LEDGER_MODULES)),
        )
        modules -= LEDGER_MODULES
    set_ledger_tools_selected(bool(modules & LEDGER_MODULES))
    ordered = sorted(modules)
    for module_name in ordered:
        importlib.import_module(f'{TOOLS_PACKAGE}.{module_name}')
    logger.info('Registered tool modules: %s', ', '.join(ordered))

    # Local: real circular import—tools/resources.py does `from server import TOOLS_PACKAGE, mcp` at its own top level.
    from tools.resources import register_resources

    register_resources(modules)


def run(
    transport: ServedTransport = TRANSPORT_STDIO,
    config_file: str | None = None,
    toolsets: str | None = None,
) -> None:
    """Run the MCP server on stdio; HTTP is served by alpacon-mcp-http."""
    if transport != TRANSPORT_STDIO:
        raise RuntimeError(
            'run() serves stdio only; streamable-http is served by main_http.py.'
        )
    prepare(transport, config_file=config_file, toolsets=toolsets)

    try:
        logger.info('Starting MCP server...')
        with local_signal.stdio_transport():
            mcp.run(transport=TRANSPORT_STDIO)
    except Exception as e:
        logger.exception('MCP server failed to run: %s', e)
        raise
