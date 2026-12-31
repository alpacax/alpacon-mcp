"""Interactive setup wizard that writes token.json, replacing manual JSON editing."""

import asyncio
import json
import os
import sys
from getpass import getpass
from pathlib import Path
from urllib.parse import urljoin

from .error_handler import SERVED_REGIONS, validate_region_format
from .http_client import AlpaconHTTPClient, derived_base_url
from .token_manager import (
    LockedTokenFile,
    TokenFileError,
    TokenManager,
    base_url_override,
    lock_token_file,
    pinned_base_url,
    read_token_file,
    store_token,
    url_variable,
)
from .types import JsonValue


def _region_accepted(region: str) -> bool:
    """True if the region validator accepts it; otherwise print an error and return
    False."""
    if validate_region_format(region):
        return True
    print(
        f"❌ Error: '{region}' is not a valid region. "
        f'Supported regions: {", ".join(SERVED_REGIONS)}'
    )
    return False


def get_global_config_path() -> Path:
    return Path.home() / '.alpacon-mcp' / 'token.json'


def get_local_config_path() -> Path:
    return Path('config') / 'token.json'


def load_existing_config(config_path: Path) -> dict[str, JsonValue] | None:
    """Load a token.json; an absent file reads as empty. None, after printing why, for
    a file that cannot be read: saving over it would drop the tokens it holds."""
    try:
        return read_token_file(config_path)
    except FileNotFoundError:
        return {}
    except (TokenFileError, OSError) as e:
        print(f'❌ Error: Could not read the existing configuration: {e}')
        print(f'   Fix or move {config_path}, then try again.')
        return None


def save_config(config: dict[str, JsonValue], locked: LockedTokenFile) -> None:
    locked.write(config)


def _save_token(
    config: dict[str, JsonValue],
    config_path: Path,
    region: str,
    workspace: str,
    token: str,
) -> bool:
    """Add the token to the loaded configuration and save it. False, after printing
    why, when the file changed since it was loaded or cannot be written."""
    try:
        with lock_token_file(config_path) as locked:
            if locked.read() != config:
                print(f'❌ Error: {config_path} changed while you were answering.')
                print('   Nothing was saved. Run the command again.')
                return False
            store_token(config, region, workspace, token)
            save_config(config, locked)
    except Exception as e:
        print(f'\n❌ Error saving configuration: {e}')
        return False
    return True


def _has_workspace(config: dict[str, JsonValue], region: str, workspace: str) -> bool:
    workspaces = config.get(region)
    return isinstance(workspaces, dict) and workspace in workspaces


def _api_host(tokens: dict[str, JsonValue], region: str, workspace: str) -> str:
    return base_url_override(tokens, region, workspace) or derived_base_url(
        region, workspace
    )


def _announce_host(
    config: dict[str, JsonValue], region: str, workspace: str, config_path: Path
) -> str | None:
    """Print and return the API host the new token goes to. None, after printing why, if
    the region is not an object or the user declines a second host."""
    if region in config and not isinstance(config[region], dict):
        print(
            f"❌ Error: '{region}' in {config_path} must hold an object of workspaces"
        )
        print(f'   Fix or move {config_path}, then try again.')
        return None
    host = _api_host(config, region, workspace)
    print(f'🌐 The token will be sent to {host!r}')  # repr escapes control codes
    saved_host = pinned_base_url(config, region, workspace) or derived_base_url(
        region, workspace
    )
    if saved_host != host:
        print(f'⚠️  {url_variable(region, workspace)} sets that host.')
        print(f'   A client without the variable will send it to {saved_host!r}')
        if input('Use both hosts? (y/N): ').strip().lower() != 'y':
            print('❌ Cancelled')
            return None
    return host


def test_connection(host: str, token: str) -> bool:
    """True if a server-list request to this host succeeds with the token; any failure
    is False."""
    try:

        async def _test() -> bool:
            async with AlpaconHTTPClient() as client:
                result = await client.request(
                    'GET', urljoin(host, '/api/servers/servers/'), token=token
                )
            # Check if result contains error
            return result is not None and not (
                isinstance(result, dict) and 'error' in result
            )

        return asyncio.run(_test())
    except Exception:
        return False


def print_mcp_config(env: dict[str, JsonValue] | None = None) -> None:
    """Print the client configuration, with the variables the client has to set."""
    server: dict[str, JsonValue] = {'command': 'uvx', 'args': ['alpacon-mcp']}
    if env:
        server['env'] = env
    print('\n' + '=' * 60)
    print('📋 MCP Server Configuration')
    print('=' * 60)
    print('\nAdd this to your MCP client configuration:')

    print('\n```json')
    print(
        json.dumps(
            {'mcpServers': {'alpacon': server}},
            indent=2,
        )
    )
    print('```')
    print('\n' + '=' * 60)


def run_setup_wizard(force_local: bool = False, custom_path: str | None = None) -> None:
    """Run the interactive setup; custom_path overrides force_local. Exits with status 1
    on invalid input, a declined host or a failed save."""
    print('\n' + '=' * 60)
    print('🚀 Welcome to Alpacon MCP Server Setup!')
    print('=' * 60)
    print('\nThis wizard will help you configure your Alpacon credentials.')
    print('You can get your API token from: https://alpacon.io\n')

    # Determine config location
    if custom_path:
        config_path = Path(custom_path).expanduser()
        print(f'📁 Using custom config: {config_path}')
    elif force_local:
        config_path = get_local_config_path()
        print(f'📁 Using local config: {config_path}')
    else:
        config_path = get_global_config_path()
        print(f'📁 Using global config: {config_path}')

    # Load existing config
    config = load_existing_config(config_path)
    if config is None:
        sys.exit(1)

    # Get region
    print('\n' + '-' * 60)
    region = input('Enter region (default: ap1): ').strip() or 'ap1'
    if not _region_accepted(region):
        sys.exit(1)

    # Get workspace
    workspace = input('Enter workspace name: ').strip()
    if not workspace:
        print('❌ Error: Workspace name is required')
        sys.exit(1)

    host = _announce_host(config, region, workspace, config_path)
    if host is None:
        sys.exit(1)

    # Get API token
    token = getpass('Enter API token (hidden): ').strip()
    if not token:
        print('❌ Error: API token is required')
        sys.exit(1)

    if not _save_token(config, config_path, region, workspace, token):
        sys.exit(1)
    print('\n✅ Configuration saved!')
    print(f'   📁 Location: {config_path}')

    # Test connection
    print('\n🔍 Testing connection...')
    if test_connection(host, token):
        print('✅ Connection test successful!')
    else:
        print('⚠️  Connection test failed. Please verify your credentials.')
        print('   You can test later with: uvx alpacon-mcp test')

    # The client does not inherit this shell, and discovery could pick another file.
    env: dict[str, JsonValue] = {}
    if custom_path or force_local:
        env['ALPACON_MCP_CONFIG_FILE'] = str(config_path.absolute())
    url_name = url_variable(region, workspace)
    if os.getenv(url_name, '').strip():
        env[url_name] = host
    print_mcp_config(env)

    print('\n✨ Setup complete!')
    print(f'   📁 Tokens stored in: {config_path}')
    print('\n   Next steps:')
    print('   1. Add the configuration above to your MCP client')
    print('   2. Restart or reconnect your MCP client')


def _print_workspaces(heading: str, config: dict[str, JsonValue] | None) -> None:
    if config is None:
        print(f'\n{heading}: (unreadable)')
        return
    if not config:
        print(f'\n{heading}: (none)')
        return
    print(f'\n{heading} Configuration:')
    for region, workspaces in config.items():
        if not isinstance(workspaces, dict):  # a hand-written note, not a region
            continue
        print(f'\n  Region: {region}')
        for workspace in workspaces:
            print(f'    - {workspace}')


def list_workspaces() -> None:
    global_config = load_existing_config(get_global_config_path())
    local_config = load_existing_config(get_local_config_path())

    print('\n' + '=' * 60)
    print('📋 Configured Workspaces')
    print('=' * 60)

    _print_workspaces('🌍 Global', global_config)
    _print_workspaces('📁 Local', local_config)

    print('\n' + '=' * 60)


def add_workspace() -> None:
    print('\n' + '=' * 60)
    print('➕ Add Workspace')
    print('=' * 60)

    # Choose config location
    print('\nWhere should this workspace be saved?')
    print('1. Global (~/.alpacon-mcp/token.json)')
    print('2. Local (./config/token.json)')
    choice = input('Choice (1/2, default: 1): ').strip() or '1'

    force_local = choice == '2'
    config_path = get_local_config_path() if force_local else get_global_config_path()

    # Load and update config
    config = load_existing_config(config_path)
    if config is None:
        return

    region = input('\nEnter region (default: ap1): ').strip() or 'ap1'
    if not _region_accepted(region):
        return

    workspace = input('Enter workspace name: ').strip()
    if not workspace:
        print('❌ Error: Workspace name is required')
        return

    host = _announce_host(config, region, workspace, config_path)
    if host is None:
        return

    # Check if workspace already exists
    if _has_workspace(config, region, workspace):
        overwrite = (
            input(f"⚠️  Workspace '{workspace}' already exists. Overwrite? (y/N): ")
            .strip()
            .lower()
        )
        if overwrite != 'y':
            print('❌ Cancelled')
            return

    token = getpass('Enter API token (hidden): ').strip()
    if not token:
        print('❌ Error: API token is required')
        return

    if not _save_token(config, config_path, region, workspace, token):
        return
    print(f"\n✅ Workspace '{workspace}' added!")
    print(f'   📁 Location: {config_path}')

    # Test connection
    print('\n🔍 Testing connection...')
    if test_connection(host, token):
        print('✅ Connection test successful!')
    else:
        print('⚠️  Connection test failed. Please verify your credentials.')


def test_credentials() -> None:
    print('\n' + '=' * 60)
    print('🔍 Testing Credentials')
    print('=' * 60)

    region = input('\nEnter region (default: ap1): ').strip() or 'ap1'
    if not _region_accepted(region):
        return

    workspace = input('Enter workspace name: ').strip()

    if not workspace:
        print('❌ Error: Workspace name is required')
        return

    # Try to get token
    tm = TokenManager()
    token = tm.get_token(region, workspace)

    if not token:
        print(f"❌ No token found for region '{region}' and workspace '{workspace}'")
        print("   Run 'uvx alpacon-mcp setup' to configure credentials")
        return

    print('\n✅ Token found')
    print('🔍 Testing API connection...')

    if test_connection(_api_host(tm.tokens, region, workspace), token):
        print('✅ Connection successful!')
    else:
        print('❌ Connection failed. Please verify your credentials.')
        print('   You can update with: uvx alpacon-mcp setup')
