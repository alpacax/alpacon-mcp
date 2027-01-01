"""Interactive setup wizard that writes token.json, replacing manual JSON editing."""

import asyncio
import json
import os
import sys
from getpass import getpass
from pathlib import Path
from typing import NoReturn

from .error_handler import (
    SERVED_REGIONS,
    validate_region_format,
    validate_workspace_format,
)
from .http_client import AlpaconHTTPClient, derived_base_url, request_origin
from .token_manager import (
    TokenFileError,
    TokenFileId,
    TokenFileReplacedError,
    TokenManager,
    entry_with_token,
    pinned_urls,
    read_token_file,
    region_workspaces,
    token_file_id,
    token_file_locked,
    url_variable,
    use_token_file,
    write_token_file,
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


def _workspace_accepted(workspace: str) -> bool:
    """The workspace name becomes part of the host that receives the token."""
    if not workspace:
        print('❌ Error: Workspace name is required')
        return False
    if validate_workspace_format(workspace):
        return True
    print(
        '❌ Error: a workspace name has only letters, digits, hyphens and underscores, '
        'starts and ends with a letter or digit, and is at most 63 characters long'
    )
    return False


def get_global_config_path() -> Path:
    """Path of the global token.json; creates ~/.alpacon-mcp if missing."""
    config_dir = Path.home() / '.alpacon-mcp'
    config_dir.mkdir(parents=True, exist_ok=True)
    return config_dir / 'token.json'


def get_local_config_path() -> Path:
    """Path of the local token.json; creates ./config if missing."""
    config_dir = Path('config')
    config_dir.mkdir(parents=True, exist_ok=True)
    return config_dir / 'token.json'


def load_existing_config(
    config_path: Path, found: TokenFileId | None = None
) -> dict[str, JsonValue]:
    """Load a token.json; a missing file in an existing directory is empty. Raises
    TokenFileError for a file that cannot be read as a JSON object."""
    return read_token_file(config_path, found)


def _stop_unsaved(cause: str, fix: str) -> NoReturn:
    print(f'\n❌ Error: {cause}')
    print('   The file was left unchanged.')
    print(f'   {fix}')
    sys.exit(1)


def _load_config_to_update(
    config_path: Path, found: TokenFileId
) -> dict[str, JsonValue]:
    """Load the token.json a command is about to rewrite. Exits with status 1 if it is
    not the file found, or unusable: saving would discard the tokens it may hold."""
    try:
        return load_existing_config(config_path, found)
    except TokenFileError as e:
        _stop_unsaved(
            str(e),
            'Fix it, or move it aside to start over, then run the command again.',
        )
    except TokenFileReplacedError as e:
        _stop_replaced(e)


def _workspaces(
    config: dict[str, JsonValue], region: str, config_path: Path
) -> dict[str, JsonValue]:
    """The region's workspaces, added to config if absent. Exits if not an object."""
    try:
        return region_workspaces(config, region, config_path)
    except TokenFileError as e:
        _stop_unsaved(str(e), 'Fix it, then run the command again.')


def _confirm_address(region: str, workspace: str, entry: JsonValue) -> str | None:
    """Show each host set for the workspace, and return the address in use, None for the
    default. Exits unless every answer is yes; no input to read, as in a script, counts
    as no."""
    variable = url_variable(region, workspace)
    fix = (
        f"Correct or remove the entry's url or the {variable} variable, "
        'then run the command again.'
    )
    default = request_origin(derived_base_url(region, workspace))
    urls = pinned_urls(region, workspace, entry)
    if not urls:  # json.dumps escapes control characters
        print(f'\n🌐 The new token will be sent to {json.dumps(default)}')
        return None
    try:  # check them all before any is shown
        origins = [request_origin(url) for url in urls]
    except ValueError as e:
        _stop_unsaved(f'an address set for this workspace {e}', fix)
    if len(urls) == 1 and _is_set(variable) and origins != [default]:
        print(f'\n⚠️  Without {variable}, a client sends it to {json.dumps(default)}')
    for origin in dict.fromkeys(origins):
        print(f'\n⚠️  This workspace is pinned to {json.dumps(origin)}')
        try:
            answer = input('Send the new token to this address? (y/N): ')
        except EOFError:
            answer = ''
        if answer.strip().lower() != 'y':
            _stop_unsaved('the pinned address was not confirmed', fix)
    return urls[0]


def _is_set(variable: str) -> bool:
    return bool(os.getenv(variable, '').strip())


def _save_token(
    config_path: Path,
    region: str,
    workspace: str,
    token: str,
    replaced: JsonValue,
    seen: TokenFileId,
) -> None:
    """Store the token in the file as it is now. Exits if the entry is no longer the one
    the user saw; raises TokenFileReplacedError if the file is no longer the one seen."""
    with token_file_locked(config_path, seen) as found:
        config = _load_config_to_update(config_path, found)
        workspaces = _workspaces(config, region, config_path)
        # As text, since True == 1 in Python
        if json.dumps(workspaces.get(workspace), sort_keys=True) != json.dumps(
            replaced, sort_keys=True
        ):
            _stop_unsaved(
                f"'{workspace}' in {config_path} changed while you were answering",
                'Run the command again to replace it.',
            )
        workspaces[workspace] = entry_with_token(replaced, token)
        try:
            save_config(config, config_path, found)
        except FileExistsError:
            _stop_unsaved(
                f'{config_path} was created while this command was saving',
                'Run the command again to add to it.',
            )


def _stop_replaced(error: TokenFileReplacedError) -> NoReturn:
    _stop_unsaved(
        str(error), 'Check that it is the file you want, then run the command again.'
    )


def _load_config_to_list(config_path: Path) -> dict[str, dict[str, JsonValue]]:
    """Load a token.json for display, without top-level values that are not regions; an
    unusable file is reported and reads as empty."""
    try:
        config = load_existing_config(config_path)
    except TokenFileError as e:
        print(f'\n❌ Error: {e}')
        return {}
    return {
        region: workspaces
        for region, workspaces in config.items()
        if isinstance(workspaces, dict)
    }


def save_config(
    config: dict[str, JsonValue], config_path: Path, found: TokenFileId | None = None
) -> None:
    write_token_file(config, config_path, found)


def test_connection(
    region: str,
    workspace: str,
    token: str,
    config_path: Path | None = None,
    address: str | None = None,
) -> bool:
    """True if a server-list request succeeds with these credentials; any failure is
    False. With config_path, the API host comes from that file, and nothing is sent
    unless it is still address, the one the user confirmed (None for the default)."""
    try:
        if config_path is not None:
            manager = use_token_file(config_path)
            if manager.get_base_url_override(region, workspace) != address:
                print(
                    '⚠️  The address changed after you confirmed it. Nothing was sent.'
                )
                return False

        async def _test() -> bool:
            async with AlpaconHTTPClient() as client:
                result = await client.get(
                    region=region,
                    workspace=workspace,
                    endpoint='/api/servers/servers/',
                    token=token,
                )
            # Check if result contains error
            return result is not None and not (
                isinstance(result, dict) and 'error' in result
            )

        return asyncio.run(_test())
    except Exception:
        return False


def print_mcp_config(env: dict[str, JsonValue] | None = None) -> None:
    server: dict[str, JsonValue] = {'command': 'uvx', 'args': ['alpacon-mcp']}
    if env:
        server['env'] = env
    print('\n' + '=' * 60)
    print('📋 MCP Server Configuration')
    print('=' * 60)
    print('\nAdd this to your MCP client configuration:')

    print('\n```json')
    print(json.dumps({'mcpServers': {'alpacon': server}}, indent=2))
    print('```')
    print('\n' + '=' * 60)


def run_setup_wizard(force_local: bool = False, custom_path: str | None = None) -> None:
    """Run the interactive setup; custom_path overrides force_local. Exits with status 1
    on invalid input or a failed save."""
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
    seen = token_file_id(config_path)
    config = _load_config_to_update(config_path, seen)

    # Get region
    print('\n' + '-' * 60)
    region = input('Enter region (default: ap1): ').strip() or 'ap1'
    if not _region_accepted(region):
        sys.exit(1)

    # Get workspace
    workspace = input('Enter workspace name: ').strip()
    if not _workspace_accepted(workspace):
        sys.exit(1)

    entry = _workspaces(config, region, config_path).get(workspace)
    address = _confirm_address(region, workspace, entry)

    # Get API token
    token = getpass('Enter API token (hidden): ').strip()
    if not token:
        print('❌ Error: API token is required')
        sys.exit(1)

    # Save config
    try:
        _save_token(config_path, region, workspace, token, entry, seen)
        print('\n✅ Configuration saved!')
        print(f'   📁 Location: {config_path}')
    except TokenFileReplacedError as e:
        _stop_replaced(e)
    except Exception as e:
        print(f'\n❌ Error saving configuration: {e}')
        sys.exit(1)

    # Without the variable, discovery could pick another file
    name_file = custom_path or force_local or _is_set('ALPACON_MCP_CONFIG_FILE')

    # Test connection
    print('\n🔍 Testing connection...')
    if test_connection(region, workspace, token, config_path, address):
        print('✅ Connection test successful!')
    else:
        print('⚠️  Connection test failed. Please verify your credentials.')
        print('   You can test later with: uvx alpacon-mcp test')
        if name_file:
            print(
                '   Set ALPACON_MCP_CONFIG_FILE for it, as in the configuration below'
            )

    env: dict[str, JsonValue] = {}  # the client may not inherit this shell
    if name_file:
        env['ALPACON_MCP_CONFIG_FILE'] = str(config_path.absolute())
    variable = url_variable(region, workspace)
    if address and _is_set(variable):
        env[variable] = request_origin(address)
    print_mcp_config(env)

    print('\n✨ Setup complete!')
    print(f'   📁 Tokens stored in: {config_path}')
    print('\n   Next steps:')
    print('   1. Add the configuration above to your MCP client')
    print('   2. Restart or reconnect your MCP client')


def list_workspaces() -> None:
    global_config_path = get_global_config_path()
    global_config = _load_config_to_list(global_config_path)
    local_config_path = get_local_config_path()
    local_config = _load_config_to_list(local_config_path)

    print('\n' + '=' * 60)
    print('📋 Configured Workspaces')
    print('=' * 60)

    if global_config:
        print('\n🌍 Global Configuration:')
        for region, workspaces in global_config.items():
            print(f'\n  Region: {region}')
            for workspace in workspaces.keys():
                print(f'    - {workspace}')
    else:
        print('\n🌍 Global: (none)')

    if local_config:
        print('\n📁 Local Configuration:')
        for region, workspaces in local_config.items():
            print(f'\n  Region: {region}')
            for workspace in workspaces.keys():
                print(f'    - {workspace}')
    else:
        print('\n📁 Local: (none)')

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

    seen = token_file_id(config_path)
    config = _load_config_to_update(config_path, seen)

    region = input('\nEnter region (default: ap1): ').strip() or 'ap1'
    if not _region_accepted(region):
        return

    workspace = input('Enter workspace name: ').strip()
    if not _workspace_accepted(workspace):
        return

    # Check if workspace already exists
    workspaces = _workspaces(config, region, config_path)
    if workspace in workspaces:
        overwrite = (
            input(f"⚠️  Workspace '{workspace}' already exists. Overwrite? (y/N): ")
            .strip()
            .lower()
        )
        if overwrite != 'y':
            print('❌ Cancelled')
            return
    entry = workspaces.get(workspace)
    address = _confirm_address(region, workspace, entry)

    token = getpass('Enter API token (hidden): ').strip()
    if not token:
        print('❌ Error: API token is required')
        return

    try:
        _save_token(config_path, region, workspace, token, entry, seen)
        print(f"\n✅ Workspace '{workspace}' added!")
        print(f'   📁 Location: {config_path}')

        # Test connection
        print('\n🔍 Testing connection...')
        if test_connection(region, workspace, token, config_path, address):
            print('✅ Connection test successful!')
        else:
            print('⚠️  Connection test failed. Please verify your credentials.')
    except TokenFileReplacedError as e:
        _stop_replaced(e)
    except Exception as e:
        print(f'\n❌ Error saving configuration: {e}')


def test_credentials() -> None:
    print('\n' + '=' * 60)
    print('🔍 Testing Credentials')
    print('=' * 60)

    region = input('\nEnter region (default: ap1): ').strip() or 'ap1'
    if not _region_accepted(region):
        return

    workspace = input('Enter workspace name: ').strip()
    if not _workspace_accepted(workspace):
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

    if test_connection(region, workspace, token):
        print('✅ Connection successful!')
    else:
        print('❌ Connection failed. Please verify your credentials.')
        print('   You can update with: uvx alpacon-mcp setup')
