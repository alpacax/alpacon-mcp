# main.py
import argparse
import os
import sys
from pathlib import Path

from server import TOOLSETS_HELP, TRANSPORT_STDIO, ToolsetError, run
from utils.error_handler import VALID_REGIONS
from utils.logger import get_logger
from utils.token_manager import get_token_manager

logger = get_logger('main')


def _is_workspace_token_variable(name: str) -> bool:
    """Whether name is an upper-case ALPACON_MCP_<REGION>_<WORKSPACE>_TOKEN that
    TokenManager reads."""
    prefix, suffix = 'ALPACON_MCP_', '_TOKEN'
    if name != name.upper():
        return False
    if not (name.startswith(prefix) and name.endswith(suffix)):
        return False
    region, _, workspace = name[len(prefix) : -len(suffix)].partition('_')
    return region.lower() in VALID_REGIONS and bool(workspace)


def check_token_exists() -> bool:
    """Whether any token source TokenManager reads exists: config-file or token env var,
    or a token.json."""
    if os.getenv('ALPACON_MCP_CONFIG_FILE'):
        return True
    if any(
        _is_workspace_token_variable(name) and value
        for name, value in os.environ.items()
    ):
        return True
    global_path = Path.home() / '.alpacon-mcp' / 'token.json'
    local_path = Path('config') / 'token.json'
    return global_path.exists() or local_path.exists()


def _require_text_token_file(config_file: str | None) -> None:
    """Exit with status 1 if the token file the server reads is not text: config_file,
    else the one the shared manager found."""
    if config_file:
        path = Path(os.path.expanduser(config_file))
    else:
        path = get_token_manager().token_file
    try:
        with open(path) as f:
            f.read()
    except UnicodeDecodeError as e:
        logger.error('%s is not valid text: %s', path, e)
        raise SystemExit(1) from None
    except OSError:
        pass  # absent, or already logged when the tokens were loaded


def main() -> None:
    parser = argparse.ArgumentParser(
        description='Alpacon MCP Server - AI-powered server management',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Commands:
  (no command)      Start MCP server (runs setup if not configured)
  setup             Run interactive configuration wizard
  test              Test API connection with configured credentials
  list              List all configured workspaces
  add               Add a new workspace configuration

Examples:
  uvx alpacon-mcp                    # Start server (auto-setup if needed)
  uvx alpacon-mcp setup              # Configure credentials
  uvx alpacon-mcp setup --local      # Configure for current project only
  uvx alpacon-mcp test               # Test connection
  uvx alpacon-mcp list               # Show configured workspaces
  uvx alpacon-mcp add                # Add another workspace
  uvx alpacon-mcp --toolsets servers # Register only the listed toolsets
        """,
    )
    parser.add_argument(
        'command',
        nargs='?',
        choices=['setup', 'test', 'list', 'add'],
        help='Command to execute',
    )
    parser.add_argument(
        '--config-file',
        type=str,
        help='Path to token configuration file (overrides default config discovery)',
    )
    parser.add_argument(
        '--local',
        action='store_true',
        help='Use local config (./config/token.json) instead of global (~/.alpacon-mcp/token.json)',
    )
    parser.add_argument(
        '--token-file',
        type=str,
        help='Custom path to token.json file (overrides --local and default locations)',
    )
    parser.add_argument(
        '--toolsets',
        type=str,
        help=TOOLSETS_HELP,
    )

    args = parser.parse_args()
    if args.config_file and not args.config_file.strip():
        args.config_file = None  # a blank value counts as no option

    # Handle commands. Each utils.setup_wizard import below stays local: rarely-used CLI paths shouldn't cost the common case.
    if args.command == 'setup':
        from utils.setup_wizard import run_setup_wizard

        run_setup_wizard(force_local=args.local, custom_path=args.token_file)
        return

    if args.command == 'test':
        from utils.setup_wizard import test_credentials

        test_credentials()
        return

    if args.command == 'list':
        from utils.setup_wizard import list_workspaces

        list_workspaces()
        return

    if args.command == 'add':
        from utils.setup_wizard import add_workspace

        add_workspace()
        return

    # No command provided - start MCP server
    logger.info('Starting Alpacon MCP Server')

    # Check if tokens are configured
    if not check_token_exists() and not args.config_file and not args.token_file:
        if not sys.stdin.isatty():
            # An MCP client launched us: stdout is the JSON-RPC channel and stdin
            # its pipe, so the wizard would corrupt the handshake and read
            # protocol frames as answers. Say why on stderr and stop instead.
            logger.error(
                'No API tokens configured. Run `alpacon-mcp setup` in a terminal, '
                'or set ALPACON_MCP_<REGION>_<WORKSPACE>_TOKEN.'
            )
            raise SystemExit(1)

        print('\n' + '=' * 60)
        print('⚠️  No API tokens configured')
        print('=' * 60)
        print('\nRunning setup wizard...\n')

        from utils.setup_wizard import run_setup_wizard

        run_setup_wizard(force_local=args.local, custom_path=args.token_file)

        print('\n✨ Setup complete!')
        print('Restart Claude Desktop and the MCP server will start automatically.')
        return

    _require_text_token_file(args.config_file)
    logger.info('Configuration: config_file=%s', args.config_file)

    try:
        run(TRANSPORT_STDIO, config_file=args.config_file, toolsets=args.toolsets)
    except ToolsetError as e:
        # A toolsets typo is user error, not a crash: one clean line, no traceback.
        # Scoped to ToolsetError so an unrelated ValueError during tool import
        # (e.g. a bad numeric env var) still gets the full-traceback path below.
        logger.error('Invalid --toolsets: %s', e)
        raise SystemExit(2)
    except Exception as e:
        logger.exception('Failed to start MCP server: %s', e)
        raise


# Entry point to run the server
if __name__ == '__main__':
    logger.info('Alpacon MCP Server entry point called')
    main()
