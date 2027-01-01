"""Which token file a started server uses, for each way of naming one.

Each case needs a fresh process: importing ``server`` already creates the shared token
manager, so only a real start shows whether ``--config-file`` still takes effect.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
NOT_TEXT = b'\xff\xfe\x00'

# Replaces only the blocking serve loop, then reports the tokens the tools would use.
PROBE = """
import asyncio, json, runpy, sys
from mcp.server import MCPServer

def report(*args, **kwargs):
    from tools.workspace_tools import list_workspaces
    from utils import common
    from utils.token_manager import get_token_manager

    listed = asyncio.run(list_workspaces())
    print(json.dumps({
        'listed': [w['workspace'] for w in listed['data']['workspaces']],
        'tool_token': {
            name: common.validate_token('ap1', name)
            for name in ('default', 'from-env', 'named')
            if common.validate_token('ap1', name)
        },
        'token_file': str(get_token_manager().token_file),
        'one_manager': common.token_manager is get_token_manager(),
    }))

MCPServer.run = report
"""
MAIN = PROBE + "runpy.run_path('main.py', run_name='__main__')\n"
RUN = PROBE + 'import server; server.run(config_file=sys.argv[1])\n'
PREPARE = (
    PROBE
    + 'import server; server.prepare(sys.argv[1], config_file=sys.argv[2]); report()\n'
)


def _write_tokens(path: Path, workspace: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({'ap1': {workspace: f'{workspace}-token'}}))
    return path


@pytest.fixture
def home(tmp_path: Path) -> Path:
    """A home directory whose default token file knows the workspace ``default``."""
    _write_tokens(tmp_path / '.alpacon-mcp' / 'token.json', 'default')
    return tmp_path


def _launch(
    home: Path, code: str, *argv: str, **env: str
) -> subprocess.CompletedProcess[str]:
    inherited = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(('ALPACON_', 'AUTH0_'))
    }
    return subprocess.run(  # noqa: S603
        [sys.executable, '-c', code, *argv],
        cwd=REPO_ROOT,
        env={**inherited, 'HOME': str(home), 'USERPROFILE': str(home), **env},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=120,
    )


def _start(home: Path, code: str, *argv: str, **env: str) -> dict[str, object]:
    result = _launch(home, code, *argv, **env)
    assert result.returncode == 0, result.stderr
    report: dict[str, object] = json.loads(result.stdout)
    return report


def _uses(path: Path, workspace: str) -> dict[str, object]:
    return {
        'listed': [workspace],
        'tool_token': {workspace: f'{workspace}-token'},
        'token_file': str(path),
        'one_manager': True,
    }


def test_main_uses_the_file_named_by_the_option(home: Path) -> None:
    named = _write_tokens(home / 'named.json', 'named')

    assert _start(home, MAIN, '--config-file', str(named)) == _uses(named, 'named')


def test_the_option_wins_over_the_environment_variable(home: Path) -> None:
    named = _write_tokens(home / 'named.json', 'named')
    from_env = _write_tokens(home / 'env.json', 'from-env')

    started = _start(
        home,
        MAIN,
        '--config-file',
        str(named),
        ALPACON_MCP_CONFIG_FILE=str(from_env),
    )

    assert started == _uses(named, 'named')


def test_without_the_option_the_environment_variable_wins(home: Path) -> None:
    from_env = _write_tokens(home / 'env.json', 'from-env')

    started = _start(home, MAIN, ALPACON_MCP_CONFIG_FILE=str(from_env))

    assert started == _uses(from_env, 'from-env')


def test_without_the_option_or_the_variable_the_default_file_is_used(
    home: Path,
) -> None:
    default = home / '.alpacon-mcp' / 'token.json'

    assert _start(home, MAIN) == _uses(default, 'default')


def test_a_blank_option_counts_as_no_option(home: Path) -> None:
    from_env = _write_tokens(home / 'env.json', 'from-env')

    started = _start(
        home, MAIN, '--config-file', '  ', ALPACON_MCP_CONFIG_FILE=str(from_env)
    )

    assert started == _uses(from_env, 'from-env')


def test_run_uses_the_named_file(home: Path) -> None:
    named = _write_tokens(home / 'named.json', 'named')

    assert _start(home, RUN, str(named)) == _uses(named, 'named')


@pytest.mark.parametrize('transport', ['stdio', 'streamable-http'])
def test_prepare_uses_the_named_file(home: Path, transport: str) -> None:
    named = _write_tokens(home / 'named.json', 'named')

    assert _start(home, PREPARE, transport, str(named)) == _uses(named, 'named')


@pytest.mark.parametrize(
    ('code', 'argv'),
    [
        (RUN, ['  ']),
        (PREPARE, ['stdio', '  ']),
        (PREPARE, ['streamable-http', '  ']),
    ],
    ids=['run', 'prepare-stdio', 'prepare-http'],
)
def test_a_blank_argument_keeps_the_current_file(
    home: Path, code: str, argv: list[str]
) -> None:
    from_env = _write_tokens(home / 'env.json', 'from-env')

    started = _start(home, code, *argv, ALPACON_MCP_CONFIG_FILE=str(from_env))

    assert started == _uses(from_env, 'from-env')


@pytest.mark.parametrize('content', [None, '{not json'])
def test_a_missing_or_malformed_named_file_leaves_no_tokens(
    home: Path, content: str | None
) -> None:
    named = home / 'named.json'
    if content is not None:
        named.write_text(content)

    started = _start(home, MAIN, '--config-file', str(named))

    assert started == {
        'listed': [],
        'tool_token': {},
        'token_file': str(named),
        'one_manager': True,
    }


@pytest.mark.parametrize('from_env', [False, True], ids=['default', 'variable'])
def test_a_valid_named_file_starts_although_the_discovered_file_is_not_text(
    home: Path, from_env: bool
) -> None:
    named = _write_tokens(home / 'named.json', 'named')
    broken = home / ('env.json' if from_env else '.alpacon-mcp/token.json')
    broken.write_bytes(NOT_TEXT)
    env = {'ALPACON_MCP_CONFIG_FILE': str(broken)} if from_env else {}

    started = _start(home, MAIN, '--config-file', str(named), **env)

    assert started == _uses(named, 'named')


@pytest.mark.parametrize('source', ['option', 'variable', 'default'])
def test_the_server_does_not_start_when_the_file_it_reads_is_not_text(
    home: Path, source: str
) -> None:
    broken = home / (
        '.alpacon-mcp/token.json' if source == 'default' else 'broken.json'
    )
    broken.write_bytes(NOT_TEXT)
    argv = ['--config-file', str(broken)] if source == 'option' else []
    env = {'ALPACON_MCP_CONFIG_FILE': str(broken)} if source == 'variable' else {}

    result = _launch(home, MAIN, *argv, **env)

    assert result.returncode == 1
    assert result.stdout == ''
    assert f'{broken} is not valid text' in result.stderr
    assert 'Traceback' not in result.stderr
