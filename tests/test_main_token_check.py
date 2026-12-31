"""Choose between starting the stdio server and running the setup wizard. The wizard
shares stdout/stdin with JSON-RPC, so it runs only unconfigured, at a terminal.
"""

import os
import sys
from pathlib import Path

import pytest

import main
from utils.token_manager import TokenManager


@pytest.fixture
def unconfigured(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """No token file, no ALPACON_MCP_* variable, cwd without config/."""
    for name in list(os.environ):
        if name.startswith('ALPACON_MCP_'):
            monkeypatch.delenv(name)
    monkeypatch.setattr(Path, 'home', lambda: tmp_path)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_nothing_configured(unconfigured):
    assert main.check_token_exists() is False


def test_workspace_token_variable_counts(unconfigured, monkeypatch):
    monkeypatch.setenv('ALPACON_MCP_AP1_PRODUCTION_TOKEN', 'alpat-x')
    assert main.check_token_exists() is True


def test_empty_workspace_token_variable_does_not_count(unconfigured, monkeypatch):
    monkeypatch.setenv('ALPACON_MCP_AP1_PRODUCTION_TOKEN', '')
    assert main.check_token_exists() is False


def test_unrelated_alpacon_variable_does_not_count(unconfigured, monkeypatch):
    monkeypatch.setenv('ALPACON_MCP_AP1_PRODUCTION_URL', 'https://example.com')
    assert main.check_token_exists() is False


@pytest.mark.parametrize(
    'name',
    [
        'ALPACON_MCP_TOKEN',
        'ALPACON_MCP_LOG_TOKEN',
        'ALPACON_MCP_AP1_TOKEN',
        'ALPACON_MCP_EU1_PRODUCTION_TOKEN',
        'ALPACON_MCP_ap1_PRODUCTION_TOKEN',
        'ALPACON_MCP_AP1_production_TOKEN',
    ],
)
def test_malformed_token_variable_does_not_count(unconfigured, monkeypatch, name):
    """TokenManager only reads the uppercase ALPACON_MCP_<REGION>_<WORKSPACE>_TOKEN."""
    monkeypatch.setenv(name, 'alpat-x')
    assert main.check_token_exists() is False


def test_config_file_variable_counts(unconfigured, monkeypatch):
    monkeypatch.setenv('ALPACON_MCP_CONFIG_FILE', str(unconfigured / 'tokens.json'))
    assert main.check_token_exists() is True


def test_global_token_file_counts(unconfigured):
    token_file = unconfigured / '.alpacon-mcp' / 'token.json'
    token_file.parent.mkdir()
    token_file.write_text('{}')
    assert main.check_token_exists() is True


class _Stdin:
    def __init__(self, tty: bool):
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


def _run_main(monkeypatch, *, tty: bool) -> list[str]:
    """Run main() with no arguments; return the wizard calls it made."""
    calls: list[str] = []
    monkeypatch.setattr(sys, 'argv', ['main.py'])
    monkeypatch.setattr(sys, 'stdin', _Stdin(tty))
    monkeypatch.setattr(
        'utils.setup_wizard.run_setup_wizard',
        lambda **kwargs: calls.append('wizard'),
    )
    monkeypatch.setattr(main, 'run', lambda *a, **k: calls.append('server'))
    main.main()
    return calls


def test_client_launch_without_tokens_exits_without_touching_stdout(
    unconfigured, monkeypatch, capsys
):
    with pytest.raises(SystemExit) as exc:
        _run_main(monkeypatch, tty=False)

    assert exc.value.code == 1
    assert capsys.readouterr().out == ''


def test_terminal_launch_without_tokens_runs_the_wizard(unconfigured, monkeypatch):
    assert _run_main(monkeypatch, tty=True) == ['wizard']


def test_client_launch_with_env_token_starts_the_server(unconfigured, monkeypatch):
    monkeypatch.setenv('ALPACON_MCP_AP1_PRODUCTION_TOKEN', 'alpat-x')
    assert _run_main(monkeypatch, tty=False) == ['server']


def test_a_blank_config_file_variable_does_not_count(unconfigured, monkeypatch):
    monkeypatch.setenv('ALPACON_MCP_CONFIG_FILE', '  ')
    assert main.check_token_exists() is False


@pytest.mark.parametrize(
    ('content', 'starts'), [(b'{"ap1": "\xff"}', False), (b'{oops', True)]
)
def test_the_server_stops_on_a_token_file_that_is_not_text(
    unconfigured, monkeypatch, content, starts
):
    path = unconfigured / 'token.json'
    path.write_bytes(content)
    monkeypatch.setenv('ALPACON_MCP_CONFIG_FILE', str(path))
    monkeypatch.setattr('utils.token_manager._global_token_manager', TokenManager())

    if starts:
        assert _run_main(monkeypatch, tty=False) == ['server']
        return
    with pytest.raises(SystemExit) as exc:
        _run_main(monkeypatch, tty=False)
    assert exc.value.code == 1


@pytest.mark.parametrize('bad', ['default', 'named'])
def test_the_file_the_server_reads_is_the_one_checked(unconfigured, monkeypatch, bad):
    files = {name: unconfigured / f'{name}.json' for name in ('default', 'named')}
    for name, path in files.items():
        path.write_bytes(b'{"ap1": "\xff"}' if name == bad else b'{}')
    monkeypatch.setattr(
        'utils.token_manager._global_token_manager',
        TokenManager(config_file=str(files['default'])),
    )
    argv = ['main.py', '--config-file', str(files['named'])]
    monkeypatch.setattr(sys, 'argv', argv)
    started: list[str] = []
    monkeypatch.setattr(main, 'run', lambda *a, **k: started.append('server'))

    if bad == 'named':  # the server does not read it
        main.main()
        assert started == ['server']
        return
    with pytest.raises(SystemExit) as exc:
        main.main()
    assert exc.value.code == 1
    assert started == []
