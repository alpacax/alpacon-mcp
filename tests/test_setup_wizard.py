"""Tests for the setup wizard: region validation and what it does to token.json."""

import json
import sys
from contextlib import contextmanager
from unittest.mock import AsyncMock, patch

import pytest

from utils.http_client import derived_base_url
from utils.setup_wizard import add_workspace, list_workspaces, run_setup_wizard
from utils.setup_wizard import test_connection as run_test_connection
from utils.setup_wizard import test_credentials as run_test_credentials
from utils.token_manager import TokenManager, lock_token_file


class TestWizardRegionValidation:
    """An unserved region must be rejected before it is written to token.json."""

    @patch('utils.setup_wizard.print_mcp_config')
    @patch('utils.setup_wizard.test_connection', return_value=True)
    @patch('utils.setup_wizard.save_config')
    @patch('utils.setup_wizard.load_existing_config', return_value={})
    @patch('utils.setup_wizard.get_global_config_path')
    @patch('utils.setup_wizard.getpass', return_value='tok')
    @patch('builtins.input', return_value='eu1')
    def test_setup_rejects_unserved_region(
        self,
        mock_input,
        mock_getpass,
        mock_path,
        mock_load,
        mock_save,
        mock_conn,
        mock_cfg,
    ):
        with pytest.raises(SystemExit):
            run_setup_wizard()
        mock_save.assert_not_called()

    @patch('utils.setup_wizard.test_connection', return_value=True)
    @patch('utils.setup_wizard.save_config')
    @patch('utils.setup_wizard.load_existing_config', return_value={})
    @patch('utils.setup_wizard.get_global_config_path')
    @patch('utils.setup_wizard.getpass', return_value='tok')
    @patch('builtins.input', side_effect=['1', 'eu1', 'myws'])
    def test_add_workspace_rejects_unserved_region(
        self, mock_input, mock_getpass, mock_path, mock_load, mock_save, mock_conn
    ):
        add_workspace()
        mock_save.assert_not_called()

    @patch('utils.setup_wizard.test_connection', return_value=True)
    @patch('utils.setup_wizard.TokenManager')
    @patch('builtins.input', return_value='eu1')
    def test_test_credentials_rejects_unserved_region(
        self, mock_input, mock_tm, mock_conn
    ):
        run_test_credentials()
        mock_tm.assert_not_called()

    @patch('utils.setup_wizard.print_mcp_config')
    @patch('utils.setup_wizard.test_connection', return_value=True)
    @patch('utils.setup_wizard.save_config')
    @patch('utils.setup_wizard.load_existing_config', return_value={})
    @patch('utils.setup_wizard.get_global_config_path')
    @patch('utils.setup_wizard.getpass', return_value='tok')
    @patch('builtins.input', side_effect=['ap1', 'myws'])
    def test_setup_accepts_served_region(
        self,
        mock_input,
        mock_getpass,
        mock_path,
        mock_load,
        mock_save,
        mock_conn,
        mock_cfg,
        tmp_path,
    ):
        mock_path.return_value = tmp_path / 'token.json'
        run_setup_wizard()
        mock_save.assert_called_once()


class TestConnectionResponseShape:
    """None and dicts carrying `error` fail the connection test; other shapes pass."""

    def test_connection_result_follows_response_shape(self, subtests):
        cases = [
            ({'error': 'unauthorized'}, False),
            ({'results': []}, True),
            ([{'id': 'srv'}], True),
            (None, False),
            (0, True),  # a scalar once raised TypeError on `in` and read as failure
        ]
        for response, expected in cases:
            with (
                subtests.test(response=response),
                patch(
                    'utils.setup_wizard.AlpaconHTTPClient.request',
                    new=AsyncMock(return_value=response),
                ),
            ):
                assert (
                    run_test_connection('https://myws.ap1.alpacon.io', 'tok')
                    is expected
                )


@pytest.fixture
def answers(monkeypatch):
    """Script the wizard's prompts and skip its connection test."""

    def _script(*lines: str) -> None:
        replies = iter(lines)
        monkeypatch.setattr('builtins.input', lambda _prompt='': next(replies))
        monkeypatch.setattr(
            'utils.setup_wizard.getpass', lambda _prompt='': 'new-token'
        )
        monkeypatch.setattr('utils.setup_wizard.test_connection', lambda *_: True)

    return _script


class TestWizardKeepsStoredTokens:
    @pytest.mark.parametrize(
        'content',
        [b'{"ap1": {"kept": "tok"},}', b'["ap1"]', b'\xff\xfe{'],
        ids=['invalid-json', 'not-an-object', 'not-utf-8'],
    )
    def test_setup_leaves_an_unreadable_config_untouched(
        self, tmp_path, answers, capsys, content
    ):
        path = tmp_path / 'token.json'
        path.write_bytes(content)
        answers('ap1', 'myws')

        with pytest.raises(SystemExit) as exit_info:
            run_setup_wizard(custom_path=str(path))

        assert exit_info.value.code == 1
        assert path.read_bytes() == content
        assert str(path) in capsys.readouterr().out

    def test_add_leaves_an_unreadable_config_untouched(
        self, tmp_path, answers, monkeypatch
    ):
        path = tmp_path / 'token.json'
        path.write_text('{oops')
        monkeypatch.setattr('utils.setup_wizard.get_global_config_path', lambda: path)
        answers('1', 'ap1', 'myws')

        add_workspace()

        assert path.read_text() == '{oops'

    def test_setup_leaves_a_config_it_may_not_read_untouched(
        self, tmp_path, answers, monkeypatch, capsys
    ):
        path = tmp_path / 'token.json'
        path.write_text('{"ap1": {"kept": "tok"}}')
        answers('ap1', 'myws')

        def _denied(_path):
            raise PermissionError('denied')

        monkeypatch.setattr('utils.setup_wizard.read_token_file', _denied)

        with pytest.raises(SystemExit) as exit_info:
            run_setup_wizard(custom_path=str(path))

        assert exit_info.value.code == 1
        assert path.read_text() == '{"ap1": {"kept": "tok"}}'
        assert 'denied' in capsys.readouterr().out

    @pytest.mark.parametrize('value', ['"handtoken"', '[]', 'null', 'false', '0', '""'])
    @pytest.mark.parametrize('command', ['setup', 'add'])
    def test_a_region_value_that_is_not_an_object_is_not_dropped(
        self, tmp_path, answers, monkeypatch, capsys, command, value
    ):
        path = tmp_path / 'token.json'
        content = f'{{"ap1": {value}}}'
        path.write_text(content)
        monkeypatch.setattr('utils.setup_wizard.get_global_config_path', lambda: path)

        if command == 'setup':
            answers('ap1', 'myws')
            with pytest.raises(SystemExit) as exit_info:
                run_setup_wizard()
            assert exit_info.value.code == 1
        else:
            answers('1', 'ap1', 'myws')
            add_workspace()

        assert path.read_text() == content
        output = capsys.readouterr().out
        assert 'must hold an object of workspaces' in output
        assert 'handtoken' not in output

    @pytest.mark.parametrize('command', ['setup', 'add'])
    def test_a_file_changed_during_the_prompts_is_not_overwritten(
        self, tmp_path, answers, monkeypatch, capsys, command
    ):
        path = tmp_path / 'token.json'
        path.write_text('{"ap1": {"other": "tok"}}')
        changed = '{"ap1": {"other": "tok", "added": "elsewhere"}}'
        monkeypatch.setattr('utils.setup_wizard.get_global_config_path', lambda: path)
        answers(*(['1'] if command == 'add' else []), 'ap1', 'myws')

        def _change_the_file(_prompt=''):
            path.write_text(changed)
            return 'new-token'

        monkeypatch.setattr('utils.setup_wizard.getpass', _change_the_file)

        if command == 'setup':
            with pytest.raises(SystemExit) as exit_info:
                run_setup_wizard()
            assert exit_info.value.code == 1
        else:
            add_workspace()

        assert path.read_text() == changed
        assert 'changed while you were answering' in capsys.readouterr().out

    @pytest.mark.parametrize('selected', ['default', 'custom'])
    def test_the_client_config_names_a_file_discovery_could_miss(
        self, tmp_path, answers, monkeypatch, capsys, selected
    ):
        path = tmp_path / 'token.json'
        monkeypatch.setattr('utils.setup_wizard.get_global_config_path', lambda: path)
        answers('ap1', 'myws')

        run_setup_wizard(custom_path=str(path) if selected == 'custom' else None)

        printed = capsys.readouterr().out.split('```json')[1].split('```')[0]
        server = json.loads(printed)['mcpServers']['alpacon']
        expected = {'ALPACON_MCP_CONFIG_FILE': str(path)}
        assert server.get('env') == (expected if selected == 'custom' else None)

    def test_a_new_token_keeps_the_pinned_url_and_other_workspaces(
        self, tmp_path, answers
    ):
        path = tmp_path / 'token.json'
        pinned = {'token': 'old', 'url': 'https://pinned.example'}
        path.write_text(json.dumps({'ap1': {'myws': pinned, 'other': 'tok'}}))
        answers('ap1', 'myws')

        run_setup_wizard(custom_path=str(path))

        assert json.loads(path.read_text()) == {
            'ap1': {
                'myws': {'token': 'new-token', 'url': 'https://pinned.example'},
                'other': 'tok',
            }
        }

    def test_setup_fills_an_empty_config_file(self, tmp_path, answers):
        path = tmp_path / 'token.json'
        path.touch()
        answers('ap1', 'myws')

        run_setup_wizard(custom_path=str(path))

        assert json.loads(path.read_text()) == {'ap1': {'myws': 'new-token'}}

    def test_a_directory_that_cannot_be_created_is_reported(
        self, tmp_path, answers, capsys
    ):
        (tmp_path / 'file').touch()
        answers('ap1', 'myws')

        with pytest.raises(SystemExit) as exit_info:
            run_setup_wizard(custom_path=str(tmp_path / 'file' / 'new' / 'token.json'))

        assert exit_info.value.code == 1
        assert 'Could not read' in capsys.readouterr().out

    def test_a_missing_custom_directory_is_created(self, tmp_path, answers):
        path = tmp_path / 'new' / 'token.json'
        answers('ap1', 'myws')

        run_setup_wizard(custom_path=str(path))

        assert json.loads(path.read_text()) == {'ap1': {'myws': 'new-token'}}

    def test_list_tells_an_unreadable_file_from_a_missing_one(
        self, tmp_path, monkeypatch, capsys
    ):
        monkeypatch.setattr('utils.setup_wizard.Path.home', lambda: tmp_path)
        monkeypatch.chdir(tmp_path)
        (tmp_path / 'config').touch()  # so config/token.json cannot be opened

        list_workspaces()

        output = capsys.readouterr().out
        assert 'Global: (none)' in output
        assert 'Local: (unreadable)' in output
        assert [entry.name for entry in tmp_path.iterdir()] == ['config']

    def test_a_save_that_lands_before_the_lock_is_kept(
        self, tmp_path, answers, monkeypatch, capsys
    ):
        path = tmp_path / 'token.json'
        answers('ap1', 'myws')

        @contextmanager
        def _another_process_saves_first(locked):
            TokenManager(config_file=str(path)).set_token('ap1', 'other', 'tok')
            with lock_token_file(locked) as target:
                yield target

        monkeypatch.setattr(
            'utils.setup_wizard.lock_token_file', _another_process_saves_first
        )

        with pytest.raises(SystemExit) as exit_info:
            run_setup_wizard(custom_path=str(path))

        assert exit_info.value.code == 1
        assert json.loads(path.read_text()) == {'ap1': {'other': 'tok'}}
        assert 'changed while you were answering' in capsys.readouterr().out

    @pytest.mark.skipif(sys.platform == 'win32', reason='symlinks')
    @pytest.mark.parametrize('command', ['setup', 'add'])
    def test_a_link_moved_during_the_lock_wait_saves_nothing(
        self, tmp_path, answers, monkeypatch, capsys, command
    ):
        first, second = tmp_path / 'first.json', tmp_path / 'second.json'
        first.write_text('{}')
        second.write_text('{}')
        link = tmp_path / 'token.json'
        link.symlink_to(first)
        monkeypatch.setattr('utils.setup_wizard.get_global_config_path', lambda: link)

        @contextmanager
        def _move_the_link(_descriptor):
            link.unlink()
            link.symlink_to(second)
            yield

        monkeypatch.setattr('utils.token_manager.file_locked', _move_the_link)

        if command == 'setup':
            answers('ap1', 'myws')
            with pytest.raises(SystemExit) as exit_info:
                run_setup_wizard()
            assert exit_info.value.code == 1
        else:
            answers('1', 'ap1', 'myws')
            add_workspace()

        output = capsys.readouterr().out
        assert (first.read_text(), second.read_text()) == ('{}', '{}')
        assert 'Error saving configuration' in output
        assert '✅' not in output

    def test_the_client_config_carries_the_url_variable_in_use(
        self, tmp_path, answers, monkeypatch, capsys
    ):
        path = tmp_path / 'token.json'
        monkeypatch.setattr('utils.setup_wizard.get_global_config_path', lambda: path)
        monkeypatch.setenv('ALPACON_MCP_AP1_MYWS_URL', 'https://env.example')
        answers('ap1', 'myws', 'y')

        run_setup_wizard()

        printed = capsys.readouterr().out.split('```json')[1].split('```')[0]
        assert json.loads(printed)['mcpServers']['alpacon']['env'] == {
            'ALPACON_MCP_AP1_MYWS_URL': 'https://env.example'
        }

    def test_list_skips_a_value_that_is_not_a_region(
        self, tmp_path, monkeypatch, capsys
    ):
        path = tmp_path / 'token.json'
        path.write_text('{"_comment": "by hand", "ap1": {"myws": "tok"}}')
        monkeypatch.setattr('utils.setup_wizard.get_global_config_path', lambda: path)
        monkeypatch.setattr(
            'utils.setup_wizard.get_local_config_path', lambda: tmp_path / 'absent.json'
        )

        list_workspaces()

        output = capsys.readouterr().out
        assert '- myws' in output
        assert '_comment' not in output


class TestTheHostTheTokenGoesTo:
    """The host shown before the token prompt is the one the connection test calls."""

    @pytest.fixture
    def run(self, tmp_path, monkeypatch, capsys):
        """Return a runner giving the output before the token prompt and the URL called."""
        global_path = tmp_path / 'global.json'
        local_path = tmp_path / 'local.json'
        monkeypatch.setattr(
            'utils.setup_wizard.get_global_config_path', lambda: global_path
        )
        monkeypatch.setattr(
            'utils.setup_wizard.get_local_config_path', lambda: local_path
        )
        monkeypatch.setenv('ALPACON_MCP_CONFIG_FILE', str(global_path))
        monkeypatch.setattr('utils.token_manager._global_token_manager', None)

        def _run(command, target, pins):
            for name, url in pins.items():
                entry = {'token': 'old', 'url': url}
                path = tmp_path / f'{name}.json'
                path.write_text(json.dumps({'ap1': {'myws': entry}}))
            shown = []

            def _getpass(_prompt=''):
                shown.append(capsys.readouterr().out)
                return 'new-token'

            monkeypatch.setattr('utils.setup_wizard.getpass', _getpass)
            replies = ['ap1', 'myws', 'y', 'y']  # some runs ask fewer questions
            if command == 'add':
                replies.insert(0, '2' if target == 'local' else '1')
            answers = iter(replies)
            monkeypatch.setattr('builtins.input', lambda _prompt='': next(answers))
            request = AsyncMock(return_value={'results': []})
            with patch('utils.setup_wizard.AlpaconHTTPClient.request', new=request):
                if command == 'add':
                    add_workspace()
                else:
                    run_setup_wizard(
                        force_local=target == 'local',
                        custom_path=str(tmp_path / 'custom.json')
                        if target == 'custom'
                        else None,
                    )
            [call] = request.await_args_list
            assert call.kwargs['token'] == 'new-token'
            return shown[0], call.args[1]

        return _run

    @pytest.mark.parametrize(
        ('command', 'target'),
        [
            ('setup', 'global'),
            ('setup', 'local'),
            ('setup', 'custom'),
            ('add', 'global'),
            ('add', 'local'),
        ],
    )
    def test_a_pin_in_the_edited_file_is_used(self, run, command, target):
        pins = {'global': 'https://global.example', target: 'https://edited.example'}

        shown, called = run(command, target, pins)

        assert "'https://edited.example'" in shown
        assert called == 'https://edited.example/api/servers/servers/'

    @pytest.mark.parametrize('command', ['setup', 'add'])
    def test_a_pin_in_another_file_is_not_used(self, run, command):
        shown, called = run(command, 'local', {'global': 'https://global.example'})

        assert "'https://myws.ap1.alpacon.io'" in shown
        assert called == 'https://myws.ap1.alpacon.io/api/servers/servers/'

    @pytest.mark.parametrize('command', ['setup', 'add'])
    @pytest.mark.parametrize(
        ('pins', 'saved_host'),
        [
            ({'global': 'https://file.example'}, 'https://file.example'),
            ({}, 'https://myws.ap1.alpacon.io'),
        ],
    )
    def test_a_variable_that_overrides_the_saved_host_shows_both(
        self, run, monkeypatch, command, pins, saved_host
    ):
        monkeypatch.setenv('ALPACON_MCP_AP1_MYWS_URL', 'https://env.example')

        shown, called = run(command, 'global', pins)

        assert "'https://env.example'" in shown
        assert repr(saved_host) in shown
        assert called == 'https://env.example/api/servers/servers/'
        monkeypatch.delenv('ALPACON_MCP_AP1_MYWS_URL')
        saved = TokenManager()
        assert saved.get_token('ap1', 'myws') == 'new-token'
        pinned = saved.get_base_url_override('ap1', 'myws')
        assert (pinned or derived_base_url('ap1', 'myws')) == saved_host

    def test_a_variable_equal_to_the_saved_host_shows_one(self, run, monkeypatch):
        monkeypatch.setenv('ALPACON_MCP_AP1_MYWS_URL', 'https://file.example/')

        shown, _ = run('add', 'global', {'global': 'https://file.example'})

        assert 'ALPACON_MCP_AP1_MYWS_URL' not in shown

    @pytest.mark.parametrize('command', ['setup', 'add'])
    @pytest.mark.parametrize('reply', ['', 'n'])
    def test_declining_the_second_host_saves_nothing(
        self, tmp_path, answers, monkeypatch, capsys, command, reply
    ):
        path = tmp_path / 'token.json'
        content = '{"ap1": {"other": "tok"}}'
        path.write_text(content)
        monkeypatch.setattr('utils.setup_wizard.get_global_config_path', lambda: path)
        monkeypatch.setenv('ALPACON_MCP_AP1_MYWS_URL', 'https://env.example')

        if command == 'setup':
            answers('ap1', 'myws', reply)
            with pytest.raises(SystemExit) as exit_info:
                run_setup_wizard()
            assert exit_info.value.code == 1
        else:
            answers('1', 'ap1', 'myws', reply)
            add_workspace()

        assert path.read_text() == content
        assert '❌ Cancelled' in capsys.readouterr().out

    def test_the_stored_token_is_tested_against_its_pinned_host(
        self, tmp_path, monkeypatch
    ):
        path = tmp_path / 'token.json'
        pinned = {'token': 'stored', 'url': 'https://pinned.example'}
        path.write_text(json.dumps({'ap1': {'myws': pinned}}))
        monkeypatch.setenv('ALPACON_MCP_CONFIG_FILE', str(path))
        replies = iter(['ap1', 'myws'])
        monkeypatch.setattr('builtins.input', lambda _prompt='': next(replies))
        request = AsyncMock(return_value={'results': []})

        with patch('utils.setup_wizard.AlpaconHTTPClient.request', new=request):
            run_test_credentials()

        request.assert_awaited_once_with(
            'GET', 'https://pinned.example/api/servers/servers/', token='stored'
        )
