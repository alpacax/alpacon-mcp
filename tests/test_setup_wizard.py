"""Tests for the setup wizard: region validation, the token file and the connection test."""

import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from utils.setup_wizard import add_workspace, list_workspaces, run_setup_wizard
from utils.setup_wizard import test_connection as run_test_connection
from utils.setup_wizard import test_credentials as run_test_credentials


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
    ):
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
                    'utils.setup_wizard.AlpaconHTTPClient.get',
                    new=AsyncMock(return_value=response),
                ),
            ):
                assert run_test_connection('ap1', 'myws', 'tok') is expected


@pytest.fixture
def home_token_file(tmp_path, monkeypatch):
    """The global token.json path under a temporary home and working directory."""
    monkeypatch.setattr(Path, 'home', lambda: tmp_path)
    monkeypatch.chdir(tmp_path)
    path = tmp_path / '.alpacon-mcp' / 'token.json'
    path.parent.mkdir()
    return path


# Each command's answers, up to the token prompt, for ap1/production.
WRITERS = [
    pytest.param(run_setup_wizard, ['ap1', 'production'], id='setup'),
    pytest.param(add_workspace, ['1', 'ap1', 'production', 'y'], id='add'),
]


def _run(command, answers, getpass=lambda prompt: 'new'):
    with (
        patch('builtins.input', side_effect=answers),
        patch('utils.setup_wizard.getpass', getpass),
        patch('utils.setup_wizard.test_connection', return_value=True),
    ):
        command()


class TestUnusableTokenFile:
    """A token.json that cannot be read as an object may still hold tokens."""

    @pytest.mark.parametrize(
        ('content', 'cause'),
        [
            (b'{"ap1": {"production": "old"},}', 'JSON decode error'),
            (b'{"ap1": {"production": "old\xff"}}', 'not valid text'),
            (b'[]', 'must hold a JSON object of regions, found list'),
        ],
    )
    @pytest.mark.parametrize(('command', 'answers'), WRITERS)
    def test_a_writer_stops_and_leaves_the_file_unchanged(
        self, home_token_file, capsys, command, answers, content, cause
    ):
        home_token_file.write_bytes(content)

        with pytest.raises(SystemExit) as exited:
            _run(command, answers)

        assert exited.value.code == 1
        assert home_token_file.read_bytes() == content
        output = capsys.readouterr().out
        assert cause in output
        assert str(home_token_file) in output
        assert 'run the command again' in output

    @pytest.mark.parametrize(('command', 'answers'), WRITERS)
    def test_a_file_broken_during_the_prompts_is_left_unchanged(
        self, home_token_file, command, answers
    ):
        home_token_file.write_text('{"ap1": {"production": "old"}}')

        def edit_then_answer(prompt):
            home_token_file.write_text('{oops')
            return 'new'

        with pytest.raises(SystemExit) as exited:
            _run(command, answers, getpass=edit_then_answer)

        assert exited.value.code == 1
        assert home_token_file.read_text() == '{oops'

    @pytest.mark.parametrize(('command', 'answers'), WRITERS)
    def test_a_token_added_during_the_prompts_is_kept(
        self, home_token_file, command, answers
    ):
        home_token_file.write_text('{"ap1": {"production": "old"}}')

        def edit_then_answer(prompt):
            home_token_file.write_text('{"ap1": {"production": "old", "dr": "d"}}')
            return 'new'

        _run(command, answers, getpass=edit_then_answer)

        saved = json.loads(home_token_file.read_text())
        assert saved == {'ap1': {'production': 'new', 'dr': 'd'}}

    def test_list_names_the_cause_and_still_lists_the_other_file(
        self, home_token_file, tmp_path, capsys
    ):
        home_token_file.write_text('["ap1"]')
        (tmp_path / 'config').mkdir()
        (tmp_path / 'config' / 'token.json').write_text('{"us1": {"staging": "t"}}')

        list_workspaces()

        output = capsys.readouterr().out
        assert 'must hold a JSON object of regions, found list' in output
        assert '- staging' in output


@pytest.mark.parametrize(('command', 'answers'), WRITERS)
def test_replacing_a_token_keeps_the_rest_of_the_file(
    home_token_file, command, answers
):
    """The pinned url decides the API host, so a new token must not drop it."""
    entry = {'token': 'old', 'url': 'https://pinned.example.com', 'note': 'kept'}
    home_token_file.write_text(
        json.dumps({'ap1': {'production': entry, 'staging': 's'}, 'us1': {'dr': 'd'}})
    )

    _run(command, answers)

    assert json.loads(home_token_file.read_text()) == {
        'ap1': {'production': {**entry, 'token': 'new'}, 'staging': 's'},
        'us1': {'dr': 'd'},
    }


@pytest.mark.parametrize(('command', 'answers'), WRITERS)
def test_a_bare_token_entry_stays_a_string(home_token_file, command, answers):
    home_token_file.write_text('{"ap1": {"production": "old"}}')

    _run(command, answers)

    assert json.loads(home_token_file.read_text()) == {'ap1': {'production': 'new'}}
