"""Tests for the setup wizard: region validation, the token file and the connection test."""

import json
import locale
import logging
import sys
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import httpx
import pytest

from utils import setup_wizard, token_manager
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


REAL_GET_TOKEN_MANAGER = token_manager.get_token_manager  # conftest mocks it per test


@pytest.fixture
def home_token_file(tmp_path, monkeypatch):
    """The global token.json path under a temporary home and working directory."""
    monkeypatch.setattr(Path, 'home', lambda: tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(token_manager, '_global_token_manager', None)
    path = tmp_path / '.alpacon-mcp' / 'token.json'
    path.parent.mkdir()
    return path


# Each command's answers for ap1/production, with yes to every confirmation.
WRITERS = [
    pytest.param(run_setup_wizard, ['ap1', 'production', 'y'], id='setup'),
    pytest.param(add_workspace, ['1', 'ap1', 'production', 'y', 'y'], id='add'),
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
            pytest.param(
                b'{"ap1": {"production": "old\xff"}}',
                'not valid text',
                marks=pytest.mark.skipif(
                    locale.getencoding().lower() != 'utf-8',
                    reason='the byte is valid text in this locale',
                ),
            ),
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


PINNED = (
    '{"ap1": {"production": {"token": "old", "url": "https://pinned.example.com"}}}'
)


@pytest.mark.parametrize(
    ('command', 'answers'),
    [
        pytest.param(run_setup_wizard, ['ap1', 'production'], id='setup'),
        pytest.param(add_workspace, ['1', 'ap1', 'production', 'y'], id='add'),
    ],
)
@pytest.mark.parametrize('last', ['n', '', EOFError], ids=['no', 'default', 'no-input'])
def test_a_pinned_url_is_shown_and_needs_a_yes(
    home_token_file, capsys, command, answers, last
):
    home_token_file.write_text(PINNED)

    with pytest.raises(SystemExit) as exited:
        _run(command, [*answers, last])

    assert exited.value.code == 1
    assert home_token_file.read_text() == PINNED
    shown = '⚠️  This workspace is pinned to "https://pinned.example.com"'
    assert shown in capsys.readouterr().out.splitlines()


@pytest.mark.parametrize(('command', 'answers'), WRITERS)
@pytest.mark.parametrize('before', ['{}', PINNED], ids=['added', 'changed'])
def test_an_entry_changed_during_the_prompts_is_kept(
    home_token_file, command, answers, before
):
    home_token_file.write_text(before)
    after = '{"ap1": {"production": "other"}}'

    def edit_then_answer(prompt):
        home_token_file.write_text(after)
        return 'new'

    with pytest.raises(SystemExit) as exited:
        _run(command, answers, getpass=edit_then_answer)

    assert exited.value.code == 1
    assert home_token_file.read_text() == after


@pytest.mark.parametrize(('command', 'answers'), WRITERS)
def test_a_file_created_after_the_last_read_is_kept(
    home_token_file, monkeypatch, capsys, command, answers
):
    home_token_file.unlink(missing_ok=True)
    other = '{"ap1": {"other": "tok"}}'
    entry_with_token = token_manager.entry_with_token

    def create_then_continue(entry, token):  # runs between the last read and the save
        home_token_file.write_text(other)
        return entry_with_token(entry, token)

    monkeypatch.setattr(setup_wizard, 'entry_with_token', create_then_continue)

    with pytest.raises(SystemExit) as exited:
        _run(command, answers)

    assert exited.value.code == 1
    assert home_token_file.read_text() == other
    assert 'was created while this command was saving' in capsys.readouterr().out


def test_a_field_changed_from_true_to_1_during_the_prompts_is_kept(home_token_file):
    """The two are equal in Python, but not in the file."""
    entry = '{"ap1": {"production": {"token": "old", "extra": %s}}}'
    home_token_file.write_text(entry % 'true')

    def edit_then_answer(prompt):
        home_token_file.write_text(entry % '1')
        return 'new'

    with pytest.raises(SystemExit) as exited:
        _run(run_setup_wizard, ['ap1', 'production'], getpass=edit_then_answer)

    assert exited.value.code == 1
    assert home_token_file.read_text() == entry % '1'


def test_the_connection_test_uses_the_file_just_saved(
    home_token_file, tmp_path, monkeypatch
):
    monkeypatch.setattr(token_manager, 'get_token_manager', REAL_GET_TOKEN_MANAGER)
    home_token_file.write_text(PINNED)
    request = AsyncMock(return_value={'results': []})

    with (
        patch('builtins.input', side_effect=['ap1', 'production']),
        patch('utils.setup_wizard.getpass', return_value='new'),
        patch('utils.setup_wizard.AlpaconHTTPClient.request', request),
    ):
        run_setup_wizard(custom_path=str(tmp_path / 'other.json'))

    assert (
        request.call_args.kwargs['url']
        == 'https://production.ap1.alpacon.io/api/servers/servers/'
    )


ADDRESS_VARIABLE = 'ALPACON_MCP_AP1_PRODUCTION_URL'


@pytest.mark.parametrize(
    ('content', 'shown'),
    [
        ('{}', ['https://env.example.com']),
        (PINNED, ['https://env.example.com', 'https://pinned.example.com']),
    ],
    ids=['new', 'pinned'],
)
def test_an_address_from_the_environment_is_confirmed_too(
    home_token_file, capsys, monkeypatch, content, shown
):
    monkeypatch.setenv(ADDRESS_VARIABLE, 'https://env.example.com')
    home_token_file.write_text(content)

    _run(run_setup_wizard, ['ap1', 'production', *('y' for _ in shown)])

    lines = capsys.readouterr().out.splitlines()
    assert [line for line in lines if 'pinned to' in line] == [
        f'⚠️  This workspace is pinned to "{address}"' for address in shown
    ]


def test_an_unconfirmed_environment_address_stops_the_command(
    home_token_file, monkeypatch
):
    monkeypatch.setenv(ADDRESS_VARIABLE, 'https://env.example.com')
    home_token_file.write_text('{}')

    with pytest.raises(SystemExit) as exited:
        _run(run_setup_wizard, ['ap1', 'production', 'n'])

    assert exited.value.code == 1
    assert home_token_file.read_text() == '{}'


@pytest.mark.parametrize('before', ['{}', PINNED], ids=['none', 'pinned'])
def test_the_connection_test_sends_nothing_to_another_address(
    home_token_file, monkeypatch, before
):
    monkeypatch.setattr(token_manager, 'get_token_manager', REAL_GET_TOKEN_MANAGER)
    home_token_file.write_text(before)
    request = AsyncMock(return_value={'results': []})

    def save_then_edit(config, path, found):
        path.write_text(PINNED.replace('pinned', 'other'))

    with (
        patch('builtins.input', side_effect=['ap1', 'production', 'y']),
        patch('utils.setup_wizard.getpass', return_value='new'),
        patch('utils.setup_wizard.save_config', save_then_edit),
        patch('utils.setup_wizard.AlpaconHTTPClient.request', request),
    ):
        run_setup_wizard()

    request.assert_not_called()


def test_list_skips_a_value_that_is_not_a_region(home_token_file, tmp_path, capsys):
    home_token_file.write_text('{"ap1": {"production": "t"}, "_comment": "mine"}')
    (tmp_path / 'config').mkdir()
    (tmp_path / 'config' / 'token.json').write_text('{"us1": {"staging": "t"}}')

    list_workspaces()

    output = capsys.readouterr().out
    assert '- production' in output
    assert '- staging' in output


@pytest.mark.parametrize(('command', 'answers'), WRITERS)
def test_a_region_that_is_not_an_object_stops_the_command(
    home_token_file, capsys, command, answers
):
    home_token_file.write_text('{"ap1": "production"}')

    with pytest.raises(SystemExit) as exited:
        _run(command, answers)

    assert exited.value.code == 1
    assert home_token_file.read_text() == '{"ap1": "production"}'
    assert "'ap1'" in capsys.readouterr().out


@pytest.mark.parametrize(('command', 'answers'), WRITERS)
@pytest.mark.parametrize('content', ['{}', None], ids=['same-content', 'no-file'])
def test_a_directory_replaced_during_the_prompts_gets_no_token(
    home_token_file, tmp_path, capsys, command, answers, content
):
    directory, other, moved = home_token_file.parent, tmp_path / 'b', tmp_path / 'a'
    other.mkdir()
    if content is not None:
        home_token_file.write_text(content)
        (other / 'token.json').write_text(content)

    def replace_then_answer(prompt):
        directory.rename(moved)
        other.rename(directory)
        return 'new'

    with pytest.raises(SystemExit) as exited:
        _run(command, answers, getpass=replace_then_answer)

    assert exited.value.code == 1
    assert 'replaced or removed by another program' in capsys.readouterr().out
    for path in (home_token_file, moved / 'token.json'):
        assert (path.read_text() if path.exists() else None) == content


@pytest.mark.parametrize(('command', 'answers'), WRITERS)
def test_a_file_replaced_during_the_prompts_gets_no_token(
    home_token_file, tmp_path, command, answers
):
    home_token_file.write_text('{}')
    other = tmp_path / 'other.json'
    other.write_text('{}')

    def replace_then_answer(prompt):
        other.replace(home_token_file)
        return 'new'

    with pytest.raises(SystemExit) as exited:
        _run(command, answers, getpass=replace_then_answer)

    assert exited.value.code == 1
    assert home_token_file.read_text() == '{}'


@pytest.mark.parametrize(('command', 'answers'), WRITERS)
def test_a_failed_save_exits_with_status_1(
    home_token_file, monkeypatch, capsys, command, answers
):
    home_token_file.write_text(PINNED)
    monkeypatch.setattr(setup_wizard, 'save_config', Mock(side_effect=OSError('full')))

    with pytest.raises(SystemExit) as exited:
        _run(command, [*answers, 'y'])

    assert exited.value.code == 1
    assert 'Error saving configuration: full' in capsys.readouterr().out
    assert home_token_file.read_text() == PINNED


@pytest.mark.parametrize('change', ['created', 'replaced', 'deleted'])
@pytest.mark.parametrize(
    ('command', 'answers'),
    [
        pytest.param(run_setup_wizard, [], id='setup'),
        pytest.param(add_workspace, ['1'], id='add'),  # where to save, asked first
    ],
)
def test_a_file_changed_just_before_the_first_read_stops_the_command(
    home_token_file, tmp_path, monkeypatch, capsys, command, answers, change
):
    """Else one created then, and replaced during the prompts, could get the token."""
    content = '{"ap1": {"other": "o"}}'
    if change != 'created':
        home_token_file.write_text(content)
    read = token_manager.read_token_file

    def change_then_read(path, found=None):
        if change == 'deleted':
            path.unlink()
        else:
            other = tmp_path / 'other.json'
            other.write_text(content)
            other.replace(path)
        return read(path, found)

    monkeypatch.setattr(setup_wizard, 'read_token_file', change_then_read)

    with pytest.raises(SystemExit) as exited:
        _run(command, answers, getpass=lambda prompt: pytest.fail('asked for a token'))

    assert exited.value.code == 1
    assert 'replaced or removed by another program' in capsys.readouterr().out
    if change == 'deleted':
        assert not home_token_file.exists()
    else:
        assert home_token_file.read_text() == content


@pytest.mark.parametrize(('command', 'answers'), WRITERS)
def test_a_first_file_created_during_the_prompts_is_added_to(
    home_token_file, command, answers
):
    """As when two commands start before there is a token.json."""

    def create_then_answer(prompt):
        home_token_file.write_text('{"ap1": {"other": "o"}}')
        return 'new'

    _run(command, answers, getpass=create_then_answer)

    saved = json.loads(home_token_file.read_text())
    assert saved == {'ap1': {'other': 'o', 'production': 'new'}}


def _printed_env(output):
    printed = json.loads(output.split('```json')[1].split('```')[0])
    return printed['mcpServers']['alpacon'].get('env')


@pytest.mark.parametrize(
    ('options', 'saved_to'),
    [
        ({}, None),
        ({'force_local': True}, 'config/token.json'),
        ({'custom_path': 'mine.json'}, 'mine.json'),
    ],
    ids=['global', 'local', 'custom'],
)
def test_the_printed_configuration_names_a_file_discovery_can_miss(
    home_token_file, tmp_path, capsys, options, saved_to
):
    _run(lambda: run_setup_wizard(**options), ['ap1', 'production'])

    env = _printed_env(capsys.readouterr().out)
    if saved_to is None:
        assert env is None
    else:
        assert env == {'ALPACON_MCP_CONFIG_FILE': str(tmp_path / saved_to)}


@pytest.mark.parametrize(
    ('options', 'variable', 'named'),
    [
        ({}, '', False),
        ({'force_local': True}, '', True),
        ({'custom_path': 'mine.json'}, '', True),
        ({}, 'other.json', True),
    ],
    ids=['default', 'local', 'token-file', 'variable'],
)
def test_a_failed_connection_names_the_variable_that_finds_the_file(
    home_token_file, monkeypatch, capsys, options, variable, named
):
    monkeypatch.setenv('ALPACON_MCP_CONFIG_FILE', variable)
    with (
        patch('builtins.input', side_effect=['ap1', 'production']),
        patch('utils.setup_wizard.getpass', return_value='new'),
        patch('utils.setup_wizard.test_connection', return_value=False),
    ):
        run_setup_wizard(**options)

    output = capsys.readouterr().out
    assert 'uvx alpacon-mcp test' in output
    assert ('Set ALPACON_MCP_CONFIG_FILE' in output) is named
    assert ('"ALPACON_MCP_CONFIG_FILE"' in output) is named


@pytest.mark.skipif(sys.platform == 'win32', reason='Windows drops the space')
def test_a_client_opens_the_file_name_with_a_trailing_space(
    home_token_file, tmp_path, monkeypatch, capsys
):
    (tmp_path / 'mine.json').write_text('{"ap1": {"production": "another-account"}}')

    _run(
        lambda: run_setup_wizard(custom_path=str(tmp_path / 'mine.json ')),
        ['ap1', 'production'],
    )

    for name, value in _printed_env(capsys.readouterr().out).items():
        monkeypatch.setenv(name, value)
    assert token_manager.TokenManager().get_token('ap1', 'production') == 'new'


@pytest.mark.parametrize('source', ['entry', 'variable', 'variable-over-entry'])
@pytest.mark.parametrize(
    'url',
    [
        'https://user:s3cret@api.example.com',
        'user:s3cret@api.example.com',
        'https://api.example.com/?key=s3cret',
        'https://user:s3cret',
        'https://api.example.com:0/s3cret',
        'https://api.example.com:65536/s3cret',
        'ftp://api.example.com/s3cret',
        'http://',
        'https://',
        'https:/api.example.com/s3cret',
    ],
    ids=[
        'user',
        'user-without-scheme',
        'query',
        'invalid-port',
        'port-too-low',
        'port-too-high',
        'not-http',
        'only-http',
        'only-https',
        'missing-slash',
    ],
)
@pytest.mark.parametrize(('command', 'answers'), WRITERS)
def test_an_address_that_may_hold_a_credential_is_refused_unshown(
    home_token_file, monkeypatch, capsys, command, answers, url, source
):
    pinned = 'https://pinned.example.com' if source == 'variable-over-entry' else url
    entry = 'old' if source == 'variable' else {'token': 'old', 'url': pinned}
    before = json.dumps({'ap1': {'production': entry}})
    home_token_file.write_text(before)
    if source != 'entry':
        monkeypatch.setenv(ADDRESS_VARIABLE, url)

    with pytest.raises(SystemExit) as exited:
        _run(command, answers, getpass=lambda prompt: pytest.fail('asked for a token'))

    assert exited.value.code == 1
    assert home_token_file.read_text() == before
    output = capsys.readouterr().out
    assert 's3cret' not in output
    assert 'pinned to' not in output
    assert ADDRESS_VARIABLE in output


@pytest.mark.parametrize('port', [1, 65535])
def test_an_address_is_shown_and_printed_without_its_path(
    home_token_file, monkeypatch, capsys, port
):
    origin = f'https://api.example.com:{port}'
    monkeypatch.setenv(ADDRESS_VARIABLE, f'{origin}/s3cret')

    _run(run_setup_wizard, ['ap1', 'production', 'y'])

    output = capsys.readouterr().out
    assert f'pinned to "{origin}"' in output
    assert _printed_env(output) == {ADDRESS_VARIABLE: origin}
    assert 's3cret' not in output


@pytest.mark.parametrize(
    ('pinned', 'override', 'questions'),
    [
        ('https://api.example.com/one', 'https://api.example.com/two', 1),
        ('https://api.example.com/', 'https://API.example.com:443', 1),
        ('https://api.example.com', 'http://api.example.com', 2),
        ('https://api.example.com', 'https://api.example.com:8443', 2),
    ],
    ids=['path', 'spelling', 'scheme', 'port'],
)
def test_addresses_are_confirmed_once_per_host_requests_go_to(
    home_token_file, monkeypatch, capsys, pinned, override, questions
):
    monkeypatch.setenv(ADDRESS_VARIABLE, override)
    entry = {'token': 'old', 'url': pinned}
    home_token_file.write_text(json.dumps({'ap1': {'production': entry}}))

    _run(run_setup_wizard, ['ap1', 'production', *['y'] * questions])

    assert capsys.readouterr().out.count('pinned to') == questions
    saved = json.loads(home_token_file.read_text())
    assert saved == {'ap1': {'production': {**entry, 'token': 'new'}}}


@pytest.mark.parametrize(
    'override',
    [None, 'https://env.example.com', 'https://production.ap1.alpacon.io'],
)
@pytest.mark.parametrize(('command', 'answers'), WRITERS)
def test_the_default_host_is_shown_before_the_token_prompt(
    home_token_file, monkeypatch, capsys, command, answers, override
):
    if override:
        monkeypatch.setenv(ADDRESS_VARIABLE, override)
    shown = []

    def read_output_then_answer(prompt):
        shown.append(capsys.readouterr().out)
        return 'new'

    _run(command, answers, getpass=read_output_then_answer)

    assert '"https://production.ap1.alpacon.io"' in shown[0]
    assert (f'Without {ADDRESS_VARIABLE}' in shown[0]) is (
        override == 'https://env.example.com'
    )


@pytest.mark.parametrize('variable', ['https://env.example.com', None])
def test_the_variable_wins_over_the_entry_and_is_printed_only_when_set(
    home_token_file, monkeypatch, capsys, variable
):
    monkeypatch.setattr(token_manager, 'get_token_manager', REAL_GET_TOKEN_MANAGER)
    if variable:
        monkeypatch.setenv(ADDRESS_VARIABLE, variable)
    home_token_file.write_text(PINNED)
    request = AsyncMock(return_value={'results': []})

    with (
        patch('builtins.input', side_effect=['ap1', 'production', 'y', 'y']),
        patch('utils.setup_wizard.getpass', return_value='new'),
        patch('utils.setup_wizard.AlpaconHTTPClient.request', request),
    ):
        run_setup_wizard()

    host = variable or 'https://pinned.example.com'
    assert request.call_args.kwargs['url'] == f'{host}/api/servers/servers/'
    output = capsys.readouterr().out
    assert _printed_env(output) == ({ADDRESS_VARIABLE: variable} if variable else None)
    assert 'Without' not in output


def test_an_accepted_name_that_cannot_be_decoded_is_shown_as_written(
    home_token_file, capsys
):
    _run(run_setup_wizard, ['ap1', 'xn--a'])

    assert '"https://xn--a.ap1.alpacon.io"' in capsys.readouterr().out
    assert json.loads(home_token_file.read_text()) == {'ap1': {'xn--a': 'new'}}


@pytest.mark.parametrize('pinned_by', [None, 'entry', 'variable'])
@pytest.mark.parametrize(
    'workspace', ['evil.example/x', 'user@evil.example', 'prod?x', 'prod#x', 'prod-']
)
@pytest.mark.parametrize('command', [run_setup_wizard, add_workspace])
def test_a_workspace_name_that_changes_the_host_is_refused(
    home_token_file, monkeypatch, capsys, command, workspace, pinned_by
):
    """Before the token prompt, since the host shown would not be the one used."""
    url = 'https://pinned.example.com'
    entry = {'token': 'old', 'url': url} if pinned_by == 'entry' else 'old'
    before = json.dumps({'ap1': {workspace: entry}})
    home_token_file.write_text(before)
    if pinned_by == 'variable':
        monkeypatch.setenv(token_manager.url_variable('ap1', workspace), url)
    getpass, request = Mock(return_value='new'), AsyncMock(return_value={})
    answers = ['1'] if command is add_workspace else []

    with (
        patch('builtins.input', side_effect=[*answers, 'ap1', workspace, 'y', 'y']),
        patch('utils.setup_wizard.getpass', getpass),
        patch('utils.setup_wizard.AlpaconHTTPClient.request', request),
        pytest.raises(SystemExit) if command is run_setup_wizard else nullcontext(),
    ):
        command()

    assert 'a workspace name has only letters' in capsys.readouterr().out
    getpass.assert_not_called()
    request.assert_not_called()
    assert home_token_file.read_text() == before


def test_credentials_are_not_sent_for_a_workspace_name_that_changes_the_host(
    home_token_file,
):
    home_token_file.write_text('{"ap1": {"evil.example/x": "old"}}')
    request = AsyncMock(return_value={})

    with (
        patch('builtins.input', side_effect=['ap1', 'evil.example/x']),
        patch('utils.setup_wizard.AlpaconHTTPClient.request', request),
    ):
        run_test_credentials()

    request.assert_not_called()


@pytest.mark.parametrize('source', ['entry', 'variable'])
@pytest.mark.parametrize(('command', 'answers'), WRITERS)
def test_the_connection_test_logs_no_url_path(
    home_token_file, monkeypatch, capsys, caplog, command, answers, source
):
    monkeypatch.setattr(token_manager, 'get_token_manager', REAL_GET_TOKEN_MANAGER)
    url = 'https://api.example.com/s3cret'
    entry = {'token': 'old', 'url': url} if source == 'entry' else 'old'
    home_token_file.write_text(json.dumps({'ap1': {'production': entry}}))
    if source == 'variable':
        monkeypatch.setenv(ADDRESS_VARIABLE, url)
    send = AsyncMock(return_value=httpx.Response(200, json={'results': []}))

    with (
        caplog.at_level(logging.DEBUG),
        caplog.at_level(logging.DEBUG, logger='alpacon_mcp'),
        patch('builtins.input', side_effect=answers),
        patch('utils.setup_wizard.getpass', return_value='new'),
        patch('httpx.AsyncHTTPTransport.handle_async_request', send),
    ):
        command()

    sent_to = send.call_args.args[0].url
    assert sent_to == 'https://api.example.com/api/servers/servers/'
    messages = [record.getMessage() for record in caplog.records]
    assert 'Using the base URL set for production.ap1' in messages
    captured = capsys.readouterr()
    assert 'Connection test successful' in captured.out
    assert 's3cret' not in '\n'.join([*messages, captured.out, captured.err])
