"""TokenManager token and base-URL resolution: the legacy string form, the object form
{"token", "url"} (pins an API host across a slug change, ADR 0027), and env overrides.
"""

import errno
import json
import logging
import os
import struct
import subprocess
import sys
import threading
from pathlib import Path
from typing import ClassVar
from unittest.mock import MagicMock

import httpx
import pytest

from utils import logger, setup_wizard, token_manager
from utils.setup_wizard import save_config
from utils.token_manager import TokenManager, token_file_id
from utils.types import JsonValue

LOCK_NAME = 'token.json.lock'


@pytest.fixture
def token_file(tmp_path):
    """Return a path factory that writes token.json content and builds a TokenManager."""

    def _make(config: dict[str, object]) -> TokenManager:
        path = tmp_path / 'token.json'
        path.write_text(json.dumps(config))
        return TokenManager(config_file=str(path))

    return _make


class TestLoadTokens:
    """A config file that is not a JSON object must not reach the callers."""

    def test_non_object_json_loads_as_empty(self, tmp_path):
        """A top-level JSON array parses cleanly, so only a type check stops it."""
        path = tmp_path / 'token.json'
        path.write_text('["ap1", "us1"]')

        tm = TokenManager(config_file=str(path))

        assert tm.get_all_tokens() == {}

    def test_scalar_json_loads_as_empty(self, tmp_path):
        """A bare JSON string is the same mistake with a different shape."""
        path = tmp_path / 'token.json'
        path.write_text('"not-a-config"')

        tm = TokenManager(config_file=str(path))

        assert tm.get_all_tokens() == {}

    @pytest.mark.parametrize('content', ['', ' \n'])
    def test_an_empty_file_holds_no_tokens_and_can_be_written(self, tmp_path, content):
        path = tmp_path / 'token.json'
        path.write_text(content)

        result = TokenManager(config_file=str(path)).set_token('ap1', 'dev', 't')

        assert result['status'] == 'success'
        assert json.loads(path.read_text()) == {'ap1': {'dev': 't'}}

    @pytest.mark.parametrize(
        ('content', 'cause'),
        [
            ('["ap1", "us1"]', 'must hold a JSON object of regions'),
            ('{oops', 'JSON decode error'),
        ],
    )
    def test_an_unusable_file_is_reported_once_by_its_own_cause(
        self, tmp_path, caplog, content, cause
    ):
        """A file that was found and read must not also be reported as missing."""
        path = tmp_path / 'token.json'
        path.write_text(content)

        with caplog.at_level(logging.WARNING):
            TokenManager(config_file=str(path))

        assert cause in caplog.text
        assert len(caplog.records) == 1


class TestUnusableFileIsNotOverwritten:
    """Saving must not replace a file whose tokens could not be loaded."""

    @pytest.mark.parametrize('content', ['{"ap1": {"production": "old"},}', '[]'])
    def test_set_token_reports_the_cause_and_keeps_the_file(self, tmp_path, content):
        path = tmp_path / 'token.json'
        path.write_text(content)
        tm = TokenManager(config_file=str(path))

        result = tm.set_token('ap1', 'staging', 'new')

        assert result['status'] == 'error'
        assert str(path) in result['message']
        assert path.read_text() == content

    @pytest.mark.parametrize('method', ['set_token', 'remove_token'])
    def test_a_file_broken_after_the_load_is_kept(self, token_file, tmp_path, method):
        tm = token_file({'ap1': {'production': 'old'}})
        path = tmp_path / 'token.json'
        path.write_text('{oops')

        args = ('new',) if method == 'set_token' else ()
        result = getattr(tm, method)('ap1', 'production', *args)

        assert result['status'] == 'error'
        assert path.read_text() == '{oops'

    @pytest.mark.parametrize('value', [None, False, 0, '', [], ['kept'], 'note'])
    def test_set_token_keeps_a_region_that_is_not_an_object(
        self, token_file, tmp_path, value
    ):
        tm = token_file({'ap1': value})

        result = tm.set_token('ap1', 'production', 'new')

        assert result['status'] == 'error'
        assert "'ap1'" in result['message']
        assert json.loads((tmp_path / 'token.json').read_text()) == {'ap1': value}


@pytest.mark.skipif(sys.platform == 'win32', reason='POSIX file modes')
class TestTokenFileMode:
    """A new token file is owner-only from its creation, not after a later chmod."""

    @pytest.fixture(params=['wizard', 'manager'])
    def save(self, request, tmp_path):
        path = tmp_path / 'token.json'
        if request.param == 'wizard':
            return lambda: save_config(
                {'ap1': {'production': 't'}}, path, token_file_id(path)
            )
        manager = TokenManager(config_file=str(path))
        return lambda: manager.set_token('ap1', 'production', 't')

    def test_a_new_file_is_created_owner_only(self, save, tmp_path, monkeypatch):
        def refuse(*args, **kwargs):
            raise AssertionError('the mode must be set when the file is created')

        monkeypatch.setattr(os, 'chmod', refuse)
        monkeypatch.setattr(os, 'fchmod', refuse)
        previous = os.umask(0)
        try:
            save()
        finally:
            os.umask(previous)

        path = tmp_path / 'token.json'
        assert path.stat().st_mode & 0o777 == 0o600
        assert json.loads(path.read_text()) == {'ap1': {'production': 't'}}

    def test_an_existing_file_keeps_its_mode(self, save, tmp_path):
        path = tmp_path / 'token.json'
        path.write_text('{}')
        path.chmod(0o640)

        save()

        assert path.stat().st_mode & 0o777 == 0o640


# Saves with a file size limit, so the write fails part way as on a full disk.
FAILING_SAVE = """
import resource, sys
from utils.token_manager import TokenManager
from utils.types import JsonValue
manager = TokenManager(config_file=sys.argv[1])
resource.setrlimit(resource.RLIMIT_FSIZE, (int(sys.argv[2]), resource.RLIM_INFINITY))
manager.set_token('ap1', 'production', 'new')
"""


def _let_new_files_inherit_an_acl(directory):
    if sys.platform == 'darwin':
        entry = 'everyone allow read,file_inherit'
        subprocess.run(['/bin/chmod', '+a', entry, str(directory)], check=True)  # noqa: S603  # fixed argv, no shell
    elif sys.platform == 'linux':
        # Version 2, then (tag, permissions, id): owner rw, user 12345 r, group r, mask r
        entries = [(1, 6, -1), (2, 4, 12345), (4, 4, -1), (16, 4, -1), (32, 0, -1)]
        acl = struct.pack('<I', 2) + b''.join(
            struct.pack('<HHi', *entry) for entry in entries
        )
        try:
            os.setxattr(directory, 'system.posix_acl_default', acl)
        except OSError as e:
            if e.errno != errno.ENOTSUP:
                raise
            pytest.skip('no ACL support in the temporary directory')


class TestSaving:
    """A failed save leaves the file as it was, or no file."""

    BEFORE = '{"ap1": {"production": "old", "staging": "s"}}'
    AFTER: ClassVar[dict[str, JsonValue]] = {
        'ap1': {'production': 'new', 'staging': 's'}
    }

    @pytest.fixture
    def path(self, tmp_path):
        path = tmp_path / 'tokens' / 'token.json'
        path.parent.mkdir()
        path.write_text(self.BEFORE)
        return path

    def _save(self, path):
        TokenManager(config_file=str(path)).set_token('ap1', 'production', 'new')

    def _failing_save(self, path, limit):
        return subprocess.run(  # noqa: S603  # fixed argv, no shell
            [sys.executable, '-c', FAILING_SAVE, str(path), str(limit)],
            cwd=Path(__file__).parent.parent,
            capture_output=True,
            text=True,
            check=False,
        )

    @pytest.mark.skipif(sys.platform == 'win32', reason='needs RLIMIT_FSIZE')
    def test_a_failed_write_leaves_the_file_unchanged(self, path):
        path.chmod(0o640)

        result = self._failing_save(path, len(self.BEFORE))

        assert 'File too large' in result.stderr
        assert path.read_text() == self.BEFORE
        assert path.stat().st_mode & 0o777 == 0o640

    @pytest.mark.skipif(sys.platform == 'win32', reason='needs RLIMIT_FSIZE')
    def test_a_failed_write_leaves_a_new_file_empty(self, tmp_path):
        path = tmp_path / 'token.json'

        result = self._failing_save(path, 5)

        assert 'File too large' in result.stderr
        assert path.read_bytes() == b''
        assert path.stat().st_mode & 0o777 == 0o600

    def test_an_existing_file_is_written_in_place(self, path):
        """So its owner, ACL, attributes and links stay, and no copy is made."""
        other = path.parent / 'other-name.json'
        os.link(path, other)

        self._save(path)

        assert json.loads(other.read_text()) == self.AFTER
        assert {p.name for p in path.parent.iterdir()} <= {
            path.name,
            other.name,
            LOCK_NAME,
        }

    @pytest.mark.skipif(sys.platform == 'win32', reason='the lock file is open there')
    @pytest.mark.parametrize('method', ['set_token', 'remove_token'])
    @pytest.mark.parametrize('replaced', ['file', 'directory'])
    def test_a_replacement_put_in_place_after_the_last_read_is_kept(
        self, path, tmp_path, monkeypatch, method, replaced
    ):
        manager = TokenManager(config_file=str(path))
        read = token_manager.read_token_file

        def read_then_replace(name, found):
            tokens = read(name, found)
            other = tmp_path / 'other'
            other.mkdir()
            (other / path.name).write_text(self.BEFORE)
            if replaced == 'file':
                (other / path.name).replace(path)
            else:
                path.parent.rename(tmp_path / 'moved')
                other.rename(path.parent)
            return tokens

        monkeypatch.setattr(token_manager, 'read_token_file', read_then_replace)
        args = ('new',) if method == 'set_token' else ()

        with pytest.raises(OSError, match='replaced or removed by another program'):
            getattr(manager, method)('ap1', 'production', *args)

        assert path.read_text() == self.BEFORE
        assert manager.get_token('ap1', 'production') == 'old'

    @pytest.fixture
    def link(self, path, tmp_path):
        """A link to path, and a second file with the same entry for ap1/production."""
        (tmp_path / 'other.json').write_text('{"ap1": {"production": "old", "o": "o"}}')
        link = tmp_path / 'link.json'
        link.symlink_to(path)
        return link

    @pytest.mark.skipif(sys.platform == 'win32', reason='POSIX symlinks')
    @pytest.mark.parametrize(
        ('command', 'target'),
        [
            ('set_token', 'existing'),
            ('remove_token', 'existing'),
            ('setup', 'existing'),
            ('add', 'existing'),
            ('set_token', 'missing'),
            ('setup', 'missing'),
            ('add', 'missing'),
        ],
    )
    @pytest.mark.parametrize('when', ['lock', 'read', 'write'])
    def test_a_link_changed_during_a_save_changes_no_file(
        self, link, path, tmp_path, monkeypatch, capsys, command, target, when
    ):
        """The two entries match, so only the file itself shows the difference."""
        other = tmp_path / 'other.json'
        if target == 'missing':
            path.unlink()

        def contents():
            return [f.read_bytes() if f.exists() else None for f in (path, other)]

        before = contents()
        manager = TokenManager(config_file=str(link))
        armed: list[bool] = []
        read = token_manager.read_token_file

        def change_the_link():
            link.unlink()
            link.symlink_to(other)

        def lock(fd):
            if when == 'lock':
                change_the_link()
            armed.append(True)
            return logger.file_locked(fd)

        def read_changed(name, found=None):
            if armed and when == 'read':
                change_the_link()
            tokens = read(name, found)
            if armed and when == 'write':
                change_the_link()
            return tokens

        monkeypatch.setattr(token_manager, 'file_locked', lock)
        monkeypatch.setattr(token_manager, 'read_token_file', read_changed)
        monkeypatch.setattr(setup_wizard, 'read_token_file', read_changed)
        monkeypatch.setattr(setup_wizard, 'get_global_config_path', lambda: link)
        monkeypatch.setattr(setup_wizard, 'getpass', lambda prompt: 'new')
        answers = iter([*(['1'] if command == 'add' else []), 'ap1', 'production', 'y'])
        monkeypatch.setattr('builtins.input', lambda prompt: next(answers))

        if command in ('setup', 'add'):
            run = {'setup': 'run_setup_wizard', 'add': 'add_workspace'}[command]
            with pytest.raises(SystemExit) as exited:
                getattr(setup_wizard, run)()
            assert exited.value.code == 1
            assert 'replaced or removed by another program' in capsys.readouterr().out
        else:
            args = ('new',) if command == 'set_token' else ()
            with pytest.raises(OSError, match='replaced or removed by another program'):
                getattr(manager, command)('ap1', 'production', *args)

        assert armed
        assert contents() == before

    def test_a_file_deleted_before_the_locked_read_is_not_created_again(
        self, path, monkeypatch
    ):
        manager = TokenManager(config_file=str(path))
        read = token_manager.read_token_file

        def delete_then_read(name, found):
            path.unlink()
            return read(name, found)

        monkeypatch.setattr(token_manager, 'read_token_file', delete_then_read)

        with pytest.raises(OSError, match='replaced or removed by another program'):
            manager.set_token('ap1', 'production', 'new')

        assert not path.exists()
        assert manager.get_token('ap1', 'staging') == 's'

    def test_a_file_created_after_the_last_read_is_kept(self, tmp_path, monkeypatch):
        path = tmp_path / 'token.json'
        manager = TokenManager(config_file=str(path))

        def read_then_create(name, found):
            path.write_text(self.BEFORE)
            return {}

        monkeypatch.setattr(token_manager, 'read_token_file', read_then_create)

        with pytest.raises(FileExistsError):
            manager.set_token('ap1', 'production', 'new')

        assert path.read_text() == self.BEFORE

    @pytest.mark.skipif(sys.platform == 'win32', reason='an open file stays there')
    @pytest.mark.parametrize('when', ['during the write', 'before the file is closed'])
    def test_a_failed_write_keeps_a_file_that_replaced_the_new_one(
        self, tmp_path, monkeypatch, when
    ):
        path = tmp_path / 'token.json'
        close = os.close

        def replace():
            other = tmp_path / 'other.json'
            other.write_text(self.BEFORE)
            other.replace(path)

        def fail(fd, data):
            if when == 'during the write':
                replace()
            raise OSError(errno.ENOSPC, 'No space left on device')

        def replace_then_close(fd):
            if path.exists() and os.path.samestat(os.fstat(fd), path.stat()):
                replace()
            close(fd)

        monkeypatch.setattr(token_manager, '_overwrite', fail)
        monkeypatch.setattr(os, 'close', replace_then_close)

        with pytest.raises(OSError, match='No space left'):
            save_config(self.AFTER, path, token_file_id(path))

        assert path.read_text() == self.BEFORE

    def test_a_failed_cleanup_does_not_hide_the_write_error(
        self, tmp_path, monkeypatch
    ):
        path = tmp_path / 'token.json'
        monkeypatch.setattr(
            os, 'fsync', MagicMock(side_effect=OSError(errno.ENOSPC, 'disk full'))
        )
        truncate = os.ftruncate
        calls: list[int] = []

        def fail_the_second_time(fd, size):
            calls.append(size)
            if len(calls) > 1:
                raise OSError(errno.EIO, 'cleanup failed')
            truncate(fd, size)

        monkeypatch.setattr(os, 'ftruncate', fail_the_second_time)

        with pytest.raises(OSError, match='disk full'):
            save_config(self.AFTER, path, token_file_id(path))

        assert len(calls) == 2

    @pytest.mark.skipif(sys.platform == 'win32', reason='POSIX file modes')
    def test_a_new_file_whose_acl_stays_is_removed(self, tmp_path, monkeypatch):
        """Left behind, the next save would write tokens under that ACL."""
        path = tmp_path / 'token.json'
        failure = PermissionError(errno.EPERM, 'cannot remove')
        monkeypatch.setattr(
            token_manager, '_remove_inherited_acl', MagicMock(side_effect=failure)
        )

        with pytest.raises(PermissionError, match='cannot remove'):
            save_config(self.AFTER, path, token_file_id(path))

        assert not path.exists()

    @pytest.mark.skipif(sys.platform not in ('linux', 'darwin'), reason='sets an ACL')
    def test_a_directory_acl_does_not_open_a_new_file(self, tmp_path):
        _let_new_files_inherit_an_acl(tmp_path)
        path = tmp_path / 'token.json'

        save_config(self.AFTER, path, token_file_id(path))

        # On Linux the group bits are the mask that limits every named entry
        assert path.stat().st_mode & 0o777 == 0o600
        if sys.platform == 'darwin':
            listing = subprocess.run(  # noqa: S603  # fixed argv, no shell
                ['/bin/ls', '-le', str(path)],
                capture_output=True,
                text=True,
                check=True,
            )
            assert 'everyone' not in listing.stdout

    @pytest.mark.skipif(sys.platform == 'win32', reason='POSIX symlinks')
    @pytest.mark.parametrize('name', ['token.json', 'new.json'])
    def test_a_link_through_a_missing_directory_is_refused(self, path, name):
        link = path.parent / 'link.json'
        link.symlink_to(f'missing/../{name}')

        result = TokenManager(config_file=str(link)).set_token('ap1', 'dev', 't')

        assert result['status'] == 'error'
        assert 'missing directory' in result['message']
        assert path.read_text() == self.BEFORE
        assert not (path.parent / 'new.json').exists()

    @pytest.mark.skipif(sys.platform == 'win32', reason='POSIX symlinks')
    def test_a_link_to_a_file_not_created_yet_creates_it(self, tmp_path):
        link = tmp_path / 'link.json'
        link.symlink_to('real.json')

        self._save(link)

        assert link.is_symlink()
        saved = json.loads((tmp_path / 'real.json').read_text())
        assert saved == {'ap1': {'production': 'new'}}

    @pytest.mark.skipif(sys.platform == 'win32', reason='POSIX symlinks and modes')
    def test_a_symlink_and_the_target_mode_are_kept(self, path, tmp_path):
        path.chmod(0o640)
        link = tmp_path / 'link.json'
        link.symlink_to(path)

        self._save(link)

        assert link.is_symlink()
        assert json.loads(path.read_text()) == self.AFTER
        assert path.stat().st_mode & 0o777 == 0o640

    @pytest.mark.skipif(sys.platform == 'win32', reason='POSIX file modes')
    def test_a_read_only_directory_still_saves(self, path):
        path.parent.chmod(0o500)
        try:
            self._save(path)
        finally:
            path.parent.chmod(0o700)

        assert json.loads(path.read_text()) == self.AFTER

    @pytest.mark.skipif(
        sys.platform == 'win32' or os.geteuid() == 0, reason='needs file modes to bind'
    )
    def test_a_read_only_file_is_not_replaced(self, path):
        path.chmod(0o400)

        with pytest.raises(PermissionError):
            self._save(path)

        assert path.read_text() == self.BEFORE


class TestConcurrentSaves:
    @pytest.mark.parametrize('first', ['wizard', 'manager'])
    def test_a_save_waits_for_the_one_in_progress(self, tmp_path, monkeypatch, first):
        path = tmp_path / 'token.json'
        path.write_text('{}')
        manager = TokenManager(config_file=str(path))
        second = threading.Thread(
            target=lambda: TokenManager(config_file=str(path)).set_token(
                'ap1', 'second', '2'
            )
        )
        write = token_manager.write_token_file

        def write_after_the_second_started(tokens, target, *args):
            if threading.current_thread() is not second:
                second.start()
                second.join(timeout=0.5)  # long enough to finish if nothing blocks it
            write(tokens, target, *args)

        monkeypatch.setattr(
            token_manager, 'write_token_file', write_after_the_second_started
        )
        monkeypatch.setattr(
            setup_wizard, 'write_token_file', write_after_the_second_started
        )
        if first == 'wizard':
            seen = token_file_id(path)
            setup_wizard._save_token(path, 'ap1', 'first', '1', None, seen)
        else:
            manager.set_token('ap1', 'first', '1')
        second.join()

        assert json.loads(path.read_text()) == {'ap1': {'first': '1', 'second': '2'}}

    def test_a_file_system_without_locks_still_saves(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            token_manager,
            'file_locked',
            MagicMock(side_effect=OSError(errno.ENOLCK, 'no locks')),
            raising=False,
        )
        path = tmp_path / 'token.json'

        TokenManager(config_file=str(path)).set_token('ap1', 'production', 't')

        assert json.loads(path.read_text()) == {'ap1': {'production': 't'}}


class TestConfigFileVariable:
    def test_a_blank_value_falls_back_to_the_global_file(self, tmp_path, monkeypatch):
        monkeypatch.setattr(Path, 'home', lambda: tmp_path)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv('ALPACON_MCP_CONFIG_FILE', '  ')

        assert TokenManager().token_file == tmp_path / '.alpacon-mcp' / 'token.json'

    @pytest.mark.skipif(sys.platform == 'win32', reason='Windows drops the space')
    @pytest.mark.parametrize('name', ['tokens.json ', ' tokens.json'])
    def test_a_name_keeps_its_outer_spaces(self, tmp_path, monkeypatch, name):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv('ALPACON_MCP_CONFIG_FILE', name)

        assert TokenManager().token_file == Path(name)


class TestGetTokenForms:
    """Both the legacy string form and the object form yield the token string."""

    def test_bare_string_token(self, token_file):
        tm = token_file({'ap1': {'production': 'plain-token'}})
        assert tm.get_token('ap1', 'production') == 'plain-token'

    def test_object_form_token(self, token_file):
        tm = token_file(
            {'ap1': {'production': {'token': 'obj-token', 'url': 'https://x'}}}
        )
        assert tm.get_token('ap1', 'production') == 'obj-token'

    def test_object_form_without_token_returns_none(self, token_file):
        tm = token_file({'ap1': {'production': {'url': 'https://x'}}})
        assert tm.get_token('ap1', 'production') is None

    def test_missing_workspace_returns_none(self, token_file):
        tm = token_file({'ap1': {'production': 'plain-token'}})
        assert tm.get_token('ap1', 'staging') is None

    def test_env_var_token_wins(self, token_file, monkeypatch):
        tm = token_file({'ap1': {'production': 'config-token'}})
        monkeypatch.setenv('ALPACON_MCP_AP1_PRODUCTION_TOKEN', 'env-token')
        assert tm.get_token('ap1', 'production') == 'env-token'


class TestGetBaseURLOverride:
    """A pinned base URL is preferred over the derived host."""

    def test_no_override_by_default(self, token_file):
        tm = token_file({'ap1': {'production': 'plain-token'}})
        assert tm.get_base_url_override('ap1', 'production') is None

    def test_object_form_url_override(self, token_file):
        tm = token_file(
            {
                'ap1': {
                    'production': {'token': 't', 'url': 'https://acme.us1.alpacon.io'}
                }
            }
        )
        assert (
            tm.get_base_url_override('ap1', 'production')
            == 'https://acme.us1.alpacon.io'
        )

    def test_url_override_normalizes_scheme_and_trailing_slash(self, token_file):
        tm = token_file(
            {'ap1': {'production': {'token': 't', 'url': 'acme.us1.alpacon.io/'}}}
        )
        assert (
            tm.get_base_url_override('ap1', 'production')
            == 'https://acme.us1.alpacon.io'
        )

    @pytest.mark.parametrize(
        'url',
        [
            'https://',
            'HTTP:',
            'https:/acme.us1.alpacon.io',
            'https:#x',
            'https:?x',
            'ftp://',
        ],
    )
    def test_a_scheme_is_not_taken_for_a_host(self, token_file, url):
        """Else requests, with the token, go to a host named https."""
        tm = token_file({'ap1': {'production': {'token': 't', 'url': url}}})

        override = tm.get_base_url_override('ap1', 'production')

        assert override is not None
        assert httpx.URL(override).host == ''

    @pytest.mark.parametrize(
        'url', ['http:8080', 'https:8443', 'localhost:8080', 'localhost:8080/a://b']
    )
    def test_an_address_without_a_scheme_gets_https(self, token_file, url):
        tm = token_file({'ap1': {'production': {'token': 't', 'url': url}}})

        assert tm.get_base_url_override('ap1', 'production') == f'https://{url}'

    def test_env_var_url_override_wins(self, token_file, monkeypatch):
        tm = token_file(
            {'ap1': {'production': {'token': 't', 'url': 'https://from-config'}}}
        )
        monkeypatch.setenv(
            'ALPACON_MCP_AP1_PRODUCTION_URL', 'https://from-env.us1.alpacon.io'
        )
        assert (
            tm.get_base_url_override('ap1', 'production')
            == 'https://from-env.us1.alpacon.io'
        )

    def test_bare_string_entry_has_no_override(self, token_file):
        tm = token_file({'ap1': {'production': 'plain-token'}})
        assert tm.get_base_url_override('ap1', 'production') is None

    def test_missing_workspace_has_no_override(self, token_file):
        tm = token_file({'ap1': {'production': {'token': 't', 'url': 'https://x'}}})
        assert tm.get_base_url_override('ap1', 'staging') is None

    def test_replacing_a_token_keeps_the_other_fields(self, token_file, tmp_path):
        entry = {'token': 'old', 'url': 'https://pinned.example.com', 'note': 'kept'}
        tm = token_file({'us1': {'production': entry}})

        tm.set_token('us1', 'production', 'new')

        saved = json.loads((tmp_path / 'token.json').read_text())
        assert saved == {'us1': {'production': {**entry, 'token': 'new'}}}
        assert (
            tm.get_base_url_override('us1', 'production')
            == 'https://pinned.example.com'
        )


class TestNonObjectRegionValue:
    """A top-level value that is not an object holds no tokens and is kept on save."""

    def test_a_non_object_value_is_not_a_region(self, token_file):
        tm = token_file({'ap1': {'production': 't'}, '_comment': 'edited by hand'})

        assert tm.get_available_regions() == ['ap1']
        assert tm.get_default_region() == 'ap1'
        assert tm.get_all_tokens() == {'ap1': {'production': 't'}}

    def test_a_non_object_region_has_no_token(self, token_file):
        tm = token_file({'ap1': 'production'})

        assert tm.get_token('ap1', 'production') is None
        assert tm.remove_token('ap1', 'production')['status'] == 'error'

    def test_saving_a_token_keeps_a_non_object_value(self, token_file, tmp_path):
        tm = token_file({'_comment': 'edited by hand'})

        tm.set_token('ap1', 'production', 't')

        saved = json.loads((tmp_path / 'token.json').read_text())
        assert saved == {'_comment': 'edited by hand', 'ap1': {'production': 't'}}
