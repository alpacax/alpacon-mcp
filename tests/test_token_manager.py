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
from fnmatch import fnmatch
from pathlib import Path
from typing import ClassVar
from unittest.mock import MagicMock

import pytest

from utils import setup_wizard, token_manager
from utils.setup_wizard import save_config
from utils.token_manager import TokenManager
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


@pytest.mark.skipif(sys.platform == 'win32', reason='POSIX file modes')
class TestTokenFileMode:
    """A new token file is owner-only from its creation, not after a later chmod."""

    @pytest.fixture(params=['wizard', 'manager'])
    def save(self, request, tmp_path):
        path = tmp_path / 'token.json'
        if request.param == 'wizard':
            return lambda: save_config({'ap1': {'production': 't'}}, path)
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


class TestSavingReplacesTheFile:
    """A save either completes or leaves the file as it was."""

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

    @pytest.mark.skipif(sys.platform == 'win32', reason='needs RLIMIT_FSIZE')
    @pytest.mark.parametrize('in_place', [False, True])
    def test_a_failed_write_leaves_the_file_unchanged(self, path, tmp_path, in_place):
        path.chmod(0o640)
        if in_place:
            os.link(path, tmp_path / 'other-name.json')

        result = subprocess.run(  # noqa: S603  # fixed argv, no shell
            [sys.executable, '-c', FAILING_SAVE, str(path), str(len(self.BEFORE))],
            cwd=Path(__file__).parent.parent,
            capture_output=True,
            text=True,
        )

        assert 'File too large' in result.stderr
        assert path.read_text() == self.BEFORE
        assert path.stat().st_mode & 0o777 == 0o640
        assert {p.name for p in path.parent.iterdir()} <= {path.name, LOCK_NAME}

    @pytest.mark.skipif(sys.platform not in ('linux', 'darwin'), reason='sets an ACL')
    def test_a_directory_acl_does_not_reach_an_existing_file(self, path):
        path.chmod(0o640)
        _let_new_files_inherit_an_acl(path.parent)
        inode = path.stat().st_ino

        self._save(path)

        assert json.loads(path.read_text()) == self.AFTER
        assert path.stat().st_ino == inode  # a new file would carry the ACL
        assert path.stat().st_mode & 0o777 == 0o640

    @pytest.mark.skipif(sys.platform == 'win32', reason='POSIX symlinks')
    @pytest.mark.skipif(sys.platform != 'darwin', reason='mode 0600 masks it on Linux')
    def test_a_directory_acl_does_not_reach_a_new_file(self, tmp_path):
        _let_new_files_inherit_an_acl(tmp_path)

        save_config(self.AFTER, tmp_path / 'token.json')

        listing = subprocess.run(  # noqa: S603  # fixed argv, no shell
            ['/bin/ls', '-le', str(tmp_path / 'token.json')],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        assert 'everyone' not in listing

    @pytest.mark.skipif(sys.platform != 'darwin', reason='copystat does it on Linux')
    def test_extended_attributes_are_kept(self, path):
        xattr = '/usr/bin/xattr'
        subprocess.run([xattr, '-w', 'user.note', 'kept', str(path)], check=True)  # noqa: S603  # fixed argv, no shell

        save_config(self.AFTER, path)

        note = subprocess.run(  # noqa: S603  # fixed argv, no shell
            [xattr, '-p', 'user.note', str(path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert note.stdout.strip() == 'kept'

    def test_a_leftover_temporary_file_matches_the_ignore_rules(
        self, tmp_path, monkeypatch
    ):
        """A killed save cannot clean up, whatever the token file is called."""
        replace = MagicMock(wraps=os.replace)
        monkeypatch.setattr(os, 'replace', replace)

        save_config(self.AFTER, tmp_path / 'custom.json')

        name = os.path.basename(replace.call_args.args[0])
        root = Path(__file__).parent.parent
        for ignore, prefix in (('.gitignore', ''), ('.dockerignore', '**/')):
            rules = (root / ignore).read_text().splitlines()
            rule = f'{prefix}.alpacon-mcp-token.*'
            assert rule in rules
            assert fnmatch(name, rule.removeprefix(prefix))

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

    @pytest.mark.parametrize('code', [errno.EBUSY, errno.EXDEV])
    def test_a_file_that_cannot_be_renamed_is_written_in_place(
        self, path, monkeypatch, code
    ):
        """Such as a single file mounted into a container."""
        monkeypatch.setattr(os, 'replace', MagicMock(side_effect=OSError(code, 'no')))
        inode = path.stat().st_ino

        self._save(path)

        assert json.loads(path.read_text()) == self.AFTER
        assert path.stat().st_ino == inode
        assert {p.name for p in path.parent.iterdir()} <= {path.name, LOCK_NAME}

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

        def write_after_the_second_started(tokens, target):
            if threading.current_thread() is not second:
                second.start()
                second.join(timeout=0.5)  # long enough to finish if nothing blocks it
            write(tokens, target)

        monkeypatch.setattr(
            token_manager, 'write_token_file', write_after_the_second_started
        )
        monkeypatch.setattr(
            setup_wizard, 'write_token_file', write_after_the_second_started
        )
        if first == 'wizard':
            setup_wizard._save_token(path, 'ap1', 'first', '1', None)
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
