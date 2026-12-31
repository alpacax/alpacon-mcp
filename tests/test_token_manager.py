"""TokenManager token and base-URL resolution: the legacy string form, the object form
{"token", "url"} (pins an API host across a slug change, ADR 0027), and env overrides.
"""

import errno
import json
import logging
import os
import re
import stat
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pkgutil import resolve_name

import pytest

from utils.token_manager import (
    TokenFileError,
    TokenManager,
    lock_token_file,
)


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


class TestTokenFileOnDisk:
    @pytest.mark.skipif(sys.platform == 'win32', reason='POSIX file modes')
    def test_a_new_file_is_readable_by_its_owner_only(self, tmp_path):
        path = tmp_path / 'token.json'

        TokenManager(config_file=str(path)).set_token('ap1', 'production', 't')

        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    def test_a_file_that_is_not_utf_8_loads_as_empty(self, tmp_path):
        path = tmp_path / 'token.json'
        path.write_bytes(b'\xff\xfe{')

        assert TokenManager(config_file=str(path)).get_all_tokens() == {}

    def test_a_byte_order_mark_is_accepted(self, tmp_path):
        path = tmp_path / 'token.json'
        path.write_bytes(b'\xef\xbb\xbf{"ap1": {"production": "t"}}')

        assert TokenManager(config_file=str(path)).get_token('ap1', 'production') == 't'

    def test_replacing_a_token_keeps_the_pinned_url(self, token_file):
        tm = token_file({'ap1': {'production': {'token': 'old', 'url': 'https://x'}}})

        tm.set_token('ap1', 'production', 'new')

        assert tm.get_token('ap1', 'production') == 'new'
        assert tm.get_base_url_override('ap1', 'production') == 'https://x'

    @pytest.mark.parametrize('content', [b'\xff\xfe{', b'{oops', b'["ap1"]'])
    def test_setting_a_token_leaves_an_unreadable_file_untouched(
        self, tmp_path, content
    ):
        path = tmp_path / 'token.json'
        path.write_bytes(content)
        tm = TokenManager(config_file=str(path))

        with pytest.raises(TokenFileError):
            tm.set_token('ap1', 'production', 't')

        assert path.read_bytes() == content

    def test_a_failed_write_keeps_the_existing_file(self, tmp_path, monkeypatch):
        path = tmp_path / 'token.json'
        path.write_text('{"ap1": {"kept": "tok"}}')

        def _disk_full(*_args, **_kwargs):
            raise OSError('No space left on device')

        monkeypatch.setattr('utils.token_manager.os.replace', _disk_full)

        with pytest.raises(OSError, match='No space left'):
            TokenManager(config_file=str(path)).set_token('ap1', 'new', 't')

        assert path.read_text() == '{"ap1": {"kept": "tok"}}'
        assert {entry.name for entry in tmp_path.iterdir()} == {
            'token.json',
            'token.json.lock',
        }

    @pytest.mark.skipif(sys.platform == 'win32', reason='POSIX file modes and symlinks')
    def test_saving_keeps_the_mode_and_a_symlink(self, tmp_path):
        path = tmp_path / 'real.json'
        path.write_text('{}')
        path.chmod(0o640)
        link = tmp_path / 'token.json'
        link.symlink_to(path)

        TokenManager(config_file=str(link)).set_token('ap1', 'new', 't')

        assert link.is_symlink()
        assert json.loads(path.read_text()) == {'ap1': {'new': 't'}}
        assert stat.S_IMODE(path.stat().st_mode) == 0o640

    def test_a_blank_environment_variable_does_not_hide_the_global_file(
        self, tmp_path, monkeypatch
    ):
        path = tmp_path / '.alpacon-mcp' / 'token.json'
        TokenManager(config_file=str(path)).set_token('ap1', 'production', 't')
        monkeypatch.setattr('utils.token_manager.Path.home', lambda: tmp_path)
        monkeypatch.setenv('ALPACON_MCP_CONFIG_FILE', '  ')

        assert TokenManager().get_token('ap1', 'production') == 't'

    def test_managers_saving_at_once_keep_each_others_tokens(self, tmp_path):
        path = tmp_path / 'token.json'
        managers = [TokenManager(config_file=str(path)) for _ in range(8)]

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(
                pool.map(
                    lambda item: item[1].set_token('ap1', f'ws{item[0]}', 't'),
                    enumerate(managers),
                )
            )

        saved = json.loads(path.read_text())
        assert saved == {'ap1': {f'ws{number}': 't' for number in range(8)}}

    @pytest.mark.skipif(sys.platform == 'win32', reason='symlinks')
    @pytest.mark.parametrize('replaced', ['token.json', 'first.json'])
    def test_a_file_swapped_for_a_link_during_the_lock_wait_stops_the_save(
        self, tmp_path, monkeypatch, replaced
    ):
        first, second = tmp_path / 'first.json', tmp_path / 'second.json'
        first.write_text('{"ap1": {"one": "t"}}')
        second.write_text('{"ap1": {"two": "t"}}')
        link = tmp_path / 'token.json'
        link.symlink_to(first)
        tm = TokenManager(config_file=str(link))
        original = first.rename(tmp_path / 'original.json')
        first.hardlink_to(original)

        @contextmanager
        def _swap(_descriptor):
            (tmp_path / replaced).unlink()
            (tmp_path / replaced).symlink_to(second)
            yield

        monkeypatch.setattr('utils.token_manager.file_locked', _swap)

        with pytest.raises(OSError, match='changed to another file'):
            tm.set_token('ap1', 'new', 't')

        assert json.loads(original.read_text()) == {'ap1': {'one': 't'}}
        if replaced == 'token.json':
            assert first.samefile(original)
        assert json.loads(second.read_text()) == {'ap1': {'two': 't'}}

    def test_the_lock_is_taken_on_a_writable_descriptor(self, tmp_path, monkeypatch):
        locked = []

        @contextmanager
        def _record(descriptor):
            os.ftruncate(descriptor, 0)  # fails on a read-only descriptor
            locked.append(descriptor)
            yield

        monkeypatch.setattr('utils.token_manager.file_locked', _record)

        with lock_token_file(tmp_path / 'token.json'):
            pass

        assert len(locked) == 1

    @pytest.mark.skipif(sys.platform == 'win32', reason='POSIX file modes')
    @pytest.mark.skipif(
        hasattr(os, 'geteuid') and os.geteuid() == 0, reason='root ignores modes'
    )
    def test_a_lock_file_that_is_read_only_here_still_locks(self, tmp_path):
        path = tmp_path / 'token.json'
        lock = tmp_path / 'token.json.lock'
        lock.touch(mode=0o444)

        TokenManager(config_file=str(path)).set_token('ap1', 'production', 't')

        assert json.loads(path.read_text()) == {'ap1': {'production': 't'}}

    @pytest.mark.skipif(sys.platform == 'win32', reason='symlinks')
    def test_a_target_swapped_for_a_link_under_the_lock_stops_the_save(self, tmp_path):
        path, other = tmp_path / 'token.json', tmp_path / 'other.json'
        path.write_text('{}')
        path.chmod(0o600)
        other.write_text('{"ap1": {"two": "t"}}')
        other.chmod(0o644)

        with lock_token_file(path) as locked:
            original = path.rename(tmp_path / 'original.json')
            path.symlink_to(other)
            with pytest.raises(OSError, match='changed by another program'):
                locked.write({'ap1': {'new': 't'}})

        assert path.is_symlink()
        assert json.loads(other.read_text()) == {'ap1': {'two': 't'}}
        assert original.read_text() == '{}'
        assert stat.S_IMODE(original.stat().st_mode) == 0o600
        assert {entry.name for entry in tmp_path.iterdir()} == {
            'original.json',
            'other.json',
            'token.json',
            'token.json.lock',
        }

    @pytest.mark.skipif(sys.platform == 'win32', reason='symlinks')
    @pytest.mark.parametrize('as_link', [True, False])
    @pytest.mark.parametrize('exists', [True, False])
    def test_a_directory_swapped_under_the_lock_leaves_both_files(
        self, tmp_path, as_link, exists
    ):
        directory, other = tmp_path / 'config', tmp_path / 'other'
        directory.mkdir()
        other.mkdir()
        if exists:
            (directory / 'token.json').write_text('{"ap1": {"one": "t"}}')
            (other / 'token.json').write_text('{"ap1": {"two": "t"}}')

        with lock_token_file(directory / 'token.json') as locked:
            moved = directory.rename(tmp_path / 'moved')
            if as_link:
                directory.symlink_to(other)
            else:
                other.rename(directory)
            with pytest.raises(OSError, match='changed by another program'):
                locked.write({'ap1': {'new': 't'}})

        assert {entry.name for entry in directory.iterdir()} <= {'token.json'}
        if exists:
            assert (moved / 'token.json').read_text() == '{"ap1": {"one": "t"}}'
            assert (directory / 'token.json').read_text() == '{"ap1": {"two": "t"}}'
        else:
            assert not (moved / 'token.json').exists()
            assert not (directory / 'token.json').exists()

    @pytest.mark.skipif(
        os.open not in os.supports_dir_fd, reason='needs directory descriptors'
    )
    @pytest.mark.parametrize('step', ['read_token_file', 'os.chmod', 'os.replace'])
    def test_a_directory_swapped_during_a_save_leaves_the_other_one(
        self, tmp_path, monkeypatch, step
    ):
        directory, other = tmp_path / 'config', tmp_path / 'other'
        moved = tmp_path / 'moved'
        for each, workspace in ((directory, 'one'), (other, 'two')):
            each.mkdir()
            (each / 'token.json').write_text(f'{{"ap1": {{"{workspace}": "t"}}}}')
        tm = TokenManager(config_file=str(directory / 'token.json'))
        real = resolve_name(f'utils.token_manager.{step}')

        def _swap_first(*args, **kwargs):
            directory.rename(moved)
            other.rename(directory)
            return real(*args, **kwargs)

        monkeypatch.setattr(f'utils.token_manager.{step}', _swap_first)

        if step == 'os.replace':  # past the last check: saved where the lock is held
            tm.set_token('ap1', 'new', 't')
        else:
            with pytest.raises(OSError, match='changed by another program'):
                tm.set_token('ap1', 'new', 't')

        saved = json.loads((moved / 'token.json').read_text())
        assert saved == {
            'ap1': {'one': 't', 'new': 't'} if step == 'os.replace' else {'one': 't'}
        }
        assert [entry.name for entry in directory.iterdir()] == ['token.json']
        assert json.loads((directory / 'token.json').read_text()) == {
            'ap1': {'two': 't'}
        }
        assert {entry.name for entry in moved.iterdir()} == {
            'token.json',
            'token.json.lock',
        }

    @pytest.mark.parametrize('change', ['set', 'remove'])
    def test_a_file_missing_only_while_it_is_read_keeps_its_tokens(
        self, token_file, tmp_path, monkeypatch, change
    ):
        tm = token_file({'ap1': {'kept': 'old'}})
        path, away = tmp_path / 'token.json', tmp_path / 'away.json'
        real = resolve_name('utils.token_manager.read_token_file')

        def _read_while_away(*args):
            path.rename(away)
            try:
                return real(*args)
            finally:
                away.rename(path)

        monkeypatch.setattr('utils.token_manager.read_token_file', _read_while_away)

        with pytest.raises(OSError, match='changed by another program'):
            if change == 'set':
                tm.set_token('ap1', 'new', 't')
            else:
                tm.remove_token('ap1', 'kept')

        assert json.loads(path.read_text()) == {'ap1': {'kept': 'old'}}
        assert tm.get_token('ap1', 'kept') == 'old'

    @pytest.mark.skipif(
        os.open not in os.supports_dir_fd, reason='needs directory descriptors'
    )
    def test_a_file_that_cannot_be_checked_is_closed(self, tmp_path, monkeypatch):
        path = tmp_path / 'token.json'
        path.write_text('{}')
        opened = []

        def _fail(descriptor):
            opened.append(descriptor)
            raise OSError(errno.EIO, 'Input/output error')

        with lock_token_file(path) as locked:
            with monkeypatch.context() as patched:
                patched.setattr('utils.token_manager.os.fstat', _fail)
                with pytest.raises(OSError, match='Input/output error'):
                    locked.read()
            with pytest.raises(OSError, match='Bad file descriptor'):
                os.fstat(opened[0])

    @pytest.mark.skipif(sys.platform == 'win32', reason='POSIX file modes')
    @pytest.mark.skipif(
        hasattr(os, 'geteuid') and os.geteuid() == 0, reason='root ignores modes'
    )
    def test_a_directory_that_cannot_be_listed_still_saves(self, tmp_path):
        directory = tmp_path / 'config'
        directory.mkdir()
        path = directory / 'token.json'
        path.write_text('{"ap1": {"kept": "tok"}}')
        directory.chmod(0o300)

        try:
            TokenManager(config_file=str(path)).set_token('ap1', 'new', 't')
        finally:
            directory.chmod(0o700)

        assert json.loads(path.read_text()) == {'ap1': {'kept': 'tok', 'new': 't'}}

    @pytest.mark.parametrize('change', ['set', 'remove'])
    def test_a_failed_save_keeps_the_tokens_in_memory(
        self, token_file, monkeypatch, change
    ):
        tm = token_file({'ap1': {'production': 'old'}})

        def _fail(*_args, **_kwargs):
            raise OSError('No space left on device')

        monkeypatch.setattr('utils.token_manager.os.replace', _fail)

        with pytest.raises(OSError, match='No space left'):
            if change == 'set':
                tm.set_token('ap1', 'production', 'new')
            else:
                tm.remove_token('ap1', 'production')

        assert tm.get_token('ap1', 'production') == 'old'

    def test_a_failed_cleanup_does_not_hide_why_the_save_failed(
        self, token_file, monkeypatch
    ):
        tm = token_file({})

        def _fail(message):
            def _raise(*_args, **_kwargs):
                raise OSError(message)

            return _raise

        monkeypatch.setattr('utils.token_manager.os.replace', _fail('No space left'))
        monkeypatch.setattr('utils.token_manager.os.unlink', _fail('cleanup'))

        with pytest.raises(OSError, match='No space left'):
            tm.set_token('ap1', 'production', 't')

    @pytest.mark.parametrize('content', [None, '{}', '{"ap1": {"before": "t"}}'])
    def test_an_edit_by_another_program_under_the_lock_is_kept(self, tmp_path, content):
        path = tmp_path / 'token.json'
        edited = '{"ap1": {"edited": "t"}}'  # as long as the last content above
        if content is not None:
            path.write_text(content)
            os.utime(path, (1, 1))

        with lock_token_file(path) as locked:
            path.write_text(edited)
            with pytest.raises(OSError, match='changed by another program'):
                locked.write({'ap1': {'new': 't'}})

        assert path.read_text() == edited

    @pytest.mark.skipif(
        hasattr(os, 'geteuid') and os.geteuid() == 0, reason='root ignores modes'
    )
    def test_a_read_only_file_is_not_replaced(self, tmp_path):
        path = tmp_path / 'token.json'
        path.write_text('{"ap1": {"kept": "tok"}}')
        path.chmod(0o400)

        with pytest.raises(PermissionError, match=re.escape(repr(str(path)))):
            TokenManager(config_file=str(path)).set_token('ap1', 'new', 't')

        assert path.read_bytes() == b'{"ap1": {"kept": "tok"}}'
        assert not os.access(path, os.W_OK)

    @pytest.mark.parametrize('value', ['"by hand"', '["x"]', 'null', '0', '""'])
    def test_a_region_value_that_is_not_an_object_is_not_dropped(self, tmp_path, value):
        path = tmp_path / 'token.json'
        content = f'{{"ap1": {value}}}'
        path.write_text(content)
        before = path.read_bytes()

        with pytest.raises(TokenFileError, match='must hold an object of workspaces'):
            TokenManager(config_file=str(path)).set_token('ap1', 'production', 't')

        assert path.read_bytes() == before

    def test_a_lock_refused_on_a_read_only_descriptor_names_the_lock_file(
        self, tmp_path, monkeypatch
    ):
        def _refuse(_descriptor):
            raise OSError(errno.EBADF, 'Bad file descriptor')

        monkeypatch.setattr('utils.logger._lock_file', _refuse)
        path = tmp_path / 'token.json'

        with pytest.raises(
            PermissionError, match=r'token\.json\.lock must be writable'
        ):
            TokenManager(config_file=str(path)).set_token('ap1', 'production', 't')

        assert not path.exists()
