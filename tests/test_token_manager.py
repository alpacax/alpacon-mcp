"""TokenManager token and base-URL resolution: the legacy string form, the object form
{"token", "url"} (pins an API host across a slug change, ADR 0027), and env overrides.
"""

import errno
import json
import logging
import os
import stat
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import pytest

from utils.token_manager import (
    TokenFileError,
    TokenManager,
    lock_token_file,
    write_token_file,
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

        def _disk_full(*_args):
            raise OSError('No space left on device')

        monkeypatch.setattr('utils.token_manager.os.replace', _disk_full)

        with pytest.raises(OSError, match='No space left'):
            write_token_file({'ap1': {'new': 't'}}, path)

        assert path.read_text() == '{"ap1": {"kept": "tok"}}'
        assert list(tmp_path.iterdir()) == [path]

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
    def test_a_target_swapped_for_a_link_under_the_lock_leaves_the_other_file(
        self, tmp_path
    ):
        path, other = tmp_path / 'token.json', tmp_path / 'other.json'
        path.write_text('{}')
        other.write_text('{"ap1": {"two": "t"}}')

        with lock_token_file(path) as target:
            path.unlink()
            path.symlink_to(other)
            write_token_file({'ap1': {'new': 't'}}, target)

        assert json.loads(other.read_text()) == {'ap1': {'two': 't'}}
        assert json.loads(path.read_text()) == {'ap1': {'new': 't'}}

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
