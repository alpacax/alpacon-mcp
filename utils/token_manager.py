"""Token management utilities for Alpacon MCP server."""

import ctypes
import errno
import json
import os
import re
import sys
from collections.abc import Generator, Mapping
from contextlib import ExitStack, contextmanager, suppress
from pathlib import Path
from typing import NamedTuple, TypedDict

from utils.logger import file_locked, get_logger
from utils.types import JsonValue

logger = get_logger('token_manager')


class RegionStatus(TypedDict):
    region: str
    workspaces: list[str]
    count: int


class AuthStatus(TypedDict):
    authenticated: bool
    total_tokens: int
    regions: list[RegionStatus]
    config_dir: str
    token_file: str


class TokenFileError(Exception):
    """A token file that exists but holds no usable token object; names the cause."""


class TokenFileReplacedError(OSError):
    """The path no longer leads to the token file that this save started from."""

    def __init__(self, path: str) -> None:
        super().__init__(
            f'{path} or its directory was created, replaced or removed by another program'
        )


class TokenFileId(NamedTuple):
    """Which file a path leads to; the directory and file are (device, inode) pairs."""

    target: str
    directory: tuple[int, int] | None
    file: tuple[int, int] | None  # None if missing

    def replaced_since(self, earlier: 'TokenFileId') -> bool:
        """Whether the path now leads elsewhere. A file created in the same directory
        where there was none is not a replacement."""
        return self[:2] != earlier[:2] or earlier.file not in (None, self.file)

    def check_open_file(self, fd: int) -> None:
        """Raise TokenFileReplacedError unless the descriptor is of this file."""
        if _device_and_inode(os.fstat(fd)) != self.file:
            raise TokenFileReplacedError(self.target)


def _device_and_inode(status: os.stat_result) -> tuple[int, int]:
    return status.st_dev, status.st_ino


def token_file_id(path: Path) -> TokenFileId:
    def identify(name: str) -> tuple[int, int] | None:
        try:
            return _device_and_inode(os.stat(name))
        except OSError:
            return None

    target = os.path.realpath(path)
    return TokenFileId(target, identify(os.path.dirname(target)), identify(target))


def read_token_file(
    path: Path, found: TokenFileId | None = None
) -> dict[str, JsonValue]:
    """Return the file's token object, {} if empty or missing from an existing directory.
    Raises TokenFileError otherwise, TokenFileReplacedError if it is not ``found``."""
    try:
        with open(path) as f:
            if found:
                found.check_open_file(f.fileno())
            text = f.read()
        if not text.strip():
            return {}
        tokens: JsonValue = json.loads(text)
    except TokenFileReplacedError:
        raise
    except FileNotFoundError:
        # Follow links as the system does: realpath, which a save uses, drops a missing
        # directory before '..' and so could reach a file that this path does not
        target = os.fspath(path)
        while os.path.islink(target):
            target = os.path.join(os.path.dirname(target), os.readlink(target))
        if not os.path.isdir(os.path.dirname(target) or '.'):
            raise TokenFileError(f'{path} goes through a missing directory') from None
        if found and found.file:
            raise TokenFileReplacedError(found.target) from None
        return {}
    except json.JSONDecodeError as e:
        raise TokenFileError(f'JSON decode error in {path}: {e}') from e
    except UnicodeDecodeError as e:
        raise TokenFileError(f'{path} is not valid text: {e}') from e
    except OSError as e:
        raise TokenFileError(f'IO error reading {path}: {e}') from e

    if not isinstance(tokens, dict):  # an array or scalar parses too
        raise TokenFileError(
            f'{path} must hold a JSON object of regions, found {type(tokens).__name__}'
        )
    return tokens


@contextmanager
def token_file_locked(
    path: Path, seen: TokenFileId | None = None
) -> Generator[TokenFileId]:
    """Hold the sidecar ``.lock`` from the read to the save; only warns if it cannot.
    Yields the file to use, or raises TokenFileReplacedError if it is not ``seen``."""
    seen = seen or token_file_id(path)
    with ExitStack() as stack:
        try:
            fd = os.open(seen.target + '.lock', os.O_RDWR | os.O_CREAT, 0o600)
            stack.callback(os.close, fd)
            stack.enter_context(file_locked(fd))
        except OSError as e:
            logger.warning('Updating %s without a lock: %s', path, e)
        found = token_file_id(path)
        if found.replaced_since(seen):
            raise TokenFileReplacedError(os.fspath(path))
        yield found


def _sync(fd: int) -> None:
    """Report a delayed write error now; a file system without fsync is no error."""
    try:
        os.fsync(fd)
    except OSError as e:
        if e.errno not in (errno.EINVAL, errno.ENOTSUP, errno.ENOSYS):
            raise


def _overwrite(fd: int, data: bytes) -> None:
    os.lseek(fd, 0, os.SEEK_SET)
    rest = data
    while rest:
        rest = rest[os.write(fd, rest) :]
    os.ftruncate(fd, len(data))
    _sync(fd)


def _write_in_place(data: bytes, path: Path, found: TokenFileId | None) -> None:
    """Write over an existing file, and put the old content back if that fails. Not
    atomic: a crash part way, or a restore that fails too, still loses content."""
    with open(path, 'r+b', buffering=0) as f:
        if found:
            found.check_open_file(f.fileno())
        old = f.read()
        try:
            _overwrite(f.fileno(), data)
        except BaseException:
            _overwrite(f.fileno(), old)
            raise


def _remove_inherited_acl(fd: int) -> None:
    """Drop the ACL a new file inherits from its directory on macOS, where it applies
    whatever the mode. On Linux mode 0600 masks an inherited one."""
    if sys.platform == 'darwin':
        libc = ctypes.CDLL(None)
        libc.acl_get_fd.restype = libc.acl_init.restype = ctypes.c_void_p
        inherited = libc.acl_get_fd(fd)
        if inherited is None:
            return
        libc.acl_free(ctypes.c_void_p(inherited))
        empty = ctypes.c_void_p(libc.acl_init(0))
        try:
            if libc.acl_set_fd(fd, empty) != 0:
                raise PermissionError(errno.EPERM, 'cannot remove the inherited ACL')
        finally:
            libc.acl_free(empty)


def _create(data: bytes, target: str, path: Path) -> None:
    """Write a new owner-only file at target, where path leads, and empty it if that
    fails: removing it by name could remove a file that replaced it. Raises
    FileExistsError if another program created the file first."""
    fd = os.open(
        target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0), 0o600
    )
    try:
        try:
            if not os.path.samestat(os.fstat(fd), os.stat(path)):
                raise TokenFileReplacedError(os.fspath(path))
            _remove_inherited_acl(fd)
        except BaseException:
            with suppress(OSError):  # Windows does not remove an open file
                if os.path.samestat(os.fstat(fd), os.stat(target)):
                    os.unlink(target)  # the next save would write under that ACL
            raise
        try:
            _overwrite(fd, data)
        except BaseException:
            with suppress(OSError):  # report the write error, not this one
                os.ftruncate(fd, 0)
            raise
    finally:
        os.close(fd)


def write_token_file(
    tokens: Mapping[str, JsonValue], path: Path, found: TokenFileId | None = None
) -> None:
    """Write the tokens; a new file is owner-only from the start and an existing one is
    written in place, so it keeps its mode, owner and links. With found, a file that is
    not the one found raises OSError. Windows ignores the mode, and the folder's ACL
    applies there."""
    data = json.dumps(tokens, indent=2).encode()  # ASCII only
    missing = found.file is None if found else not os.path.exists(path)
    if missing:  # O_EXCL refuses a symlink, so create its target
        _create(data, found.target if found else os.path.realpath(path), path)
    else:  # by path, not found.target: a symlink can have changed since
        _write_in_place(data, path, found)


def region_workspaces(
    tokens: dict[str, JsonValue], region: str, path: Path
) -> dict[str, JsonValue]:
    """The region's workspaces, added to tokens if absent. Raises TokenFileError for a
    value that is not an object, so it is not overwritten."""
    workspaces = tokens.setdefault(region, {})
    if not isinstance(workspaces, dict):
        raise TokenFileError(
            f"'{region}' in {path} must hold a JSON object of workspaces"
        )
    return workspaces


def entry_with_token(entry: JsonValue, token: str) -> JsonValue:
    """The entry with its token replaced; an object keeps its other fields, such as a
    pinned ``url``, and anything else becomes the bare token string."""
    return {**entry, 'token': token} if isinstance(entry, dict) else token


def _normalize_base_url(url: str) -> str:
    """Add https:// to a scheme-less base URL and drop the trailing '/'. http: or https:
    without a host, or with one slash, is not taken for a host."""
    url = url.strip()
    has_scheme = re.match(r'[^/?#]*://|https?:([/?#]|$)', url, re.IGNORECASE)
    url = url.rstrip('/')
    return url if has_scheme or not url else 'https://' + url


def url_variable(region: str, workspace: str) -> str:
    return f'ALPACON_MCP_{region.upper()}_{workspace.upper()}_URL'


def pinned_urls(region: str, workspace: str, entry: JsonValue) -> list[str]:
    """The base URLs set for the workspace, the one in use first: the variable
    ALPACON_MCP_<REGION>_<WORKSPACE>_URL, then the entry's ``url``."""
    urls = [
        os.getenv(url_variable(region, workspace)),
        entry.get('url') if isinstance(entry, dict) else None,
    ]
    return [
        _normalize_base_url(url) for url in urls if isinstance(url, str) and url.strip()
    ]


class TokenManager:
    """Reads and writes the region -> workspace -> token store in the config file."""

    def __init__(self, config_file: str | None = None):
        """Config file: explicit path, else ALPACON_MCP_CONFIG_FILE, else the existing
        ~/.alpacon-mcp/token.json or ./config/token.json, else the global path."""
        if config_file:
            # Use specific config file path, expand ~ to home directory
            expanded_path = os.path.expanduser(config_file)
            self.token_file = Path(expanded_path)
            logger.info('Using specified config file: %s', self.token_file)
        else:
            # Check environment variable first
            env_config_file = os.getenv('ALPACON_MCP_CONFIG_FILE')
            if env_config_file and env_config_file.strip():  # spaces can be in a name
                # Expand ~ to home directory
                expanded_path = os.path.expanduser(env_config_file)
                self.token_file = Path(expanded_path)
                logger.info('Using config file from environment: %s', self.token_file)
            else:
                # Use global config by default, fall back to local
                global_config = Path.home() / '.alpacon-mcp' / 'token.json'
                local_config = Path('config/token.json')

                if global_config.exists():
                    self.token_file = global_config
                    logger.info('Using global config file: %s', self.token_file)
                elif local_config.exists():
                    self.token_file = local_config
                    logger.info('Using local config file: %s', self.token_file)
                else:
                    # Default to global config location
                    self.token_file = global_config
                    logger.info(
                        'No config found, will use global location: %s', self.token_file
                    )

        self.config_dir = self.token_file.parent

        # Ensure config directory exists
        self.config_dir.mkdir(parents=True, exist_ok=True)
        logger.debug('Config directory created/verified: %s', self.config_dir)

        self.tokens = self._load_tokens()

    def _load_tokens(self) -> dict[str, JsonValue]:
        """Return the file's token object; {} if missing, unreadable or not one."""
        if not self.token_file.exists():
            logger.warning(
                'No token file at %s, starting with empty tokens', self.token_file
            )
            return {}

        try:
            tokens = read_token_file(self.token_file)
        except TokenFileError as e:
            logger.error('%s', e)
            return {}

        logger.info('Loaded tokens from %s: %s regions', self.token_file, len(tokens))
        return tokens

    def set_token(self, region: str, workspace: str, token: str) -> dict[str, str]:
        """Store the token in the config file; an error dict if the file or the region's
        value is unusable, which leaves the file unchanged."""
        with token_file_locked(self.token_file) as found:
            try:
                tokens = read_token_file(self.token_file, found)
                workspaces = region_workspaces(tokens, region, self.token_file)
            except TokenFileError as e:
                return {'status': 'error', 'message': str(e)}

            workspaces[workspace] = entry_with_token(workspaces.get(workspace), token)

            write_token_file(tokens, self.token_file, found)
            self.tokens = tokens

            return {
                'status': 'success',
                'message': f'Token saved for {workspace}.{region}',
                'region': region,
                'workspace': workspace,
            }

    @staticmethod
    def _entry_token(entry: JsonValue) -> str | None:
        """Return a config entry's token (string or ``{"token", ...}``), or None."""
        if isinstance(entry, dict):
            token = entry.get('token')
            return token if isinstance(token, str) and token else None
        if isinstance(entry, str) and entry:
            return entry
        return None

    def get_token(self, region: str, workspace: str) -> str | None:
        """Return the token from ALPACON_MCP_<REGION>_<WORKSPACE>_TOKEN, else the config
        file; None if neither has one."""
        logger.debug('Getting token for %s.%s', workspace, region)

        # First try environment variable: ALPACON_MCP_<REGION>_<WORKSPACE>_TOKEN
        env_var_name = f'ALPACON_MCP_{region.upper()}_{workspace.upper()}_TOKEN'
        env_token = os.getenv(env_var_name)
        if env_token:
            logger.debug(
                'Found token for %s.%s from environment variable', workspace, region
            )
            return env_token

        # Fall back to config file. An entry may be a bare token string or an
        # object ``{"token": "...", "url": "..."}``; unwrap either form.
        workspaces = self.tokens.get(region)
        if isinstance(workspaces, dict) and workspace in workspaces:
            token = self._entry_token(workspaces[workspace])
            if token:
                logger.debug(
                    'Found token for %s.%s from config file', workspace, region
                )
                return token

        logger.warning('No token found for %s.%s', workspace, region)
        return None

    def get_base_url_override(self, region: str, workspace: str) -> str | None:
        """Return the pinned API base URL, or None so the caller derives it (ADR 0027).
        Checks ALPACON_MCP_<REGION>_<WORKSPACE>_URL, then the entry's ``url``."""
        workspaces = self.tokens.get(region)
        entry = workspaces.get(workspace) if isinstance(workspaces, dict) else None
        return next(iter(pinned_urls(region, workspace, entry)), None)

    def get_all_tokens(self) -> dict[str, dict[str, JsonValue]]:
        """Get the stored tokens by region, without top-level non-object values."""
        return {
            region: workspaces
            for region, workspaces in self.tokens.items()
            if isinstance(workspaces, dict)
        }

    def get_available_regions(self) -> list[str]:
        """Return the regions that have a token object configured."""
        return list(self.get_all_tokens())

    def get_default_region(self) -> str | None:
        """Return the region when exactly one is configured, else None."""
        regions = self.get_available_regions()
        if len(regions) == 1:
            return regions[0]
        return None

    def find_region_for_workspace(self, workspace: str) -> str | None:
        """Return the region holding the workspace; None if it is in none or several."""
        matching_regions = [
            region
            for region, workspaces in self.tokens.items()
            if isinstance(workspaces, dict) and workspace in workspaces
        ]
        if len(matching_regions) == 1:
            return matching_regions[0]
        return None

    def remove_token(self, region: str, workspace: str) -> dict[str, str]:
        """Delete the token, dropping an emptied region; an error dict if it is absent
        or the file cannot be read, which leaves the file unchanged."""
        with token_file_locked(self.token_file) as found:
            try:
                tokens = read_token_file(self.token_file, found)
            except TokenFileError as e:
                return {'status': 'error', 'message': str(e)}

            workspaces = tokens.get(region)
            if isinstance(workspaces, dict) and workspace in workspaces:
                del workspaces[workspace]

                # Clean up empty region
                if not workspaces:
                    del tokens[region]

                write_token_file(tokens, self.token_file, found)
                self.tokens = tokens

                return {
                    'status': 'success',
                    'message': f'Token removed for {workspace}.{region}',
                }

            self.tokens = tokens
            return {
                'status': 'error',
                'message': f'No token found for {workspace}.{region}',
            }

    def get_auth_status(self) -> AuthStatus:
        """Summarize the stored tokens per region, with the config paths."""
        by_region = {
            region: workspaces
            for region, workspaces in self.tokens.items()
            if isinstance(workspaces, dict)  # a non-object value holds no tokens
        }
        total_tokens = sum(len(workspaces) for workspaces in by_region.values())

        regions: list[RegionStatus] = []
        for region, workspaces in by_region.items():
            regions.append(
                {
                    'region': region,
                    'workspaces': list(workspaces.keys()),
                    'count': len(workspaces),
                }
            )

        return {
            'authenticated': total_tokens > 0,
            'total_tokens': total_tokens,
            'regions': regions,
            'config_dir': str(self.config_dir),
            'token_file': str(self.token_file),
        }


# Global token manager instance
_global_token_manager = None


def use_token_file(path: Path) -> TokenManager:
    """Make the process-wide TokenManager read this file, loading it again."""
    global _global_token_manager
    _global_token_manager = TokenManager(config_file=str(path))
    return _global_token_manager


def get_token_manager() -> TokenManager:
    """Return the process-wide TokenManager, creating it on first use."""
    global _global_token_manager
    if _global_token_manager is None:
        # Let TokenManager handle config file resolution logic
        _global_token_manager = TokenManager()
    return _global_token_manager
