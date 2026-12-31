"""Token management utilities for Alpacon MCP server."""

import errno
import json
import os
import secrets
import stat
from collections.abc import Callable, Generator
from contextlib import contextmanager
from pathlib import Path
from typing import TypedDict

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


class TokenFileError(ValueError):
    """A token file that was read but does not hold a JSON object of regions."""


def read_token_file(
    path: Path, opener: Callable[[str, int], int] | None = None
) -> dict[str, JsonValue]:
    """Return the file's token object. Raises TokenFileError on unusable content and
    OSError on a file that cannot be read."""
    try:
        with open(path, encoding='utf-8-sig', opener=opener) as f:
            content = f.read()
        tokens = json.loads(content) if content.strip() else {}
    except ValueError as e:  # not JSON, or not UTF-8
        raise TokenFileError(f'JSON decode error in {path}: {e}') from e
    if not isinstance(tokens, dict):  # an array or scalar parses too
        raise TokenFileError(
            f'{path} must hold a JSON object of regions, found {type(tokens).__name__}'
        )
    return tokens


class LockedTokenFile:
    """A token file whose lock is held. Where the OS allows, every access goes through
    the open directory, so moving that directory cannot redirect a read or a save."""

    def __init__(self, path: Path, directory: int | None) -> None:
        self.path = path
        self._directory = directory  # descriptor; None on Windows, which has no dir_fd
        self._parent = path.parent.stat() if directory is None else os.fstat(directory)
        self._file = self._stat()

    def _at(self, name: str) -> str:
        return name if self._directory is not None else str(self.path.with_name(name))

    def _stat(self) -> os.stat_result | None:
        try:
            return os.stat(
                self._at(self.path.name),
                dir_fd=self._directory,
                follow_symlinks=False,
            )
        except FileNotFoundError:
            return None

    def _changed(self) -> OSError:
        return OSError(f'{self.path} was changed by another program during the save')

    def _check_unchanged(self) -> None:
        try:
            parent = self.path.parent.stat()
        except FileNotFoundError:
            raise self._changed() from None
        if not os.path.samestat(parent, self._parent) or _identity(
            self._stat()
        ) != _identity(self._file):
            raise self._changed()

    def _open(self, _path: str, flags: int) -> int:
        descriptor = os.open(
            self._at(self.path.name),
            flags | getattr(os, 'O_NOFOLLOW', 0),
            dir_fd=self._directory,
        )
        try:
            if self._directory is not None and (
                self._file is None
                or not os.path.samestat(os.fstat(descriptor), self._file)
            ):
                raise self._changed()
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor

    def read(self) -> dict[str, JsonValue]:
        """Return the file's token object, {} if there was no file at the lock. Raises
        as read_token_file does."""
        try:
            return read_token_file(self.path, self._open)
        except FileNotFoundError:
            if self._file is not None:  # moved away, and may be back before the save
                raise self._changed() from None
            return {}

    def write(self, tokens: dict[str, JsonValue]) -> None:
        """Replace the file whole. OSError if it is not writable or was seen to change
        since the lock. Keeps its mode and owner; a new file gets mode 0600."""
        content = json.dumps(tokens, indent=2)
        self._check_unchanged()
        current = self._file
        if current is not None:  # replacing a file does not need write access to it
            os.close(self._open(str(self.path), os.O_RDWR))
        name = f'{self.path.name}.{secrets.token_hex(8)}.tmp'
        temporary = self._at(name)
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
            dir_fd=self._directory,
        )
        try:
            with open(descriptor, 'w', encoding='utf-8') as f:
                f.write(content)
                new = os.fstat(descriptor)
            if current is not None:
                if (current.st_uid, current.st_gid) != (new.st_uid, new.st_gid):
                    os.chown(
                        temporary,
                        current.st_uid,
                        current.st_gid,
                        dir_fd=self._directory,
                    )
                os.chmod(
                    temporary, stat.S_IMODE(current.st_mode), dir_fd=self._directory
                )
            self._check_unchanged()
            os.replace(
                temporary,
                self._at(self.path.name),
                src_dir_fd=self._directory,
                dst_dir_fd=self._directory,
            )
        except BaseException:
            try:
                os.unlink(temporary, dir_fd=self._directory)
            except OSError as e:  # must not hide why the save failed
                logger.warning('Could not delete %s: %s', self.path.with_name(name), e)
            raise


def _identity(file: os.stat_result | None) -> tuple[int, ...] | None:
    return file and (
        file.st_dev,
        file.st_ino,
        file.st_mode,
        file.st_uid,
        file.st_gid,
        file.st_size,
        file.st_mtime_ns,
    )


@contextmanager
def _open_directory(path: Path) -> Generator[int | None]:
    """Yield a descriptor for dir_fd arguments, or None where the OS has none."""
    if os.open not in os.supports_dir_fd:
        yield None
        return
    # Linux and macOS flags that do not need read permission on the directory
    search = getattr(os, 'O_PATH', getattr(os, 'O_SEARCH', os.O_RDONLY))
    descriptor = os.open(path, search | os.O_DIRECTORY)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


@contextmanager
def _full_paths(directory: Path) -> Generator[None]:
    """Name the whole path in an OSError from a call that was given only a file name."""
    try:
        yield
    except OSError as e:
        if isinstance(e.filename, str):
            e.filename = str(directory / e.filename)
        if isinstance(e.filename2, str):
            e.filename2 = str(directory / e.filename2)
        raise


@contextmanager
def lock_token_file(path: Path) -> Generator[LockedTokenFile]:
    """Hold the lock that every writer of this token file takes, creating its directory.
    OSError if ``path`` led to another file by the time the lock was taken."""
    target = path.resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    lock_path = f'{target}.lock'
    with _open_directory(target.parent) as directory, _full_paths(target.parent):
        lock_name = lock_path if directory is None else f'{target.name}.lock'
        try:  # NFS grants an exclusive lock only on a writable descriptor
            descriptor = os.open(
                lock_name, os.O_RDWR | os.O_CREAT, 0o666, dir_fd=directory
            )
        except PermissionError:  # another user created it
            descriptor = os.open(lock_name, os.O_RDONLY, dir_fd=directory)
        try:
            with file_locked(descriptor):
                locked = LockedTokenFile(target, directory)
                if path.resolve() != target:  # the lock held is another file's
                    raise OSError(
                        f'{path} changed to another file before it was locked'
                    )
                yield locked
        except OSError as e:
            if e.errno == errno.EBADF:  # opened read-only, on NFS
                raise PermissionError(f'{lock_path} must be writable to lock it') from e
            raise
        finally:
            os.close(descriptor)


def store_token(
    tokens: dict[str, JsonValue], region: str, workspace: str, token: str
) -> None:
    """Set the workspace's token in place, keeping an object entry's other keys, such as
    a pinned ``url``. Raises TokenFileError if the region holds something else."""
    workspaces = tokens.setdefault(region, {})
    if not isinstance(workspaces, dict):
        raise TokenFileError(f"'{region}' must hold an object of workspaces")
    entry = workspaces.get(workspace)
    workspaces[workspace] = (
        {**entry, 'token': token} if isinstance(entry, dict) else token
    )


def _normalize_base_url(url: str) -> str:
    """Add https:// to a scheme-less base URL and drop the trailing '/'."""
    url = url.strip().rstrip('/')
    if url and '://' not in url:
        url = 'https://' + url
    return url


def url_variable(region: str, workspace: str) -> str:
    return f'ALPACON_MCP_{region.upper()}_{workspace.upper()}_URL'


def base_url_override(
    tokens: dict[str, JsonValue], region: str, workspace: str
) -> str | None:
    """Return the pinned API base URL, or None so the caller derives it (ADR 0027).
    Checks ALPACON_MCP_<REGION>_<WORKSPACE>_URL, then the entry's ``url``."""
    env_url = os.getenv(url_variable(region, workspace))
    if env_url and env_url.strip():
        return _normalize_base_url(env_url)
    return pinned_base_url(tokens, region, workspace)


def pinned_base_url(
    tokens: dict[str, JsonValue], region: str, workspace: str
) -> str | None:
    """Return the entry's ``url``, which a client without the _URL variable uses."""
    workspaces = tokens.get(region)
    if isinstance(workspaces, dict) and workspace in workspaces:
        entry = workspaces[workspace]
        if isinstance(entry, dict):
            url = entry.get('url')
            if isinstance(url, str) and url.strip():
                return _normalize_base_url(url)

    return None


class TokenManager:
    """Reads and writes the region -> workspace -> token store in the config file."""

    def __init__(self, config_file: str | None = None):
        """Config file: explicit path, else ALPACON_MCP_CONFIG_FILE, else the existing
        ~/.alpacon-mcp/token.json or ./config/token.json, else the global path."""
        self.token_file = self._find_token_file(config_file)
        self.config_dir = self.token_file.parent

        # Ensure config directory exists
        self.config_dir.mkdir(parents=True, exist_ok=True)
        logger.debug('Config directory created/verified: %s', self.config_dir)

        self.tokens = self._load_tokens()

    @staticmethod
    def _find_token_file(config_file: str | None) -> Path:
        if config_file:
            path = Path(os.path.expanduser(config_file))
            logger.info('Using specified config file: %s', path)
            return path

        if env_config_file := os.getenv('ALPACON_MCP_CONFIG_FILE', '').strip():
            path = Path(os.path.expanduser(env_config_file))
            logger.info('Using config file from environment: %s', path)
            return path

        global_config = Path.home() / '.alpacon-mcp' / 'token.json'
        if global_config.exists():
            logger.info('Using global config file: %s', global_config)
            return global_config

        local_config = Path('config/token.json')
        if local_config.exists():
            logger.info('Using local config file: %s', local_config)
            return local_config

        logger.info('No config found, will use global location: %s', global_config)
        return global_config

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
        except OSError as e:
            logger.error('IO error reading %s: %s', self.token_file, e)
            return {}

        logger.info('Loaded tokens from %s: %s regions', self.token_file, len(tokens))
        return tokens

    def set_token(self, region: str, workspace: str, token: str) -> dict[str, str]:
        """Store the token under region and workspace, persisting to the config file.
        Raises when the existing file cannot be read or written, leaving it as it is."""
        with lock_token_file(self.token_file) as locked:
            tokens = locked.read()  # keeps what another process stored
            store_token(tokens, region, workspace, token)
            locked.write(tokens)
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
        """Return the pinned API base URL, or None so the caller derives it."""
        return base_url_override(self.tokens, region, workspace)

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
        """Delete the token, dropping an emptied region; an error dict if absent.
        Raises when the existing file cannot be read or written."""
        with lock_token_file(self.token_file) as locked:
            tokens = locked.read()
            workspaces = tokens.get(region)
            if not isinstance(workspaces, dict) or workspace not in workspaces:
                self.tokens = tokens
                return {
                    'status': 'error',
                    'message': f'No token found for {workspace}.{region}',
                }
            del workspaces[workspace]
            if not workspaces:
                del tokens[region]
            locked.write(tokens)
            self.tokens = tokens

        return {
            'status': 'success',
            'message': f'Token removed for {workspace}.{region}',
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


def get_token_manager() -> TokenManager:
    """Return the process-wide TokenManager, creating it on first use."""
    global _global_token_manager
    if _global_token_manager is None:
        # Let TokenManager handle config file resolution logic
        _global_token_manager = TokenManager()
    return _global_token_manager
