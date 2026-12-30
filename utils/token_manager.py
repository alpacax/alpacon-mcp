"""Token management utilities for Alpacon MCP server."""

import errno
import json
import os
import shutil
import stat
import sys
import tempfile
from collections.abc import Generator, Mapping
from contextlib import ExitStack, contextmanager, suppress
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


class TokenFileError(Exception):
    """A token file that exists but holds no usable token object; names the cause."""


def read_token_file(path: Path) -> dict[str, JsonValue]:
    """Return the file's token object, {} if the file is missing or empty. Raises
    TokenFileError otherwise: the file may hold tokens, so it must not be overwritten."""
    try:
        with open(path) as f:
            text = f.read()
        if not text.strip():
            return {}
        tokens: JsonValue = json.loads(text)
    except FileNotFoundError:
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
def token_file_locked(path: Path) -> Generator[None]:
    """Hold the lock on a sidecar ``.lock`` file from reading the tokens to saving them,
    so a save cannot drop another one's. Without lock support it only warns."""
    with ExitStack() as stack:
        try:
            fd = os.open(
                os.path.realpath(path) + '.lock', os.O_RDWR | os.O_CREAT, 0o600
            )
            stack.callback(os.close, fd)
            stack.enter_context(file_locked(fd))
        except OSError as e:
            logger.warning('Updating %s without a lock: %s', path, e)
        yield


# The directory takes no new file, or the file is a mount point or has another owner.
_CANNOT_REPLACE = {errno.EACCES, errno.EPERM, errno.EROFS, errno.EBUSY, errno.EXDEV}


def _replace_file(data: str, target: str) -> None:
    """Swap in a complete new file, so a failed write leaves the old one as it was. An
    existing file's mode, owner and extended attributes carry over."""
    fd, temporary = tempfile.mkstemp(
        prefix=f'.{os.path.basename(target)}.', dir=os.path.dirname(target)
    )  # mode 0600
    try:
        with open(fd, 'w') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if os.path.exists(target):
            old, new = os.stat(target), os.stat(temporary)
            if (old.st_uid, old.st_gid) != (new.st_uid, new.st_gid):
                os.chown(temporary, old.st_uid, old.st_gid)
            shutil.copystat(target, temporary)
            os.utime(temporary)
        os.replace(temporary, target)
    finally:
        with suppress(FileNotFoundError):  # gone once it replaced the target
            os.unlink(temporary)


def _must_write_in_place(target: str) -> bool:
    """Whether replacing an existing file would lose something: its Windows ACL, another
    hard link, or the protection of a file this user may not write."""
    try:
        status = os.stat(target)
    except FileNotFoundError:
        return False
    return (
        sys.platform == 'win32'
        or not stat.S_ISREG(status.st_mode)
        or status.st_nlink > 1
        or not os.access(target, os.W_OK)
    )


def write_token_file(tokens: Mapping[str, JsonValue], path: Path) -> None:
    """Write the tokens; a new file is owner-only from the start and an existing one
    keeps its mode. Windows ignores the mode, and the folder's ACL applies there."""
    data = json.dumps(tokens, indent=2)
    target = os.path.realpath(path)  # a symlink stays, and its target is written
    if not _must_write_in_place(target):
        try:
            _replace_file(data, target)
            return
        except OSError as e:
            if e.errno not in _CANNOT_REPLACE:
                raise
            logger.debug('Writing %s in place: %s', target, e)

    # Not atomic: a write that fails here, as on a full disk, can lose the old content.
    with open(target, 'w', opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
        f.write(data)


def entry_with_token(entry: JsonValue, token: str) -> JsonValue:
    """The entry with its token replaced; an object keeps its other fields, such as a
    pinned ``url``, and anything else becomes the bare token string."""
    return {**entry, 'token': token} if isinstance(entry, dict) else token


def pinned_url(entry: JsonValue) -> str | None:
    """The entry's ``url`` as it is written, or None if it pins none."""
    url = entry.get('url') if isinstance(entry, dict) else None
    return url if isinstance(url, str) and url.strip() else None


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
            if env_config_file:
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

    def _save_tokens_to_file(
        self, tokens: dict[str, JsonValue], file_path: Path
    ) -> None:
        """Write the tokens to file_path."""
        # Ensure directory exists
        file_path.parent.mkdir(exist_ok=True)
        write_token_file(tokens, file_path)

    def _save_tokens(self) -> None:
        """Persist the tokens to the config file."""
        self._save_tokens_to_file(self.tokens, self.token_file)

    def set_token(self, region: str, workspace: str, token: str) -> dict[str, str]:
        """Store the token under region and workspace, persisting to the config file;
        an error dict if the file cannot be read, which leaves it unchanged."""
        with token_file_locked(self.token_file):
            try:
                self.tokens = read_token_file(self.token_file)
            except TokenFileError as e:
                return {'status': 'error', 'message': str(e)}

            workspaces = self.tokens.get(region)
            if not isinstance(workspaces, dict):  # absent, or not an object to add to
                workspaces = self.tokens[region] = {}

            workspaces[workspace] = entry_with_token(workspaces.get(workspace), token)

            self._save_tokens()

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

    @staticmethod
    def _normalize_base_url(url: str) -> str:
        """Add https:// to a scheme-less base URL and drop the trailing '/'."""
        url = url.strip().rstrip('/')
        if url and '://' not in url:
            url = 'https://' + url
        return url

    def get_base_url_override(self, region: str, workspace: str) -> str | None:
        """Return the pinned API base URL, or None so the caller derives it (ADR 0027).
        Checks ALPACON_MCP_<REGION>_<WORKSPACE>_URL, then the entry's ``url``."""
        env_var_name = f'ALPACON_MCP_{region.upper()}_{workspace.upper()}_URL'
        env_url = os.getenv(env_var_name)
        if env_url and env_url.strip():
            return self._normalize_base_url(env_url)

        workspaces = self.tokens.get(region)
        if isinstance(workspaces, dict) and workspace in workspaces:
            url = pinned_url(workspaces[workspace])
            if url:
                return self._normalize_base_url(url)

        return None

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
        with token_file_locked(self.token_file):
            try:
                self.tokens = read_token_file(self.token_file)
            except TokenFileError as e:
                return {'status': 'error', 'message': str(e)}

            workspaces = self.tokens.get(region)
            if isinstance(workspaces, dict) and workspace in workspaces:
                del workspaces[workspace]

                # Clean up empty region
                if not workspaces:
                    del self.tokens[region]

                self._save_tokens()

                return {
                    'status': 'success',
                    'message': f'Token removed for {workspace}.{region}',
                }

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


def use_token_file(path: Path) -> None:
    """Make the process-wide TokenManager read this file, loading it again."""
    global _global_token_manager
    _global_token_manager = TokenManager(config_file=str(path))


def get_token_manager() -> TokenManager:
    """Return the process-wide TokenManager, creating it on first use."""
    global _global_token_manager
    if _global_token_manager is None:
        # Let TokenManager handle config file resolution logic
        _global_token_manager = TokenManager()
    return _global_token_manager
