"""The strict install-file command line, and the checks its content must pass."""

import hashlib
import re
from posixpath import normpath

from tools.command.host_file import FILE_CONTENT_MAX_BYTES
from tools.command.submission import INSTALL_COMMAND
from tools.command.sudo_denial import _sudo_denial_codes
from tools.command.written_file import add_next_action
from utils.common import (
    INSTALL_FILE_REFUSAL_HINTS,
    error_response,
    is_work_session_gate_code,
)
from utils.types import ToolErrorResponse, ToolResponse

#: Ceiling the server puts on a command line, in characters.
_LINE_MAX_LENGTH = 2048

# The server reads the line with one strict pattern, so a value outside these
# would be refused after the write.
_PATH_RE = re.compile(r'/[A-Za-z0-9._/@+-]+')
_MODE_RE = re.compile(r'0?[0-7]{3}')
_ACCOUNT_RE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}')
_ACCOUNT_ID_RE = re.compile(r'[0-9]+')
#: 4294967295 means "no change" to chown.
_ACCOUNT_ID_MAX = 2**32 - 2

#: Control characters other than tab, LF and CR: an approver cannot read them.
_NOT_TEXT_RE = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]')


def _name_install_scopes(response: ToolResponse) -> ToolResponse:
    """Add every scope an install needs to a Work Session refusal or a sudo denial
    for a scope: either speaks only of the step that drew it."""
    code, row = response.get('code'), response.get('data')
    refused = (
        isinstance(code, str)
        and is_work_session_gate_code(code)
        and code != 'work_session_not_active'  # that session only waits
    )
    if refused or (
        isinstance(row, dict)
        and 'WORK_SESSION_SCOPE_NOT_ALLOWED' in _sudo_denial_codes(row)
    ):
        add_next_action(
            response,
            'install_file needs the "command", "webftp" and "sudo" scopes, so ask for '
            'all of them at once.',
        )
    return response


def _is_install_path(path: str) -> bool:
    return (
        bool(_PATH_RE.fullmatch(path))
        and not path.startswith('//')
        and normpath(path) == path
        and path.split('/')[1] not in {'dev', 'proc', 'sys'}
    )


def _is_install_account(name: str) -> bool:
    if _ACCOUNT_ID_RE.fullmatch(name):
        # The length bound keeps int() off a value no account id can have.
        return len(name) <= 32 and int(name) <= _ACCOUNT_ID_MAX
    return bool(_ACCOUNT_RE.fullmatch(name))


def _install_request_refusal(
    *, source: str, target: str, mode: str, owner: str, group: str
) -> ToolErrorResponse | None:
    """Refuse a value the install line cannot carry, or None when all fit."""
    problem = ''
    for name, path in (('source', source), ('target', target)):
        if not _is_install_path(path):
            problem = (
                f'{name} must be an absolute path of letters, digits and '
                "._/@+-, without '.', '..' or empty parts, and not under /dev, "
                '/proc or /sys.'
            )
    if source == target:
        problem = (
            'source and target must be different paths: the command copies one to '
            'the other.'
        )
    if not _MODE_RE.fullmatch(mode):
        problem = 'mode must be three octal digits, such as 644.'
    for name, account in (('owner', owner), ('group', group)):
        if not _is_install_account(account):
            problem = f'{name} must be a plain account name or number.'
    if not problem and (
        len(_install_line(b'', source, target, mode, owner, group)) > _LINE_MAX_LENGTH
    ):
        problem = (
            f'source and target are too long together: the command is limited '
            f'to {_LINE_MAX_LENGTH} characters.'
        )
    if not problem:
        return None
    return error_response(problem, error_code='install_file_request_invalid')


def _install_line(
    content: bytes, source: str, target: str, mode: str, owner: str, group: str
) -> str:
    """The command that writes source to target only while source holds content."""
    digest = hashlib.sha256(content).hexdigest()
    return (
        f'{INSTALL_COMMAND} --sha256 {digest} --mode {mode} '
        f'--owner {owner} --group {group} {source} {target}'
    )


def _install_text(content: bytes, line: str) -> str | ToolErrorResponse:
    """The content as the text an approver reads, or a refusal that never quotes
    it when the server would refuse it."""
    if len(content) > FILE_CONTENT_MAX_BYTES:
        code = 'install_file_content_too_large'
        return error_response(INSTALL_FILE_REFUSAL_HINTS[code], error_code=code)
    try:
        text = content.decode('utf-8')
    except UnicodeDecodeError:
        return error_response(
            'content is not UTF-8 text. If this is a binary file already on the host, '
            'run this command through execute_command. The approver then sees only '
            f'its SHA-256. The command: {line}',
            error_code='install_file_content_not_text',
        )
    if _NOT_TEXT_RE.search(text):
        code = 'install_file_content_not_text'
        return error_response(INSTALL_FILE_REFUSAL_HINTS[code], error_code=code)
    return text
