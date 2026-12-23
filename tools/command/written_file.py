"""What to do with the file a call wrote, or may have written, on the host."""

from utils import mfa_step_up
from utils.types import ToolResponse

#: Refusals the same content at the same path cannot clear.
_CONTENT_CODES = frozenset(
    {
        'install_file_content_too_large',
        'install_file_content_not_text',
        'file_exec_content_too_large',
        'file_exec_empty_content',
        'file_too_large',
    }
)
_PATH_CODES = frozenset({'install_file_request_invalid', 'file_exec_invalid_path'})


def _reuse(path: str, use_existing: str) -> str:
    return (
        f'This call already wrote {path} on the host: if you call again, '
        f'{use_existing} and leave out overwrite.'
    )


def _failed(response: ToolResponse) -> bool:
    """Whether a finished command's row says that it failed."""
    data = response.get('data')
    if not isinstance(data, dict):
        return False
    if (success := data.get('success')) is None:
        return data.get('status') == 'failed'
    return not success


def _add(response: ToolResponse, advice: str) -> ToolResponse:
    next_action = response.get('next_action')
    response['next_action'] = f'{next_action} {advice}' if next_action else advice
    return response


def _unclear(path: str) -> str:
    return (
        f'The file may already be at {path} on the host: check there before calling '
        'again, and if it holds a secret, replace it with overwrite=true or delete it.'
    )


def note_maybe_written(path: str) -> None:
    """note_written from the moment the host may have started the transfer."""
    mfa_step_up.note_retry(_unclear(path))


def add_maybe_written_advice(response: ToolResponse, path: str) -> ToolResponse:
    """End next_action with what to check after a write that ended unclearly."""
    return _add(response, _unclear(path))


def note_written(path: str, use_existing: str) -> None:
    """Have an answer the tool does not build itself, such as an MFA step-up, say
    that the file is written."""
    mfa_step_up.note_retry(_reuse(path, use_existing))


def add_written_file_advice(
    response: ToolResponse, *, path: str, use_existing: str, installs: bool = False
) -> ToolResponse:
    """End next_action with what a further call does about the file this one wrote.
    `use_existing` says how the calling tool takes the file already there. A script that
    ran and failed gets none; `installs` is a command that only copies the file."""
    if response.get('status') == 'success' and not (
        {'sudo_hint', 'error_phase_hint'} & response.keys()
    ):
        if installs and _failed(response):
            return _add(
                response,
                f'{_reuse(path, use_existing)} If the command refused SOURCE, pass '
                'content again with overwrite=true instead.',
            )
        return response  # the command ran
    data = response.get('data')
    phase = data.get('error_phase') if isinstance(data, dict) else None
    match response.get('error_code') or phase:
        case 'command_inline_credential':
            advice = (
                f'The copy this call wrote, secret included, is still at {path} on '
                'the host: pass the corrected content with overwrite=true to '
                'replace it, or delete it.'
            )
        case str() as code if code in _CONTENT_CODES:
            advice = (
                f'The copy this call wrote is still at {path} on the host: pass '
                'overwrite=true if you change the content, or delete it if nothing '
                'uses it.'
            )
        case str() as code if code in _PATH_CODES:
            advice = (
                f'The copy this call wrote is still at {path} on the host: '
                f'{use_existing} if that path stays the same, or delete the copy if '
                'you choose another.'
            )
        case _:
            advice = _reuse(path, use_existing)
    return _add(response, advice)
