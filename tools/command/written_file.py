"""What to say about the file a call wrote, or may have written, on the host."""

from utils import mfa_step_up
from utils.types import ToolResponse


def _add(response: ToolResponse, advice: str) -> ToolResponse:
    next_action = response.get('next_action')
    response['next_action'] = f'{next_action} {advice}' if next_action else advice
    return response


def _unclear(path: str) -> str:
    return (
        f'The file may be at {path} on the host. If it holds a secret, check whether '
        'that copy is yours before you replace or delete it.'
    )


def note_maybe_written(path: str) -> None:
    """Have an answer the tool does not build itself, such as an MFA step-up, say
    that the host may have started the transfer."""
    mfa_step_up.note_retry(_unclear(path))


def add_maybe_written_advice(response: ToolResponse, path: str) -> ToolResponse:
    """End next_action with what to check after a write that ended unclearly."""
    return _add(response, _unclear(path))


def _run_again(path: str) -> str:
    return (
        f'This call already wrote {path} on the host: to call again, pass the same '
        'content and leave out write_file and overwrite.'
    )


def note_script_written(path: str) -> None:
    """note_maybe_written for a script that is written."""
    mfa_step_up.note_retry(_run_again(path))


def add_written_advice(
    response: ToolResponse, path: str, *, installs: bool = False
) -> None:
    """End next_action with what is left to do about the file this call wrote. An
    install needs nothing but the same call again, except after a credential."""
    if response.get('error_code') == 'command_inline_credential':
        _add(
            response,
            f'The copy this call wrote, secret included, is still at {path} on the '
            'host: pass the corrected content with overwrite=true to replace it, or '
            'delete it.',
        )
    elif not installs and (
        response.get('status') != 'success'  # else the script ran
        or {'sudo_hint', 'error_phase_hint'} & response.keys()
    ):
        _add(response, _run_again(path))


def add_existing_source_advice(response: ToolResponse, path: str) -> None:
    """End next_action with what to do about a source this call left as it was, when
    the install failed or its content has to change."""
    data = response.get('data')
    failed = isinstance(data, dict) and (
        data.get('success') is False or data.get('status') == 'failed'
    )
    if response.get('error_code') == 'command_inline_credential' or (
        failed and 'sudo_hint' not in response
    ):
        _add(
            response,
            f'The file already at {path} was left as it is. If it holds other '
            'content, check whose file it is before you pass overwrite=true, or '
            'choose another source path.',
        )
