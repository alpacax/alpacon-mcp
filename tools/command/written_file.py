"""What to say about the file a call wrote, or may have written, on the host."""

from utils import mfa_step_up
from utils.types import ToolResponse


def add_next_action(response: ToolResponse, advice: str) -> ToolResponse:
    """End next_action with `advice`."""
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
    return add_next_action(response, _unclear(path))


def run_again(path: str, leave_out: str) -> str:
    """How to call again after this call wrote `path`. A further call never replaces
    the file: somebody may have changed it since."""
    return (
        f'This call already wrote {path} on the host: to call again, pass the same '
        f'content and leave out {leave_out}.'
    )


def _failed(response: ToolResponse) -> bool:
    """Whether a finished command's row says that it failed."""
    data = response.get('data')
    return isinstance(data, dict) and (
        data.get('success') is False or data.get('status') == 'failed'
    )


def add_written_advice(
    response: ToolResponse, path: str, again: str, *, installs: bool = False
) -> None:
    """End next_action with `again`, the run_again text or '', unless the command
    ran, or with what to do about a credential in the file. An install that failed
    counts as not run."""
    if response.get('error_code') == 'command_inline_credential':
        add_next_action(
            response,
            f'The copy this call wrote, secret included, is still at {path} on the '
            'host: pass the corrected content with overwrite=true to replace it, or '
            'delete it.',
        )
    elif again and (
        response.get('status') != 'success'
        or {'sudo_hint', 'error_phase_hint'} & response.keys()
        or (installs and _failed(response))
    ):
        add_next_action(response, again)


def add_existing_source_advice(response: ToolResponse, path: str) -> None:
    """End next_action with what to do about a source this call left as it was, when
    the install failed or its content has to change."""
    if response.get('error_code') == 'command_inline_credential' or (
        _failed(response) and 'sudo_hint' not in response
    ):
        add_next_action(
            response,
            f'The file already at {path} was left as it is. If it holds other '
            'content, check whose file it is before you pass overwrite=true, or '
            'choose another source path.',
        )
