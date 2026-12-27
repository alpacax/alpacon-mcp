"""What to say about the file a call wrote, or may have written, on the host."""

import re

from tools.command.sudo_denial import allows_sudo_rerun
from utils import mfa_step_up
from utils.command_rejection import CREDENTIAL_UNMASKABLE_CODE, refused_for_secret
from utils.common import is_http_error, refuses_blocked_agent, terminated_by_agent_block
from utils.types import JsonValue, ToolResponse


def _blocked(response: ToolResponse) -> bool:
    row = response.get('details')
    return refuses_blocked_agent(response) or (
        isinstance(row, dict) and terminated_by_agent_block(row)
    )


def add_next_action(response: ToolResponse, advice: str) -> ToolResponse:
    """End next_action with `advice`."""
    if _blocked(response):
        return response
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
    if _blocked(response):
        response['message'] += f' The file may be at {path} on the host. Tell the user.'
        return response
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


def _holds_unmaskable_credential(response: ToolResponse) -> bool:
    """Whether the server refused the command for a credential it cannot hide."""
    row = response.get('details')
    return isinstance(row, dict) and (
        row.get('denial_code') == CREDENTIAL_UNMASKABLE_CODE
    )


def note_file_submission(result: JsonValue) -> bool:
    """Keep the upload retry note only for a definite submission refusal."""
    if (
        isinstance(result, dict)
        and is_http_error(result)
        and not result.get('outcome_unknown')
    ):
        return True
    mfa_step_up.note_retry('')
    return False


def add_written_advice(
    response: ToolResponse,
    path: str,
    again: str,
    *,
    refused: bool,
    installs: bool = False,
) -> None:
    """Report the copy left on the host and preserve the command's retry decision."""
    if _blocked(response):
        response['message'] += (
            f' The copy this call wrote is still at {path} on the host. Tell the user.'
        )
        return
    if response.get('error_code') == 'command_inline_credential' or refused_for_secret(
        response.get('details')
    ):
        kind = 'file' if installs else 'script'
        add_next_action(
            response,
            f'The copy this call wrote is still at {path} on the host. If the {kind} '
            'holds the secret, pass the corrected content with overwrite=true to '
            'replace that copy, or delete it.',
        )
    elif again and (refused or allows_sudo_rerun(response)):
        add_next_action(response, again)


def add_existing_source_advice(response: ToolResponse, path: str) -> None:
    """End next_action with what to do about a source this call left as it was, when
    the install failed or its content has to change."""
    if (
        response.get('error_code') == 'command_inline_credential'
        or refused_for_secret(response.get('details'))
        or (_failed(response) and 'sudo_hint' not in response)
    ):
        add_next_action(
            response,
            f'The file already at {path} was left as it is. If it holds other '
            'content, check whose file it is before you pass overwrite=true, or '
            'choose another source path.',
        )


def _is_private_key_file(content: str | None) -> bool:
    """Recognize a single PEM block, including optional headers before the base64."""
    if not content:
        return False
    lines = content.strip().replace('\r\n', '\n').split('\n')
    begin = re.fullmatch(
        r'-----BEGIN ((?:[A-Z0-9][A-Z0-9-]* )*PRIVATE KEY)-----', lines[0]
    )
    if len(lines) < 3 or not begin or lines[-1] != f'-----END {begin[1]}-----':
        return False
    body = lines[1:-1]
    if body[0] == 'Proc-Type: 4,ENCRYPTED':
        if (
            len(body) < 4
            or not re.fullmatch(
                r'DEK-Info: [A-Z0-9]+(?:-[A-Z0-9]+)*,(?:[A-Fa-f0-9]{2})+', body[1]
            )
            or body[2] != ''
        ):
            return False
        body = body[3:]
    if not all(body):
        return False
    encoded = ''.join(body)
    return len(encoded) % 4 == 0 and bool(
        re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', encoded)
    )


def add_key_file_advice(
    response: ToolResponse,
    line: str,
    content: str | None,
    source: str,
    written: bool | None,
) -> bool:
    """Return whether the refusal calls for advice about a secret in an install."""
    if not _holds_unmaskable_credential(response):
        return False
    if written:
        add_next_action(
            response, f'The copy this call wrote is still at {source} on the host.'
        )
    elif written is False:
        add_next_action(response, f'The file already at {source} was left as it is.')
    if _is_private_key_file(content):
        add_next_action(
            response,
            f'Install the key through execute_command as the same account with `{line}`. '
            "The approver then sees only the command and the file's SHA-256, not its "
            'content. Once the key is installed, delete your uploaded copy.',
        )
    else:
        add_next_action(
            response,
            'Take the secret out of the file. Keep it in a separate file and refer to it.',
        )
    return True
