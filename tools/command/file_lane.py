"""Verified-file execution guidance for command results."""

import json
import re
from collections.abc import MutableMapping
from typing import TypedDict

from tools.command.submission import _CommandRecord
from utils.error_handler import validate_file_path
from utils.types import JsonValue, ToolResponse

#: What a finished file-lane command's ``error_phase`` means (ADR 0053). The
#: agent refuses with exit 1 and a ``CODE: diagnostic`` line, and the server
#: surfaces the code as one of these phases, so a caller can tell a refusal from
#: the script's own exit 1. Keyed by the server's closed set of phases.
_FILE_PHASE_HINTS: dict[str, str] = {
    'file_hash_mismatch': (
        'The file on the host changed after it was verified, so the agent '
        'refused to run it. Re-run execute_file so the current file is '
        'verified again; a standing approval only covers the unchanged file.'
    ),
    'file_payload_invalid': (
        'The agent could not read the file execution request it was sent. '
        'Re-run execute_file; if it fails the same way, the agent and server '
        'versions may not match, so upgrade the agent (upgrade_agent).'
    ),
    'file_open_failed': (
        'The agent could not open the file on the host. Check that the path '
        'exists, is a regular file, and is readable by the account the command '
        'runs as, then re-run execute_file.'
    ),
    'file_exec_unsupported': (
        'This agent cannot run verified file executions. Upgrade the agent '
        '(upgrade_agent), or run the work through execute_command instead. '
        'Retrying as-is fails the same way.'
    ),
    'file_too_large': (
        'The file on the host is over the size the agent will verify. Split the '
        'script, or move bulk data out of the entrypoint into a file it reads.'
    ),
}

#: Any other ``file_*`` phase, such as one a newer server adds, still says it
#: came from the file lane rather than leaving the caller with a bare code.
_FILE_PHASE_GENERIC_HINT = (
    'The agent refused this file execution before running it. Check that the '
    'file on the host is unchanged, then re-run execute_file; if it fails the '
    'same way, report the error_phase value.'
)


#: Set on the command row after verification, not returned as a submit-time 4xx.
USE_FILE_EXECUTION = 'use_file_execution'

_USE_FILE_EXECUTION_HINT = (
    'The server refused this command because its line carries a script body. '
    'Run the script as a verified file with execute_file instead. The refused '
    'command did not run, so nothing needs cancelling.'
)

#: execute_file has no stdin, so data fed to the refused line cannot follow.
_STDIN_NOT_CARRIED = (
    ' execute_file takes no stdin, so the data this command was fed has to '
    'move into the script.'
)

#: Refusal is per server command and the file lane needs every target to
#: support it, so resubmitting a whole fleet batch can fail with
#: file_exec_unsupported_agent on a server that was never refused.
_ONLY_REFUSED_SERVERS = (
    ' Rerun only this refused server; do not resubmit the original target set.'
)

#: Appended to a held shell-lane command's message. The next run of a script
#: is where the verified-file lane pays off, so this is where it is suggested.
_FILE_LANE_HINT = (
    ' If this command runs a script that already exists on the host, run it '
    "next time with execute_file and read_from_server=true: the file's exact "
    'bytes are reviewed, and an approver can mark that file standing so an '
    'unchanged re-run needs no human. This held command stays queued and runs '
    'if approved: to switch to execute_file now, have a human cancel it in the '
    'Alpacon console (Commands) first, or the script waits on two approval '
    'requests. No MCP tool cancels it.'
)

#: Appended instead of _FILE_LANE_HINT when the server reports that the held
#: line carries a script body (`script_body_suggestion`).
_SCRIPT_BODY_HINT = (
    ' This command line carries a script body. To have the script reviewed by '
    'its content, move the body into a file and send it with execute_file and '
    'write_file=true; for code that runs inside a container or pod, put the '
    'container command and the whole program in one host script (see '
    '"Multi-step work inside a container" in the using-alpacon skill). An '
    'approver can then mark that file standing so an unchanged re-run needs no '
    'human. This held command stays queued and runs if approved: do not '
    'resubmit it; tell the user, who can cancel it in the Alpacon console '
    '(Commands) before you send the script. No MCP tool cancels it.'
)

#: Attached to a finished shell-lane command that carried or ran a script. The
#: server suggests execute_file only while a command is held, so one approved
#: without a hold would otherwise teach the caller nothing.
_SCRIPT_BODY_RAN_HINT = (
    'This command line carried a script. Next time you want to run one, {save}, '
    'and send it with '
    'execute_file and write_file=true, which writes it to the host and runs it '
    'in one call. That call runs the script, so do not use it only to save or '
    'check one. Set interpreter to the absolute path of the one the script '
    'needs; the default is /bin/bash.'
)
_SAVE_WHOLE_LINE = (
    'move the whole line into one script, any sudo, ssh or container command included'
)
_SAVE_DECODED = (
    'put the script itself, decoded, in one file with any sudo, ssh or '
    'container command it runs under, list the arguments it was given in args'
)
_SCRIPT_RAN_WHY = (
    ' Keep the server, account and Work Session of this call. The reviewer can '
    'then read the script, and an approver can let an unchanged script run '
    'again without review. The Work Session needs the command and webftp '
    'scopes. If the server answers that it cannot run verified files, keep '
    'using execute_command there. Do not rerun this command only to switch.'
)

_SCRIPT_INTERPRETERS = r'(?:(?:ba|z|da|k)?sh|python[0-9.]*|perl|ruby|node)'
_SCRIPT_SUFFIXES = r'\.(?:sh|bash|py|pl|rb)'
_HEREDOC_RE = re.compile(r'(?:^|[^<])<<-?\s*\\?[\'"]?[A-Za-z_]\w*[\'"]?[^\n]*\n')
_HEREDOC_START_RE = re.compile(r'(?<!<)<<-?[ \t]*\\?([\'"]?)([A-Za-z_]\w*)\1')
_INLINE_PROGRAM_RE = re.compile(
    rf'(?:^|[\s;&|(/\'"]){_SCRIPT_INTERPRETERS}\s+(?:-\w+\s+)*-\w*[ce]\s'
)
_DECODE_RE = re.compile(r'base64\s+(?:-d|-D|--decode)\b')
_PIPE_LINE_BREAK_RE = re.compile(r'\|[ \t]*\n\s*')
_PIPELINE_END_RE = re.compile(r'[\n;]|&&|\|\|')
_PIPED_PROGRAM_RE = re.compile(
    rf'\|\s*(?:sudo\s+)?(?:/[^\s|]*/)?({_SCRIPT_INTERPRETERS})\b', re.ASCII
)
#: Decoded output saved to a script file by the decoder, or by a command that
#: passes the bytes on.
_SAVED_AS_SCRIPT_RE = re.compile(
    r'[^|]*(?:\|\s*(?:sudo\s+)?(?:/[^\s|]*/)?(?:cat|tee|gunzip|gzip|zcat|xz)\b[^|]*)*'
    r'(?:>\s*|\|\s*(?:sudo\s+)?(?:/[^\s|]*/)?tee(?:\s+[^\s|]+)*?\s+)'
    rf'[^\s|]+{_SCRIPT_SUFFIXES}\b',
    re.ASCII,
)


def _program_on_stdin(
    takes_value: str, takes_program: str, or_else: str = ''
) -> re.Pattern[str]:
    """Match what follows an interpreter that reads its program from stdin.

    That is nothing but options, or a name for stdin. Any other word is an
    inline program, a module or a script file, and the decoded bytes are its
    input. takes_value lists the interpreter's option letters that take a
    value, and takes_program those that take the program or a module.
    """
    value = r'[^\s\-\'"`|;&<>()][^\s\'"`|;&<>()]*'
    end = r'(?:[\s\'"`)|&]|$)'
    flag = rf'[^\W{takes_value}{takes_program}]'
    options = (
        rf'(?:\s+[-+](?:{flag}+|{flag}*[{takes_value}]\s*{value})'
        r'|\s+--(?:rcfile|init-file|check-hash-based-pycs|encoding|disable|require'
        rf'|import|conditions|input-type)\s+{value}'
        rf'|\s+--[\w-]*(?:={value})?)*'
    )
    # A quote right after the interpreter or its options closes an outer
    # command, as in ssh web '...'.
    return re.compile(
        rf'(?:[\'"`]|{options}(?:\s*(?:$|[|&)])|\s+\d?>'
        rf'|\s+(?:-|/dev/stdin|/dev/fd/0){end}|[\'"`]{end}{or_else}))',
        re.ASCII,
    )


#: The same rules as the CLI's exec hint.
_PROGRAM_ON_STDIN_RES = {
    # With -s, any other word is an argument.
    'sh': _program_on_stdin('oO', 'c', r'|\s+-\w*s\w*(?:[\s\'"`)]|$)'),
    'python': _program_on_stdin('WX', 'cm'),
    'perl': _program_on_stdin('IMm', 'eE'),
    'ruby': _program_on_stdin('CEIr', 'e'),
    # -p alone prints what stdin evaluates to.
    'node': _program_on_stdin(
        'Cr', 'ep', r'|\s+-p(?:[\'"`](?:[)|&]|$)|\s+\d?>|\s*(?:$|[|&)]))'
    ),
}
_SHEBANG_RE = re.compile(r'#!\s*/\S')
#: A shell's -n or -o noexec, which reads a script without running it.
_SYNTAX_CHECK_RE = re.compile(
    r'(?:^|[\s;&|(/\'"])(?:ba|z|da|k)?sh\s+(?:-\w*o\s+\w+\s+|-\w+\s+)*'
    r'(?:-\w*n\w*(?:\s|$)|-\w*o\s+noexec\b)'
)
_INTERPRETER_NAME_RE = re.compile(_SCRIPT_INTERPRETERS)
#: Characters that make a command line more than plain words.
_SHELL_SPECIAL = frozenset('\'"\\`$&|;<>()[]{}*?~#!\n\r')
#: A one-line -c or -e program is readable as it is, so it is not a script.
_MIN_INLINE_PROGRAM_NEWLINES = 1

#: Signals the server may name in `script_body_suggestion`.
_SCRIPT_BODY_SIGNALS = frozenset({'embedded_script'})

#: A bare interpreter basename such as bash or python3. Kept narrow because it
#: is echoed into the suggestion's instruction text.
_BARE_INTERPRETER_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,63}')


class _FileExecutionRefusal(TypedDict):
    message: str
    error_code: str
    next_action: str


def _file_phase_hint(result: _CommandRecord) -> str | None:
    """Hint for a file-lane ``error_phase``, or None for any other phase."""
    phase = result.get('error_phase')
    if not isinstance(phase, str) or not phase.startswith('file_'):
        return None
    return _FILE_PHASE_HINTS.get(phase, _FILE_PHASE_GENERIC_HINT)


def _attach_file_phase_hint(
    target: MutableMapping[str, JsonValue], source: _CommandRecord | None = None
) -> None:
    """Attach the file-lane hint for ``source``'s ``error_phase`` onto ``target``."""
    hint = _file_phase_hint(target if source is None else source)
    if hint:
        target['error_phase_hint'] = hint


def _rerun_coordinates(result: _CommandRecord) -> dict[str, str]:
    """The polled row's server, account and Work Session as tool arguments; a
    rerun must keep them or it submits a run the server never saw."""
    server = result.get('server')
    work_session = result.get('work_session')
    groupname = result.get('groupname')
    candidates = (
        ('server_id', server.get('id') if isinstance(server, dict) else server),
        ('username', result.get('username')),
        ('groupname', groupname),
        (
            'work_session_id',
            work_session.get('id') if isinstance(work_session, dict) else work_session,
        ),
    )
    return {key: value for key, value in candidates if isinstance(value, str) and value}


def _script_path_ran_hint(command: str) -> str | None:
    """The hint for a line that is exactly an interpreter, an absolute script
    path and plain arguments, the only form execute_file runs the same way.
    Anything else, such as sudo, ssh or an interpreter option, gets None."""
    words = command.split()
    if (
        _SHELL_SPECIAL.intersection(command)
        # split() breaks on a space such as U+00A0 and a shell does not, and a
        # control or format character would be echoed into the hint.
        or not command.replace('\t', ' ').isprintable()
        or len(words) < 2
        or not words[1].startswith('/')
    ):
        return None
    interpreter, path, *args = words
    name = interpreter.rpartition('/')[2]
    if not _INTERPRETER_NAME_RE.fullmatch(name):
        return None
    if interpreter.startswith('/'):
        interpreter_hint = f'interpreter="{interpreter}"'
    elif interpreter == name:
        interpreter_hint = f"interpreter set to the absolute path 'command -v {name}' prints on the host"
    else:
        return None
    return (
        'This command line ran a script by its path. Next time, run it with '
        f'execute_file, path="{path}", {interpreter_hint}, '
        f'args={json.dumps(args)} and read_from_server=true.'
    )


def _without_heredoc_bodies(command: str) -> str:
    """``command`` with the lines inside each heredoc left out."""
    kept: list[str] = []
    delimiter: str | None = None
    for line in command.split('\n'):
        if delimiter is not None:
            if line.strip() == delimiter:
                delimiter = None
            continue
        kept.append(line)
        if start := _HEREDOC_START_RE.search(line):
            delimiter = start[2]
    return '\n'.join(kept)


def _decodes_a_script(command: str) -> bool:
    """Whether a line decodes a payload and runs it or saves it as a script."""
    rest = _PIPE_LINE_BREAK_RE.sub('| ', command)
    while decode := _DECODE_RE.search(rest):
        rest = rest[decode.end() :]
        pipeline = _PIPELINE_END_RE.split(rest, maxsplit=1)[0]
        if _SAVED_AS_SCRIPT_RE.match(pipeline) or _pipes_a_script(pipeline):
            return True
        rest = rest[len(pipeline) :]
    return False


def _pipes_a_script(pipeline: str) -> bool:
    """Whether the first interpreter in a pipeline reads its program from stdin.

    An interpreter after it gets that program's output, not the decoded payload.
    """
    program = _PIPED_PROGRAM_RE.search(pipeline)
    if program is None:
        return False
    name = 'sh' if program[1].endswith('sh') else program[1].rstrip('0123456789.')
    return _PROGRAM_ON_STDIN_RES[name].match(pipeline, program.end()) is not None


def _script_ran_hint(command: str) -> str | None:
    """The execute_file pointer for a finished command line that carried a
    script body or ran a script by its path, or None."""
    # A check inside a heredoc is one step of the script, not the whole run.
    if _SYNTAX_CHECK_RE.search(_without_heredoc_bodies(command)):
        return None
    # An encoded payload saved as it is would still hide the script.
    if _decodes_a_script(command):
        return _SCRIPT_BODY_RAN_HINT.format(save=_SAVE_DECODED) + _SCRIPT_RAN_WHY
    if (
        _SHEBANG_RE.search(command)
        or _HEREDOC_RE.search(command)
        or (
            # A line break after a pipe only wraps the line.
            _PIPE_LINE_BREAK_RE.sub('| ', command).count('\n')
            >= _MIN_INLINE_PROGRAM_NEWLINES
            and _INLINE_PROGRAM_RE.search(command)
        )
    ):
        return _SCRIPT_BODY_RAN_HINT.format(save=_SAVE_WHOLE_LINE) + _SCRIPT_RAN_WHY
    path_hint = _script_path_ran_hint(command)
    return path_hint and path_hint + _SCRIPT_RAN_WHY


def _stdin_was_fed(result: _CommandRecord, stdin_fed: bool) -> bool:
    """Whether stdin was fed; some rows withhold data, so the caller's word counts."""
    return stdin_fed or bool(result.get('data'))


def _use_file_execution_refusal(
    result: _CommandRecord, stdin_fed: bool = False
) -> _FileExecutionRefusal | None:
    """The message, error_code and next_action for a use_file_execution
    refusal, or None."""
    if result.get('rejection_cause') != USE_FILE_EXECUTION:
        return None
    guidance = result.get('result')
    message = _USE_FILE_EXECUTION_HINT
    if isinstance(guidance, str) and guidance.strip():
        message = f'{guidance.strip()} {message}'
    where = ', '.join(
        f'{key}={value}' for key, value in _rerun_coordinates(result).items()
    )
    stdin = _STDIN_NOT_CARRIED if _stdin_was_fed(result, stdin_fed) else ''
    return {
        'message': message,
        'error_code': USE_FILE_EXECUTION,
        'next_action': (
            'call execute_file with the script as content and write_file=true, '
            'which writes it to an absolute path on the host and runs it in one '
            'call, on the same server and account'
            f'{f" ({where})" if where else ""}. Set interpreter to the absolute '
            'path of the interpreter the refused line invoked (such as '
            '/usr/bin/python3 for a python3 -c body); it defaults to /bin/bash.'
            f'{stdin}'
        ),
    }


def _attach_use_file_execution(entry: MutableMapping[str, JsonValue]) -> None:
    if refusal := _use_file_execution_refusal(entry):
        entry['error_code'] = refusal['error_code']
        entry['next_action'] = refusal['next_action'] + _ONLY_REFUSED_SERVERS


def _attach_file_execution_suggestion(
    response: ToolResponse,
    result: _CommandRecord,
    *,
    server_id: str,
    workspace: str,
    region: str,
    shell_lane: bool,
    stdin_fed: bool = False,
) -> None:
    """Point a held shell-lane command at execute_file: read_from_server for a
    script path, write_file for a script body the server reported; a malformed
    `file_execution_suggestion` is dropped whole."""
    suggestion = result.get('file_execution_suggestion')
    if not isinstance(suggestion, dict):
        suggestion = {}
    path = suggestion.get('path')
    interpreter = suggestion.get('interpreter')
    interpreter_name = suggestion.get('interpreter_name')
    # Only an absent or null field takes the default; a falsy value of the
    # wrong type, such as "" or false, must fail the check below.
    args = suggestion.get('args')
    if args is None:
        args = []
    # Exactly one of the two names the interpreter: an absolute path, or a
    # bare basename the caller still has to resolve on the host.
    if interpreter_name is None:
        interpreter_ok = isinstance(interpreter, str) and validate_file_path(
            interpreter
        )
    else:
        interpreter_ok = interpreter is None and (
            isinstance(interpreter_name, str)
            and _BARE_INTERPRETER_RE.fullmatch(interpreter_name) is not None
        )
    well_formed = (
        isinstance(path, str)
        and validate_file_path(path)
        and interpreter_ok
        and isinstance(args, list)
        and all(isinstance(a, str) for a in args)
    )
    # A script-path suggestion is the more specific form, so it wins. A run
    # fed stdin cannot move to execute_file, which has none.
    body = result.get('script_body_suggestion')
    signal = body.get('signal') if isinstance(body, dict) else None
    if (
        not well_formed
        and isinstance(signal, str)
        and signal in _SCRIPT_BODY_SIGNALS
        and not _stdin_was_fed(result, stdin_fed)
    ):
        response['message'] += _SCRIPT_BODY_HINT
        response['script_body_suggestion'] = {'signal': signal}
        return
    if shell_lane or well_formed:
        response['message'] += _FILE_LANE_HINT
    # execute_file has no stdin, so a run fed data cannot be suggested as one.
    if not well_formed or _stdin_was_fed(result, stdin_fed):
        return
    # The rest of the call comes off the polled row, so a caller that did not
    # submit the command (state_command_purpose) still suggests the run held.
    coordinates = _rerun_coordinates(result)
    arguments: dict[str, object] = {
        'server_id': server_id or coordinates.get('server_id'),
        'path': path,
        'interpreter': interpreter,
        'args': args,
        'read_from_server': True,
        'workspace': workspace,
        'region': region,
    }
    arguments.update(
        (key, value) for key, value in coordinates.items() if key != 'server_id'
    )
    call: dict[str, object] = {'tool': 'execute_file', 'arguments': arguments}
    if interpreter is None:
        call['interpreter_name'] = interpreter_name
        call['instruction'] = (
            f'The held line names {interpreter_name} without a path. Set '
            f'arguments.interpreter to the absolute path of {interpreter_name} '
            f"on the host (for example, run 'command -v {interpreter_name}' "
            'there) before calling execute_file. Until a human cancels the '
            'held command in the Alpacon console (Commands), it stays queued, '
            'and calling execute_file files a second approval request.'
        )
    response['execute_file_suggestion'] = call
