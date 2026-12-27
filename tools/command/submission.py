"""Command submissions, reads, and purpose answers on the Alpacon API."""

from collections.abc import Mapping

from utils.common import exclude_none, resolve_work_session_id
from utils.http_client import http_client
from utils.types import JsonValue

#: Ceiling the server puts on a stated purpose, on both write paths (ADR 0052).
#: Truncating here rather than letting the server refuse keeps a long purpose
#: from costing the command its one demand.
PURPOSE_MAX_LENGTH = 2000

#: What runs the file when the caller names no interpreter. Absolute on purpose:
#: the server refuses a bare name, because the host's PATH would then decide
#: what actually executes.
DEFAULT_INTERPRETER = '/bin/bash'

#: What an install_file line starts with. The server accepts exactly this form.
INSTALL_COMMAND = 'sudo /usr/bin/alpamon install-file'

type _CommandRecord = Mapping[str, JsonValue]  # one command row, as read


#: Statuses of a command still advancing; only these extend the wait.
_COMMAND_IN_PROGRESS = frozenset(
    {'running', 'verifying', 'delivered', 'queued', 'scheduled'}
)

#: Not 'stuck': the server shows it when no result came in time, yet the command
#: may still finish, so reading it as a failure invites a rerun.
_COMMAND_REFUSED = frozenset({'denied', 'rejected', 'cancelled'})


def _requester_fields(
    *,
    username: str | None,
    run_after: list[str] | None,
    scheduled_at: str | None,
    work_session_id: str | None,
    purpose: str | None,
    purpose_demand_supported: bool,
) -> dict[str, object]:
    """Submit-body fields describing the requester, shared by the shell and file
    lanes (ADR 0053) so a rule such as the blank-purpose one holds on both."""
    fields: dict[str, object] = {}
    if username:
        fields['username'] = username
    if run_after:
        fields['run_after'] = run_after
    if scheduled_at:
        fields['scheduled_at'] = scheduled_at
    if ws_id := resolve_work_session_id(work_session_id):
        fields['work_session'] = ws_id
    # Strip first: a whitespace-only purpose is truthy, so without this it is
    # sent, refused with a 400, and the 400 costs the command its one demand.
    # Blank means unstated, and unstated has to arrive as an absent field—the
    # arming check reads absence, not emptiness.
    if stated := (purpose or '').strip():
        fields['purpose'] = stated[:PURPOSE_MAX_LENGTH]
    # Declared only by a caller that will actually answer the demand (ADR 0052).
    # The gate parks the command for COMMAND_PURPOSE_DEADLINE and nobody is
    # listening on a fire-and-forget submit, so declaring it there would buy a
    # silent delay of that length per command and nothing else.
    if purpose_demand_supported:
        fields['purpose_demand_supported'] = True
    return fields


async def _submit_command(
    server_id: str,
    command: str,
    workspace: str,
    shell: str = 'system',
    username: str | None = None,
    groupname: str | None = None,
    env: dict[str, str] | None = None,
    run_after: list[str] | None = None,
    scheduled_at: str | None = None,
    data: str | None = None,
    file_content: str | None = None,
    work_session_id: str | None = None,
    purpose: str | None = None,
    purpose_demand_supported: bool = False,
    region: str = '',
    *,
    token: str | None = None,
) -> JsonValue:
    command_data: dict[str, object] = {
        'server': server_id,
        'shell': shell,
        'line': command,
    }
    if groupname:
        command_data['groupname'] = groupname

    if env:
        command_data['env'] = env
    if data:
        command_data['data'] = data
    # An empty file is content too. An older server ignores the field.
    if file_content is not None:
        command_data['file_content'] = file_content
    command_data.update(
        _requester_fields(
            username=username,
            run_after=run_after,
            scheduled_at=scheduled_at,
            work_session_id=work_session_id,
            purpose=purpose,
            purpose_demand_supported=purpose_demand_supported,
        )
    )

    return await http_client.post(
        region=region,
        workspace=workspace,
        endpoint='/api/events/commands/',
        token=token,
        data=command_data,
    )


async def _submit_file_execution(
    server_id: str,
    path: str,
    content: str,
    workspace: str,
    interpreter: str = DEFAULT_INTERPRETER,
    args: list[str] | None = None,
    reuse_days: int | None = None,
    username: str | None = None,
    groupname: str | None = None,
    run_after: list[str] | None = None,
    scheduled_at: str | None = None,
    work_session_id: str | None = None,
    purpose: str | None = None,
    purpose_demand_supported: bool = False,
    region: str = '',
    *,
    token: str | None = None,
) -> JsonValue:
    """Submit a verified file execution (ADR 0053): `content` goes out
    byte-for-byte and the body carries no shell, line, data or env key."""
    file_spec: dict[str, object] = {
        'path': path,
        'interpreter': interpreter,
        'args': list(args or []),
        'content': content,
        **exclude_none(reuse_days=reuse_days),
    }
    command_data: dict[str, object] = {
        'server': server_id,
        'file': file_spec,
    }
    if groupname:
        command_data['groupname'] = groupname
    command_data.update(
        _requester_fields(
            username=username,
            run_after=run_after,
            scheduled_at=scheduled_at,
            work_session_id=work_session_id,
            purpose=purpose,
            purpose_demand_supported=purpose_demand_supported,
        )
    )

    return await http_client.post(
        region=region,
        workspace=workspace,
        endpoint='/api/events/commands/',
        token=token,
        data=command_data,
    )


def _omit_install_content(row: JsonValue, install: dict[str, JsonValue] | None) -> None:
    """Keep the install text out of results and report an explicit null from an older server."""
    if not isinstance(row, dict):
        return
    if install is None and not str(row.get('line')).startswith(INSTALL_COMMAND):
        return
    if row.pop('file_content', '') is None and install is not None:
        install['warning'] = (
            'The approver did not see the file content. This server showed only '
            'the command and the SHA-256.'
        )


async def _get_command_result(
    command_id: str,
    workspace: str,
    region: str = '',
    *,
    token: str | None = None,
    install: dict[str, JsonValue] | None = None,
) -> JsonValue:
    row = await http_client.get(
        region=region,
        workspace=workspace,
        endpoint=f'/api/events/commands/{command_id}/',
        token=token,
    )
    _omit_install_content(row, install)
    return row


async def _answer_purpose_demand(
    command_id: str,
    purpose: str,
    workspace: str,
    region: str = '',
    *,
    token: str | None = None,
) -> JsonValue:
    return await http_client.post(
        region=region,
        workspace=workspace,
        endpoint=f'/api/events/commands/{command_id}/purpose/',
        token=token,
        data={'purpose': purpose.strip()[:PURPOSE_MAX_LENGTH]},
    )


def _purpose_was_truncated(purpose: str | None) -> bool:
    """Whether trimming to PURPOSE_MAX_LENGTH cut anything, so the caller can
    say the assessor judged words it did not write."""
    return len((purpose or '').strip()) > PURPOSE_MAX_LENGTH
