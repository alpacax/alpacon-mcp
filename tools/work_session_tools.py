"""Work Session management tools for Alpacon MCP server."""

import json
from functools import partial
from http import HTTPStatus
from typing import Annotated, Literal, NotRequired, TypedDict

from mcp.types import ToolAnnotations
from pydantic import Field, StrictBool

from utils import approval_wait
from utils import work_session_sudo as sudo
from utils.api_call import http_call_response
from utils.command_rejection import attach_rejection
from utils.common import (
    PAGE_DESCRIPTION,
    WORK_SESSION_PAUSED_NEXT_ACTION,
    WORK_SESSION_SCOPE_GUIDANCE,
    WORK_SESSION_STATUS_PAUSED,
    RefusalRendering,
    build_list_params,
    error_response,
    exclude_none,
    pending_approval_response,
    success_response,
    unwrap_http_result,
)
from utils.cursor_pagination import (
    CURSOR_DESCRIPTION,
    CURSOR_WALK_DESCRIPTION,
    cursor_list_response,
)
from utils.decorators import mcp_tool_handler
from utils.error_handler import format_validation_error
from utils.http_client import http_client
from utils.session_admission import (
    ADMISSION_STATE_DESCRIPTION,
    RISK_BAND_PENDING_MESSAGE,
    admission_state,
    attach_admission_state,
    attach_admission_states,
    offer_admission_wait,
    offer_change,
)
from utils.tool_annotations import ADDITIVE, DESTRUCTIVE, IDEMPOTENT_WRITE, READ_ONLY
from utils.types import (
    JsonValue,
    OptionalServerIds,
    ServerId,
    ServerIds,
    SessionId,
    ToolResponse,
)
from utils.unreached_targets import (
    SESSION_PAGE,
    SESSION_TARGETS_DESCRIPTION,
    attach_hidden_targets_note,
    session_note,
)

_API_SESSIONS = '/api/work-sessions/sessions/'

# The paged timeline refuses a `page_size` above this with a 400.
_TIMELINE_MAX_PAGE_SIZE = 500

# `include_records` stays declared because the SDK drops an argument the
# published schema does not name before the call, where it could not be refused.
_INCLUDE_RECORDS_REFUSED = (
    'omit it. The paged timeline carries no recordings, so include_records '
    'cannot be honoured and is refused rather than dropped. Read a recording '
    'with work_session_records instead, which pages one websh session of this '
    'work session, named by the `id` of a `websh_session` item here.'
)

# The record page's own bounds. The server reads a page of recording chunks,
# each up to 128 KiB raw, so these are far below the timeline's.
_RECORD_MAX_PAGE_SIZE = 16
_RECORD_DEFAULT_PAGE_SIZE = 8

_INCLUDE_RECORDS_DESCRIPTION = (
    'Do not pass it: the timeline carries no recordings, so any value is refused '
    'rather than quietly ignored. Read a recording with work_session_records.'
)

_WEBSH_SESSION_ID_DESCRIPTION = (
    'Websh session to read: the `id` of a `websh_session` item on '
    'work_session_timeline, so call that first to learn which sessions a Work '
    'Session recorded.'
)

_RECORDS_CURSOR_DESCRIPTION = (
    "The previous page's `data.next`, to read the page after it; stop when `next` "
    'is null. It is bound to the websh session it was minted for, so keep sending '
    'the same websh_session_id while paging one recording.'
)

_RECORDS_PAGE_SIZE_DESCRIPTION = (
    f'1 to {_RECORD_MAX_PAGE_SIZE}, default {_RECORD_DEFAULT_PAGE_SIZE}; a value '
    'outside that is refused before any request.'
)

_ISO_EXPIRES_DESCRIPTION = 'ISO 8601 datetime string.'

_UPDATE_EXPIRES_DESCRIPTION = (
    'ISO 8601 datetime string. Honored only for pending sessions; for approved or '
    'active ones it is ignored, so use work_session_extend instead.'
)

_EXTEND_EXPIRES_DESCRIPTION = (
    'New expiry as an ISO 8601 datetime string; it must be later than the current one.'
)

_EXTEND_REASON_DESCRIPTION = (
    'Required on every request: a short justification for why more time is needed, '
    'shown to the human approver when this extension needs a decision.'
)

_TARGET_ACCOUNT_DESCRIPTION = (
    'The single OS account the commands will run as, such as "root". Set it whenever '
    'you intend to run commands as another account, so that account is approved '
    'together with the session, then pass the same account as username to '
    'execute_command and execute_file; omit it to run as the default account. '
    'Running directly as root is declared here; the "sudo" scope is for elevation '
    'from another account.'
)

_STATUS_FILTER_DESCRIPTION = (
    'Filter by status: "pending", "approved", "active", "completed", "rejected", '
    '"cancelled", "expired" or "revoked".'
)

_REQUESTER_TYPE_DESCRIPTION = (
    'Filter by requester: "user" (human) or "agent" (AI agent).'
)

_TITLE_DESCRIPTION = 'Pass an empty string to clear it.'

_FORCE_DESCRIPTION = (
    'Retry an analysis stuck in pending or processing; the server enforces a '
    'minimum age guard and never discards completed results.'
)

_SCOPES_DESCRIPTION = (
    'Operations the session allows: "command" (execute_command, execute_file), '
    '"webftp" (file transfers), "tunnel" (port forwarding), "sudo" (privilege elevation). '
)

_CREATE_SCOPES_DESCRIPTION = _SCOPES_DESCRIPTION + WORK_SESSION_SCOPE_GUIDANCE

_SESSION_DESCRIPTION = (
    'What you are doing and why, written as prose for the human who approves the '
    'session. It is NOT a command list and nothing in it is executed—commands run '
    'via execute_command once the session is active. Be specific: name the targets, '
    'the action, and what will not be touched; a bare word like "maintenance" gives '
    'the approver nothing to decide on. Markdown supported.'
)

_ChangeKind = Literal['read', 'change', 'emergency_change'] | None
_CHANGE_KIND_DESCRIPTION = (
    '`read` if nothing on the server will change. '
    '`change` for a planned change, including a deployment. '
    '`emergency_change` to fix an incident or an urgent vulnerability now.'
)
_Recovery = Annotated[
    str | None,
    Field(
        description=(
            'Required for `change`. In up to 500 characters, say what you will do '
            'if it goes wrong: undo it, or restore the service another way.'
        )
    ),
]
_Reference = Annotated[
    str | None,
    Field(
        description='The ticket or incident ID, if there is one. Up to 128 characters on one line.'
    ),
]


def _warn_if_change_info_missing(response: ToolResponse, sent: bool) -> None:
    session = response.get('data')
    if sent and isinstance(session, dict) and 'change_info' not in session:
        response['warning'] = (
            "This server doesn't store change information yet, so the approver "
            "didn't see the kind, ticket or recovery plan."
        )


_UPDATE_SCOPES_DESCRIPTION = (
    'Replaces the whole scope list, so list every scope the session keeps. '
    + _SCOPES_DESCRIPTION
    + 'For system changes or protected reads, include "sudo". Use "command" alone if your account can do the whole task.'
)

# Alpacon evaluates every step before it answers, for up to 90 seconds.
_PREVIEW_TIMEOUT = 100.0

_PREVIEW_UNANSWERED_NEXT_ACTION = (
    'Nothing was applied: a preview never changes the session. Its result is lost, '
    'so preview again if you still need it; each preview evaluates every step again '
    "and counts toward the workspace's AI usage again."
)

_EXECUTION_PLAN_DESCRIPTION = (
    "The plan to preview, in the order its steps run: a step's place in the list "
    'is its order, counted from 0, which evidence_steps name. Each step runs on '
    'one server as one account, either as an exact command line (line) or as a '
    'file run (file), never both.'
)

_PLAN_REVISION_DESCRIPTION = (
    'Revision number of the running plan, 1 or higher: '
    'submission_evaluation.revision in the answer to its submission.'
)

_PLAN_STOPPED_NEXT_ACTION = (
    "Do not send the plan's remaining steps again. Tell the user that the plan "
    'stopped, why (data.stop_reason), and that continuing needs a new plan, '
    'submitted and approved again. A command already running was not killed. '
    'Commands outside the plan still follow the ordinary rules.'
)

_PLAN_STOP_UNANSWERED_NEXT_ACTION = (
    'The plan may still be running. Send the same call again: a plan that already '
    "stopped returns its first stop. Do not send the plan's remaining steps."
)

_SUDO_POLICIES_DESCRIPTION = (
    "The session's whole set of sudo policies after this change: the list "
    "replaces the session's sudo policies. Keep a policy by listing it with its "
    'id and its current fields from work_session_get, add one by leaving out id, '
    'and remove one by leaving it out; an empty list removes them all. A '
    'non-empty list needs the "sudo" scope on the session, or in scopes when '
    'sent. At most 10 entries.'
)

_UPDATE_SUDO_POLICIES_DESCRIPTION = (
    _SUDO_POLICIES_DESCRIPTION
    + ' A change that only removes or narrows policies applies immediately; '
    'adding or widening one may be queued for human approval. A pending session '
    'ignores sudo_policies.'
)

_PREVIEW_SUDO_POLICIES_DESCRIPTION = (
    _SUDO_POLICIES_DESCRIPTION
    + " When sent, sudo_gaps is measured against this set instead of the session's "
    'current policies.'
)


class ExecutionPlanFileInput(TypedDict):
    """A file step's entrypoint, named as execute_file names it."""

    interpreter: Annotated[
        str, Field(description='The interpreter that runs the script, such as /bin/sh.')
    ]
    path: Annotated[
        str, Field(description='Absolute path of the script on the server.')
    ]
    content: Annotated[str, Field(description='The script itself.')]
    args: NotRequired[list[str]]


class ExecutionPlanStepInput(TypedDict):
    """One step of an execution plan, sent as given."""

    server: ServerId
    username: Annotated[str, Field(description='The OS account the step runs as.')]
    groupname: NotRequired[str]
    line: NotRequired[
        Annotated[
            str,
            Field(description='The exact command line the step runs. Omit with file.'),
        ]
    ]
    shell: NotRequired[
        Annotated[
            str,
            Field(
                description=(
                    '"system", the default and the only shell a plan step may '
                    'name; only with line.'
                )
            ),
        ]
    ]
    file: NotRequired[
        Annotated[
            ExecutionPlanFileInput,
            Field(description='A script to run instead of a line. Omit with line.'),
        ]
    ]
    # A plain string rather than a Literal, so a value the server refuses comes
    # back with the server's own code instead of a schema error.
    proposed_class: Annotated[
        str,
        Field(
            description=(
                'What the step does to the server: "read", "write" or '
                '"destructive". The evaluation may raise it, never lower it.'
            )
        ),
    ]
    expected_result: NotRequired[
        Annotated[
            str, Field(description='What the step shows when it does what it should.')
        ]
    ]
    evidence_steps: NotRequired[
        Annotated[
            list[int],
            Field(
                description=(
                    'Orders of earlier steps this step relies on, ascending, such '
                    'as the dry run or backup before a destructive step.'
                )
            ),
        ]
    ]


class SudoPolicyInput(TypedDict):
    """One sudo policy as the session holds it after the change, sent as given."""

    id: NotRequired[
        Annotated[
            str,
            Field(
                description=(
                    'The id of a policy already on the session, as '
                    'work_session_get lists it under sudo_policies, to keep or '
                    'change that policy. Omit it to add a new one.'
                )
            ),
        ]
    ]
    commands: Annotated[
        list[str],
        Field(
            description=(
                'At least one command pattern the policy allows under sudo, each '
                'up to 512 characters and written as the command sudo runs, '
                'without a leading "sudo", such as "systemctl restart nginx". A '
                "pattern a preview's sudo_gaps names goes in as given. * is a "
                'wildcard; shell operators are refused.'
            )
        ),
    ]
    session_authorized: NotRequired[
        Annotated[
            StrictBool,
            Field(
                description=(
                    'Whether a matching sudo run is authorized without an MFA '
                    'prompt. Omitted means false, for a policy kept by id too, so '
                    'send the value work_session_get shows for each policy you '
                    'keep. Turning it on never applies directly from this '
                    "channel: Alpacon queues it for a person's approval or "
                    'refuses it.'
                )
            ),
        ]
    ]
    reason: NotRequired[
        Annotated[
            str,
            Field(
                description=(
                    'Why the policy is needed, up to 1024 characters. Omitting it '
                    'clears the reason of a policy kept by id.'
                )
            ),
        ]
    ]
    valid_until: NotRequired[
        Annotated[
            str | None,
            Field(
                description=(
                    'When the policy stops applying, as an ISO 8601 datetime. '
                    'Omitted, a new policy ends with the session and a policy '
                    'kept by id keeps its expiry; null removes the expiry of a '
                    'policy kept by id.'
                )
            ),
        ]
    ]
    users: NotRequired[
        Annotated[
            list[str],
            Field(
                description=(
                    'UUIDs of the users the policy applies to. Omitted, a new '
                    "policy applies to the session's assignee and a policy kept "
                    'by id keeps its users; an empty list makes a policy kept by '
                    'id apply to every workspace member. Only a superuser may '
                    'name anyone but the assignee.'
                )
            ),
        ]
    ]


@mcp_tool_handler(
    description=(
        'Create a Work Session to scope all infrastructure actions under an auditable, '
        'approval-gated session. '
        + WORK_SESSION_SCOPE_GUIDANCE
        + ' For a known command and arguments use sudo_commands=["systemctl restart nginx"]. '
        'Omit sudo. If unsure, diagnose first and add it to this session with work_session_update. '
        'An active, approved Work Session '
        'is required for command execution and REST file-transfer creation with '
        'personal API tokens, MCP OAuth or browser login. The Alpacon server enforces this; '
        'personal-token enforcement requires a server release that supports it. '
        'This MCP server adds no local authorization check. '
        'Service tokens retain their endpoint-specific authorization rules. '
        'A new session usually lands in pending: this tool then returns '
        'status="pending_approval", and no command or file transfer runs in it until a '
        'human approves in the web console or Slack, or a workspace rule opens it after the risk rating. '
        'Sessions with named sudo commands require approval in the web console. Do not open another '
        f'session. Say nothing during risk rating. {approval_wait.GUIDANCE} Proceed once data.status is active, or stop '
        'if it is rejected, cancelled, expired, revoked, or completed, since those never become active. '
        + ADMISSION_STATE_DESCRIPTION
        + 'While it is risk_band_pending, wait; do not close, recreate or reword a '
        'session to change its rating. '
        'Use work_session_update to add servers to an existing session (pass every '
        'server it keeps; the list replaces the current one) instead of creating a '
        'new one. '
        'Related: work_session_close (end session), execute_command (pass work_session_id).'
    ),
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'work session create audit approval scope intent'},
)
async def work_session_create(
    workspace: str,
    scopes: Annotated[list[str], Field(description=_CREATE_SCOPES_DESCRIPTION)],
    servers: ServerIds,
    expires_at: Annotated[str, Field(description=_ISO_EXPIRES_DESCRIPTION)],
    description: Annotated[str, Field(description=_SESSION_DESCRIPTION)],
    title: str | None = None,
    region: str = '',
    target_account_username: Annotated[
        str | None, Field(description=_TARGET_ACCOUNT_DESCRIPTION)
    ] = None,
    sudo_commands: sudo.SudoCommands = None,
    sudo_reason: sudo.SudoReason = None,
    kind: Annotated[
        _ChangeKind, Field(description='Always state it. ' + _CHANGE_KIND_DESCRIPTION)
    ] = None,
    recovery: _Recovery = None,
    reference: _Reference = None,
    **kwargs: str,
) -> ToolResponse:
    """Create a Work Session for auditable, approval-gated infrastructure access."""
    token = kwargs.get('token')
    sudo_commands = sudo.trim_commands(sudo_commands)
    if problem := sudo.validate_commands(sudo_commands, sudo_reason):
        return error_response(problem, region=region, workspace=workspace)

    data: dict[str, object] = {
        'requester_type': 'agent',
        'scopes': scopes,
        'servers': servers,
        'expires_at': expires_at,
        'description': description,
    }
    if title:
        data['title'] = title
    if target_account_username:
        data['target_account_username'] = target_account_username
    change_info = exclude_none(kind=kind, recovery=recovery, reference=reference)
    if change_info:
        data['change_info'] = change_info

    if sudo_commands:
        data['sudo_policies'] = [sudo.new_policy(sudo_commands, sudo_reason)]
        if 'sudo' not in scopes:
            data['scopes'] = [*scopes, 'sudo']

    result = await http_client.post(
        region=region,
        workspace=workspace,
        endpoint=_API_SESSIONS,
        token=token,
        data=data,
    )

    if err := unwrap_http_result(
        result,
        RefusalRendering(work_session_write=bool(change_info)),
        default_message='Failed to create Work Session',
        region=region,
        workspace=workspace,
    ):
        if sudo_commands or err.get('outcome_unknown'):
            return sudo.explain_refusal(err, create=True)
        return err

    # A new session commonly lands in `pending`, for its risk rating or for a person's
    # approval. Report that as `pending_approval`, so the agent waits instead of running
    # commands in a session that is not active yet.
    if isinstance(result, dict) and result.get('status') == 'pending':
        session_id = result.get('id')
        response = pending_approval_response(
            RISK_BAND_PENDING_MESSAGE
            if admission_state(result) == 'risk_band_pending'
            else 'This Work Session was created but is pending human approval. A '
            'human must approve it out-of-band (Alpacon web console or Slack) '
            'before any command or file transfer in this session will run. Call '
            'work_session_get and proceed only once data.status is active; stop if '
            'it is rejected, cancelled, expired, revoked, or completed.',
            category='WORK_SESSION_PENDING',
            data=result,
            session_id=session_id,
            region=region,
            workspace=workspace,
        )
    else:
        response = success_response(data=result, region=region, workspace=workspace)
    response = attach_admission_state(response)
    _warn_if_change_info_missing(response, bool(change_info))
    if kind is None and isinstance(result, dict) and 'change_info' in result:
        response['advice'] = (
            'When opening a Work Session, tell the approver what it does. '
            'Use kind="read" for read-only work, or kind="change" with '
            'recovery="what you will do if it goes wrong" for a planned change.'
        )

    if sudo_commands:
        return sudo.check_result(response, sudo_commands, create=True)

    if (
        isinstance(result, dict)
        and result.get('status') in ('pending', 'approved', 'active')
        and isinstance(session_id := result.get('id'), str)
        and session_id
    ):
        guidance = (
            'If you need more servers, use work_session_update with '
            f'session_id="{session_id}" and every server the session keeps (the '
            'list replaces the current one) to widen this session instead of '
            'creating another one. If you need sudo later, update this session '
            'with every scope you want to keep plus "sudo". Name known commands in '
            'sudo_commands once active. Wait for any required approval.'
        )
        response['next_action'] = (
            f'{response["next_action"]} {guidance}'
            if 'next_action' in response
            else guidance
        )

    return offer_admission_wait(response, result)


@mcp_tool_handler(
    description=(
        'Mark a Work Session as completed and trigger AI security analysis (Pass 1–4). '
        'Call after all commands and file transfers for this session are done. '
        'Related: work_session_create (create session), work_session_get (check status).'
    ),
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'work session close complete end finish'},
)
async def work_session_close(
    session_id: SessionId,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Complete a Work Session."""
    token = kwargs.get('token')

    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint=f'{_API_SESSIONS}{session_id}/complete/',
        token=token,
        default_message='Failed to close Work Session',
        data={},
        session_id=session_id,
    )


def _pending_change(session: ToolResponse, request_id: str) -> ToolResponse | None:
    for field in ('pending_modification_request', 'pending_extension_request'):
        change = session.get(field)
        if isinstance(change, dict) and approval_wait.same_id(
            change.get('id'), request_id
        ):
            return change
    return None


@mcp_tool_handler(
    description=(
        f'Read a Work Session. Say nothing during risk rating. {approval_wait.GUIDANCE} Only active permits work. '
        + ADMISSION_STATE_DESCRIPTION
        + 'data.ai_suggestion.risk_level is the rating, present only once the server '
        'returns it after the decision; never guess one. '
        'Related: work_session_list (list all sessions), work_session_timeline '
        '(chronological activity), work_session_close (end session). '
    )
    + SESSION_TARGETS_DESCRIPTION,
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'work session get detail status timeline'},
)
async def work_session_get(
    session_id: SessionId,
    workspace: str,
    region: str = '',
    wait_since: approval_wait.WaitSince = None,
    change_request_id: Annotated[
        str | None,
        Field(
            description='Follow this pending modification or extension even if the session is active.'
        ),
    ] = None,
    waiting_for_rating: Annotated[
        bool,
        Field(
            description='Copy from next_tool_call to report when a person first needs to decide.'
        ),
    ] = False,
    **kwargs: str,
) -> ToolResponse:
    """Get detailed information about a specific Work Session."""
    token = kwargs.get('token')
    first_state: tuple[str, bool] | None = (
        ('pending', True) if wait_since is not None and waiting_for_rating else None
    )

    def pending(row: ToolResponse) -> bool:
        nonlocal first_state
        if change_request_id:
            change = _pending_change(row, change_request_id)
            return (
                row['status'] in ('active', 'pending', 'approved')
                and change is not None
            )
        # A rating can hand off to a person without changing the session status.
        state = row['status'], row.get('risk_band_pending') is True
        first_state = first_state or state
        return state == first_state and row['status'] in ('pending', 'approved')

    response = await http_call_response(
        partial(approval_wait.poll, http_client.get, session_id, pending),
        region=region,
        workspace=workspace,
        endpoint=f'{_API_SESSIONS}{session_id}/',
        token=token,
        default_message='Failed to get Work Session',
        session_id=session_id,
    )
    response = attach_admission_state(response)
    data = response.get('data')
    if isinstance(data, dict) and data.get('status') == WORK_SESSION_STATUS_PAUSED:
        response['requires_human_approval'] = True
        response['next_action'] = WORK_SESSION_PAUSED_NEXT_ACTION
    elif isinstance(data, dict) and data.get('status') in (
        'active',
        'pending',
        'approved',
    ):
        if change_request_id:
            change = _pending_change(data, change_request_id)
            response['next_action'] = (
                'Do not resend the change. Verify the actual settings, sudo policies and expires_at before relying on them.'
            )
            if change:
                offer_change(response, change, read=True)
            elif call := approval_wait.next_read(
                'get_approval_request', workspace, region, request_id=change_request_id
            ):
                response['next_tool_call'] = call
                response['next_action'] = (
                    'Call get_approval_request for the decision. A cleared request can also mean rejection. '
                    + response['next_action']
                )
        else:
            offer_admission_wait(
                response,
                data,
                session_id,
                read=True,
                was_rating=first_state == ('pending', True),
            )
    elif (
        wait_since is not None
        and isinstance(data, dict)
        and 'next_action' not in response
    ):
        response['next_action'] = (
            'Stop and tell the user the session status and any reason given.'
        )
    return attach_hidden_targets_note(response, session_note)


@mcp_tool_handler(
    description=(
        'List Work Sessions in a workspace. When the server reports it, admission_states '
        'maps a session id to its admission_state (see work_session_get). '
        'Results are paginated: compare the response `count` against the number of `results` '
        'and follow the `next` page number to see every session. '
        'Related: work_session_create (create session), work_session_get (single session detail). '
    )
    + SESSION_TARGETS_DESCRIPTION,
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'work session list history audit'},
)
async def work_session_list(
    workspace: str,
    status: Annotated[str | None, Field(description=_STATUS_FILTER_DESCRIPTION)] = None,
    requester_type: Annotated[
        str | None, Field(description=_REQUESTER_TYPE_DESCRIPTION)
    ] = None,
    limit: int = 20,
    region: str = '',
    page: Annotated[
        int | None, Field(strict=True, description=PAGE_DESCRIPTION)
    ] = None,
    **kwargs: str,
) -> ToolResponse:
    """List Work Sessions with optional status and requester_type filtering."""
    token = kwargs.get('token')

    params = build_list_params(
        page=page, page_size=limit, status=status, requester_type=requester_type
    )

    response = await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=_API_SESSIONS,
        token=token,
        default_message='Failed to list Work Sessions',
        params=params,
    )
    return attach_hidden_targets_note(attach_admission_states(response), SESSION_PAGE)


# Not IDEMPOTENT_WRITE: approval requests cannot stack, but repeating a call with an
# id-less sudo policy replaces the policy the first call added.
@mcp_tool_handler(
    description=(
        'Update a Work Session (partial update). Only provided fields are sent. '
        'servers replaces the whole server list, so pass every server the session '
        'keeps. '
        'Use sudo_commands to add exact commands once the session is active. '
        'Use sudo_policies to replace the whole list. Choose one per call. '
        'If it lacks sudo, include every scope to keep plus sudo in the same call. '
        'A person approves in the web console. Check data.sudo_policies with work_session_get. '
        'Edit kind, recovery, or reference while pending. '
        'An edit can start approval over. The result says so when it does. '
        'Approved/active sessions go through '
        'the modification flow—when the server queues an approval request, this '
        'tool returns status="pending_approval" and the changes only apply after '
        f'a human approves them out-of-band. {approval_wait.GUIDANCE} Verify the change. '
        'Terminal sessions (completed/rejected/cancelled/expired/revoked) cannot be updated. '
        'Related: work_session_get (check status), work_session_extend (extend expiry only).'
    ),
    annotations=ToolAnnotations(
        read_only_hint=False, destructive_hint=True, idempotent_hint=False
    ),
    meta={
        'anthropic/searchHint': 'work session update modify scopes servers description'
    },
)
async def work_session_update(
    session_id: SessionId,
    workspace: str,
    title: Annotated[str | None, Field(description=_TITLE_DESCRIPTION)] = None,
    description: Annotated[str | None, Field(description=_SESSION_DESCRIPTION)] = None,
    scopes: Annotated[
        list[str] | None, Field(description=_UPDATE_SCOPES_DESCRIPTION)
    ] = None,
    servers: OptionalServerIds = None,
    expires_at: Annotated[
        str | None, Field(description=_UPDATE_EXPIRES_DESCRIPTION)
    ] = None,
    region: str = '',
    sudo_policies: Annotated[
        list[SudoPolicyInput] | None,
        Field(description=_UPDATE_SUDO_POLICIES_DESCRIPTION),
    ] = None,
    sudo_commands: sudo.SudoCommands = None,
    sudo_reason: sudo.SudoReason = None,
    kind: Annotated[
        _ChangeKind,
        Field(
            description='Set only to edit the kind of a pending session. '
            + _CHANGE_KIND_DESCRIPTION
        ),
    ] = None,
    recovery: _Recovery = None,
    reference: _Reference = None,
    **kwargs: str,
) -> ToolResponse:
    """Partially update a Work Session."""
    token = kwargs.get('token')
    if sudo_commands is not None and sudo_policies is not None:
        return error_response(
            'Use sudo_commands to add commands or sudo_policies to replace the list. Choose one per call.',
            region=region,
            workspace=workspace,
        )
    if sudo_commands == []:
        return error_response(
            'sudo_commands only adds commands. Omit it or provide at least one command.',
            region=region,
            workspace=workspace,
        )
    sudo_commands = sudo.trim_commands(sudo_commands)
    if problem := sudo.validate_commands(sudo_commands, sudo_reason):
        return error_response(problem, region=region, workspace=workspace)

    data: dict[str, object] = exclude_none(
        title=title,
        description=description,
        scopes=scopes,
        servers=servers,
        expires_at=expires_at,
        sudo_policies=sudo_policies,
    )
    change_info = exclude_none(kind=kind, recovery=recovery, reference=reference)
    if change_info:
        data['change_info'] = change_info

    if sudo_commands:
        session = await http_client.get(
            region=region,
            workspace=workspace,
            endpoint=f'{_API_SESSIONS}{session_id}/',
            token=token,
        )
        if err := unwrap_http_result(
            session,
            default_message='Could not read the Work Session',
            session_id=session_id,
            region=region,
            workspace=workspace,
        ):
            err.setdefault(
                'next_action',
                'Check access with work_session_get before updating this session.',
            )
            return err
        if refusal := sudo.prepare_update(
            session,
            session_id,
            scopes,
            sudo.new_policy(sudo_commands, sudo_reason),
            data,
        ):
            return refusal

    if not data:
        return error_response(
            'No fields to update. Provide at least one of: '
            'title, description, scopes, servers, expires_at, sudo_policies, sudo_commands, '
            'kind, recovery, reference.',
            session_id=session_id,
            region=region,
            workspace=workspace,
        )

    result = await http_client.patch(
        region=region,
        workspace=workspace,
        endpoint=f'{_API_SESSIONS}{session_id}/',
        token=token,
        data=data,
    )

    if err := unwrap_http_result(
        result,
        RefusalRendering(work_session_write=bool(change_info)),
        default_message='Failed to update Work Session',
        session_id=session_id,
        region=region,
        workspace=workspace,
    ):
        if sudo_commands or err.get('outcome_unknown'):
            return sudo.explain_refusal(err, create=False)
        return err

    # Queued modification (server 202): http_client hides 2xx status codes, so branch on the body marker (ADR 0015).
    pending_change = (
        result.get('pending_modification_request') if isinstance(result, dict) else None
    )
    if pending_change:
        response = pending_approval_response(
            'This update was queued as a modification request and is pending '
            'human approval. A human must approve it out-of-band (Alpacon web '
            'console or Slack) before the requested changes apply. Check '
            'work_session_get. When pending_modification_request clears, check '
            'the actual values. A rejected change also clears the request.',
            category='WORK_SESSION_MOD_PENDING',
            data=result,
            session_id=session_id,
            region=region,
            workspace=workspace,
        )
        if 'sudo_policies' in data:
            response['message'] = (
                'This change needs approval from a person in the web console.'
            )
            response['next_action'] = (
                'Ask a person to review the change in the web console. '
                'Follow the change with work_session_get until pending_modification_request clears, '
                'then check whether the change was applied. Do not send the update again.'
            )
        if (state := admission_state(result)) is not None:
            response['admission_state'] = state
    else:
        response = attach_admission_state(
            success_response(
                data=result, session_id=session_id, region=region, workspace=workspace
            )
        )
    _warn_if_change_info_missing(response, bool(change_info))
    if isinstance(result, dict) and result.get('approval_restarted') is True:
        response['advice'] = 'Approvers are asked again. Votes start over.'
    if sudo_commands:
        return sudo.check_result(response, sudo_commands, create=False)
    if pending_change:
        return offer_change(response, pending_change)
    return offer_admission_wait(response, result, session_id)


@mcp_tool_handler(
    description=(
        'Preview a Work Session modification that carries an execution plan, '
        'without applying it: the session does not change, no approval request is '
        'opened and the evaluation is not kept. Every call evaluates each step '
        "again and counts toward the workspace's AI usage, so preview after "
        'changing the plan or the session, not to poll. Alpacon '
        'validates and evaluates the body as it would the same modification '
        'submitted for approval, and data carries its answer unchanged: steps '
        "(each step's proposed_class, effective_class, risk_level and approved), "
        'sudo_gaps (each sudo run of a line step that no sudo pattern on the '
        'session, or in sudo_policies when sent, covers, with the exact pattern '
        'that would cover it, or null when no single pattern can), advice on the '
        'plan, and plan_digest. decision is always "allowed". When sudo_gaps or '
        'advice is not empty, data.next_step is an advisory {"kind": '
        '"amend_purpose", "session_id": ...}: amend the session, such as by adding '
        'the missing patterns through sudo_policies, or the plan, and preview it '
        'again; the preview itself is not refused. Clear sudo_gaps before '
        'submitting: a submission with any gap left is refused with '
        'work_session_execution_plan_sudo_not_covered, and a gap whose pattern is '
        'null needs its step rewritten. A plan or change the evaluation refuses is '
        'refused here with the error_code the submission would get; a 400 '
        "refusal also carries the server's whole body in details, such as the "
        'refused steps, reason_class and next_step. A preview does not check who may '
        'approve the change, so a submission can still be refused when nobody else '
        'may approve it. No tool here submits a plan yet; work_session_update sends '
        'only the other fields. This '
        'MCP server checks nothing itself. Requires an Alpacon server release that '
        'serves the preview and accepts execution plans. '
        'Related: work_session_update (modify the session), work_session_get '
        '(check status).'
    ),
    annotations=READ_ONLY,
    meta={
        'anthropic/searchHint': (
            'work session preview modification execution plan sudo gap advice dry run'
        )
    },
)
async def work_session_preview_update(
    session_id: SessionId,
    workspace: str,
    execution_plan: Annotated[
        list[ExecutionPlanStepInput], Field(description=_EXECUTION_PLAN_DESCRIPTION)
    ],
    title: Annotated[str | None, Field(description=_TITLE_DESCRIPTION)] = None,
    description: Annotated[str | None, Field(description=_SESSION_DESCRIPTION)] = None,
    scopes: Annotated[
        list[str] | None, Field(description=_UPDATE_SCOPES_DESCRIPTION)
    ] = None,
    servers: OptionalServerIds = None,
    sudo_policies: Annotated[
        list[SudoPolicyInput] | None,
        Field(description=_PREVIEW_SUDO_POLICIES_DESCRIPTION),
    ] = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Preview a modification carrying an execution plan; nothing is applied."""
    token = kwargs.get('token')

    data: dict[str, object] = {
        'execution_plan': execution_plan,
        **exclude_none(
            title=title,
            description=description,
            scopes=scopes,
            servers=servers,
            sudo_policies=sudo_policies,
        ),
    }

    result = await http_client.post(
        region=region,
        workspace=workspace,
        endpoint=f'{_API_SESSIONS}{session_id}/modification-preview/',
        token=token,
        data=data,
        timeout=_PREVIEW_TIMEOUT,
    )

    if err := unwrap_http_result(
        result,
        default_message='Failed to preview the Work Session modification',
        session_id=session_id,
        region=region,
        workspace=workspace,
    ):
        # The shared reader keeps a 400's code alone, but a plan refusal's body
        # names the refused steps and why, so it rides along whole.
        if (body := _bad_request_body(result)) is not None:
            err['details'] = body
        if err.get('outcome_unknown') is True:
            err['next_action'] = _PREVIEW_UNANSWERED_NEXT_ACTION
        return err

    return success_response(
        data=result, session_id=session_id, region=region, workspace=workspace
    )


def _bad_request_body(result: JsonValue) -> dict[str, JsonValue] | None:
    """The JSON object a 400 answered with, or None for anything else."""
    if (
        not isinstance(result, dict)
        or result.get('status_code') != HTTPStatus.BAD_REQUEST
    ):
        return None
    raw = result.get('response')
    if not isinstance(raw, str):
        return None
    try:
        body = json.loads(raw)
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


@mcp_tool_handler(
    description=(
        "Stop the remaining steps of a Work Session's approved execution plan. It "
        'needs no approval and cannot be undone: continuing needs a new plan, '
        'submitted and approved again. Steps not yet delivered are cancelled; a '
        'command already running is not killed. It stops the plan, not the session: '
        'commands outside the plan still follow the ordinary rules. Afterwards do '
        "not send the plan's remaining steps again; tell the user. Repeating the "
        'call is safe and returns the first stop. Requires an Alpacon server '
        'release that can stop a plan. '
        'Related: work_session_get (check status), work_session_close (end session).'
    ),
    annotations=ToolAnnotations(
        read_only_hint=False, destructive_hint=True, idempotent_hint=True
    ),
    meta={
        'anthropic/searchHint': 'work session stop cancel abort execution plan steps'
    },
)
async def work_session_stop_plan(
    session_id: SessionId,
    workspace: str,
    revision_number: Annotated[
        int, Field(strict=True, description=_PLAN_REVISION_DESCRIPTION)
    ],
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Stop the remaining steps of a Work Session's running execution plan."""
    if revision_number < 1:
        return format_validation_error(
            'revision_number', revision_number, 'An integer of 1 or higher.'
        )

    token = kwargs.get('token')

    response = await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint=f'{_API_SESSIONS}{session_id}/execution-plan/stop/',
        token=token,
        default_message='Failed to stop the execution plan',
        data={'revision_number': revision_number},
        session_id=session_id,
    )
    if response['status'] == 'success':
        response['next_action'] = _PLAN_STOPPED_NEXT_ACTION
    elif response.get('outcome_unknown') is True:
        response['next_action'] = _PLAN_STOP_UNANSWERED_NEXT_ACTION
    return response


@mcp_tool_handler(
    description=(
        'Extend the expiry time of a Work Session. Only an approved or active session '
        'inside its window can be extended: the API refuses one that has not started '
        'yet or whose expires_at has passed, whatever its status, so replace an '
        'expired session with work_session_create. Bound sudo policies are extended '
        'together. '
        'Whether the extension applies immediately or waits for approval follows the '
        "workspace's approval policy, the same rule work_session_create uses: an "
        'auto-approve lane extends directly and this tool returns a normal success; '
        'any other lane queues an extension request instead, and this tool returns '
        'status="pending_approval"—the session keeps its prior expires_at until a '
        f'human decides out-of-band. {approval_wait.GUIDANCE} Verify expires_at. '
        'Related: work_session_update (modify other fields), work_session_get (check current expiry).'
    ),
    annotations=IDEMPOTENT_WRITE,
    meta={'anthropic/searchHint': 'work session extend expiry expires prolong'},
)
async def work_session_extend(
    session_id: SessionId,
    workspace: str,
    expires_at: Annotated[str, Field(description=_EXTEND_EXPIRES_DESCRIPTION)],
    reason: Annotated[str, Field(description=_EXTEND_REASON_DESCRIPTION)],
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Extend a Work Session's expiry time."""
    token = kwargs.get('token')

    result = await http_client.post(
        region=region,
        workspace=workspace,
        endpoint=f'{_API_SESSIONS}{session_id}/extend/',
        token=token,
        data={'expires_at': expires_at, 'reason': reason},
    )

    if err := unwrap_http_result(
        result,
        default_message='Failed to extend Work Session',
        session_id=session_id,
        region=region,
        workspace=workspace,
    ):
        return err

    # Queued extension (server 202): http_client hides 2xx status codes, so branch on the body marker (ADR 0015).
    if isinstance(result, dict) and result.get('pending_extension_request'):
        queued = pending_approval_response(
            'This extension was queued as an extension request and is pending '
            'human approval. A human must approve it out-of-band (Alpacon web '
            'console or Slack) before the new expiry applies; the approver may '
            'adjust the requested expiry. The session keeps its prior expires_at '
            'until then. Verify the actual expiry with work_session_get after approval.',
            category='WORK_SESSION_EXTENSION_PENDING',
            data=result,
            session_id=session_id,
            region=region,
            workspace=workspace,
        )
        return offer_change(queued, result['pending_extension_request'])

    return success_response(
        data=result, session_id=session_id, region=region, workspace=workspace
    )


@mcp_tool_handler(
    description=(
        'Get the chronological timeline of a Work Session: commands, file '
        'transfers, websh activity, and sudo grants in execution order, oldest '
        f'first. {CURSOR_WALK_DESCRIPTION} An alpacon-server that predates the '
        'paged timeline ignores `cursor` and returns the whole session: that '
        'answer is `complete` with `stopped_because: unpaginated_server` even '
        'when a cursor was passed. When present, `pagination.history_start` '
        "marks the start of the plan's viewing period for an open session whose "
        'earlier entries are unavailable. The walk reads forward, so a result '
        'stopped at the bound omits later entries. Do not read it as what the '
        'session ended up doing. The timeline carries no websh terminal '
        'recordings: it names the '
        'sessions that have one, as `websh_session` items whose `id` '
        'work_session_records then reads the recording of. A `command` item '
        'with a rejection_cause also carries rejection_hint, saying whom to ask. '
        'Related: work_session_get (session detail), work_session_records (one '
        "websh session's recording), list_session_analyses / "
        'get_session_analysis_detail (AI security analysis results).'
    ),
    annotations=READ_ONLY,
    meta={
        'anthropic/searchHint': 'work session timeline history commands chronological'
    },
)
async def work_session_timeline(
    session_id: SessionId,
    workspace: str,
    region: str = '',
    cursor: Annotated[str | None, Field(description=CURSOR_DESCRIPTION)] = None,
    page_size: int | None = None,
    include_records: Annotated[
        bool | None, Field(description=_INCLUDE_RECORDS_DESCRIPTION)
    ] = None,
    **kwargs: str,
) -> ToolResponse:
    """Read the timeline, following the cursor up to the request bound; `page_size`
    is 1 to 500. `include_records` is refused: use work_session_records."""
    if include_records is not None:
        return format_validation_error(
            'include_records', include_records, _INCLUDE_RECORDS_REFUSED
        )
    if page_size is not None and page_size > _TIMELINE_MAX_PAGE_SIZE:
        return format_validation_error(
            'page_size', page_size, f'An integer from 1 to {_TIMELINE_MAX_PAGE_SIZE}.'
        )

    token = kwargs.get('token')

    # The paged shape ignores `include_records`; the whole-session shape a
    # pre-paging server answers with defaults it to true, up to 2 MiB of it.
    params = build_list_params(
        page_size=page_size, cursor=cursor, include_records='false'
    )

    response = await cursor_list_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=f'{_API_SESSIONS}{session_id}/timeline/',
        token=token,
        default_message='Failed to get Work Session timeline',
        params=params,
        opt_in_pagination=True,
        report_history_start=True,
        session_id=session_id,
    )
    data = response.get('data')
    items = data.get('results') if isinstance(data, dict) else None
    for item in items if isinstance(items, list) else ():
        if isinstance(item, dict) and item.get('type') == 'command':
            attach_rejection(item)
    return response


@mcp_tool_handler(
    description=(
        'Read one page of a websh terminal recording captured inside a Work '
        "Session: the terminal's output in chunks, oldest first, as "
        '`{added_at, record}` items. The websh session must belong to this Work Session and '
        'must not be a tunnel, which records no terminal. '
        'One call reads one page and never pages on by itself. A page is cut by '
        'a byte budget as well as by page_size, so a page holding fewer items '
        'than asked for is not the end of the recording—only `next: null` is. '
        'Reading a recording is a paid-plan feature. The server returns 402 for '
        "a Free workspace or an ended session older than the plan's viewing "
        'period. On servers that send `history_start`, an open session returns '
        'only the output inside the viewing period. '
        'Related: work_session_timeline (which sessions have a recording, and '
        'everything else that happened in the session), '
        'get_session_analysis_detail (the AI analysis of a session).'
    ),
    annotations=READ_ONLY,
    meta={
        'anthropic/searchHint': 'work session websh recording record terminal replay'
    },
)
async def work_session_records(
    session_id: SessionId,
    websh_session_id: Annotated[str, Field(description=_WEBSH_SESSION_ID_DESCRIPTION)],
    workspace: str,
    region: str = '',
    cursor: Annotated[
        str | None, Field(description=_RECORDS_CURSOR_DESCRIPTION)
    ] = None,
    page_size: Annotated[
        int, Field(description=_RECORDS_PAGE_SIZE_DESCRIPTION)
    ] = _RECORD_DEFAULT_PAGE_SIZE,
    **kwargs: str,
) -> ToolResponse:
    """Read one page of a Websh recording; pass `next` back as `cursor`, and only
    `next: null` ends it. `page_size` is 1 to 16 (default 8); a byte cap can cut it."""
    if not 1 <= page_size <= _RECORD_MAX_PAGE_SIZE:
        return format_validation_error(
            'page_size', page_size, f'An integer from 1 to {_RECORD_MAX_PAGE_SIZE}.'
        )

    token = kwargs.get('token')

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=f'{_API_SESSIONS}{session_id}/records/',
        token=token,
        default_message='Failed to read the Work Session recording',
        params=build_list_params(
            page_size=page_size, session=websh_session_id, cursor=cursor
        ),
        session_id=session_id,
        websh_session_id=websh_session_id,
    )


# IDEMPOTENT_WRITE: repeated triggers converge—the server replies
# already_exists instead of re-running a healthy or completed analysis.
@mcp_tool_handler(
    description=(
        'Manually trigger AI security analysis for a terminal Work Session '
        '(completed, expired, or revoked—rejected and cancelled sessions never '
        'activated, so there is nothing to analyze). Analysis runs automatically on '
        'work_session_close; use this to re-run a failed analysis. '
        'Related: list_session_analyses / get_session_analysis_detail (view results).'
    ),
    annotations=IDEMPOTENT_WRITE,
    meta={'anthropic/searchHint': 'work session analyze AI security analysis retry'},
)
async def work_session_analyze(
    session_id: SessionId,
    workspace: str,
    force: Annotated[bool, Field(description=_FORCE_DESCRIPTION)] = False,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Manually trigger AI analysis for a terminal Work Session."""
    token = kwargs.get('token')

    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint=f'{_API_SESSIONS}{session_id}/analyze/',
        token=token,
        default_message='Failed to trigger Work Session analysis',
        data={},
        params={'force': 'true'} if force else None,
        session_id=session_id,
    )
