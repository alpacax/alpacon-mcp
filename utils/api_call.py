"""Shared call-unwrap-respond pipeline for tool implementations."""

from http import HTTPStatus
from typing import Literal
from urllib.parse import urlsplit

from pydantic import HttpUrl

from utils.approval_wait import offer_request
from utils.common import (
    DEFAULT_REFUSAL_RENDERING,
    RefusalRendering,
    exclude_none,
    pending_approval_response,
    success_response,
    unwrap_http_result,
)
from utils.http_client import AcceptedWrite, SignInMfaRefusal
from utils.types import ApiMethod, QueryParams, RequestBody, ToolResponse

type HeldWrite = Literal['registration_token', 'membership']

_HELD_WRITE_ACTIONS = {
    (HTTPStatus.FORBIDDEN, 'approval_no_other_approver'): (
        'There are too few eligible approvers. Stop and ask a workspace admin '
        'who else can approve the change.'
    ),
    (HTTPStatus.FORBIDDEN, 'held_write_person_required'): (
        'A service token cannot submit this change. Ask a signed-in person to '
        'make it in the Alpacon web console.'
    ),
    (HTTPStatus.CONFLICT, 'held_write_already_pending'): (
        'Another change is waiting for approval. Ask a person to review the '
        'existing request in the Alpacon web console, then check the resource '
        'before proposing any further changes.'
    ),
}


def approval_review_url(value: object) -> str | None:
    """Accept an absolute HTTPS link or an HTTP link to localhost."""
    if (
        not isinstance(value, str)
        or '\\' in value
        or any(char.isspace() or not char.isprintable() for char in value)
    ):
        return None
    try:
        parts = urlsplit(value)
        HttpUrl(value)
    except ValueError:
        return None
    if (
        parts.hostname
        and parts.username is None
        and (
            parts.scheme == 'https'
            or (parts.scheme == 'http' and parts.hostname == 'localhost')
        )
    ):
        return value
    return None


def _held_write_response(
    body: AcceptedWrite,
    change: HeldWrite | None,
    **context: object,
) -> ToolResponse:
    approval_id = body.get('approval_request_id')
    if not isinstance(approval_id, str) or not approval_id.strip():
        approval_id = None
    review_url = approval_review_url(body.get('review_url'))
    resource = body.get('resource')
    if change == 'registration_token':
        message = 'The server has not applied allowed_groups yet. The group assignment is waiting for approval.'
        if isinstance(resource, dict) and resource.get('name'):
            message += ' The server saved the token name.'
        check = 'Call list_registration_tokens'
    elif change == 'membership':
        message = 'No membership exists yet. The request is waiting for approval.'
        check = 'Call list_iam_memberships'
    else:
        message = (
            'Part or all of this change is waiting for approval and is not applied yet. '
            'Other fields in the same request may already be saved.'
        )
        check = 'Read the resource'
    if isinstance(resource, dict) and resource.get('key'):
        message += ' Save the one-time key in resource.key now. The token works only after approval.'

    location = f' ({review_url})' if review_url else ''
    response = pending_approval_response(
        message,
        category='HELD_WRITE_PENDING',
        next_action=(
            'Include the review link if present when telling the user what is waiting. '
            f'A person reviews and decides the request in the Alpacon web console{location}. '
            'Look for it in the list of approval requests. '
            'You cannot approve it. The server applies the change on approval. '
            f'Do not resubmit it. {check} after the decision to verify the result.'
        ),
        resource=resource,
        **exclude_none(approval_request_id=approval_id, review_url=review_url),
        **{
            field: body[field]
            for field in ('requested_scopes', 'added_scopes')
            if field in body
        },
        **context,
    )
    return offer_request(response, approval_id, body)


async def http_call_response(
    method: ApiMethod,
    rendering: RefusalRendering = DEFAULT_REFUSAL_RENDERING,
    /,
    *,
    region: str,
    workspace: str,
    endpoint: str,
    token: str | None,
    default_message: str,
    data: RequestBody | None = None,
    params: QueryParams | None = None,
    held_write: HeldWrite | None = None,
    **id_context: object,
) -> ToolResponse:
    """Return a refusal, held write or success with the caller's context.
    Pass method from the tool module so test patches intercept it."""
    call_kwargs: dict[str, object] = {
        'region': region,
        'workspace': workspace,
        'endpoint': endpoint,
        'token': token,
        **exclude_none(data=data, params=params),
    }

    result = await method(**call_kwargs)

    if isinstance(result, AcceptedWrite) and result.get('status') == 'pending_approval':
        return _held_write_response(
            result,
            held_write,
            region=region,
            workspace=workspace,
            **id_context,
        )

    err = unwrap_http_result(
        result,
        rendering,
        default_message=default_message,
        region=region,
        workspace=workspace,
        **id_context,
    )
    if err:
        if held_write and 'next_tool_call' not in err:
            action = _HELD_WRITE_ACTIONS.get(
                (err.get('status_code', 0), err.get('error_code', ''))
            )
            if isinstance(result, SignInMfaRefusal):
                action = (
                    'Stop and ask a person to sign in again with MFA and refresh '
                    'the local credentials. Do not retry with the current token.'
                )
            elif isinstance(result, dict) and result.get('mfa_required') is True:
                action = (
                    'Stop and ask a person to complete MFA in the Alpacon web console '
                    'before trying this operation again.'
                )
            if action:
                err['next_action'] = action
                if 'hint' not in err:
                    err['message'] = f'{default_message}. {action}'
        return err

    return success_response(
        data=result, region=region, workspace=workspace, **id_context
    )
