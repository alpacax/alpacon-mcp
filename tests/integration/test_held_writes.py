"""Held access changes through the tools and a mock HTTP transport."""

import httpx
import pytest

from tools.iam_tools import add_iam_member, update_iam_group
from tools.server_tools import create_registration_token
from tools.token_tools import update_api_token

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]

_GROUP = '550e8400-e29b-41d4-a716-446655440001'
_USER = '550e8400-e29b-41d4-a716-446655440002'
_REQUEST = '550e8400-e29b-41d4-a716-446655440003'
_LINK = f'https://example.com/approvals?selected={_REQUEST}'
_PENDING = {
    'status': 'pending_approval',
    'approval_request_id': _REQUEST,
    'review_url': _LINK,
}
_TOKEN = {'name': 'batch', 'key': 'shown-once', 'allowed_groups': []}


@pytest.fixture(
    params=[
        (
            create_registration_token,
            {'name': 'batch', 'allowed_groups': [_GROUP]},
            _TOKEN,
        ),
        (
            add_iam_member,
            {'group_id': _GROUP, 'user_id': _USER, 'role': 'manager'},
            None,
        ),
        (add_iam_member, {'group_id': _GROUP, 'user_id': _USER, 'role': 'owner'}, None),
    ],
    ids=['registration', 'manager', 'owner'],
)
def write(request, patched_http_client, mock_token_for_integration):
    tool, arguments, resource = request.param

    async def call(status, body):
        requests = []

        def answer(req):
            if req.url.path == '/api/auth0/mfa/':
                return httpx.Response(200, json={'mfa_url': 'https://example.com/mfa'})
            requests.append(req)
            return httpx.Response(status, json=body)

        async with patched_http_client.set_handler(answer):
            result = await tool(workspace='acme', region='ap1', **arguments)
        assert len(requests) == 1
        return result

    return call, resource


async def test_held_write_reports_what_still_waits(write):
    call, resource = write
    result = await call(202, {**_PENDING, 'resource': resource})

    assert result['status'] == 'pending_approval'
    assert result['category'] == 'HELD_WRITE_PENDING'
    assert result['requires_human_approval'] is True
    assert result['approvable_by_agent'] is False
    assert result['approval_request_id'] == _REQUEST
    assert result['next_tool_call']['tool'] == 'get_approval_request'
    assert result['next_tool_call']['arguments']['request_id'] == _REQUEST
    assert result['review_url'] == _LINK
    assert result['resource'] == resource
    assert (result['region'], result['workspace']) == ('ap1', 'acme')
    assert 'data' not in result
    message = result['message'].lower()
    action = result['next_action']
    assert 'waiting for approval' in message
    assert _LINK in action
    assert 'person' in action and 'web console' in action
    assert 'applies' in action and 'Do not resubmit' in action
    assert 'retry' not in action
    if resource:
        assert 'name' in message and 'allowed_groups' in message
        assert 'key' in message and 'only after approval' in message
        assert resource['key'] not in message + action
        assert 'list_registration_tokens' in action
    else:
        assert 'no membership exists yet' in message
        assert (result['group_id'], result['user_id']) == (_GROUP, _USER)
        assert 'list_iam_memberships' in action


@pytest.mark.parametrize(
    'fields',
    [
        {},
        {'approval_request_id': _REQUEST},
        {'review_url': _LINK},
        {'approval_request_id': ' ', 'review_url': 'javascript:void(0)'},
    ],
)
async def test_incomplete_held_write_stays_pending(write, fields):
    call, _ = write
    result = await call(202, {'status': 'pending_approval', **fields})
    assert result['status'] == 'pending_approval'
    assert 'approval requests' in result['next_action'].lower()
    assert 'Do not resubmit' in result['next_action']
    assert result.get('approval_request_id') == (
        _REQUEST if _REQUEST in fields.values() else None
    )
    assert result.get('review_url') == (_LINK if _LINK in fields.values() else None)
    assert 'javascript:' not in result['next_action']
    assert 'saved' not in result['message'].lower()


@pytest.mark.parametrize(
    ('status', 'body'),
    [
        (200, {**_PENDING, 'status_code': 202}),
        (201, _PENDING),
        (202, {'status': 'queued', 'approval_request_id': _REQUEST}),
        (202, {'id': _REQUEST}),
    ],
)
async def test_other_responses_stay_successful(write, status, body):
    call, _ = write
    result = await call(status, body)
    assert result['status'] == 'success'
    assert result['data'] == body


@pytest.mark.parametrize(
    ('status', 'code', 'guidance'),
    [
        (403, 'approval_no_other_approver', 'approver'),
        (403, 'held_write_person_required', 'signed-in person'),
        (409, 'held_write_already_pending', 'existing request'),
    ],
)
async def test_refusal_gives_a_next_step_without_resending(
    write, status, code, guidance
):
    call, _ = write
    result = await call(status, {'code': code})
    assert result['status'] == 'error'
    assert result['status_code'] == status
    assert result['error_code'] == code
    assert guidance in result['message']
    assert guidance in result['next_action']
    assert 'retry' not in result['message']
    assert 'recovery_hints' not in result


async def test_remote_mfa_refusal_still_requires_step_up(write, monkeypatch):
    monkeypatch.setenv('ALPACON_MCP_AUTH_ENABLED', 'true')
    monkeypatch.setattr(
        'utils.decorators._get_jwt_token', lambda: 'header.payload.signature'
    )
    monkeypatch.setattr(
        'utils.decorators.get_token_workspaces',
        lambda _: [{'schema_name': 'acme', 'region': 'ap1'}],
    )
    call, _ = write
    result = await call(401, {'code': 'auth_mfa_required', 'source': 'policy'})
    assert result['status'] == 'mfa_required'
    assert result['mfa_url'] == 'https://example.com/mfa'
    assert 'retry the same call once' in result['message']


async def test_access_path_checks_for_pending_groups_first(
    patched_http_client, mock_token_for_integration
):
    def answer(req):
        return httpx.Response(400, json={'code': 'registration_token_no_access_path'})

    async with patched_http_client.set_handler(answer):
        result = await create_registration_token(
            workspace='acme', region='ap1', name='batch'
        )
    message = result['message'].lower()
    assert message.index('waiting for approval') < message.index('ask the user')


async def test_shared_wrapper_handles_a_held_patch(
    patched_http_client, mock_token_for_integration
):
    resource = {'id': _GROUP, 'description': 'updated', 'servers': []}

    def answer(req):
        return httpx.Response(202, json={**_PENDING, 'resource': resource})

    async with patched_http_client.set_handler(answer):
        result = await update_iam_group(
            workspace='acme', region='ap1', group_id=_GROUP, description='updated'
        )
    assert result['status'] == 'pending_approval'
    assert result['resource'] == resource
    assert result['group_id'] == _GROUP
    assert 'Do not resubmit' in result['next_action']


@pytest.mark.parametrize(
    ('code', 'guidance'),
    [
        ('auth_mfa_required', 'complete MFA in the Alpacon web console'),
        ('auth_token_mfa_missing', 'sign in again with MFA'),
    ],
)
async def test_local_mfa_refusal_stops_for_a_person(write, code, guidance):
    call, _ = write
    result = await call(401, {'code': code, 'source': 'policy'})
    assert result['status'] == 'error'
    assert result['status_code'] == 401
    assert guidance in result['message']
    assert guidance in result['next_action']
    assert 'MFA' in result['next_action']
    assert 'person' in result['next_action']
    assert 'recovery_hints' not in result


@pytest.mark.parametrize('field', ['name', 'key'])
async def test_token_only_reports_fields_returned_by_the_server(
    field, patched_http_client, mock_token_for_integration
):
    resource = {field: _TOKEN[field]}

    def answer(req):
        return httpx.Response(
            202, json={'status': 'pending_approval', 'resource': resource}
        )

    async with patched_http_client.set_handler(answer):
        result = await create_registration_token(
            workspace='acme',
            region='ap1',
            name='batch',
            description='new machines',
            allowed_groups=[_GROUP],
        )
    assert result['status'] == 'pending_approval'
    assert result['resource'] == resource
    assert ('name' in result['message']) == (field == 'name')
    assert ('resource.key' in result['message']) == (field == 'key')
    assert 'description' not in result['message']


async def test_scope_widening_keeps_scope_details_and_allows_for_saved_edits(
    patched_http_client, mock_token_for_integration
):
    mock_token_for_integration.get_token.return_value = 'header.payload.signature'
    body = {
        'status': 'pending_approval',
        'approval_request_id': _REQUEST,
        'requested_scopes': ['server:read', 'group:read'],
        'added_scopes': ['group:read'],
    }
    requests = []

    def answer(req):
        requests.append(req)
        return httpx.Response(202, json=body)

    async with patched_http_client.set_handler(answer):
        result = await update_api_token(
            workspace='acme',
            region='ap1',
            token_id=_USER,
            name='renamed',
            scopes=['server:read', 'group:read'],
        )

    assert [req.method for req in requests] == ['PATCH']
    assert result['status'] == 'pending_approval'
    assert result['message'] == (
        'Part or all of this change is waiting for approval and is not applied yet. '
        'Other fields in the same request may already be saved.'
    )
    assert result['token_id'] == _USER
    assert result['next_tool_call']['arguments']['request_id'] == _REQUEST
    assert result['approval_request_id'] == _REQUEST
    assert result['requested_scopes'] == body['requested_scopes']
    assert result['added_scopes'] == body['added_scopes']
    assert result['resource'] is None
    assert 'review_url' not in result
    assert 'Do not resubmit' in result['next_action']


async def test_refusal_keeps_the_server_next_tool_call(write, monkeypatch):
    monkeypatch.setattr('server.tool_accepts_arguments', lambda tool, arguments: True)
    call, _ = write
    result = await call(
        403,
        {
            'code': 'approval_no_other_approver',
            'reason_class': 'execution_order',
            'next_step': {
                'kind': 'wait_for_command',
                'command': _REQUEST,
                'status_path': f'/api/events/commands/{_REQUEST}/',
            },
        },
    )
    assert result['next_tool_call'] == {
        'tool': 'check_command_status',
        'arguments': {'command_id': _REQUEST, 'workspace': 'acme', 'region': 'ap1'},
    }
    assert 'next_action' not in result


async def test_refusal_keeps_the_server_hint_in_the_message(write):
    call, _ = write
    hint = 'Ask the workspace owner to submit this change in the console.'
    result = await call(403, {'code': 'held_write_person_required', 'hint': hint})
    assert result['hint'] == hint
    assert hint in result['message']
    assert 'signed-in person' in result['next_action']
