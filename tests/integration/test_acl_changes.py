"""ACL write responses through the decorated tools and mock HTTP transport."""

from http import HTTPStatus

import httpx
import pytest

from tools.security_tools import (
    bulk_server_acl,
    create_command_acl,
    create_file_acl,
    create_server_acl,
    list_server_acls,
    update_command_acl,
    update_file_acl,
    update_server_acl,
)

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]

_ACL_ID = '550e8400-e29b-41d4-a716-446655440010'
_SERVER_ID = '550e8400-e29b-41d4-a716-446655440020'
_SERVICE_TOKEN_ID = '550e8400-e29b-41d4-a716-446655440030'
_APPROVAL_ID = '550e8400-e29b-41d4-a716-446655440040'
_PENDING_BODY = {
    'approval_request_id': _APPROVAL_ID,
    'status': 'pending_approval',
    'risk_level': 'low',
    'risk_details': [],
}


@pytest.fixture(
    params=[
        (create_server_acl, {'server_id': _SERVER_ID}, 'list_server_acls'),
        (
            update_server_acl,
            {'acl_id': _ACL_ID, 'server_id': _SERVER_ID},
            'list_server_acls',
        ),
        (
            create_file_acl,
            {'path': '/var/log/*', 'action': 'download'},
            'list_file_acls',
        ),
        (update_file_acl, {'acl_id': _ACL_ID, 'path': '/var/log/*'}, 'list_file_acls'),
        (create_command_acl, {'command': 'date'}, 'list_command_acls'),
        (
            update_command_acl,
            {'acl_id': _ACL_ID, 'command': 'date'},
            'list_command_acls',
        ),
        (
            bulk_server_acl,
            {'action': 'add', 'server_ids': [_SERVER_ID]},
            'list_server_acls',
        ),
    ],
    ids=[
        'create_server_acl',
        'update_server_acl',
        'create_file_acl',
        'update_file_acl',
        'create_command_acl',
        'update_command_acl',
        'bulk_add',
    ],
)
def acl_write(request):
    tool, arguments, list_tool = request.param
    if tool not in (update_file_acl, update_command_acl):
        arguments = {**arguments, 'service_token_id': _SERVICE_TOKEN_ID}
    return tool, arguments, list_tool


@pytest.mark.parametrize(
    ('tool', 'arguments'),
    [
        (create_command_acl, {'service_token_id': _SERVICE_TOKEN_ID}),
        (update_command_acl, {'acl_id': _ACL_ID}),
    ],
)
@pytest.mark.parametrize('with_hint', [True, False])
async def test_command_acl_save_preserves_optional_syntax_hints(
    tool, arguments, with_hint, patched_http_client, mock_token_for_integration
):
    entry = {'code': 'acl_command_not_allowed', 'message': 'Use one command.'}
    if with_hint:
        entry['syntax_hint'] = entry['message']

    def handler(request):
        return httpx.Response(
            HTTPStatus.BAD_REQUEST,
            json={'code': entry['code'], 'field_errors': {'command': [entry]}},
        )

    async with patched_http_client.set_handler(handler):
        result = await tool(
            workspace='testworkspace', region='ap1', command='date && id', **arguments
        )

    assert result['status'] == 'error'
    assert result['error_code'] == entry['code']
    if with_hint:
        assert result['field_errors'] == {'command': [entry]}
    else:
        assert 'field_errors' not in result


async def test_command_acl_save_keeps_only_hinted_command_errors(
    patched_http_client, mock_token_for_integration
):
    entry = {
        'code': 'acl_command_unsupported_syntax',
        'message': 'Use a single line.',
        'syntax_hint': 'Use a single line.',
    }
    fields = {
        'items.0.command': [{'code': 'invalid', 'message': 'Invalid input.'}],
        'items.1.command': [{**entry, 'extra': 'unrelated'}],
        'items.2.command': [entry],
        'username': [entry],
    }

    def handler(request):
        return httpx.Response(
            HTTPStatus.BAD_REQUEST,
            json={'code': 'invalid_input', 'field_errors': fields},
        )

    async with patched_http_client.set_handler(handler):
        result = await create_command_acl(
            workspace='testworkspace',
            region='ap1',
            command='date\nid',
            service_token_id=_SERVICE_TOKEN_ID,
        )

    assert result['field_errors'] == {
        'items.1.command': [entry],
        'items.2.command': [entry],
    }


async def test_acl_starts_wait_when_write_returns(
    patched_http_client, mock_token_for_integration
):
    def handler(request):
        return httpx.Response(
            HTTPStatus.ACCEPTED,
            json={**_PENDING_BODY, 'added_at': '2000-01-01T00:00:00Z'},
        )

    async with patched_http_client.set_handler(handler):
        result = await create_server_acl(
            workspace='testworkspace',
            region='ap1',
            server_id=_SERVER_ID,
            service_token_id=_SERVICE_TOKEN_ID,
        )
    assert result['next_tool_call']['arguments']['request_id'] == _APPROVAL_ID
    assert result['waited_seconds'] == 0


async def test_queued_acl_write_reports_pending(
    acl_write, patched_http_client, mock_token_for_integration
):
    tool, arguments, list_tool = acl_write
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(HTTPStatus.ACCEPTED, json=_PENDING_BODY)

    async with patched_http_client.set_handler(handler):
        result = await tool(workspace='testworkspace', region='ap1', **arguments)

    assert result['status'] == 'pending_approval'
    assert result['category'] == 'ACL_CHANGE_PENDING'
    assert result['approval_request_id'] == _APPROVAL_ID
    assert result['next_tool_call']['tool'] == 'get_approval_request'
    assert result['next_tool_call']['arguments']['request_id'] == _APPROVAL_ID
    assert result['requires_human_approval'] is True
    assert result['approvable_by_agent'] is False
    assert result['workspace'] == 'testworkspace'
    assert result['region'] == 'ap1'
    for field in ('acl_id', 'server_id', 'server_ids', 'service_token_id'):
        if field in arguments:
            assert result[field] == arguments[field]
    if tool == bulk_server_acl:
        assert result['action'] == arguments['action']
    assert 'data' not in result
    assert 'risk_level' not in result
    assert 'risk_details' not in result
    assert 'review_url' not in result
    assert 'Alpacon web console' in result['next_action']
    assert 'You cannot approve' in result['next_action']
    assert 'Do not resubmit' in result['next_action']
    assert list_tool in result['next_action']
    assert 'appears after approval' in result['next_action']
    assert ('old rule stays in force until approval' in result['next_action']) == (
        'acl_id' in arguments
    )
    assert len(requests) == 1


@pytest.mark.parametrize(
    ('review_url', 'accepted'),
    [
        (f'https://example.com/approvals?selected={_APPROVAL_ID}', True),
        (f'http://localhost:8080/approvals?selected={_APPROVAL_ID}', True),
        ('http://example.com/approvals', False),
        ('http://localhost.example.com/approvals', False),
        ('http://localhost@example.com/approvals', False),
        ('javascript:void(0)', False),
        ('//example.com/approvals', False),
        ('https:/approvals', False),
        ('https://%ZZ/approvals', False),
        ('https://example.com:bad/approvals', False),
        ('https://example.com/approvals\nother text', False),
        (None, False),
    ],
)
async def test_pending_acl_includes_only_accepted_review_urls(
    review_url, accepted, patched_http_client, mock_token_for_integration
):
    def handler(request):
        return httpx.Response(
            HTTPStatus.ACCEPTED, json={**_PENDING_BODY, 'review_url': review_url}
        )

    async with patched_http_client.set_handler(handler):
        result = await create_server_acl(
            workspace='testworkspace',
            region='ap1',
            server_id=_SERVER_ID,
            service_token_id=_SERVICE_TOKEN_ID,
        )

    assert result['status'] == 'pending_approval'
    assert 'Alpacon web console' in result['next_action']
    if accepted:
        assert result['review_url'] == review_url
        assert review_url in result['next_action']
    else:
        assert 'review_url' not in result
        if review_url is not None:
            assert review_url not in result['next_action']


@pytest.mark.parametrize(
    ('code', 'guidance'),
    [
        (
            'service_token_expired',
            ('expired', 'delete the rule', 'rotate the token', 'web console'),
        ),
        ('service_token_update_pending', ('waiting for a decision', 'then try again')),
    ],
)
async def test_service_token_acl_refusal_explains_recovery(
    acl_write, code, guidance, patched_http_client, mock_token_for_integration
):
    tool, arguments, _ = acl_write

    def handler(request):
        return httpx.Response(
            HTTPStatus.BAD_REQUEST, json={'code': code, 'source': None}
        )

    async with patched_http_client.set_handler(handler):
        result = await tool(workspace='testworkspace', region='ap1', **arguments)

    assert result['status'] == 'error'
    assert result['status_code'] == HTTPStatus.BAD_REQUEST
    assert result['error_code'] == code
    assert result['message'].strip()
    for phrase in guidance:
        assert phrase in result['message']


@pytest.mark.parametrize(
    'body',
    [
        {'status': 'pending_approval'},
        {'status': 'pending_approval', 'approval_request_id': None},
        {'status': 'active', 'approval_request_id': _APPROVAL_ID},
    ],
)
async def test_acl_write_requires_both_pending_markers(
    body, patched_http_client, mock_token_for_integration
):
    def handler(request):
        return httpx.Response(HTTPStatus.CREATED, json=body)

    async with patched_http_client.set_handler(handler):
        result = await create_server_acl(
            workspace='testworkspace',
            region='ap1',
            server_id=_SERVER_ID,
            service_token_id=_SERVICE_TOKEN_ID,
        )

    assert result['status'] == 'success'
    assert result['data'] == body


async def test_acl_list_passes_through_pending_approval_fields(
    patched_http_client, mock_token_for_integration
):
    def handler(request):
        return httpx.Response(HTTPStatus.OK, json=_PENDING_BODY)

    async with patched_http_client.set_handler(handler):
        result = await list_server_acls(workspace='testworkspace', region='ap1')

    assert result['status'] == 'success'
    assert result['data'] == _PENDING_BODY


async def test_accepted_acl_without_id_stays_pending(
    acl_write, patched_http_client, mock_token_for_integration
):
    tool, arguments, list_tool = acl_write

    def handler(request):
        return httpx.Response(
            202,
            json={
                'status': 'pending_approval',
                'review_url': 'https://example.com/approvals',
            },
        )

    async with patched_http_client.set_handler(handler):
        result = await tool(workspace='testworkspace', region='ap1', **arguments)

    assert result['status'] == 'pending_approval'
    assert result['category'] == 'ACL_CHANGE_PENDING'
    assert 'approval_request_id' not in result
    assert 'review_url' not in result
    assert 'https://' not in result['next_action']
    assert 'approval requests' in result['next_action'].lower()
    assert 'Do not resubmit' in result['next_action']
    assert list_tool in result['next_action']
