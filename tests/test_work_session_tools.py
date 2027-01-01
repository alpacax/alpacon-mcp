"""Unit tests for work_session_tools module."""

import copy
import json
from http import HTTPStatus
from inspect import signature

import pytest
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import CallToolResult, TextContent

from server import mcp
from tests.conftest import (
    http_client_fixture,
    published_rule,
    tool_descriptions,
    work_session_body,
)
from tools.work_session_tools import (
    _SCOPES_DESCRIPTION,
    _SESSION_DESCRIPTION,
    work_session_analyze,
    work_session_close,
    work_session_create,
    work_session_extend,
    work_session_get,
    work_session_list,
    work_session_records,
    work_session_stop_plan,
    work_session_timeline,
    work_session_update,
)
from utils import cursor_pagination
from utils.types import ToolResponse

mock_http_client = http_client_fixture('tools.work_session_tools')

SERVER_ID = '550e8400-e29b-41d4-a716-446655440001'
SESSION_ID = '550e8400-e29b-41d4-a716-446655440020'
WEBSH_SESSION_ID = '550e8400-e29b-41d4-a716-446655440030'
UNKNOWN_SESSION_ID = '550e8400-e29b-41d4-a716-446655440099'
SUDO_POLICY_ID = '550e8400-e29b-41d4-a716-446655440040'

_CREATE_ARGS = {
    'workspace': 'testworkspace',
    'region': 'ap1',
    'scopes': ['command'],
    'servers': [SERVER_ID],
    'expires_at': '2027-01-10T13:00:00Z',
    'description': 'Inspect nginx on the payment server.',
}
_UPDATE_ARGS = {'session_id': SESSION_ID, 'workspace': 'testworkspace', 'region': 'ap1'}


async def _session_call(name: str, **changes: str) -> ToolResponse:
    args = _CREATE_ARGS if name == 'work_session_create' else _UPDATE_ARGS
    result = await mcp.call_tool(name, {**args, **changes})
    assert isinstance(result, CallToolResult)
    assert isinstance(result.structured_content, dict)
    return result.structured_content


@pytest.mark.asyncio
class TestChangeInfo:
    @pytest.mark.parametrize('name', ['work_session_create', 'work_session_update'])
    async def test_optional_arguments_explain_the_choices(self, name):
        schema = next(t.input_schema for t in await mcp.list_tools() if t.name == name)
        fields = schema['properties']
        assert {'kind', 'recovery', 'reference'}.isdisjoint(schema['required'])
        assert fields['kind']['anyOf'][0]['enum'] == [
            'read',
            'change',
            'emergency_change',
        ]
        kind_description = fields['kind']['description']
        if name == 'work_session_create':
            assert kind_description.startswith('Always state it.')
        else:
            assert kind_description.startswith(
                'Set only to edit the kind of a pending session.'
            )
        assert 'including a deployment' in fields['kind']['description']
        assert 'urgent vulnerability' in fields['kind']['description']
        assert 'Required for' in fields['recovery']['description']
        assert 'restore the service another way' in fields['recovery']['description']
        assert 'ticket or incident ID' in fields['reference']['description']

    async def test_update_description_explains_approval_restarts(self):
        description = (await tool_descriptions())['work_session_update']

        assert (
            'An edit can start approval over. The result says so when it does.'
        ) in description

    async def test_unknown_kind_is_rejected_by_the_schema(
        self, mock_http_client, mock_token_manager
    ):
        with pytest.raises(ToolError, match='kind'):
            await _session_call('work_session_create', kind='emergency-change')
        mock_http_client.post.assert_not_awaited()

    @pytest.mark.parametrize(
        'info',
        [
            {'kind': 'read'},
            {'kind': 'emergency_change'},
            {
                'kind': 'emergency_change',
                'reference': 'SEC-482',
                'recovery': 'Reinstall nginx 1.27.3 and restore the saved config.',
            },
            {'kind': 'change', 'recovery': 'Restore the saved config.'},
        ],
    )
    async def test_create_sends_only_declared_values_and_keeps_the_wait(
        self, info, mock_http_client, mock_token_manager
    ):
        stored = {'reference': '', 'recovery': '', **info}
        body = work_session_body(
            status='pending', risk_band_pending=True, change_info=stored
        )
        mock_http_client.post.return_value = body

        response = await _session_call('work_session_create', **info)

        sent = mock_http_client.post.call_args.kwargs['data']
        assert sent['description'] == _CREATE_ARGS['description']
        assert sent['change_info'] == info
        assert info.keys().isdisjoint(sent)
        assert response['data'] == body
        assert response['status'] == 'pending_approval'
        assert response['admission_state'] == 'risk_band_pending'
        assert response['requires_human_approval'] is False
        assert 'advice' not in response and 'warning' not in response

    @pytest.mark.parametrize('status', ['pending', 'active'])
    @pytest.mark.parametrize('has_change_info', [False, True])
    async def test_create_without_new_values_preserves_the_request(
        self, status, has_change_info, mock_http_client, mock_token_manager
    ):
        body = work_session_body(status=status)
        if has_change_info:
            body['change_info'] = {'kind': None, 'reference': '', 'recovery': ''}
        mock_http_client.post.return_value = body

        result = await _session_call('work_session_create')

        assert mock_http_client.post.call_args.kwargs['data'] == {
            'requester_type': 'agent',
            'scopes': ['command'],
            'servers': [SERVER_ID],
            'expires_at': _CREATE_ARGS['expires_at'],
            'description': _CREATE_ARGS['description'],
        }
        assert result['data'] == body
        assert result['status'] == (
            'pending_approval' if status == 'pending' else 'success'
        )
        if has_change_info:
            assert result['advice'].startswith('When opening a Work Session,')
            assert 'kind="read"' in result['advice']
            assert 'kind="change"' in result['advice']
            assert 'recovery=' in result['advice']
        else:
            assert 'advice' not in result
        assert 'warning' not in result
        assert 'work_session_update' in result['next_action']

    async def test_description_edit_alone_has_no_change_guidance(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.patch.return_value = work_session_body(status='pending')
        result = await _session_call('work_session_update', description='Inspect logs')

        assert mock_http_client.patch.call_args.kwargs['data'] == {
            'description': 'Inspect logs'
        }
        assert 'advice' not in result and 'warning' not in result

    @pytest.mark.parametrize('restarted', [True, False, None])
    async def test_update_reports_server_approval_restart(
        self, restarted, mock_http_client, mock_token_manager
    ):
        request_id = '3f1c9a2e-7b4d-4e8a-9c6f-0d2b5e8a1f47'
        body = work_session_body(status='pending', approval_request_id=request_id)
        if restarted is not None:
            body['approval_restarted'] = restarted
        mock_http_client.patch.return_value = body

        call = await mcp.call_tool(
            'work_session_update', {**_UPDATE_ARGS, 'title': 'Review logs'}
        )

        assert isinstance(call, CallToolResult)
        result = call.structured_content
        assert isinstance(result, dict)
        assert len(call.content) == 1
        assert isinstance(content := call.content[0], TextContent)
        assert json.loads(content.text) == result
        assert result['status'] == 'success'
        assert result['data'] == body
        if restarted:
            assert result['advice'] == 'Approvers are asked again. Votes start over.'
        else:
            assert 'advice' not in result

    @pytest.mark.parametrize(
        ('code', 'status'),
        [
            ('work_session_admission_denied', 403),
            ('work_session_agent_not_allowed', 403),
            ('approval_no_other_approver', 400),
            ('user_not_found', 404),
            ('work_session_assignee_not_allowed', 403),
        ],
    )
    async def test_update_admission_refusal_matches_create(
        self, code, status, mock_http_client, mock_token_manager
    ):
        refusal = {
            'error': 'HTTP Error',
            'status_code': status,
            'response': json.dumps({'code': code, 'hint': 'Ask a workspace admin.'}),
        }
        mock_http_client.post.return_value = refusal
        mock_http_client.patch.return_value = refusal

        created = await _session_call('work_session_create', kind='read')
        updated = await _session_call('work_session_update', title='Review logs')

        for result in (created, updated):
            assert result['status'] == 'error'
            assert result['error_code'] == code
            assert result['status_code'] == status
            assert 'Ask a workspace admin.' in result['message']
            assert 'advice' not in result

    @pytest.mark.parametrize(
        'patch',
        [{'reference': ''}, {'recovery': 'Restore the backup.'}, {'kind': 'read'}],
    )
    async def test_update_sends_a_partial_edit_even_when_clearing_text(
        self, patch, mock_http_client, mock_token_manager
    ):
        body = work_session_body(
            status='pending',
            change_info={'kind': 'read', 'reference': '', 'recovery': '', **patch},
        )
        mock_http_client.patch.return_value = body

        result = await _session_call('work_session_update', **patch)

        assert mock_http_client.patch.call_args.kwargs['data'] == {'change_info': patch}
        assert result['data'] == body
        assert 'advice' not in result and 'warning' not in result

    @pytest.mark.parametrize('operation', ['create', 'update', 'queued_update'])
    async def test_dropped_change_info_warns_without_resending(
        self, operation, mock_http_client, mock_token_manager
    ):
        queued = operation == 'queued_update'
        body = work_session_body(
            status='active' if queued else 'pending',
            pending_modification_request={'id': 'request'} if queued else None,
        )
        if operation == 'create':
            method = mock_http_client.post
            method.return_value = body
            result = await _session_call('work_session_create', reference='SEC-482')
        else:
            method = mock_http_client.patch
            method.return_value = body
            result = await _session_call(
                'work_session_update', description='Inspect logs', reference='SEC-482'
            )

        method.assert_awaited_once()
        assert 'advice' not in result
        assert method.call_args.kwargs['data']['change_info'] == {
            'reference': 'SEC-482'
        }
        assert result['data'] == body
        assert result['status'] == (
            'success' if operation == 'update' else 'pending_approval'
        )
        assert result['warning'] == (
            "This server doesn't store change information yet, so the approver "
            "didn't see the kind, ticket or recovery plan."
        )

    @pytest.mark.parametrize('recovery', [{}, {'recovery': chr(0x200B)}])
    async def test_server_refuses_missing_or_invisible_recovery_then_accepts_correction(
        self, recovery, mock_http_client, mock_token_manager
    ):
        info = {'kind': 'change', 'recovery': 'Restore the saved config.'}
        mock_http_client.post.side_effect = [
            {
                'error': 'HTTP Error',
                'status_code': 400,
                'response': '{"code":"work_session_recovery_required"}',
            },
            work_session_body(status='pending', change_info={**info, 'reference': ''}),
        ]

        refused = await _session_call('work_session_create', kind='change', **recovery)

        mock_http_client.post.assert_awaited_once()
        assert refused['status'] == 'error'
        assert refused['error_code'] == 'work_session_recovery_required'
        assert mock_http_client.post.call_args.kwargs['data']['change_info'] == {
            'kind': 'change',
            **recovery,
        }
        assert (
            'visible text' in refused['message']
            and 'No approver was asked' in refused['message']
        )
        assert 'warning' not in refused

        accepted = await _session_call('work_session_create', **info)
        assert accepted['status'] == 'pending_approval'
        assert mock_http_client.post.call_args.kwargs['data']['change_info'] == info

    async def test_locked_edit_explains_how_to_request_different_work(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.patch.return_value = {
            'error': 'HTTP Error',
            'status_code': 400,
            'response': '{"code":"work_session_change_info_locked"}',
        }
        result = await _session_call('work_session_update', reference='SEC-482')

        assert result['status'] == 'error'
        assert result['error_code'] == 'work_session_change_info_locked'
        assert 'Open a new session for different work' in result['message']
        assert 'warning' not in result

    @pytest.mark.parametrize(
        'field, value, guidance',
        [('reference', 'a\nb', '128'), ('recovery', 'a' * 501, '500')],
    )
    async def test_field_errors_name_the_correction_without_echoing_input(
        self, field, value, guidance, mock_http_client, mock_token_manager
    ):
        entry = {'code': 'invalid', 'message': 'Rejected private text'}
        mock_http_client.post.return_value = {
            'error': 'HTTP Error',
            'status_code': 400,
            'response': json.dumps(
                {
                    'code': 'invalid_input',
                    'field_errors': {
                        f'change_info.{field}': [entry],
                        'description': [entry],
                    },
                }
            ),
        }
        result = await _session_call('work_session_create', **{field: value})

        assert result['status'] == 'error'
        assert result['status_code'] == 400
        assert result['error_code'] == 'invalid_input'
        assert field in result['message'] and guidance in result['message']
        assert 'private text' not in str(result)
        assert 'advice' not in result and 'warning' not in result


class TestWorkSessionCreate:
    @pytest.mark.asyncio
    @pytest.mark.parametrize('status', ['approved', 'active', 'pending'])
    async def test_create_guides_to_update_same_session(
        self, mock_http_client, mock_token_manager, status
    ):
        mock_http_client.post.return_value = {'id': SESSION_ID, 'status': status}

        result = await work_session_create(
            workspace='testworkspace',
            scopes=['command'],
            servers=[SERVER_ID],
            expires_at='2026-05-19T13:00:00+00:00',
            description='Fix nginx config',
            region='ap1',
        )

        assert result['status'] == (
            'pending_approval' if status == 'pending' else 'success'
        )
        assert result['data'] == {'id': SESSION_ID, 'status': status}
        assert result['next_action'].endswith(
            'If you need more servers, use work_session_update with '
            f'session_id="{SESSION_ID}" and every server the session keeps (the '
            'list replaces the current one) to widen this session instead of '
            'creating another one. If you need sudo later, update this session '
            'with every scope you want to keep plus "sudo". Name known commands in '
            'sudo_commands once active. Wait for any required approval.'
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'response',
        [
            {'id': SESSION_ID, 'status': status}
            for status in ('rejected', 'cancelled', 'expired', 'revoked', 'completed')
        ]
        + [
            {'status': 'active'},
            {
                'error': 'Forbidden',
                'message': 'Work Session creation refused',
                'status_code': HTTPStatus.FORBIDDEN,
            },
        ],
    )
    async def test_create_does_not_suggest_widening_on_refusal_or_without_session_id(
        self, mock_http_client, mock_token_manager, response
    ):
        mock_http_client.post.return_value = response

        result = await work_session_create(
            workspace='testworkspace',
            scopes=['command'],
            servers=[SERVER_ID],
            expires_at='2026-05-19T13:00:00+00:00',
            description='Fix nginx config',
            region='ap1',
        )

        assert 'work_session_update' not in result.get('next_action', '')
        assert 'work_session_update' not in result.get('message', '')
        if 'error' in response:
            assert result['status'] == 'error'
            assert result['message'] == 'Work Session creation refused'

    @pytest.mark.asyncio
    async def test_create_success(self, mock_http_client, mock_token_manager):

        # Verifies the request payload sent to the server. Use an active session
        # so the success path is exercised; the pending path is covered by
        # test_create_pending_surfaces_approval_signal.
        mock_http_client.post.return_value = {
            'id': SESSION_ID,
            'status': 'active',
            'auth_method': 'mcp_oauth',
        }

        result = await work_session_create(
            workspace='testworkspace',
            scopes=['command'],
            servers=[SERVER_ID],
            expires_at='2026-05-19T13:00:00+00:00',
            description='Fix nginx config',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['data']['id'] == SESSION_ID
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/work-sessions/sessions/',
            token='test-token',
            data={
                'requester_type': 'agent',
                'scopes': ['command'],
                'servers': [SERVER_ID],
                'expires_at': '2026-05-19T13:00:00+00:00',
                'description': 'Fix nginx config',
            },
        )

    @pytest.mark.asyncio
    async def test_create_passes_target_account(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {'id': SESSION_ID, 'status': 'active'}

        await work_session_create(
            workspace='testworkspace',
            scopes=['command'],
            servers=[SERVER_ID],
            expires_at='2026-05-19T13:00:00+00:00',
            description='Fix nginx config',
            target_account_username='root',
            region='ap1',
        )

        data = mock_http_client.post.call_args.kwargs['data']
        assert data['target_account_username'] == 'root'

    @pytest.mark.asyncio
    async def test_create_positional_region_stays_region(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {'id': SESSION_ID, 'status': 'active'}

        await work_session_create(
            'testworkspace',
            ['command'],
            [SERVER_ID],
            '2026-05-19T13:00:00+00:00',
            'Fix nginx config',
            None,
            'ap1',
        )

        kwargs = mock_http_client.post.call_args.kwargs
        assert kwargs['region'] == 'ap1'
        assert 'target_account_username' not in kwargs['data']

    @pytest.mark.asyncio
    async def test_create_omits_target_account_by_default(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {'id': SESSION_ID, 'status': 'active'}

        await work_session_create(
            workspace='testworkspace',
            scopes=['command'],
            servers=[SERVER_ID],
            expires_at='2026-05-19T13:00:00+00:00',
            description='Fix nginx config',
            region='ap1',
        )

        data = mock_http_client.post.call_args.kwargs['data']
        assert 'target_account_username' not in data

    @pytest.mark.asyncio
    async def test_create_pending_surfaces_approval_signal(
        self, mock_http_client, mock_token_manager
    ):
        """A pending Work Session is surfaced as a structured approval signal."""

        mock_http_client.post.return_value = {
            'id': 'ws-uuid-pending',
            'status': 'pending',
            'auth_method': 'mcp_oauth',
        }

        result = await work_session_create(
            workspace='testworkspace',
            scopes=['command'],
            servers=[SERVER_ID],
            expires_at='2026-05-19T13:00:00+00:00',
            description='Fix nginx config',
            region='ap1',
        )

        assert result['status'] == 'pending_approval'
        assert result['category'] == 'WORK_SESSION_PENDING'
        assert result['requires_human_approval'] is True
        assert result['approvable_by_agent'] is False
        assert result['session_id'] == 'ws-uuid-pending'
        assert result['data']['status'] == 'pending'
        assert 'out-of-band' in result['next_action']

    @pytest.mark.asyncio
    async def test_create_pending_guidance_reads_data_status_and_names_stop_states(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {
            'id': 'ws-uuid-pending',
            'status': 'pending',
            'auth_method': 'mcp_oauth',
        }

        result = await work_session_create(
            workspace='testworkspace',
            scopes=['command'],
            servers=[SERVER_ID],
            expires_at='2026-05-19T13:00:00+00:00',
            description='Fix nginx config',
            region='ap1',
        )

        assert result['status'] == 'pending_approval'
        assert 'data.status' in result['next_action']
        assert 'data.status' in result['message']
        for state in ('rejected', 'cancelled', 'expired', 'revoked', 'completed'):
            assert state in result['next_action']
            assert state in result['message']

    @pytest.mark.asyncio
    async def test_create_active_returns_success(
        self, mock_http_client, mock_token_manager
    ):
        """A non-pending session (e.g. auto-approved) returns a normal success."""

        mock_http_client.post.return_value = {
            'id': 'ws-uuid-active',
            'status': 'active',
        }

        result = await work_session_create(
            workspace='testworkspace',
            scopes=['command'],
            servers=[SERVER_ID],
            expires_at='2026-05-19T13:00:00+00:00',
            description='Fix nginx config',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['data']['id'] == 'ws-uuid-active'

    @pytest.mark.asyncio
    async def test_create_with_title_and_description(
        self, mock_http_client, mock_token_manager
    ):

        mock_http_client.post.return_value = {'id': 'ws-uuid-5678', 'status': 'pending'}

        await work_session_create(
            workspace='testworkspace',
            scopes=['command', 'webftp'],
            servers=[SERVER_ID],
            expires_at='2026-05-19T13:00:00+00:00',
            title='Deploy session',
            description='Deploying config files',
            region='ap1',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/work-sessions/sessions/',
            token='test-token',
            data={
                'requester_type': 'agent',
                'scopes': ['command', 'webftp'],
                'servers': [SERVER_ID],
                'expires_at': '2026-05-19T13:00:00+00:00',
                'description': 'Deploying config files',
                'title': 'Deploy session',
            },
        )

    @pytest.mark.asyncio
    async def test_create_omits_empty_title(self, mock_http_client, mock_token_manager):

        mock_http_client.post.return_value = {'id': 'ws-uuid-0000', 'status': 'pending'}

        await work_session_create(
            workspace='testworkspace',
            scopes=['command'],
            servers=[SERVER_ID],
            expires_at='2026-05-19T13:00:00+00:00',
            description='Routine maintenance',
            region='ap1',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/work-sessions/sessions/',
            token='test-token',
            data={
                'requester_type': 'agent',
                'scopes': ['command'],
                'servers': [SERVER_ID],
                'expires_at': '2026-05-19T13:00:00+00:00',
                'description': 'Routine maintenance',
            },
        )


class TestWorkSessionClose:
    @pytest.mark.asyncio
    async def test_close_success(self, mock_http_client, mock_token_manager):

        mock_http_client.post.return_value = {
            'id': SESSION_ID,
            'status': 'completed',
        }

        result = await work_session_close(
            session_id=SESSION_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'success'
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/work-sessions/sessions/{SESSION_ID}/complete/',
            token='test-token',
            data={},
        )


class TestWorkSessionGet:
    @pytest.mark.asyncio
    async def test_get_success(self, mock_http_client, mock_token_manager):

        mock_http_client.get.return_value = {
            'id': SESSION_ID,
            'status': 'active',
            'requester_type': 'agent',
        }

        result = await work_session_get(
            session_id=SESSION_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['data']['id'] == SESSION_ID
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/work-sessions/sessions/{SESSION_ID}/',
            token='test-token',
        )

    @pytest.mark.asyncio
    async def test_a_paused_session_tells_the_agent_to_stop_and_wait(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'id': SESSION_ID, 'status': 'paused'}

        result = await work_session_get(
            session_id=SESSION_ID, workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        assert result['data'] == {'id': SESSION_ID, 'status': 'paused'}
        assert result['next_action'].startswith(
            'The Work Session is paused. Stop: do not retry'
        )

    @pytest.mark.asyncio
    async def test_an_active_session_carries_no_pause_guidance(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'id': SESSION_ID, 'status': 'active'}

        result = await work_session_get(
            session_id=SESSION_ID, workspace='testworkspace', region='ap1'
        )

        assert 'next_action' not in result

    @pytest.mark.asyncio
    async def test_pause_wait_requires_a_person_and_stops_on_terminal_status(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'id': SESSION_ID, 'status': 'paused'}

        result = await work_session_get(
            session_id=SESSION_ID, workspace='testworkspace', region='ap1'
        )

        assert result['requires_human_approval'] is True
        for status in ('completed', 'revoked', 'expired'):
            assert status in result['next_action']

    @pytest.mark.asyncio
    async def test_get_propagates_api_error(self, mock_http_client, mock_token_manager):

        mock_http_client.get.return_value = {
            'error': 'Not found',
            'message': 'Work Session not found',
            'status_code': HTTPStatus.NOT_FOUND,
        }

        result = await work_session_get(
            session_id=UNKNOWN_SESSION_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert 'Work Session not found' in result['message']


class TestWorkSessionList:
    @pytest.mark.asyncio
    async def test_list_success(self, mock_http_client, mock_token_manager):

        mock_http_client.get.return_value = {
            'count': 2,
            'results': [
                {'id': 'ws-1', 'status': 'active'},
                {'id': 'ws-2', 'status': 'completed'},
            ],
        }

        result = await work_session_list(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        assert result['data']['count'] == 2
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/work-sessions/sessions/',
            token='test-token',
            params={'page_size': 20},
        )

    @pytest.mark.asyncio
    async def test_list_with_status_filter(self, mock_http_client, mock_token_manager):

        mock_http_client.get.return_value = {'count': 1, 'results': []}

        await work_session_list(
            workspace='testworkspace', status='active', region='ap1'
        )

        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/work-sessions/sessions/',
            token='test-token',
            params={'page_size': 20, 'status': 'active'},
        )

    @pytest.mark.asyncio
    async def test_list_with_requester_type_filter(
        self, mock_http_client, mock_token_manager
    ):

        mock_http_client.get.return_value = {'count': 1, 'results': []}

        await work_session_list(
            workspace='testworkspace', requester_type='agent', region='ap1'
        )

        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/work-sessions/sessions/',
            token='test-token',
            params={'page_size': 20, 'requester_type': 'agent'},
        )

    @pytest.mark.asyncio
    async def test_list_sends_the_requested_page(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'count': 60, 'results': []}

        result = await work_session_list(
            workspace='testworkspace', page=2, limit=30, region='ap1'
        )

        assert result['status'] == 'success'
        assert mock_http_client.get.call_args.kwargs['params'] == {
            'page': 2,
            'page_size': 30,
        }

    @pytest.mark.parametrize('page', [0, -3])
    @pytest.mark.asyncio
    async def test_list_rejects_a_non_positive_page(
        self, page, mock_http_client, mock_token_manager
    ):
        result = await work_session_list(
            workspace='testworkspace', page=page, region='ap1'
        )

        assert result['status'] == 'error'
        assert result['field'] == 'page'
        mock_http_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_list_propagates_api_error(
        self, mock_http_client, mock_token_manager
    ):

        mock_http_client.get.return_value = {
            'error': 'Forbidden',
            'message': 'Permission denied',
            'status_code': HTTPStatus.FORBIDDEN,
        }

        result = await work_session_list(workspace='testworkspace', region='ap1')

        assert result['status'] == 'error'
        assert 'Permission denied' in result['message']


class TestWorkSessionUpdate:
    @pytest.mark.asyncio
    async def test_update_success(self, mock_http_client, mock_token_manager):

        # Applied immediately: no modification request was queued.
        mock_http_client.patch.return_value = {
            'id': SESSION_ID,
            'status': 'pending',
            'description': 'Updated intent',
            'pending_modification_request': None,
        }

        result = await work_session_update(
            session_id=SESSION_ID,
            workspace='testworkspace',
            title='New title',
            description='Updated intent',
            scopes=['command', 'webftp'],
            servers=[SERVER_ID],
            expires_at='2026-06-06T13:00:00+00:00',
            region='ap1',
        )

        assert result['status'] == 'success'
        mock_http_client.patch.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/work-sessions/sessions/{SESSION_ID}/',
            token='test-token',
            data={
                'title': 'New title',
                'description': 'Updated intent',
                'scopes': ['command', 'webftp'],
                'servers': [SERVER_ID],
                'expires_at': '2026-06-06T13:00:00+00:00',
            },
        )

    @pytest.mark.asyncio
    async def test_update_is_not_annotated_idempotent(self):
        """Repeating a call whose sudo policy has no id replaces that policy."""
        tools = {t.name: t for t in await mcp.list_tools()}

        annotations = tools['work_session_update'].annotations
        assert annotations is not None
        assert annotations.idempotent_hint is False
        assert annotations.destructive_hint is True
        assert annotations.read_only_hint is False

    def test_update_keeps_the_position_of_region(self):
        parameters = list(signature(work_session_update).parameters)

        assert parameters.index('region') == 7
        assert parameters.index('sudo_policies') == 8

    @pytest.mark.asyncio
    async def test_update_sends_only_provided_fields(
        self, mock_http_client, mock_token_manager
    ):

        mock_http_client.patch.return_value = {'id': SESSION_ID}

        await work_session_update(
            session_id=SESSION_ID,
            workspace='testworkspace',
            description='Only description changed',
            region='ap1',
        )

        mock_http_client.patch.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/work-sessions/sessions/{SESSION_ID}/',
            token='test-token',
            data={'description': 'Only description changed'},
        )

    @pytest.mark.asyncio
    async def test_update_rejects_empty_update(
        self, mock_http_client, mock_token_manager
    ):

        result = await work_session_update(
            session_id=SESSION_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert 'No fields to update' in result['message']
        mock_http_client.patch.assert_not_called()

    @pytest.mark.asyncio
    async def test_update_sends_empty_title_to_clear(
        self, mock_http_client, mock_token_manager
    ):
        """An explicit empty string is sent so the server clears the title."""

        mock_http_client.patch.return_value = {
            'id': SESSION_ID,
            'pending_modification_request': None,
        }

        await work_session_update(
            session_id=SESSION_ID,
            workspace='testworkspace',
            title='',
            region='ap1',
        )

        mock_http_client.patch.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/work-sessions/sessions/{SESSION_ID}/',
            token='test-token',
            data={'title': ''},
        )

    @pytest.mark.asyncio
    async def test_update_queued_modification_surfaces_approval_signal(
        self, mock_http_client, mock_token_manager
    ):
        """A queued modification (HTTP 202) surfaces as pending approval.
        The server queues a ``work_session_mod`` request (pending_modification_request).
        """

        mock_http_client.patch.return_value = {
            'id': SESSION_ID,
            'status': 'active',
            'scopes': ['command'],
            'pending_modification_request': {
                'id': 'mod-req-uuid-1',
                'changes': {'scopes': ['command', 'sudo']},
                'added_at': '2026-06-12T10:00:00+00:00',
            },
        }

        result = await work_session_update(
            session_id=SESSION_ID,
            workspace='testworkspace',
            scopes=['command', 'sudo'],
            region='ap1',
        )

        assert result['status'] == 'pending_approval'
        assert result['category'] == 'WORK_SESSION_MOD_PENDING'
        assert result['requires_human_approval'] is True
        assert result['approvable_by_agent'] is False
        assert result['session_id'] == SESSION_ID
        assert result['data']['pending_modification_request']['id'] == 'mod-req-uuid-1'

    @pytest.mark.asyncio
    async def test_update_queued_modification_never_says_to_retry(
        self, mock_http_client, mock_token_manager
    ):
        """Sending an approved id-less sudo policy again replaces it with a new one."""
        mock_http_client.patch.return_value = {
            'id': SESSION_ID,
            'status': 'active',
            'pending_modification_request': {'id': 'mod-req-uuid-1'},
        }

        result = await work_session_update(
            session_id=SESSION_ID,
            workspace='testworkspace',
            sudo_policies=[{'commands': ['systemctl restart nginx']}],
            region='ap1',
        )

        next_action = result['next_action']
        assert 'retry' not in next_action
        assert 'Do not send the update again' in next_action
        assert 'work_session_get' in next_action
        assert 'pending_modification_request' in next_action

    @pytest.mark.asyncio
    async def test_update_propagates_api_error(
        self, mock_http_client, mock_token_manager
    ):

        mock_http_client.patch.return_value = {
            'error': 'Validation error',
            'message': 'Work session is not modifiable',
            'status_code': HTTPStatus.BAD_REQUEST,
        }

        result = await work_session_update(
            session_id=SESSION_ID,
            workspace='testworkspace',
            description='Too late',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert 'not modifiable' in result['message']

    @pytest.mark.asyncio
    async def test_update_sends_sudo_policies_as_given(
        self, mock_http_client, mock_token_manager
    ):
        # Through the SDK, as a client calls it: a kept policy restates its
        # fields, a new one carries commands alone, and no key is added to either.
        policies = [
            {
                'id': SUDO_POLICY_ID,
                'commands': ['systemctl status nginx'],
                'session_authorized': True,
                'reason': 'Read the service state',
            },
            {'commands': ['systemctl restart nginx']},
        ]
        mock_http_client.patch.return_value = {'id': SESSION_ID}

        await mcp.call_tool(
            'work_session_update',
            {
                'session_id': SESSION_ID,
                'workspace': 'testworkspace',
                'region': 'ap1',
                'sudo_policies': policies,
            },
        )

        mock_http_client.patch.assert_awaited_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/work-sessions/sessions/{SESSION_ID}/',
            token='test-token',
            data={'sudo_policies': policies},
        )

    @pytest.mark.asyncio
    async def test_update_sends_an_empty_sudo_policies_list(
        self, mock_http_client, mock_token_manager
    ):
        """An empty list is a value, sent so the server removes every policy."""
        mock_http_client.patch.return_value = {'id': SESSION_ID}

        await work_session_update(
            session_id=SESSION_ID,
            workspace='testworkspace',
            sudo_policies=[],
            region='ap1',
        )

        assert mock_http_client.patch.await_args.kwargs['data'] == {'sudo_policies': []}

    @pytest.mark.asyncio
    async def test_update_omits_sudo_policies_when_not_given(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.patch.return_value = {'id': SESSION_ID}

        await mcp.call_tool(
            'work_session_update',
            {
                'session_id': SESSION_ID,
                'workspace': 'testworkspace',
                'region': 'ap1',
                'scopes': ['command', 'sudo'],
            },
        )

        assert mock_http_client.patch.await_args.kwargs['data'] == {
            'scopes': ['command', 'sudo']
        }

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('policy', 'field'),
        [
            pytest.param({'id': SUDO_POLICY_ID}, 'commands', id='no-commands'),
            pytest.param(
                {'commands': 'systemctl restart nginx'}, 'commands', id='bare-string'
            ),
            pytest.param(
                {'commands': ['uptime'], 'session_authorized': 'yes'},
                'session_authorized',
                id='lax-bool',
            ),
        ],
    )
    async def test_a_malformed_sudo_policy_is_refused_before_any_request(
        self, mock_http_client, mock_token_manager, policy, field
    ):
        with pytest.raises(ToolError, match=rf'sudo_policies\.0\.{field}'):
            await mcp.call_tool(
                'work_session_update',
                {
                    'session_id': SESSION_ID,
                    'workspace': 'testworkspace',
                    'region': 'ap1',
                    'sudo_policies': [policy],
                },
            )

        mock_http_client.patch.assert_not_called()

    @pytest.mark.asyncio
    async def test_update_sudo_policies_field_states_replacement_and_pending(self):
        tools = {t.name: t for t in await mcp.list_tools()}

        field = tools['work_session_update'].input_schema['properties']['sudo_policies']

        assert 'the list replaces' in field['description']
        assert 'an empty list removes them all' in field['description']
        assert 'A pending session ignores sudo_policies.' in field['description']


class TestWorkSessionExtend:
    @pytest.mark.asyncio
    async def test_extend_success(self, mock_http_client, mock_token_manager):

        # Applied immediately: no extension request was queued.
        mock_http_client.post.return_value = {
            'id': SESSION_ID,
            'status': 'active',
            'expires_at': '2026-06-06T18:00:00+00:00',
            'pending_extension_request': None,
        }

        result = await work_session_extend(
            session_id=SESSION_ID,
            workspace='testworkspace',
            expires_at='2026-06-06T18:00:00+00:00',
            reason='Customer escalation, still triaging',
            region='ap1',
        )

        assert result['status'] == 'success'
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/work-sessions/sessions/{SESSION_ID}/extend/',
            token='test-token',
            data={
                'expires_at': '2026-06-06T18:00:00+00:00',
                'reason': 'Customer escalation, still triaging',
            },
        )

    @pytest.mark.asyncio
    async def test_extend_without_reason_is_a_type_error(
        self, mock_http_client, mock_token_manager
    ):
        """reason is a required parameter; omitting it never reaches the server."""
        with pytest.raises(TypeError):
            await work_session_extend(  # type: ignore[call-arg]
                session_id=SESSION_ID,
                workspace='testworkspace',
                expires_at='2026-06-06T18:00:00+00:00',
            )

    @pytest.mark.asyncio
    async def test_extend_queued_surfaces_approval_signal(
        self, mock_http_client, mock_token_manager
    ):
        """A queued extension (HTTP 202) surfaces as pending approval.
        Off the auto-approve lane the server queues a ``work_session_mod`` request.
        """

        mock_http_client.post.return_value = {
            'id': SESSION_ID,
            'status': 'active',
            'expires_at': '2026-06-05T00:00:00+00:00',
            'pending_extension_request': {
                'id': 'ext-req-uuid-1',
                'requested_expires_at': '2026-06-06T18:00:00+00:00',
                'expires_at': '2026-06-05T12:00:00+00:00',
                'reason': 'Customer escalation, still triaging',
                'added_at': '2026-06-05T00:05:00+00:00',
            },
        }

        result = await work_session_extend(
            session_id=SESSION_ID,
            workspace='testworkspace',
            expires_at='2026-06-06T18:00:00+00:00',
            reason='Customer escalation, still triaging',
            region='ap1',
        )

        assert result['status'] == 'pending_approval'
        assert result['category'] == 'WORK_SESSION_EXTENSION_PENDING'
        assert result['requires_human_approval'] is True
        assert result['approvable_by_agent'] is False
        assert result['session_id'] == SESSION_ID
        assert result['data']['pending_extension_request']['id'] == 'ext-req-uuid-1'
        assert 'work_session_get' in result['next_action']
        assert 'expires_at' in result['next_action']

    @pytest.mark.asyncio
    async def test_extend_propagates_api_error(
        self, mock_http_client, mock_token_manager
    ):

        mock_http_client.post.return_value = {
            'error': 'Validation error',
            'message': 'New expiry must be later than current expiry',
            'status_code': HTTPStatus.BAD_REQUEST,
        }

        result = await work_session_extend(
            session_id=SESSION_ID,
            workspace='testworkspace',
            expires_at='2026-06-05T00:00:00+00:00',
            reason='Customer escalation, still triaging',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert 'later than current' in result['message']

    @pytest.mark.asyncio
    async def test_extend_missing_reason_error_code_mapped(
        self, mock_http_client, mock_token_manager
    ):
        """The server's reason-required refusal comes back with an actionable hint.
        Reachable only with a blank reason; the required parameter stops an omitted one.
        """

        mock_http_client.post.return_value = {
            'error': 'Bad Request',
            'response': '{"code": "work_session_extension_reason_required"}',
            'status_code': HTTPStatus.BAD_REQUEST,
        }

        result = await work_session_extend(
            session_id=SESSION_ID,
            workspace='testworkspace',
            expires_at='2026-06-06T18:00:00+00:00',
            reason='   ',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'work_session_extension_reason_required'
        assert 'reason must not be blank' in result['message']


TIMELINE_ENDPOINT = f'/api/work-sessions/sessions/{SESSION_ID}/timeline/'

# Every request the tool sends carries this, whatever else it carries.
_ALWAYS = {'include_records': 'false'}


def _timeline_server(pages):
    """A fake alpacon-server 2.42+: the whole list without `cursor`, a page with it.
    `pages` maps each cursor ('' is the first page) to `(items, next_cursor)`.
    """
    whole = [item for items, _ in pages.values() for item in items]

    async def serve(**kwargs):
        params = kwargs['params']
        if 'cursor' not in params:
            return {'results': whole}
        items, next_cursor = pages[params['cursor']]
        return {'next': next_cursor, 'results': items}

    return serve


def _sent(mock_http_client):
    return [call.kwargs['params'] for call in mock_http_client.get.await_args_list]


_HISTORY_START = '2026-10-01T00:00:00Z'
_HISTORY_START_NOTE = (
    "This plan's viewing period starts at `history_start`. Entries of this "
    'session from before then are not listed, and reading on will not return them.'
)


class TestWorkSessionTimeline:
    """The timeline pages only when a request names `cursor` (#325)."""

    @pytest.fixture
    def max_pages(self, monkeypatch):
        return lambda n: monkeypatch.setattr(cursor_pagination, 'MAX_CURSOR_PAGES', n)

    @pytest.mark.asyncio
    async def test_the_first_request_names_cursor_so_the_server_pages(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.side_effect = _timeline_server(
            {'': ([{'type': 'command'}], 'c1'), 'c1': ([{'type': 'sudo_grant'}], None)}
        )

        result = await work_session_timeline(
            session_id=SESSION_ID, workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        assert result['data']['results'] == [
            {'type': 'command'},
            {'type': 'sudo_grant'},
        ]
        assert result['pagination']['stopped_because'] == 'end_of_list'
        assert result['pagination']['complete'] is True
        assert _sent(mock_http_client) == [
            {'cursor': '', **_ALWAYS},
            {'cursor': 'c1', **_ALWAYS},
        ]
        mock_http_client.get.assert_any_call(
            region='ap1',
            workspace='testworkspace',
            endpoint=TIMELINE_ENDPOINT,
            token='test-token',
            params={'cursor': '', **_ALWAYS},
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize('later_page', [False, True])
    async def test_timeline_reports_the_first_pages_history_start(
        self, later_page: bool, mock_http_client, mock_token_manager
    ) -> None:
        pages: list[dict[str, object]] = [
            {
                'results': [{'type': 'command'}],
                'next': 'c1' if later_page else None,
                'history_start': _HISTORY_START,
            }
        ]
        if later_page:
            pages.append(
                {
                    'results': [{'type': 'sudo_grant'}],
                    'next': None,
                    'history_start': '2026-10-01T00:01:00Z',
                }
            )
        mock_http_client.get.side_effect = pages

        result = await work_session_timeline(
            session_id=SESSION_ID, workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        expected = [{'type': 'command'}]
        if later_page:
            expected.append({'type': 'sudo_grant'})
        assert result['data']['results'] == expected
        assert result['pagination'] == {
            'pages_read': len(pages),
            'max_pages': cursor_pagination.MAX_CURSOR_PAGES,
            'complete': False,
            'stopped_because': 'end_of_list',
            'started_from_cursor': False,
            'next_cursor': None,
            'records_returned': len(pages),
            'history_start': _HISTORY_START,
            'note': _HISTORY_START_NOTE,
        }

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('cursor', 'next_cursor', 'reason', 'existing_note'),
        [
            ('resume-me', None, 'end_of_list', 'started from a supplied `cursor`'),
            (None, 'c1', 'page_bound', 'Pass `pagination.next_cursor`'),
        ],
    )
    async def test_history_start_keeps_the_existing_pagination_note(
        self,
        cursor: str | None,
        next_cursor: str | None,
        reason: str,
        existing_note: str,
        mock_http_client,
        mock_token_manager,
        max_pages,
    ) -> None:
        max_pages(1)
        mock_http_client.get.return_value = {
            'results': [],
            'next': next_cursor,
            'history_start': _HISTORY_START,
        }

        result = await work_session_timeline(
            session_id=SESSION_ID,
            workspace='testworkspace',
            region='ap1',
            cursor=cursor,
        )

        report = result['pagination']
        assert report['history_start'] == _HISTORY_START
        assert report['complete'] is False
        assert report['stopped_because'] == reason
        assert report['next_cursor'] == next_cursor
        assert report['started_from_cursor'] is (cursor is not None)
        assert existing_note in report['note']
        assert _HISTORY_START_NOTE in report['note']
        if reason == 'end_of_list':
            assert 'The available entries are these records' in report['note']

    @pytest.mark.asyncio
    async def test_a_truncated_timeline_says_so_in_the_result(
        self, mock_http_client, mock_token_manager, max_pages
    ):
        max_pages(2)
        mock_http_client.get.side_effect = _timeline_server(
            {
                '': ([{'type': 'command'}], 'c1'),
                'c1': ([{'type': 'command'}], 'c2'),
                'c2': ([{'type': 'command'}], None),
            }
        )

        result = await work_session_timeline(
            session_id=SESSION_ID, workspace='testworkspace', region='ap1'
        )

        report = result['pagination']
        assert report['complete'] is False
        assert report['stopped_because'] == 'page_bound'
        assert report['next_cursor'] == 'c2'
        assert report['pages_read'] == 2
        assert 'incomplete' in report['note']

    @pytest.mark.asyncio
    async def test_a_supplied_cursor_and_page_size_are_forwarded(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.side_effect = _timeline_server({'resume-me': ([], None)})

        result = await work_session_timeline(
            session_id=SESSION_ID,
            workspace='testworkspace',
            region='ap1',
            cursor='resume-me',
            page_size=500,
        )

        assert result['pagination']['started_from_cursor'] is True
        assert _sent(mock_http_client) == [
            {'page_size': 500, 'cursor': 'resume-me', **_ALWAYS}
        ]

    @pytest.mark.asyncio
    async def test_page_size_above_the_servers_ceiling_is_refused_locally(
        self, mock_http_client, mock_token_manager
    ):
        """The server answers 501 with a 400, which would surface as upstream_error."""
        result = await work_session_timeline(
            session_id=SESSION_ID,
            workspace='testworkspace',
            region='ap1',
            page_size=501,
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'page_size'
        mock_http_client.get.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_include_records_false_is_sent_for_the_whole_list_shape(
        self, mock_http_client, mock_token_manager
    ):
        """A pre-paging server defaults it to true and embeds up to 2 MiB."""
        mock_http_client.get.return_value = {'results': []}

        await work_session_timeline(
            session_id=SESSION_ID, workspace='testworkspace', region='ap1'
        )

        assert all(p['include_records'] == 'false' for p in _sent(mock_http_client))

    @pytest.mark.parametrize('value', [True, False])
    @pytest.mark.asyncio
    async def test_include_records_is_refused_not_dropped(
        self, value, mock_http_client, mock_token_manager
    ):
        """`False` too: one rule beats an argument that behaves two ways."""
        result = await work_session_timeline(
            session_id=SESSION_ID,
            workspace='testworkspace',
            region='ap1',
            include_records=value,
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'include_records'
        assert 'work_session_records' in result['suggestion']
        mock_http_client.get.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_include_records_is_refused_through_the_sdk_too(
        self, mock_http_client, mock_token_manager
    ):
        """The SDK drops an undeclared argument before the call; the schema
        has to name it for the refusal to be reachable at all."""
        result = await mcp.call_tool(
            'work_session_timeline',
            {
                'session_id': SESSION_ID,
                'workspace': 'testworkspace',
                'region': 'ap1',
                'include_records': True,
            },
        )

        assert isinstance(result, CallToolResult)
        payload = result.structured_content
        assert payload is not None
        assert payload['status'] == 'error'
        assert payload['field'] == 'include_records'
        mock_http_client.get.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_the_description_tells_the_model_to_check_completeness(self):
        descriptions = await tool_descriptions()

        text = descriptions['work_session_timeline']

        assert 'pagination.complete' in text
        assert 'pagination.history_start' in text
        assert 'Do not read it as what the session ended up doing.' in text
        assert 'work_session_records' in text
        assert 'unified chronological' not in text

    @pytest.mark.asyncio
    async def test_a_server_that_does_not_paginate_answers_the_whole_session(
        self, mock_http_client, mock_token_manager
    ):
        """alpacon-server 2.41.1 ignores `cursor` and serves the session whole."""
        mock_http_client.get.return_value = {'results': [{'type': 'command'}]}

        result = await work_session_timeline(
            session_id=SESSION_ID, workspace='testworkspace', region='ap1'
        )

        report = result['pagination']
        assert result['status'] == 'success'
        assert result['data']['results'] == [{'type': 'command'}]
        assert report['complete'] is True
        assert report['stopped_because'] == 'unpaginated_server'
        assert report['next_cursor'] is None
        assert 'incomplete' not in report['note']
        assert _sent(mock_http_client) == [{'cursor': '', **_ALWAYS}]

    @pytest.mark.parametrize('metadata', [{}, {'history_start': None}])
    @pytest.mark.asyncio
    async def test_an_unpaginated_answer_is_told_apart_from_an_exhausted_walk(
        self, metadata: dict[str, None], mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'next': None, 'results': [], **metadata}

        paginated = await work_session_timeline(
            session_id=SESSION_ID, workspace='testworkspace', region='ap1'
        )

        assert paginated['pagination'] == {
            'pages_read': 1,
            'max_pages': cursor_pagination.MAX_CURSOR_PAGES,
            'complete': True,
            'stopped_because': 'end_of_list',
            'started_from_cursor': False,
            'next_cursor': None,
            'records_returned': 0,
        }

    @pytest.mark.asyncio
    async def test_a_later_page_without_next_is_an_error_not_a_whole_list(
        self, mock_http_client, mock_token_manager
    ):
        """Once the server has paged, a body with no `next` is a server defect."""
        mock_http_client.get.side_effect = [
            {'next': 'c1', 'results': [{'type': 'command'}]},
            {'results': [{'type': 'command'}]},
        ]

        result = await work_session_timeline(
            session_id=SESSION_ID, workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'error'
        assert 'next' in result['message']
        assert 'data' not in result
        assert result['pagination']['records_discarded'] == 1

    @pytest.mark.asyncio
    async def test_a_later_error_keeps_history_start_and_retry_guidance(
        self, mock_http_client, mock_token_manager
    ) -> None:
        mock_http_client.get.side_effect = [
            {'next': 'c1', 'results': [{}], 'history_start': _HISTORY_START},
            {'results': []},
        ]

        result = await work_session_timeline(
            session_id=SESSION_ID, workspace='testworkspace', region='ap1'
        )

        report = result['pagination']
        assert result['status'] == 'error'
        assert report['stopped_because'] == 'upstream_error'
        assert report['next_cursor'] is None
        assert report['history_start'] == _HISTORY_START
        assert 'Retry from `pagination.next_cursor`' in report['note']
        assert _HISTORY_START_NOTE in report['note']

    @pytest.mark.asyncio
    async def test_a_body_with_no_results_is_still_an_error(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'next': None}

        result = await work_session_timeline(
            session_id=SESSION_ID, workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'error'
        assert 'results' in result['message']
        assert 'data' not in result

    @pytest.mark.asyncio
    async def test_timeline_propagates_api_error(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'error': 'Not found',
            'message': 'Work Session not found',
            'status_code': HTTPStatus.NOT_FOUND,
        }

        result = await work_session_timeline(
            session_id=UNKNOWN_SESSION_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert 'not found' in result['message'].lower()
        assert result['pagination']['pages_read'] == 0


RECORDS_ENDPOINT = f'/api/work-sessions/sessions/{SESSION_ID}/records/'

# One chunk of a recording, as the server serializes it.
_CHUNK = {'added_at': '2026-10-01T09:00:00+00:00', 'record': 'ls -al\r\n'}


def _record_page(items, next_cursor):
    """The ES cursor envelope the record route answers with."""
    return {'count': 42, 'next': next_cursor, 'previous': None, 'results': items}


class TestWorkSessionRecords:
    """One page per call over one websh session's recording (#347)."""

    @pytest.mark.asyncio
    async def test_history_start_passes_through_with_the_record_page(
        self, mock_http_client, mock_token_manager
    ) -> None:
        page = {**_record_page([_CHUNK], 'page-2'), 'history_start': _HISTORY_START}
        mock_http_client.get.return_value = page

        result = await work_session_records(
            session_id=SESSION_ID,
            websh_session_id=WEBSH_SESSION_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['data'] == page
        assert 'pagination' not in result
        mock_http_client.get.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_one_call_is_one_request_carrying_what_it_was_given(
        self, mock_http_client, mock_token_manager
    ):
        """No walk: the cursor is handed back to the caller, not followed."""
        mock_http_client.get.return_value = _record_page([_CHUNK], 'page-3')

        result = await work_session_records(
            session_id=SESSION_ID,
            websh_session_id=WEBSH_SESSION_ID,
            workspace='testworkspace',
            region='ap1',
            cursor='page-2',
            page_size=4,
        )

        assert result['status'] == 'success'
        mock_http_client.get.assert_awaited_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=RECORDS_ENDPOINT,
            token='test-token',
            params={
                'page_size': 4,
                'session': WEBSH_SESSION_ID,
                'cursor': 'page-2',
            },
        )
        assert result['data'] == _record_page([_CHUNK], 'page-3')
        assert 'pagination' not in result
        assert result['session_id'] == SESSION_ID
        assert result['websh_session_id'] == WEBSH_SESSION_ID

    @pytest.mark.asyncio
    async def test_the_first_page_names_the_default_size_and_no_cursor(
        self, mock_http_client, mock_token_manager
    ):
        """Unlike the timeline, this route pages whether or not `cursor` is named."""
        mock_http_client.get.return_value = _record_page([_CHUNK], None)

        await work_session_records(
            session_id=SESSION_ID,
            websh_session_id=WEBSH_SESSION_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert _sent(mock_http_client) == [
            {'page_size': 8, 'session': WEBSH_SESSION_ID}
        ]

    @pytest.mark.asyncio
    async def test_a_short_page_is_not_read_as_the_end_of_the_recording(
        self, mock_http_client, mock_token_manager
    ):
        """A byte budget cuts a page too, so only `next: null` is the end."""
        mock_http_client.get.return_value = _record_page([_CHUNK, _CHUNK], 'page-2')

        result = await work_session_records(
            session_id=SESSION_ID,
            websh_session_id=WEBSH_SESSION_ID,
            workspace='testworkspace',
            region='ap1',
            page_size=16,
        )

        assert result['status'] == 'success'
        assert len(result['data']['results']) == 2
        assert result['data']['next'] == 'page-2'
        mock_http_client.get.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_a_free_plan_402_surfaces_the_plan_gate_code(
        self, mock_http_client, mock_token_manager
    ):
        """Reading a recording whole is paid-only, and a paywall is not a 403.
        The refusal is a feature lock (`gate: "plan"`, no `axis`): generic coded shape.
        """
        mock_http_client.get.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.PAYMENT_REQUIRED,
            'message': "Client error '402 Payment Required'",
            'response': '{"code":"workspace_plan_update_required","gate":"plan"}',
        }

        result = await work_session_records(
            session_id=SESSION_ID,
            websh_session_id=WEBSH_SESSION_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.PAYMENT_REQUIRED
        assert result['error_code'] == 'workspace_plan_update_required'
        assert 'axis' not in result

    @pytest.mark.asyncio
    async def test_a_402_carrying_an_axis_returns_the_plan_limit_shape(
        self, mock_http_client, mock_token_manager
    ):
        """The 402 goes through the shared unwrap, not a mapping of its own."""
        next_path = '/api/workspaces/workspaces/ws-1/entitlements/'
        mock_http_client.get.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.PAYMENT_REQUIRED,
            'message': "Client error '402 Payment Required'",
            'response': (
                '{"code":"workspace_plan_update_required","gate":"plan",'
                f'"axis":"workspace","next":"{next_path}"}}'
            ),
        }

        result = await work_session_records(
            session_id=SESSION_ID,
            websh_session_id=WEBSH_SESSION_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.PAYMENT_REQUIRED
        assert result['error_code'] == 'workspace_plan_update_required'
        assert result['gate'] == 'plan'
        assert result['axis'] == 'workspace'
        assert result['next'] == next_path
        assert result['requires_human_approval'] is False
        assert result['next_action']

    @pytest.mark.parametrize(
        ('status_code', 'code'),
        [
            (HTTPStatus.BAD_REQUEST, 'invalid_input'),
            (HTTPStatus.NOT_FOUND, 'not_found'),
        ],
    )
    @pytest.mark.asyncio
    async def test_a_refusal_surfaces_the_servers_own_code(
        self, status_code, code, mock_http_client, mock_token_manager
    ):
        """400 for a `session` the route cannot read, 404 for one it will not."""
        mock_http_client.get.return_value = {
            'error': 'HTTP Error',
            'status_code': status_code,
            'message': f"Client error '{status_code}'",
            'response': f'{{"code": "{code}"}}',
        }

        result = await work_session_records(
            session_id=SESSION_ID,
            websh_session_id=WEBSH_SESSION_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result['status_code'] == status_code
        assert result['error_code'] == code
        assert result['websh_session_id'] == WEBSH_SESSION_ID

    @pytest.mark.parametrize('page_size', [0, 17])
    @pytest.mark.asyncio
    async def test_a_page_size_outside_the_routes_range_is_refused_locally(
        self, page_size, mock_http_client, mock_token_manager
    ):
        """Upstream clamps an out-of-range size rather than refusing it, so an
        unchecked value reads a page nobody asked for."""
        result = await work_session_records(
            session_id=SESSION_ID,
            websh_session_id=WEBSH_SESSION_ID,
            workspace='testworkspace',
            region='ap1',
            page_size=page_size,
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'page_size'
        mock_http_client.get.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_the_description_says_where_a_websh_session_id_comes_from(self):
        """A model cannot guess the id, and the timeline is the only source."""
        on_parameter, on_tool = await published_rule(
            'work_session_records', 'websh_session_id'
        )

        assert 'work_session_timeline' in on_parameter
        assert 'websh_session' in on_parameter
        assert 'websh_session_id names' not in on_tool
        assert 'next: null' in on_tool


class TestWorkSessionStopPlan:
    @pytest.mark.asyncio
    async def test_stop_returns_the_stop_and_what_to_do_next(
        self, mock_http_client, mock_token_manager
    ):
        stop = {
            'revision_number': 3,
            'stopped_at': '2026-05-19T13:00:00Z',
            'stop_reason': 'agent',
            'stopped_by': None,
        }
        mock_http_client.post.return_value = stop

        result = await work_session_stop_plan(
            session_id=SESSION_ID,
            workspace='testworkspace',
            revision_number=3,
            region='ap1',
        )

        mock_http_client.post.assert_awaited_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/work-sessions/sessions/{SESSION_ID}/execution-plan/stop/',
            token='test-token',
            data={'revision_number': 3},
        )
        assert result['status'] == 'success'
        assert result['session_id'] == SESSION_ID
        assert result['data'] == stop
        next_action = result['next_action']
        assert "Do not send the plan's remaining steps again" in next_action
        assert 'Tell the user' in next_action
        assert 'data.stop_reason' in next_action
        assert 'a new plan, submitted and approved again' in next_action
        assert 'already running was not killed' in next_action
        assert 'Commands outside the plan' in next_action

    @pytest.mark.asyncio
    @pytest.mark.parametrize('revision_number', [0, -1])
    async def test_a_revision_below_one_is_refused_before_any_request(
        self, mock_http_client, mock_token_manager, revision_number
    ):
        result = await work_session_stop_plan(
            session_id=SESSION_ID,
            workspace='testworkspace',
            revision_number=revision_number,
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'revision_number'
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_stop_is_annotated_destructive_and_idempotent(self):
        tools = {t.name: t for t in await mcp.list_tools()}

        annotations = tools['work_session_stop_plan'].annotations
        assert annotations is not None
        assert annotations.read_only_hint is False
        assert annotations.destructive_hint is True
        assert annotations.idempotent_hint is True

    @pytest.mark.asyncio
    async def test_description_states_what_a_stop_does_and_does_not_do(self):
        description = (await tool_descriptions())['work_session_stop_plan']

        for rule in (
            'needs no approval and cannot be undone',
            'Steps not yet delivered are cancelled',
            'a command already running is not killed',
            'It stops the plan, not the session',
            "do not send the plan's remaining steps again; tell the user",
        ):
            assert rule in description


class TestWorkSessionAnalyze:
    @pytest.mark.asyncio
    async def test_analyze_success(self, mock_http_client, mock_token_manager):

        mock_http_client.post.return_value = {
            'status': 'accepted',
            'work_session': SESSION_ID,
        }

        result = await work_session_analyze(
            session_id=SESSION_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'success'
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/work-sessions/sessions/{SESSION_ID}/analyze/',
            token='test-token',
            data={},
        )

    @pytest.mark.asyncio
    async def test_analyze_with_force(self, mock_http_client, mock_token_manager):

        mock_http_client.post.return_value = {
            'status': 'accepted',
            'work_session': SESSION_ID,
        }

        await work_session_analyze(
            session_id=SESSION_ID,
            workspace='testworkspace',
            force=True,
            region='ap1',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=f'/api/work-sessions/sessions/{SESSION_ID}/analyze/',
            token='test-token',
            data={},
            params={'force': 'true'},
        )

    @pytest.mark.asyncio
    async def test_analyze_propagates_api_error(
        self, mock_http_client, mock_token_manager
    ):

        mock_http_client.post.return_value = {
            'error': 'Validation error',
            'message': 'Work session is not in a terminal state',
            'status_code': HTTPStatus.BAD_REQUEST,
        }

        result = await work_session_analyze(
            session_id=SESSION_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert 'terminal state' in result['message']


@pytest.mark.asyncio
async def test_create_help_explains_when_to_request_sudo():
    create = next(t for t in await mcp.list_tools() if t.name == 'work_session_create')
    scopes = create.input_schema['properties']['scopes']['description']

    assert 'open the session with scopes=["command","sudo"]' in scopes
    assert 'scopes=["command"]' in scopes
    assert create.description is not None
    for text in (create.description, scopes):
        assert 'editing its own files or restarting its own user service' in text
        assert text.index(
            'changes system files, packages or system services'
        ) < text.index('sudo_commands')
        assert (
            text.index('sudo_commands')
            < text.index('a second time')
            < text.index('scopes=["command"]')
        )
    assert 'add it to this session with work_session_update' in create.description


class TestDescriptionIsNotAnExecutionChannel:
    """Agents have pasted the commands they meant to run into `description`;
    the schema has to say outright that nothing there is executed.
    """

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'tool_name', ['work_session_create', 'work_session_update']
    )
    async def test_description_field_is_declared_non_executable(self, tool_name):
        # Given the published tool list
        tools = {t.name: t for t in await mcp.list_tools()}
        descriptions = await tool_descriptions()

        # When reading the description property
        field = tools[tool_name].input_schema['properties']['description']

        # Then the parameter carries the rule and the tool description does not
        assert field['description'] == _SESSION_DESCRIPTION
        assert 'NOT a command list' in field['description']
        assert 'nothing in it is executed' in field['description']
        assert '"maintenance"' in field['description']
        for phrase in (
            'NOT a command list',
            'nothing in it is executed',
            '"maintenance"',
        ):
            assert phrase not in descriptions[tool_name]

    @pytest.mark.asyncio
    async def test_create_description_names_work_session_id_pending_approval_and_stop_states(
        self,
    ):
        descriptions = await tool_descriptions()

        text = descriptions['work_session_create']

        assert 'work_session_id' in text
        assert 'pending_approval' in text
        assert 'data.status' in text
        assert (
            'Use work_session_update to add servers to an existing session (pass '
            'every server it keeps; the list replaces the current one) instead of '
            'creating a new one.'
        ) in text
        for state in ('rejected', 'cancelled', 'expired', 'revoked', 'completed'):
            assert state in text
        assert 'pass session_id' not in text

    @pytest.mark.asyncio
    async def test_update_description_says_to_pass_every_server_the_session_keeps(self):
        descriptions = await tool_descriptions()

        assert (
            'servers replaces the whole server list, so pass every server the session '
            'keeps.'
        ) in descriptions['work_session_update']


class TestWorkSessionParameterDescriptions:
    """Each scope's meaning is read when `scopes` is filled, so it sits on the field."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'tool_name', ['work_session_create', 'work_session_update']
    )
    async def test_scopes_field_pairs_each_scope_with_what_it_allows(self, tool_name):
        # Given the published tool list
        tools = {t.name: t for t in await mcp.list_tools()}
        descriptions = await tool_descriptions()

        # When reading the scopes property
        field = tools[tool_name].input_schema['properties']['scopes']

        # Then the parameter carries each scope's meaning and the tool description does not
        assert _SCOPES_DESCRIPTION in field['description']
        for meaning in (
            '"command" (execute_command, execute_file)',
            '"webftp" (file transfers)',
            '"tunnel" (port forwarding)',
            '"sudo" (privilege elevation)',
        ):
            assert meaning in field['description']
        if tool_name == 'work_session_update':
            assert 'For system changes or protected reads' in field['description']
        else:
            assert 'protected files or logs' in field['description']
        for phrase in (
            '(execute_command, execute_file)',
            '(file transfers)',
            '(port forwarding)',
            '(privilege elevation)',
            'Request "sudo" only when',
        ):
            assert phrase not in descriptions[tool_name]

    @pytest.mark.asyncio
    async def test_update_scopes_field_says_the_list_is_replaced(self):
        # Given the published tool list
        tools = {t.name: t for t in await mcp.list_tools()}

        # When reading work_session_update's scopes property
        field = tools['work_session_update'].input_schema['properties']['scopes']

        # Then it warns that the list replaces the session's scopes
        assert 'Replaces the whole scope list' in field['description']


class TestWorkSessionListParams:
    WORK_SESSION_LIST_CASES = [
        pytest.param(
            {'status': 'active', 'requester_type': 'agent', 'limit': 5},
            {'page_size': 5, 'status': 'active', 'requester_type': 'agent'},
            id='all_filters',
        ),
        pytest.param(
            {'status': ''}, {'page_size': 20, 'status': ''}, id='blank_status_forwarded'
        ),
        pytest.param(
            {'requester_type': ''},
            {'page_size': 20, 'requester_type': ''},
            id='blank_requester_type_forwarded',
        ),
    ]

    @pytest.mark.parametrize(
        ('tool_kwargs', 'expected_params'), WORK_SESSION_LIST_CASES
    )
    @pytest.mark.asyncio
    async def test_params(
        self, tool_kwargs, expected_params, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'results': []}

        result = await work_session_list(
            workspace='testworkspace', region='ap1', **tool_kwargs
        )

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/work-sessions/sessions/',
            token='test-token',
            params=expected_params,
        )


class TestWorkSessionTimelineRejection:
    """A rejected command on the timeline says why and whom to ask (#242)."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'cause,expected',
        [
            (
                'approval_expired',
                (
                    'The approval request expired with no decision. Do not resubmit on '
                    'your own; ask the user whether an approver can decide a new request.'
                ),
            ),
            (
                'approval_rejected',
                (
                    'A human approver rejected this command. Do not resubmit it; ask '
                    'the approver why, out-of-band.'
                ),
            ),
        ],
    )
    async def test_expiry_is_not_a_human_rejection(
        self, cause, expected, mock_http_client, mock_token_manager
    ):
        command = {
            'type': 'command',
            'id': 'cmd-1',
            'rejection_cause': cause,
            'rejection_gate': 'approval',
        }
        mock_http_client.get.side_effect = _timeline_server({'': ([command], None)})

        result = await work_session_timeline(
            session_id=SESSION_ID, workspace='testworkspace', region='ap1'
        )

        item = result['data']['results'][0]
        assert item['rejection_cause'] == cause
        assert item['rejection_hint'] == expected

    @pytest.mark.asyncio
    async def test_a_rejected_command_item_gets_a_hint_and_others_do_not(
        self, mock_http_client, mock_token_manager
    ):
        rejected = {
            'type': 'command',
            'id': 'cmd-1',
            'rejection_cause': 'work_session_terminated',
            'rejection_gate': 'work_session',
        }
        ran = {'type': 'command', 'id': 'cmd-2', 'rejection_cause': None}
        grant = {'type': 'sudo_grant', 'rejection_cause': 'approval_rejected'}
        mock_http_client.get.side_effect = _timeline_server(
            {'': ([rejected, ran, grant], None)}
        )

        result = await work_session_timeline(
            session_id=SESSION_ID, workspace='testworkspace', region='ap1'
        )

        first, second, third = result['data']['results']
        assert result['status'] == 'success'
        assert first['rejection_gate'] == 'work_session'
        assert (
            'The Work Session ended while the command was held'
            in (first['rejection_hint'])
        )
        assert 'rejection_hint' not in second
        assert 'rejection_hint' not in third


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'tool_name, param, phrase, gone',
    [
        ('work_session_create', 'expires_at', 'ISO 8601', 'ISO 8601'),
        (
            'work_session_create',
            'target_account_username',
            'such as "root"',
            'such as "root"',
        ),
        ('work_session_list', 'status', '"revoked"', '"revoked"'),
        ('work_session_list', 'requester_type', '"agent" (AI agent)', '(AI agent)'),
        ('work_session_update', 'title', 'empty string', 'empty string'),
        (
            'work_session_update',
            'expires_at',
            'only for pending sessions',
            'only honored',
        ),
        ('work_session_extend', 'expires_at', 'later than the current one', 'ISO 8601'),
        ('work_session_extend', 'reason', 'justification', 'reason is required'),
        ('work_session_analyze', 'force', 'minimum age guard', 'minimum age guard'),
        ('work_session_records', 'cursor', 'data.next', 'data.next'),
        ('work_session_records', 'page_size', '1 to 16, default 8', 'is 1 to 16'),
        (
            'work_session_timeline',
            'cursor',
            'next_cursor',
            'pass `pagination.next_cursor`',
        ),
        ('work_session_timeline', 'include_records', 'refused', 'include_records'),
    ],
)
async def test_work_session_argument_rule_lives_on_the_parameter(
    tool_name, param, phrase, gone
):
    # Given a tool whose argument rule used to sit in its description

    # When reading the published parameter and tool description
    on_parameter, on_tool = await published_rule(tool_name, param)

    # Then the parameter states the rule and the tool no longer does
    assert phrase in on_parameter
    assert gone not in on_tool


@pytest.mark.asyncio
async def test_extend_description_states_the_window_the_api_requires():
    text = (await tool_descriptions())['work_session_extend']

    assert 'has not started' in text
    assert 'expires_at has passed' in text


class TestUnreachedServersAreCounted:
    """#480: Alpacon names only the targets the caller reaches and counts the
    rest; the body passes through and hidden_targets_note says the list is partial."""

    @pytest.mark.asyncio
    async def test_get_keeps_the_body_and_notes_the_count(
        self, mock_http_client, mock_token_manager
    ):
        body = work_session_body(servers_hidden=2)
        mock_http_client.get.return_value = copy.deepcopy(body)

        result = await work_session_get(
            session_id=SESSION_ID, workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        assert result['data'] == body
        assert '2 more servers' in result['hidden_targets_note']
        assert '`servers_hidden`' in result['hidden_targets_note']

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'body',
        [
            {'id': SESSION_ID, 'status': 'active', 'servers': []},  # older server
            {
                'id': SESSION_ID,
                'status': 'active',
                'servers': [],
                'servers_hidden': 0,
                'clusters_hidden': 0,
            },
        ],
        ids=['without-counts', 'counts-of-zero'],
    )
    async def test_get_without_a_count_adds_no_note(
        self, mock_http_client, mock_token_manager, body
    ):
        mock_http_client.get.return_value = copy.deepcopy(body)

        result = await work_session_get(
            session_id=SESSION_ID, workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        assert result['data'] == body
        assert 'hidden_targets_note' not in result

    @pytest.mark.asyncio
    async def test_list_names_each_partial_row(
        self, mock_http_client, mock_token_manager
    ):
        page = {
            'count': 2,
            'next': None,
            'results': [
                work_session_body(id='s-full'),
                work_session_body(
                    id='s-partial',
                    pending_modification_request={
                        'id': 'mod-1',
                        'changes': {'servers': [], 'servers_hidden': 3},
                    },
                ),
            ],
        }
        mock_http_client.get.return_value = copy.deepcopy(page)

        result = await work_session_list(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        assert result['data'] == page
        assert (
            's-partial (modification: 3 more servers)' in result['hidden_targets_note']
        )
        assert 's-full' not in result['hidden_targets_note']

    @pytest.mark.asyncio
    async def test_list_without_counts_adds_no_note(
        self, mock_http_client, mock_token_manager
    ):
        page = {'count': 1, 'results': [work_session_body()]}
        mock_http_client.get.return_value = copy.deepcopy(page)

        result = await work_session_list(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        assert result['data'] == page
        assert 'hidden_targets_note' not in result

    @pytest.mark.asyncio
    async def test_descriptions_name_the_counts(self):
        descriptions = await tool_descriptions()

        for name in ('work_session_get', 'work_session_list'):
            assert 'servers_hidden' in descriptions[name]
            assert 'hidden_targets_note' in descriptions[name]
