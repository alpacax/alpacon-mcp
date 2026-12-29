"""Unit tests for approval and sudo policy tools module."""

import copy
import inspect
import sys
from http import HTTPStatus

import pytest

from tests.conftest import (
    HTTP_ERROR_ENVELOPE,
    http_client_fixture,
    published_rule,
    tool_descriptions,
    work_session_body,
)
from tools.approval_tools import (
    explain_approval_decision,
    get_approval_request,
    list_approval_requests,
    list_sudo_policies,
    request_sudo_policy,
)

# Reached through an already-imported symbol so this file keeps one import style
# for tools.approval_tools.
_APPROVAL_TOOLS = sys.modules[list_sudo_policies.__module__]


mock_http_client = http_client_fixture('tools.approval_tools')

USER_ID = '550e8400-e29b-41d4-a716-446655440001'
SERVER_ID = '550e8400-e29b-41d4-a716-446655440002'


class TestListApprovalRequests:
    @pytest.mark.asyncio
    async def test_list_approval_requests_success(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'count': 2,
            'results': [{'id': 'req-1'}, {'id': 'req-2'}],
        }

        result = await list_approval_requests(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        assert result['data']['count'] == 2
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/approvals/approvals/',
            token='test-token',
            params={},
        )

    @pytest.mark.asyncio
    async def test_list_approval_requests_with_status_filter(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'count': 1, 'results': [{'id': 'req-1'}]}

        result = await list_approval_requests(
            workspace='testworkspace', status='pending', region='ap1'
        )

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/approvals/approvals/',
            token='test-token',
            params={'status': 'pending'},
        )

    @pytest.mark.asyncio
    async def test_list_approval_requests_with_pagination(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'count': 10, 'results': []}

        result = await list_approval_requests(
            workspace='testworkspace', page=2, page_size=5, region='ap1'
        )

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/approvals/approvals/',
            token='test-token',
            params={'page': 2, 'page_size': 5},
        )


class TestGetApprovalRequest:
    @pytest.mark.asyncio
    async def test_get_approval_request_success(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'id': 'req-1',
            'status': 'pending',
            'requestor': 'user1',
        }

        result = await get_approval_request(
            request_id='req-1', workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        assert result['request_id'] == 'req-1'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/approvals/approvals/req-1/',
            token='test-token',
        )

    @pytest.mark.asyncio
    async def test_get_approval_request_http_error(
        self, mock_http_client, mock_token_manager
    ):
        """An http_client error envelope must surface as status='error'."""
        mock_http_client.get.return_value = HTTP_ERROR_ENVELOPE

        result = await get_approval_request(
            request_id='req-1', workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.NOT_FOUND
        assert result['message'].startswith('Failed to ')


class TestApprovalDecisionIsHumanOnly:
    """ADR 0015: an agent cannot approve/reject; there is no mutation tool."""

    def test_no_approve_or_reject_tool_exists(self):
        """The approve/reject mutation tools must not be importable."""
        assert not hasattr(_APPROVAL_TOOLS, 'approve_request')
        assert not hasattr(_APPROVAL_TOOLS, 'reject_request')

    @pytest.mark.asyncio
    async def test_explain_returns_structured_pending_guidance(
        self, mock_http_client, mock_token_manager
    ):
        """explain_approval_decision surfaces the human-only, out-of-band signal."""
        result = await explain_approval_decision(
            request_id='req-1', workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'pending_approval'
        assert result['category'] == 'APPROVAL_DECISION_HUMAN_ONLY'
        assert result['requires_human_approval'] is True
        assert result['approvable_by_agent'] is False
        assert result['request_id'] == 'req-1'
        assert 'out-of-band' in result['next_action']

    @pytest.mark.asyncio
    async def test_explain_never_calls_the_server(
        self, mock_http_client, mock_token_manager
    ):
        """The agent must never be the actor: no approve/reject HTTP call is made."""
        await explain_approval_decision(workspace='testworkspace', region='ap1')

        mock_http_client.post.assert_not_called()
        mock_http_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_explain_omits_request_id_when_absent(
        self, mock_http_client, mock_token_manager
    ):
        """request_id is optional and omitted from the payload when not given."""
        result = await explain_approval_decision(
            workspace='testworkspace', region='ap1'
        )

        assert 'request_id' not in result
        assert result['status'] == 'pending_approval'


class TestSudoPolicies:
    @pytest.mark.asyncio
    async def test_list_sudo_policies_success(
        self, mock_http_client, mock_token_manager
    ):
        """The sudo app owns policies now: /api/sudo/policies/, not the approvals app."""
        mock_http_client.get.return_value = {
            'count': 1,
            'results': [{'id': 'policy-1', 'name': 'admin-sudo'}],
        }

        result = await list_sudo_policies(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/sudo/policies/',
            token='test-token',
            params={},
        )

    @pytest.mark.asyncio
    async def test_list_sudo_policies_http_error(
        self, mock_http_client, mock_token_manager
    ):
        """An http_client error envelope must surface as status='error'."""
        mock_http_client.get.return_value = HTTP_ERROR_ENVELOPE

        result = await list_sudo_policies(workspace='testworkspace', region='ap1')

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.NOT_FOUND
        assert result['message'].startswith('Failed to ')

    @pytest.mark.asyncio
    async def test_list_sudo_policies_forwards_user_and_server_filters(
        self, mock_http_client, mock_token_manager
    ):
        """SudoPolicyFilter accepts user and server; both reach the query string."""
        mock_http_client.get.return_value = {'count': 0, 'results': []}

        result = await list_sudo_policies(
            workspace='testworkspace',
            region='ap1',
            user=USER_ID,
            server_id=SERVER_ID,
        )

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/sudo/policies/',
            token='test-token',
            params={
                'user': USER_ID,
                'server': SERVER_ID,
            },
        )

    @pytest.mark.asyncio
    async def test_list_sudo_policies_rejects_a_server_name(
        self, mock_http_client, mock_token_manager
    ):
        """The filter is named server_id so a name dies at the validator, not at the API."""
        result = await list_sudo_policies(
            workspace='testworkspace',
            region='ap1',
            server_id='web-server-01',
        )

        assert result['status'] == 'error'
        mock_http_client.get.assert_not_called()


class TestRequestSudoPolicy:
    @pytest.mark.asyncio
    async def test_request_sudo_policy_posts_required_fields(
        self, mock_http_client, mock_token_manager
    ):
        """Required fields reach the policy-requests endpoint verbatim."""
        mock_http_client.post.return_value = {'id': 'apr-1', 'status': 'pending'}

        result = await request_sudo_policy(
            workspace='testworkspace',
            servers=[SERVER_ID],
            commands=['/usr/bin/systemctl restart nginx'],
            reason='Deploy window for the nginx config rollout',
            region='ap1',
        )

        assert result['status'] == 'pending_approval'
        assert result['category'] == 'SUDO_POLICY_REQUEST_PENDING'
        assert result['requires_human_approval'] is True
        assert result['approvable_by_agent'] is False
        assert result['data'] == {'id': 'apr-1', 'status': 'pending'}
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/sudo/policy-requests/',
            token='test-token',
            data={
                'servers': [SERVER_ID],
                'commands': ['/usr/bin/systemctl restart nginx'],
                'reason': 'Deploy window for the nginx config rollout',
            },
        )

    @pytest.mark.asyncio
    async def test_request_sudo_policy_forwards_optional_fields(
        self, mock_http_client, mock_token_manager
    ):
        """users and the validity window are sent only when supplied."""
        mock_http_client.post.return_value = {'id': 'apr-2'}

        await request_sudo_policy(
            workspace='testworkspace',
            servers=[SERVER_ID],
            commands=['/usr/bin/systemctl restart nginx'],
            reason='Deploy window for the nginx config rollout',
            users=[USER_ID],
            valid_from='2026-08-26T09:00:00Z',
            valid_until='2026-08-26T18:00:00Z',
            region='ap1',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/sudo/policy-requests/',
            token='test-token',
            data={
                'servers': [SERVER_ID],
                'commands': ['/usr/bin/systemctl restart nginx'],
                'reason': 'Deploy window for the nginx config rollout',
                'users': [USER_ID],
                'valid_from': '2026-08-26T09:00:00Z',
                'valid_until': '2026-08-26T18:00:00Z',
            },
        )

    @pytest.mark.asyncio
    async def test_request_sudo_policy_http_error_stays_an_error(
        self, mock_http_client, mock_token_manager
    ):
        """A failed call is not dressed up as a pending approval."""
        mock_http_client.post.return_value = HTTP_ERROR_ENVELOPE

        result = await request_sudo_policy(
            workspace='testworkspace',
            servers=[SERVER_ID],
            commands=['/usr/bin/systemctl restart nginx'],
            reason='Deploy window for the nginx config rollout',
            region='ap1',
        )

        assert result['status'] == 'error'

    @pytest.mark.parametrize('parameter', ['allow_bypass_mfa', 'session_authorized'])
    def test_request_sudo_policy_takes_no_session_authorized_parameter(self, parameter):
        """The endpoint rejects both names, so the tool offers neither."""
        assert parameter not in inspect.signature(request_sudo_policy).parameters

    def test_create_sudo_policy_is_gone(self):
        """The direct-write policy tool is no longer part of the tool surface."""
        assert not hasattr(_APPROVAL_TOOLS, 'create_sudo_policy')


class TestListApprovalRequestsFilterRule:
    @pytest.mark.asyncio
    async def test_supplied_but_falsy_status_is_forwarded(
        self, mock_http_client, mock_token_manager
    ):
        """An empty status is a value the caller passed, not an omitted filter."""
        mock_http_client.get.return_value = {'results': []}

        result = await list_approval_requests(
            workspace='testworkspace', region='ap1', status=''
        )

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/approvals/approvals/',
            token='test-token',
            params={'status': ''},
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'tool_name, param, phrase, gone',
    [
        (
            'list_approval_requests',
            'status',
            'cancelled or expired',
            'Filterable by status',
        ),
        ('list_sudo_policies', 'user', 'UUID of the user', 'Filterable by user'),
        ('request_sudo_policy', 'users', 'requester alone', 'Omitting users'),
    ],
)
async def test_single_argument_rule_lives_on_the_parameter(
    tool_name, param, phrase, gone
):
    # Given a tool whose argument rule used to sit in its description

    # When reading the published parameter and tool description
    on_parameter, on_tool = await published_rule(tool_name, param)

    # Then the parameter states the rule and the tool no longer does
    assert phrase in on_parameter
    assert gone not in on_tool


REQUEST_ID = '550e8400-e29b-41d4-a716-446655440030'


def _work_session_request(**session_fields: object) -> dict[str, object]:
    """A pending work_session request as a reader who reaches one server gets it."""
    return {
        'id': REQUEST_ID,
        'request_type': 'work_session',
        'status': 'pending',
        'work_session': work_session_body(
            status='pending', approval_request_id=REQUEST_ID, **session_fields
        ),
        'metadata': {},
        'overlapping_sessions': [],
    }


class TestUnreachedServersAreCounted:
    """#480: an approval names only the servers its reader reaches."""

    @pytest.mark.asyncio
    async def test_get_keeps_the_body_and_notes_the_count(
        self, mock_http_client, mock_token_manager
    ):
        body = _work_session_request(servers_hidden=2)
        mock_http_client.get.return_value = copy.deepcopy(body)

        result = await get_approval_request(
            request_id=REQUEST_ID, workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        assert result['data'] == body
        assert '`work_session.servers_hidden`' in result['hidden_targets_note']
        assert '2 more servers' in result['hidden_targets_note']

    @pytest.mark.asyncio
    async def test_get_without_counts_adds_no_note(
        self, mock_http_client, mock_token_manager
    ):
        body = _work_session_request()
        mock_http_client.get.return_value = copy.deepcopy(body)

        result = await get_approval_request(
            request_id=REQUEST_ID, workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        assert result['data'] == body
        assert 'hidden_targets_note' not in result

    @pytest.mark.asyncio
    async def test_list_names_each_partial_row(
        self, mock_http_client, mock_token_manager
    ):
        partial = _work_session_request()
        partial['overlapping_sessions'] = [
            {'id': 'other', 'servers': [], 'servers_hidden': 1}
        ]
        page = {'count': 2, 'results': [{'id': 'req-plain'}, partial]}
        mock_http_client.get.return_value = copy.deepcopy(page)

        result = await list_approval_requests(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        assert result['data'] == page
        assert (
            f'request {REQUEST_ID} (overlapping session other: 1 more shared server)'
            in result['hidden_targets_note']
        )
        assert 'req-plain' not in result['hidden_targets_note']

    @pytest.mark.asyncio
    async def test_descriptions_name_the_counts(self):
        descriptions = await tool_descriptions()

        for name in ('get_approval_request', 'list_approval_requests'):
            assert 'servers_hidden' in descriptions[name]
            assert 'hidden_targets_note' in descriptions[name]


@pytest.mark.asyncio
async def test_request_sudo_policy_points_to_session_commands():
    description = (await tool_descriptions())['request_sudo_policy']
    assert 'work_session_update' in description
    assert 'sudo_commands' in description
    assert 'person must approve' in description
