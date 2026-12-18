"""Unit tests for webhook and event subscription tools module."""

from pathlib import Path

import pytest
from mcp.types import CallToolResult

from server import mcp
from tests.conftest import HTTP_ERROR_ENVELOPE, http_client_fixture, published_rule
from tests.json_assertions import json_object, json_string
from tools.webhook_tools import (
    create_event_subscription,
    create_webhook,
    delete_event_subscription,
    delete_webhook,
    get_webhook,
    list_event_subscriptions,
    list_webhooks,
    update_webhook,
)

LEGACY_OWNER = 'alice'

mock_http_client = http_client_fixture('tools.webhook_tools')


@pytest.mark.asyncio
async def test_create_webhook_schema_does_not_advertise_owner():
    tools = {tool.name: tool for tool in await mcp.list_tools()}

    schema = tools['create_webhook'].input_schema

    assert 'owner' not in schema['properties']
    assert 'owner' not in schema.get('required', [])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ('tool', 'tool_kwargs', 'method_name', 'expected_context'),
    [
        pytest.param(
            list_event_subscriptions,
            {'workspace': 'testworkspace', 'region': 'ap1'},
            'get',
            {},
            id='list_event_subscriptions',
        ),
        pytest.param(
            create_event_subscription,
            {
                'workspace': 'testworkspace',
                'channel': 'ch-1',
                'event_type': 'command_fin',
                'target_id': 'server-1',
                'region': 'ap1',
            },
            'post',
            {},
            id='create_event_subscription',
        ),
        pytest.param(
            delete_event_subscription,
            {
                'subscription_id': 'sub-1',
                'workspace': 'testworkspace',
                'region': 'ap1',
            },
            'delete',
            {'subscription_id': 'sub-1'},
            id='delete_event_subscription',
        ),
        pytest.param(
            list_webhooks,
            {'workspace': 'testworkspace', 'region': 'ap1'},
            'get',
            {},
            id='list_webhooks',
        ),
        pytest.param(
            get_webhook,
            {'webhook_id': 'wh-1', 'workspace': 'testworkspace', 'region': 'ap1'},
            'get',
            {'webhook_id': 'wh-1'},
            id='get_webhook',
        ),
        pytest.param(
            create_webhook,
            {
                'workspace': 'testworkspace',
                'name': 'alerts',
                'url': 'https://example.com/webhook',
                'region': 'ap1',
            },
            'post',
            {},
            id='create_webhook',
        ),
        pytest.param(
            update_webhook,
            {
                'webhook_id': 'wh-1',
                'workspace': 'testworkspace',
                'name': 'updated-alerts',
                'region': 'ap1',
            },
            'patch',
            {'webhook_id': 'wh-1'},
            id='update_webhook',
        ),
        pytest.param(
            delete_webhook,
            {
                'webhook_id': 'wh-1',
                'workspace': 'testworkspace',
                'region': 'ap1',
            },
            'delete',
            {'webhook_id': 'wh-1'},
            id='delete_webhook',
        ),
    ],
)
async def test_webhook_http_error_envelope_returns_error(
    tool,
    tool_kwargs,
    method_name,
    expected_context,
    mock_http_client,
    mock_token_manager,
):
    getattr(mock_http_client, method_name).return_value = HTTP_ERROR_ENVELOPE

    result = await tool(**tool_kwargs)

    assert result['status'] == 'error'
    assert result['message'].startswith('Failed to ')
    assert result['status_code'] == HTTP_ERROR_ENVELOPE['status_code']
    assert result['region'] == 'ap1'
    assert result['workspace'] == 'testworkspace'
    for key, value in expected_context.items():
        assert result[key] == value


class TestEventSubscriptions:
    @pytest.mark.asyncio
    async def test_list_event_subscriptions_success(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'count': 1, 'results': [{'id': 'sub-1'}]}

        result = await list_event_subscriptions(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/subscriptions/',
            token='test-token',
            params={},
        )

    @pytest.mark.asyncio
    async def test_create_event_subscription_success(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {
            'id': 'sub-1',
            'event_type': 'command_fin',
        }

        result = await create_event_subscription(
            workspace='testworkspace',
            channel='ch-1',
            event_type='command_fin',
            target_id='server-1',
            region='ap1',
        )

        assert result['status'] == 'success'
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/subscriptions/',
            token='test-token',
            data={
                'channel': 'ch-1',
                'event_type': 'command_fin',
                'target_id': 'server-1',
            },
        )

    @pytest.mark.asyncio
    async def test_create_event_subscription_minimal(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {'id': 'sub-2'}

        result = await create_event_subscription(
            workspace='testworkspace',
            channel='ch-2',
            event_type='sudo',
            region='ap1',
        )

        assert result['status'] == 'success'
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/subscriptions/',
            token='test-token',
            data={'channel': 'ch-2', 'event_type': 'sudo'},
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'event_type', ['metric_threshold_crossed', 'metric_threshold_resolved']
    )
    async def test_create_event_subscription_forwards_metric_threshold_types(
        self, event_type, mock_http_client, mock_token_manager
    ):
        """#243: the two metrics-extension event types are not pre-validated; the server
        gates them on the workspace plan and, for a wildcard, on an admin caller.
        """
        mock_http_client.post.return_value = {'id': 'sub-3', 'event_type': event_type}

        result = await create_event_subscription(
            workspace='testworkspace',
            channel='ch-1',
            event_type=event_type,
            target_id='server-1',
            region='ap1',
        )

        assert result['status'] == 'success'
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/subscriptions/',
            token='test-token',
            data={
                'channel': 'ch-1',
                'event_type': event_type,
                'target_id': 'server-1',
            },
        )

    def test_metric_threshold_event_types_are_documented(self):
        # #243: both event types must reach the two tool descriptions and the
        # create_event_subscription docstring, not just one of them.
        source = Path('tools/webhook_tools.py').read_text()
        for event_type in ('metric_threshold_crossed', 'metric_threshold_resolved'):
            assert source.count(event_type) >= 3, event_type

    @pytest.mark.asyncio
    async def test_delete_event_subscription_success(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.delete.return_value = {}

        result = await delete_event_subscription(
            subscription_id='sub-1', workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        assert result['subscription_id'] == 'sub-1'
        mock_http_client.delete.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/subscriptions/sub-1/',
            token='test-token',
        )


class TestWebhooks:
    @pytest.mark.asyncio
    async def test_list_webhooks_success(self, mock_http_client, mock_token_manager):
        mock_http_client.get.return_value = {
            'count': 1,
            'results': [{'id': 'wh-1', 'name': 'alerts'}],
        }

        result = await list_webhooks(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/notifications/webhooks/',
            token='test-token',
            params={},
        )

    @pytest.mark.asyncio
    async def test_create_webhook_sends_ownerless_payload(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {'id': 'wh-1'}

        result = await create_webhook(
            workspace='testworkspace',
            name='alerts to slack',
            url='https://hooks.slack.com/services/x',
            region='ap1',
        )

        assert result['status'] == 'success'
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/notifications/webhooks/',
            token='test-token',
            data={
                'name': 'alerts to slack',
                'url': 'https://hooks.slack.com/services/x',
                'ssl_verify': True,
                'enabled': True,
            },
        )

    @pytest.mark.asyncio
    async def test_create_rejects_an_unknown_provider_before_calling(
        self, mock_http_client, mock_token_manager
    ):
        result = await create_webhook(
            workspace='testworkspace',
            name='n',
            url='https://example.test/hook',
            provider='mattermost',
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'provider'
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_create_sends_provider_only_when_given(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {'id': 'wh-1'}

        await create_webhook(
            workspace='testworkspace',
            name='n',
            url='https://example.test/hook',
            provider='custom',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/notifications/webhooks/',
            token='test-token',
            data={
                'name': 'n',
                'url': 'https://example.test/hook',
                'ssl_verify': True,
                'enabled': True,
                'provider': 'custom',
            },
        )

    @pytest.mark.asyncio
    async def test_sdk_drops_legacy_owner_from_webhook_create(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {'id': 'wh-1'}

        result = await mcp.call_tool(
            'create_webhook',
            {
                'workspace': 'testworkspace',
                'name': 'n',
                'url': 'https://example.test/hook',
                'owner': LEGACY_OWNER,
                'provider': 'custom',
                'region': 'ap1',
            },
        )

        assert isinstance(result, CallToolResult)
        assert result.structured_content is not None
        assert result.structured_content['status'] == 'success'
        mock_http_client.post.assert_awaited_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/notifications/webhooks/',
            token='test-token',
            data={
                'name': 'n',
                'url': 'https://example.test/hook',
                'ssl_verify': True,
                'enabled': True,
                'provider': 'custom',
            },
        )

    @pytest.mark.asyncio
    async def test_list_rejects_an_unknown_provider_before_calling(
        self, mock_http_client, mock_token_manager
    ):
        result = await list_webhooks(workspace='testworkspace', provider='mattermost')

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'provider'
        mock_http_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_list_drops_a_stray_owner(self, mock_http_client, mock_token_manager):
        # The schema no longer has owner, so the SDK drops it before the tool runs.
        mock_http_client.get.return_value = {'results': [], 'count': 0}

        await mcp.call_tool(
            'list_webhooks',
            {'workspace': 'testworkspace', 'region': 'ap1', 'owner': LEGACY_OWNER},
        )

        assert mock_http_client.get.call_args.kwargs['params'] == {}

    @pytest.mark.asyncio
    async def test_list_forwards_provider(self, mock_http_client, mock_token_manager):
        mock_http_client.get.return_value = {'results': [], 'count': 0}

        await list_webhooks(workspace='testworkspace', region='ap1', provider='slack')

        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/notifications/webhooks/',
            token='test-token',
            params={'provider': 'slack'},
        )

    @pytest.mark.asyncio
    async def test_update_webhook_with_no_fields_is_a_validation_error(
        self, mock_http_client, mock_token_manager
    ):
        result = await update_webhook(
            webhook_id='wh-1', workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'payload'
        assert (
            'At least one of name, url, ssl_verify or enabled must be provided.'
            in json_string(result['suggestion'])
        )
        mock_http_client.patch.assert_not_called()

    @pytest.mark.asyncio
    async def test_update_webhook_success(self, mock_http_client, mock_token_manager):
        mock_http_client.patch.return_value = {
            'id': 'wh-1',
            'name': 'updated-alerts',
        }

        result = await update_webhook(
            webhook_id='wh-1',
            workspace='testworkspace',
            name='updated-alerts',
            enabled=False,
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['webhook_id'] == 'wh-1'
        mock_http_client.patch.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/notifications/webhooks/wh-1/',
            token='test-token',
            data={'name': 'updated-alerts', 'enabled': False},
        )

    @pytest.mark.asyncio
    async def test_delete_webhook_success(self, mock_http_client, mock_token_manager):
        mock_http_client.delete.return_value = {}

        result = await delete_webhook(
            webhook_id='wh-1', workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        assert result['webhook_id'] == 'wh-1'
        mock_http_client.delete.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/notifications/webhooks/wh-1/',
            token='test-token',
        )


class TestGetWebhook:
    @pytest.mark.asyncio
    async def test_get_webhook_success(self, mock_http_client, mock_token_manager):
        """Returns single webhook detail by ID."""
        mock_http_client.get.return_value = {
            'id': 'wh-1',
            'name': 'deploy-hook',
            'url': 'https://example.com/hook',
            'enabled': True,
        }

        result = await get_webhook(
            webhook_id='wh-1', workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'success'
        assert json_object(result['data'])['id'] == 'wh-1'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/notifications/webhooks/wh-1/',
            token='test-token',
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'tool_name, param, phrase, gone',
    [
        (
            'create_event_subscription',
            'event_type',
            'metric_threshold_resolved',
            '(command_fin',
        ),
        (
            'list_webhooks',
            'provider',
            'slack, discord, teams, telegram, custom',
            'must be one of',
        ),
        ('create_webhook', 'provider', 'detect it from the URL', 'provider must be'),
    ],
)
async def test_webhook_argument_rule_lives_on_the_parameter(
    tool_name, param, phrase, gone
):
    # Given a tool whose argument rule used to sit in its description

    # When reading the published parameter and tool description
    on_parameter, on_tool = await published_rule(tool_name, param)

    # Then the parameter states the rule and the tool no longer does
    assert phrase in on_parameter
    assert gone not in on_tool
