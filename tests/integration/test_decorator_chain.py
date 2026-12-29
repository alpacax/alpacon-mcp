"""The decorator chain end to end over MockTransport, so the real HTTP client runs.
The decorators' own contracts are unit-tested in tests/test_decorators.py.
"""

import ast
import asyncio
import base64
import importlib
import inspect
import json
import logging
from collections.abc import Callable
from http import HTTPStatus
from types import FunctionType, ModuleType
from unittest.mock import patch

import httpx
import pytest
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import CallToolResult, InputRequiredResult, TextContent

import utils.decorators as decorators
from server import ALL_TOOL_MODULES, ALWAYS_ON_MODULES, TOOLS_PACKAGE, mcp
from tools.approval_tools import request_sudo_policy
from tools.command_tools import execute_command
from tools.server_tools import get_server, list_servers
from tools.webftp_tools import webftp_upload_content
from utils.decorators import (
    ALL_REGIONS_DESCRIPTION,
    REGION_DESCRIPTION,
    WORKSPACE_DESCRIPTION,
)
from utils.types import (
    SERVER_ID_DESCRIPTION,
    SERVER_IDS_DESCRIPTION,
    SESSION_ID_DESCRIPTION,
    WORK_SESSION_ID_DESCRIPTION,
)

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]

_SERVER_ID = '11111111-1111-1111-1111-111111111111'

# Base64 far past _MAX_LOGGED_VALUE_LEN: the shape #233 was reported as.
_OVERSIZED_PAYLOAD = base64.b64encode(b'\x00' * 65536).decode()

# Past _MAX_LOGGED_VALUE_LEN under a key the log keeps.
_LONG_ID = 'a' * 300

ToolPayload = dict[str, object]


def _entry_log(caplog: pytest.LogCaptureFixture, tool: str) -> str:
    """The tool's one ``called with`` line. Raises if it was never emitted."""
    return next(r.message for r in caplog.records if f'{tool} called with' in r.message)


async def _upload_to(remote_file_path: str) -> None:
    await webftp_upload_content(
        server_id=_SERVER_ID,
        file_content=_OVERSIZED_PAYLOAD,
        remote_file_path=remote_file_path,
        workspace='testworkspace',
        region='invalid',
    )


async def _upload_oversized_content() -> None:
    await _upload_to('/tmp/upload.bin')


async def _request_sudo_policy(
    commands: list[str], servers: list[str] | None = None
) -> None:
    await request_sudo_policy(
        workspace='testworkspace',
        servers=servers or [_SERVER_ID],
        commands=commands,
        reason='Before the deploy',
        region='invalid',
    )


class TestDecoratorChainSuccess:
    async def test_full_chain_success_flow(
        self, patched_http_client, mock_token_for_integration, sample_api_responses
    ):
        """Valid inputs through MockTransport 200 produce success_response."""
        api_data = sample_api_responses()
        servers_payload = api_data['servers_list']

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(HTTPStatus.OK, json=servers_payload)

        patched_http_client.set_handler(handler)

        result = await list_servers(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        assert result['data'] == servers_payload
        assert result['data']['count'] == 2

    async def test_decorator_passes_token_to_function(
        self, patched_http_client, mock_token_for_integration
    ):
        """Token injected by with_token_validation reaches the HTTP request."""
        captured_headers = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured_headers.update(dict(request.headers))
            return httpx.Response(HTTPStatus.OK, json={'count': 0, 'results': []})

        patched_http_client.set_handler(handler)

        await list_servers(workspace='testworkspace', region='ap1')

        assert 'authorization' in captured_headers
        assert captured_headers['authorization'] == 'token=integration-test-token'


class TestTokenValidation:
    async def test_invalid_region_rejected(self, patched_http_client):
        """Invalid region format returns validation error before any HTTP call."""
        handler_called = False

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal handler_called
            handler_called = True
            return httpx.Response(HTTPStatus.OK, json={})

        patched_http_client.set_handler(handler)

        result = await list_servers(workspace='testworkspace', region='invalid-region')

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'region'
        assert not handler_called

    async def test_invalid_workspace_rejected(self, patched_http_client):
        """Invalid workspace format returns validation error."""
        result = await list_servers(workspace='!!!invalid!!!', region='ap1')

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'workspace'

    async def test_invalid_server_id_rejected(
        self, patched_http_client, mock_token_for_integration
    ):
        """Invalid server_id format returns validation error."""
        result = await get_server(
            server_id='not-a-uuid', workspace='testworkspace', region='ap1'
        )

        assert result['status'] == 'error'
        assert result['error_code'] == 'validation'
        assert result['field'] == 'server_id'

    async def test_missing_token_returns_token_error(self, patched_http_client):
        """Missing token (no token_manager configured) returns token error."""
        with patch('utils.common.token_manager') as mock_tm:
            mock_tm.get_token.return_value = None

            result = await list_servers(workspace='testworkspace', region='ap1')

        assert result['status'] == 'error'
        assert 'No token found' in result['message']


class TestErrorHandlingDecorator:
    async def test_http_exception_caught_by_error_handler(
        self, patched_http_client, mock_token_for_integration
    ):
        """ConnectError from http_client is returned as error dict, which the tool converts to error_response."""

        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError('Connection refused')

        patched_http_client.set_handler(handler)

        result = await list_servers(workspace='testworkspace', region='ap1')

        # The http_client.request() catches exceptions and returns error dicts,
        # then the tool function checks for 'error' key and returns error_response.
        assert result['status'] == 'error'


class TestLoggingDecorator:
    """with_logging writes the entry and exit records.
    Tests passing region='invalid' stop right after the entry log, before any HTTP.
    """

    async def test_logging_logs_entry_and_success(
        self, patched_http_client, mock_token_for_integration, caplog
    ):
        """Entry log carries the call's arguments, never the token; success is logged."""

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(HTTPStatus.OK, json={'count': 0, 'results': []})

        patched_http_client.set_handler(handler)

        with caplog.at_level(logging.INFO):
            result = await list_servers(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'

        entry = _entry_log(caplog, 'list_servers')
        assert "'workspace': 'testworkspace'" in entry
        assert "'region': 'ap1'" in entry
        assert 'integration-test-token' not in entry
        assert 'kwargs' not in entry

        success_logged = any(
            'list_servers completed successfully' in record.message
            for record in caplog.records
        )
        assert success_logged

    async def test_logging_before_validation(self, caplog):
        """Logging runs before validation, so the rejected input is what gets logged."""
        with caplog.at_level(logging.INFO):
            result = await list_servers(workspace='testworkspace', region='invalid')

        assert result['status'] == 'error'

        entry = _entry_log(caplog, 'list_servers')
        assert "'region': 'invalid'" in entry

    async def test_logging_records_the_uploaded_payload_by_size(self, caplog):
        """The entry log never carries file_content, only its length (#233)."""
        with caplog.at_level(logging.INFO):
            await _upload_oversized_content()

        entry = _entry_log(caplog, 'webftp_upload_content')
        assert _OVERSIZED_PAYLOAD not in entry
        assert f"'file_content': '<str len={len(_OVERSIZED_PAYLOAD)}>'" in entry
        assert "'remote_file_path': '/tmp/upload.bin'" in entry
        assert len(entry) < 1024

    async def test_logging_bounds_a_long_verbatim_argument(self, caplog):
        """A value the log keeps records its length past the bound (#233)."""
        long_path = '/srv/' + 'a' * 300
        with caplog.at_level(logging.INFO):
            await _upload_to(long_path)

        entry = _entry_log(caplog, 'webftp_upload_content')
        assert long_path not in entry
        assert f"'remote_file_path': '<str len={len(long_path)}>'" in entry

    async def test_logging_skips_argument_work_when_info_disabled(self, caplog):
        """Below INFO, with_logging summarizes nothing and writes no entry (#233)."""
        with patch.object(
            decorators,
            '_log_arguments',
            wraps=decorators._log_arguments,
        ) as summarize:
            with caplog.at_level(logging.WARNING, logger='alpacon_mcp.decorators'):
                await _upload_oversized_content()

        assert summarize.call_count == 0
        assert not [
            r
            for r in caplog.records
            if 'webftp_upload_content called with' in r.message
        ]

    async def test_logging_records_free_text_and_env_by_size(self, caplog):
        """An argument outside the reviewed set keeps its key and loses its value."""
        with caplog.at_level(logging.INFO):
            await execute_command(
                server_id=_SERVER_ID,
                command='uptime',
                workspace='testworkspace',
                region='invalid',
                purpose='Check load before the deploy',
                data='stdin payload line',
                env={'DEPLOY_TOKEN': 'hunter2'},
            )

        entry = _entry_log(caplog, 'execute_command')

        assert "'purpose': '<str len=28>'" in entry
        assert "'data': '<str len=18>'" in entry
        assert "'env': '<dict items=1>'" in entry
        assert "'command': '<str len=6>'" in entry
        assert 'hunter2' not in entry
        assert 'DEPLOY_TOKEN' not in entry
        assert 'Check load' not in entry
        assert 'stdin payload' not in entry
        assert 'uptime' not in entry
        assert _SERVER_ID in entry

    async def test_logging_bounds_the_elements_of_a_container_argument(self, caplog):
        """A verbatim list is summarized element by element, not passed through (#233)."""
        with caplog.at_level(logging.INFO):
            await _request_sudo_policy(['uptime'], servers=[_SERVER_ID, _LONG_ID])

        entry = _entry_log(caplog, 'request_sudo_policy')

        assert _LONG_ID not in entry
        assert f'<str len={len(_LONG_ID)}>' in entry
        assert f"'{_SERVER_ID}'" in entry

    async def test_logging_replaces_an_oversized_container_with_its_item_count(
        self, caplog
    ):
        """Past the element bound the container itself becomes the placeholder (#233)."""
        servers = [f'{n:08d}-1111-1111-1111-111111111111' for n in range(50)]

        with caplog.at_level(logging.INFO):
            await _request_sudo_policy(['uptime'], servers=servers)

        entry = _entry_log(caplog, 'request_sudo_policy')

        assert "'servers': '<list items=50>'" in entry
        assert servers[49] not in entry


# Every shape of an inline credential the entry log used to keep whole.
_SECRET = 'S3cr3t-Pa55'
_SECRET_COMMANDS = (
    f'mysql -uroot -p{_SECRET} -e "select 1"',
    f'curl -H "Authorization: Bearer {_SECRET}" https://example.com/?k={_SECRET}',
    f'PGPASSWORD={_SECRET} psql -h db -c "select 1"',
)


class TestCredentialsStayOutOfLogs:
    """No log line at any level carries what a caller typed into a command (#311)."""

    @pytest.mark.parametrize('command', _SECRET_COMMANDS)
    async def test_execute_command_writes_no_part_of_the_command(
        self, patched_http_client, mock_token_for_integration, caplog, command
    ):
        """The upstream error echoes the command back, as a validation error can."""

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                HTTPStatus.BAD_REQUEST, json={'line': [f'Rejected: {command}']}
            )

        patched_http_client.set_handler(handler)

        with caplog.at_level(logging.DEBUG):
            await execute_command(
                server_id=_SERVER_ID,
                command=command,
                workspace='testworkspace',
                region='ap1',
                env={'DB_PASSWORD': _SECRET},
                data=_SECRET,
            )

        assert caplog.records
        assert _SECRET not in caplog.text
        entry = _entry_log(caplog, 'execute_command')
        assert f"'command': '<str len={len(command)}>'" in entry
        assert _SERVER_ID in entry

    async def test_a_command_list_is_recorded_by_size(self, caplog):
        with caplog.at_level(logging.DEBUG):
            await _request_sudo_policy(list(_SECRET_COMMANDS))

        assert _SECRET not in caplog.text
        entry = _entry_log(caplog, 'request_sudo_policy')
        assert "'commands': '<list items=3>'" in entry


def _tool_modules() -> list[ModuleType]:
    """Every toolset module, imported.
    Registration is an import-time side effect on the global mcp, widening list_tools().
    """
    return [
        importlib.import_module(f'{TOOLS_PACKAGE}.{module}')
        for module in sorted(ALL_TOOL_MODULES | ALWAYS_ON_MODULES)
    ]


def _tool_functions() -> dict[str, FunctionType]:
    """Every decorated tool on the surface, by name."""
    functions: dict[str, FunctionType] = {}
    for imported in _tool_modules():
        for name, attr in vars(imported).items():
            if (
                inspect.iscoroutinefunction(attr)
                and hasattr(attr, '__wrapped__')
                and isinstance(attr, FunctionType)
            ):
                functions[name] = attr
    return functions


def _structured(result: CallToolResult | InputRequiredResult) -> ToolPayload:
    """Return structured_content from a CallToolResult; anything else fails the test.
    SDK 2.x may return InputRequiredResult, which none of these tools should.
    """
    assert isinstance(result, CallToolResult), f'unexpected result type: {type(result)}'
    assert isinstance(result.structured_content, dict), (
        f'tool returned no structured content object: {type(result.structured_content)}'
    )
    return result.structured_content


_REFUSAL_SERVER_ID = '550e8400-e29b-41d4-a716-446655440000'
_ROLE_HINT = 'Your roles do not allow this action; it needs a role that covers it.'
_ROLE_REFUSAL = {
    'code': 'rbac_permission_required',
    'gate': 'role',
    'missing': 'role',
    'hint': _ROLE_HINT,
}
_COMMAND_ARGUMENTS = {
    'server_id': _REFUSAL_SERVER_ID,
    'command': 'id',
    'workspace': 'my-workspace',
    'region': 'us1',
}
_COMMAND_FAILURE = {
    'status': 'error',
    'message': 'Command execution failed',
    'server_id': _REFUSAL_SERVER_ID,
    'region': 'us1',
    'workspace': 'my-workspace',
}
_ROLE_FAILURE = {
    **_COMMAND_FAILURE,
    'message': f'Command execution failed. {_ROLE_HINT}',
    'status_code': 403,
    'gate': 'role',
    'missing': 'role',
    'hint': _ROLE_HINT,
    'error_code': 'rbac_permission_required',
}
_PREDECESSOR = '0b9d2f4e-6c1a-4e8b-8f3d-7a2c5e9b1d04'
_PREDECESSOR_PATH = '/api/events/commands/0b9d2f4e-6c1a-4e8b-8f3d-7a2c5e9b1d04/'
_WAIT_STEP = {
    'kind': 'wait_for_command',
    'command': _PREDECESSOR,
    'status_path': _PREDECESSOR_PATH,
}
_TYPED_REFUSAL = {
    **_ROLE_REFUSAL,
    'reason_class': 'execution_order',
    'next_step': _WAIT_STEP,
}
_NEXT_TOOL_CALL = {
    'tool': 'check_command_status',
    'arguments': {
        'command_id': _PREDECESSOR,
        'workspace': 'my-workspace',
        'region': 'us1',
    },
}


def _assert_wire_result(
    result: CallToolResult | InputRequiredResult, expected: ToolPayload
) -> None:
    assert isinstance(result, CallToolResult)
    assert result.structured_content == expected
    assert result.is_error is False
    (content,) = result.content
    assert isinstance(content, TextContent)
    assert json.loads(content.text) == expected


class TestCommandRefusalResults:
    @pytest.mark.parametrize(
        ('status', 'body', 'expected'),
        [
            (403, _ROLE_REFUSAL, _ROLE_FAILURE),
            (418, None, {**_COMMAND_FAILURE, 'status_code': 418}),
            (
                403,
                None,
                {
                    **_COMMAND_FAILURE,
                    'status_code': 403,
                    'recovery_hints': [
                        "Check if the API token has 'command_execute' ACL permission.",
                        'Use list_command_acls to view current permissions.',
                        'Ask a workspace admin to grant command ACL via create_command_acl.',
                        (
                            'If the workspace uses the command pre-approval ledger, check which token submitted '
                            'the command. For a service token, ask a Command ACL admin to add or '
                            're-enable the command under Pre-approved commands on the '
                            "service token's page in the web console. Give them the exact "
                            'command pattern, service token, servers, and system account. '
                            "For a personal API token, follow the workspace's command approval policy."
                        ),
                    ],
                    'related_tools': ['list_command_acls', 'create_command_acl'],
                },
            ),
        ],
        ids=['legacy-role-refusal', 'missing-envelope', 'legacy-403-hints'],
    )
    async def test_legacy_wire_goldens(
        self,
        status: int,
        body: dict[str, str] | None,
        expected: ToolPayload,
        patched_http_client,
        mock_token_for_integration,
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.method == 'POST'
            assert request.url.path == '/api/events/commands/'
            return httpx.Response(status, json=body)

        patched_http_client.set_handler(handler)

        result = await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS)

        _assert_wire_result(result, expected)

    async def test_rate_stop_preserves_backoff(
        self, patched_http_client, mock_token_for_integration
    ) -> None:
        outcome = {'reason_class': 'rate', 'next_step': {'kind': 'stop'}}
        requests: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request.method)
            return httpx.Response(
                429, json={'code': 'rate_limited', 'gate': 'rate', **outcome}
            )

        patched_http_client.set_handler(handler)
        result = await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS)

        _assert_wire_result(
            result,
            {
                **_COMMAND_FAILURE,
                'status_code': 429,
                'error_code': 'rate_limited',
                'gate': 'rate',
                'recovery_hints': [
                    'Too many requests. Wait a few seconds before retrying.',
                ],
                **outcome,
            },
        )
        assert requests == ['POST']

    @pytest.mark.parametrize('kind', ['ask_human', 'stop'])
    async def test_forbidden_step_keeps_role_guidance(
        self, kind: str, patched_http_client, mock_token_for_integration
    ) -> None:
        outcome = {'reason_class': 'role', 'next_step': {'kind': kind}}
        patched_http_client.set_handler(
            lambda _: httpx.Response(403, json={**_ROLE_REFUSAL, **outcome})
        )

        result = await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS)

        _assert_wire_result(result, {**_ROLE_FAILURE, **outcome})

    @pytest.mark.parametrize(
        ('reason_class', 'step', 'expected'),
        [
            ('execution_order', None, {'reason_class': 'execution_order'}),
            (None, _WAIT_STEP, {'next_step': _WAIT_STEP}),
            ('a' * 65, _WAIT_STEP, {'next_step': _WAIT_STEP}),
            (
                'execution_order',
                {'kind': 'wrong-canary'},
                {'reason_class': 'execution_order'},
            ),
            (
                'future_order',
                {'kind': 'use_file_exec', 'rule_body': 'nested-canary'},
                {
                    'reason_class': 'future_order',
                    'next_step': {'kind': 'use_file_exec'},
                },
            ),
            *[
                (
                    'execution_order',
                    {**_WAIT_STEP, **replacement},
                    {
                        'reason_class': 'execution_order',
                        'next_step': {'kind': 'wait_for_command'},
                    },
                )
                for replacement in (
                    {'command': _PREDECESSOR.upper()},
                    {'command': _PREDECESSOR.replace('-', '')},
                    {'command': ['nested-canary']},
                    {'status_path': f'https://example.invalid{_PREDECESSOR_PATH}'},
                    {'status_path': f'//example.invalid{_PREDECESSOR_PATH}'},
                    {'status_path': f'{_PREDECESSOR_PATH}?secret=nested-canary'},
                    {'status_path': f'{_PREDECESSOR_PATH}#nested-canary'},
                    {'status_path': f'/api/events/commands/../{_PREDECESSOR}/'},
                    {'status_path': _PREDECESSOR_PATH.replace('0b9', '%30b9')},
                    {'status_path': _PREDECESSOR_PATH.removesuffix('/')},
                    {
                        'status_path': '/api/events/commands/5f0c6c1e-8f4a-4d7e-9a51-2b7c1d3e4f60/'
                    },
                    {'status_path': None},
                )
            ],
        ],
    )
    async def test_unknown_and_partial_outcomes_have_no_invented_call(
        self,
        reason_class: object,
        step: object,
        expected: ToolPayload,
        patched_http_client,
        mock_token_for_integration,
    ) -> None:
        body: ToolPayload = {**_ROLE_REFUSAL}
        if reason_class is not None:
            body['reason_class'] = reason_class
        if step is not None:
            body['next_step'] = step
        patched_http_client.set_handler(lambda _: httpx.Response(403, json=body))

        result = await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS)

        _assert_wire_result(result, {**_ROLE_FAILURE, **expected})

    @pytest.mark.parametrize('status', [400, 404, 418])
    async def test_other_statuses_do_not_project_outcomes(
        self, status: int, patched_http_client, mock_token_for_integration
    ) -> None:
        patched_http_client.set_handler(
            lambda _: httpx.Response(status, json=_TYPED_REFUSAL)
        )

        result = await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS)

        _assert_wire_result(result, {**_ROLE_FAILURE, 'status_code': status})

    async def test_auth_refusal_keeps_the_existing_401_result(
        self, patched_http_client, mock_token_for_integration
    ) -> None:
        patched_http_client.set_handler(
            lambda _: httpx.Response(401, json={'code': 'auth_ip_not_allowed'})
        )

        result = await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS)

        _assert_wire_result(
            result,
            {
                **_COMMAND_FAILURE,
                'status_code': 401,
                'related_tools': ['list_workspaces'],
                'recovery_hints': [
                    'API token may be expired or invalid.',
                    'Re-run setup to refresh your token: uvx alpacon-mcp setup',
                ],
            },
        )

    async def test_unavailable_tool_leaves_safe_metadata(
        self, patched_http_client, mock_token_for_integration
    ) -> None:
        patched_http_client.set_handler(
            lambda _: httpx.Response(403, json=_TYPED_REFUSAL)
        )
        get_tool = mcp._tool_manager.get_tool
        with patch.object(
            mcp._tool_manager,
            'get_tool',
            side_effect=lambda name: (
                None if name == 'check_command_status' else get_tool(name)
            ),
        ):
            result = await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS)

        _assert_wire_result(
            result,
            {
                **_ROLE_FAILURE,
                'reason_class': 'execution_order',
                'next_step': _WAIT_STEP,
            },
        )

    async def test_resolved_region_must_fit_the_status_tool_schema(
        self, patched_http_client, mock_token_for_integration, mock_region_auto_detect
    ) -> None:
        mock_region_auto_detect.find_region_for_workspace.return_value = 'dev'
        patched_http_client.set_handler(
            lambda _: httpx.Response(403, json=_TYPED_REFUSAL)
        )
        arguments = {k: v for k, v in _COMMAND_ARGUMENTS.items() if k != 'region'}

        result = await mcp.call_tool('execute_command', arguments)

        _assert_wire_result(
            result,
            {
                **_ROLE_FAILURE,
                'region': 'dev',
                'reason_class': 'execution_order',
                'next_step': _WAIT_STEP,
            },
        )

    async def test_explicit_call_tool_result_keeps_its_typed_action(self) -> None:
        body = {
            **_COMMAND_FAILURE,
            'status_code': 403,
            'next_tool_call': _NEXT_TOOL_CALL,
        }

        @decorators.with_error_handling
        async def return_result() -> CallToolResult:
            return CallToolResult(
                content=[TextContent(type='text', text=json.dumps(body))],
                structured_content=body,
            )

        server: MCPServer[None] = MCPServer('explicit-result-test')
        server.tool(name='explicit_result')(return_result)
        _assert_wire_result(await server.call_tool('explicit_result', {}), body)

    @pytest.mark.parametrize('reason_class', ['execution_order', 'future_order'])
    async def test_wait_step_is_callable_via_registered_tool(
        self,
        reason_class: str,
        patched_http_client,
        mock_token_for_integration,
        mock_region_auto_detect,
    ) -> None:
        requests: list[tuple[str, str]] = []
        mock_region_auto_detect.find_region_for_workspace.return_value = 'us1'
        refusal = {
            **_TYPED_REFUSAL,
            'reason_class': reason_class,
            'rule': 'rule-canary',
            'next_step': {
                **_WAIT_STEP,
                'rule_body': 'nested-canary',
                'tool': 'execute_command',
                'arguments': {'workspace': 'wrong', 'region': 'ap1'},
            },
        }

        def handler(request: httpx.Request) -> httpx.Response:
            assert request.url.host == 'my-workspace.us1.alpacon.io'
            assert request.headers['authorization'] == 'token=integration-test-token'
            requests.append((request.method, request.url.path))
            match len(requests):
                case 1:
                    return httpx.Response(403, json=refusal)
                case 2:
                    return httpx.Response(200, json={'status': 'running'})
                case _:
                    return httpx.Response(403, json={'code': 'permission_denied'})

        patched_http_client.set_handler(handler)
        arguments = {k: v for k, v in _COMMAND_ARGUMENTS.items() if k != 'region'}
        result = await mcp.call_tool('execute_command', arguments)

        _assert_wire_result(
            result,
            {
                **_ROLE_FAILURE,
                'reason_class': reason_class,
                'next_step': _WAIT_STEP,
                'next_tool_call': _NEXT_TOOL_CALL,
            },
        )
        call = _structured(result)['next_tool_call']
        assert isinstance(call, dict)
        running = _structured(await mcp.call_tool(call['tool'], call['arguments']))
        denied = _structured(await mcp.call_tool(call['tool'], call['arguments']))
        assert running['data'] == {'status': 'running'}
        assert denied['status_code'] == 403
        assert denied['command_id'] == _PREDECESSOR
        assert 'next_tool_call' not in denied
        assert requests == [
            ('POST', '/api/events/commands/'),
            ('GET', _PREDECESSOR_PATH),
            ('GET', _PREDECESSOR_PATH),
        ]

    @pytest.mark.parametrize('tool', ['execute_command', 'state_command_purpose'])
    async def test_poll_refusal_never_echoes_raw_body(
        self, tool: str, patched_http_client, mock_token_for_integration
    ) -> None:
        submitted = '5f0c6c1e-8f4a-4d7e-9a51-2b7c1d3e4f60'
        detail = f'/api/events/commands/{submitted}/'
        requests: list[tuple[str, str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append((request.method, request.url.path))
            if request.method == 'POST':
                return httpx.Response(200, json={'id': submitted})
            return httpx.Response(
                403,
                json={
                    **_TYPED_REFUSAL,
                    'rule': 'rule-canary',
                    'next_step': {**_WAIT_STEP, 'rule_body': 'nested-canary'},
                },
            )

        patched_http_client.set_handler(handler)
        arguments = (
            _COMMAND_ARGUMENTS
            if tool == 'execute_command'
            else {
                'command_id': submitted,
                'purpose': 'Check the user',
                'workspace': 'my-workspace',
                'region': 'us1',
            }
        )
        result = await mcp.call_tool(tool, arguments)

        body = _structured(result)
        assert body['status'] == 'error'
        assert body['command_id'] == submitted
        assert body['next_tool_call'] == _NEXT_TOOL_CALL
        assert body['next_step'] == _WAIT_STEP
        assert 'details' not in body
        assert 'canary' not in json.dumps(body)
        _assert_wire_result(result, body)
        post = (
            '/api/events/commands/'
            if tool == 'execute_command'
            else f'{detail}purpose/'
        )
        assert requests == [('POST', post), ('GET', detail)]

    @pytest.mark.parametrize('status', [403, 429])
    async def test_partial_poll_refusal_points_only_to_the_accepted_command(
        self, status: int, patched_http_client, mock_token_for_integration
    ) -> None:
        requests: list[tuple[str, str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append((request.method, request.url.path))
            if request.method == 'POST':
                return httpx.Response(200, json={'id': _PREDECESSOR})
            code = 'rate_limited' if status == 429 else 'permission_denied'
            return httpx.Response(
                status, json={'code': code, 'reason_class': 'execution_order'}
            )

        patched_http_client.set_handler(handler)
        result = _structured(await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS))

        assert result['status_code'] == status
        assert result['command_id'] == _PREDECESSOR
        assert result['reason_class'] == 'execution_order'
        assert 'next_tool_call' not in result
        delay = ['Wait a few seconds before checking status.'] if status == 429 else []
        assert result['recovery_hints'] == [
            *delay,
            (
                'Use check_command_status with this command_id to read the accepted command. '
                'Do not resubmit the command.'
            ),
        ]
        assert requests == [
            ('POST', '/api/events/commands/'),
            ('GET', _PREDECESSOR_PATH),
        ]

    @pytest.mark.parametrize('status', [403, 404])
    @pytest.mark.parametrize('variant', ['legacy', 'unknown', 'duplicate'])
    async def test_legacy_poll_refusal_keeps_its_documented_fields(
        self, status: int, variant: str, patched_http_client, mock_token_for_integration
    ) -> None:
        body = {**_ROLE_REFUSAL}
        if variant == 'unknown':
            body['rule'] = 'rule-canary'
        wire_body = json.dumps(body, indent=2)
        if variant == 'duplicate':
            wire_body = '{"hint":"rule-canary",' + wire_body[1:]

        def handler(request: httpx.Request) -> httpx.Response:
            if request.method == 'POST':
                return httpx.Response(200, json={'id': _PREDECESSOR})
            return httpx.Response(status, content=wire_body)

        patched_http_client.set_handler(handler)
        result = await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS)

        structured = _structured(result)
        assert structured['status'] == 'error'
        assert structured['message'] == 'Failed to poll command result: HTTP Error'
        assert structured['command_id'] == _PREDECESSOR
        assert 'next_tool_call' not in structured
        details = structured['details']
        assert isinstance(details, dict)
        assert json.loads(details['response']) == _ROLE_REFUSAL
        assert 'rule-canary' not in details['response']
        if variant == 'legacy':
            assert details['response'] == wire_body
        _assert_wire_result(result, structured)

    @pytest.mark.parametrize(
        ('status', 'code_fields', 'expected_code_fields'),
        [
            (400, {'code': 'invalid_request'}, {'code': 'invalid_request'}),
            (400, {}, {}),
            (400, {'code': ''}, {}),
            (400, {'code': ['invalid']}, {}),
            (302, {}, {}),
        ],
        ids=['coded', 'missing-code', 'empty-code', 'non-string-code', 'redirect'],
    )
    async def test_non_refusal_poll_keeps_filtered_legacy_details(
        self,
        status: int,
        code_fields,
        expected_code_fields,
        patched_http_client,
        mock_token_for_integration,
    ) -> None:
        documented_fields = {'hint': 'Invalid poll request.'}
        requests: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request.method)
            if request.method == 'POST':
                return httpx.Response(200, json={'id': _PREDECESSOR})
            assert request.url.path == _PREDECESSOR_PATH
            return httpx.Response(
                status,
                json={
                    **code_fields,
                    **documented_fields,
                    'reason_class': 'execution_order',
                    'next_step': _WAIT_STEP,
                    'extra': 'unrecognized-field',
                },
            )

        patched_http_client.set_handler(handler)
        result = await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS)

        body = _structured(result)
        assert body['status'] == 'error'
        assert body['message'] == 'Failed to poll command result: HTTP Error'
        assert body['command_id'] == _PREDECESSOR
        assert {'reason_class', 'next_step', 'next_tool_call'}.isdisjoint(body)
        details = body['details']
        assert isinstance(details, dict)
        assert details['status_code'] == status
        assert json.loads(details['response']) == {
            **expected_code_fields,
            **documented_fields,
        }
        _assert_wire_result(result, body)
        assert requests == ['POST', 'GET']

    async def test_refused_file_submission_preserves_its_action(
        self, patched_http_client, mock_token_for_integration
    ) -> None:
        requests: list[tuple[str, str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append((request.method, request.url.path))
            return httpx.Response(
                429, json=_TYPED_REFUSAL, headers={'Retry-After': '10'}
            )

        patched_http_client.set_handler(handler)
        result = _structured(
            await mcp.call_tool(
                'execute_file',
                {
                    'workspace': 'my-workspace',
                    'region': 'us1',
                    'server_id': _REFUSAL_SERVER_ID,
                    'path': '/tmp/example.sh',
                    'content': 'id\n',
                },
            )
        )

        assert result['status'] == 'error'
        assert result['status_code'] == 429
        assert result['next_tool_call'] == _NEXT_TOOL_CALL
        assert 'retry_after' not in result
        assert requests == [('POST', '/api/events/commands/')]

    @pytest.mark.parametrize('parallel', [True, False])
    async def test_refusal_is_bound_to_its_batch_target(
        self, parallel: bool, patched_http_client, mock_token_for_integration
    ) -> None:
        second_server = '550e8400-e29b-41d4-a716-446655440001'
        second_predecessor = '5f0c6c1e-8f4a-4d7e-9a51-2b7c1d3e4f60'
        requests: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            assert request.method == 'POST'
            assert request.url.path == '/api/events/commands/'
            server = json.loads(request.content)['server']
            requests.append(server)
            return httpx.Response(
                403,
                json=_TYPED_REFUSAL
                if server == _REFUSAL_SERVER_ID
                else {
                    **_TYPED_REFUSAL,
                    'next_step': {
                        'kind': 'wait_for_command',
                        'command': second_predecessor,
                        'status_path': '/api/events/commands/5f0c6c1e-8f4a-4d7e-9a51-2b7c1d3e4f60/',
                    },
                },
            )

        patched_http_client.set_handler(handler)
        arguments = {k: v for k, v in _COMMAND_ARGUMENTS.items() if k != 'server_id'}
        result = _structured(
            await mcp.call_tool(
                'execute_command_multi_server',
                {
                    **arguments,
                    'server_ids': [_REFUSAL_SERVER_ID, second_server],
                    'parallel': parallel,
                },
            )
        )

        assert result['status'] == 'success'
        assert result['failed_count'] == 2
        entries = result['deploy_shell_results']
        assert isinstance(entries, dict)
        assert entries[_REFUSAL_SERVER_ID]['next_tool_call'] == _NEXT_TOOL_CALL
        assert entries[second_server]['next_tool_call'] == {
            'tool': 'check_command_status',
            'arguments': {
                'command_id': second_predecessor,
                'workspace': 'my-workspace',
                'region': 'us1',
            },
        }
        assert sorted(requests) == [_REFUSAL_SERVER_ID, second_server]


_PLAN_STEP_WAITING = {
    'code': 'command_execution_plan_step_waiting',
    'decision': 'held',
    'reason_class': 'execution_order',
    'next_step': _WAIT_STEP,
}
_FILE_ARGUMENTS = {
    'server_id': _REFUSAL_SERVER_ID,
    'path': '/tmp/example.sh',
    'content': 'id\n',
    'workspace': 'my-workspace',
    'region': 'us1',
}
_RUNNING = {'id': _PREDECESSOR, 'status': 'running', 'handled_at': None}


def _plan_step_server(
    reads: list[httpx.Response], requests: list[tuple[str, str]]
) -> Callable[[httpx.Request], httpx.Response]:
    """Hold every submission for the previous step and answer its reads in order,
    repeating the last read."""

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append((request.method, request.url.path))
        if request.method == 'POST':
            assert request.url.path == '/api/events/commands/'
            return httpx.Response(409, json=_PLAN_STEP_WAITING)
        assert (request.method, request.url.path) == ('GET', _PREDECESSOR_PATH)
        return reads.pop(0) if len(reads) > 1 else reads[0]

    return handler


def _held(
    result: CallToolResult | InputRequiredResult, *, reads_again: bool = True
) -> ToolPayload:
    """The held result, checked to be neither a tool error nor a failed command.

    It names the read of the previous command only when that is the next move."""
    body = _structured(result)
    _assert_wire_result(result, body)
    assert body['status'] == 'held'
    assert body['decision'] == 'held'
    assert body['code'] == 'command_execution_plan_step_waiting'
    assert body['status_code'] == 409
    assert body['reason_class'] == 'execution_order'
    assert body['next_step'] == _WAIT_STEP
    assert body.get('next_tool_call') == (_NEXT_TOOL_CALL if reads_again else None)
    assert 'error_code' not in body
    assert 'Command execution failed' not in str(body['message'])
    assert 'decide what to send next' in str(body['message']).lower()
    return body


def _one_submission(requests: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """The reads after the only POST; a resent command would be a second POST."""
    assert requests[0] == ('POST', '/api/events/commands/')
    reads = requests[1:]
    assert all(read == ('GET', _PREDECESSOR_PATH) for read in reads)
    return reads


class TestPlanStepWait:
    """A plan step sent before the previous step finished is held, not created."""

    @pytest.mark.parametrize(
        ('tool', 'arguments'),
        [('execute_command', _COMMAND_ARGUMENTS), ('execute_file', _FILE_ARGUMENTS)],
    )
    async def test_waits_until_the_previous_step_finishes(
        self,
        tool: str,
        arguments: ToolPayload,
        patched_http_client,
        mock_token_for_integration,
        fake_clock,
    ) -> None:
        finished = {
            'id': _PREDECESSOR,
            'status': 'failed',
            'handled_at': '2026-12-14T10:00:02Z',
            'success': False,
            'exit_code': 2,
            'result': 'output-canary',
        }
        requests: list[tuple[str, str]] = []
        patched_http_client.set_handler(
            _plan_step_server(
                [
                    httpx.Response(200, json=_RUNNING),
                    httpx.Response(200, json=_RUNNING),
                    httpx.Response(200, json=finished),
                ],
                requests,
            )
        )

        body = _held(await mcp.call_tool(tool, arguments), reads_again=False)

        assert body['previous_command'] == {
            'command_id': _PREDECESSOR,
            'status': 'failed',
            'finished': True,
            'exit_code': 2,
        }
        assert 'exit code 2' in str(body['message'])
        assert 'has finished' in str(body['next_action'])
        assert 'check_command_status' not in str(body['next_action'])
        assert 'output-canary' not in json.dumps(body)
        assert {'data', 'details'}.isdisjoint(body)
        assert len(_one_submission(requests)) == 3
        assert fake_clock.sleeps == [1, 1]

    async def test_reports_a_previous_step_still_running_after_60_seconds(
        self, patched_http_client, mock_token_for_integration, fake_clock
    ) -> None:
        requests: list[tuple[str, str]] = []
        patched_http_client.set_handler(
            _plan_step_server([httpx.Response(200, json=_RUNNING)], requests)
        )

        body = _held(await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS))

        assert body['previous_command'] == {
            'command_id': _PREDECESSOR,
            'status': 'running',
            'finished': False,
        }
        assert '60 seconds' in str(body['message'])
        assert 'check_command_status' in str(body['next_action'])
        assert sum(fake_clock.sleeps) == 60
        assert len(_one_submission(requests)) == 61

    async def test_a_shorter_timeout_bounds_the_wait(
        self, patched_http_client, mock_token_for_integration, fake_clock
    ) -> None:
        requests: list[tuple[str, str]] = []
        patched_http_client.set_handler(
            _plan_step_server([httpx.Response(200, json=_RUNNING)], requests)
        )

        body = _held(
            await mcp.call_tool('execute_command', {**_COMMAND_ARGUMENTS, 'timeout': 5})
        )

        assert body['previous_command'] == {
            'command_id': _PREDECESSOR,
            'status': 'running',
            'finished': False,
        }
        assert sum(fake_clock.sleeps) == 5
        assert len(_one_submission(requests)) == 6

    async def test_stops_when_the_previous_step_ends_without_running(
        self, patched_http_client, mock_token_for_integration, fake_clock
    ) -> None:
        requests: list[tuple[str, str]] = []
        denied = {'id': _PREDECESSOR, 'status': 'denied', 'handled_at': None}
        patched_http_client.set_handler(
            _plan_step_server([httpx.Response(200, json=denied)], requests)
        )

        body = _held(
            await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS),
            reads_again=False,
        )

        assert body['previous_command'] == {
            'command_id': _PREDECESSOR,
            'status': 'denied',
            'finished': False,
        }
        assert 'ended as denied without running' in str(body['message'])
        assert 'Tell the user' in str(body['next_action'])
        assert 'once it has finished' not in str(body['next_action']).lower()
        assert len(_one_submission(requests)) == 1
        assert fake_clock.sleeps == []

    @pytest.mark.parametrize('status', ['denied', 'rejected', 'cancelled'])
    async def test_a_refused_previous_step_never_reads_as_finished(
        self, status: str, patched_http_client, mock_token_for_integration, fake_clock
    ) -> None:
        refused = {
            'id': _PREDECESSOR,
            'status': status,
            'handled_at': '2026-12-14T10:00:02Z',
            'success': False,
            'exit_code': 1,
        }
        patched_http_client.set_handler(
            _plan_step_server([httpx.Response(200, json=refused)], [])
        )

        body = _held(
            await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS),
            reads_again=False,
        )

        assert body['previous_command'] == {
            'command_id': _PREDECESSOR,
            'status': status,
            'finished': False,
        }
        assert f'ended as {status} without running' in str(body['message'])
        assert 'did not run' in str(body['next_action'])

    @pytest.mark.parametrize(
        ('success', 'exit_code', 'tells_user'),
        [(False, 2, True), (False, None, True), (True, 0, False)],
    )
    async def test_the_next_action_follows_the_previous_steps_result(
        self,
        success: bool,
        exit_code: int | None,
        tells_user: bool,
        patched_http_client,
        mock_token_for_integration,
        fake_clock,
    ) -> None:
        finished = {
            'id': _PREDECESSOR,
            'status': 'success' if success else 'failed',
            'handled_at': '2026-12-14T10:00:02Z',
            'success': success,
            'exit_code': exit_code,
        }
        patched_http_client.set_handler(
            _plan_step_server([httpx.Response(200, json=finished)], [])
        )

        body = _held(
            await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS),
            reads_again=False,
        )

        next_action = str(body['next_action'])
        assert ('Tell the user' in next_action) is tells_user
        assert ('do not send this command again' in next_action) is tells_user

    @pytest.mark.parametrize(
        ('status', 'next_action'),
        [
            ('awaiting_purpose', 'state_command_purpose'),
            ('awaiting_approval', 'approve'),
        ],
    )
    async def test_stops_when_the_previous_step_waits_for_an_answer(
        self,
        status: str,
        next_action: str,
        patched_http_client,
        mock_token_for_integration,
        fake_clock,
    ) -> None:
        requests: list[tuple[str, str]] = []
        waiting = {'id': _PREDECESSOR, 'status': status, 'handled_at': None}
        patched_http_client.set_handler(
            _plan_step_server([httpx.Response(200, json=waiting)], requests)
        )

        body = _held(
            await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS),
            reads_again=status != 'awaiting_purpose',
        )

        assert body['previous_command'] == {
            'command_id': _PREDECESSOR,
            'status': status,
            'finished': False,
        }
        assert next_action in str(body['next_action'])
        assert len(_one_submission(requests)) == 1
        assert fake_clock.sleeps == []

    @pytest.mark.parametrize(
        ('tool', 'arguments', 'read'),
        [
            ('execute_command', {}, httpx.Response(200, json=_RUNNING)),
            ('execute_command', {'wait': False}, httpx.Response(200, json=_RUNNING)),
            (
                'execute_command',
                {},
                httpx.Response(403, json={'code': 'permission_denied'}),
            ),
            (
                'execute_command',
                {},
                httpx.Response(
                    200,
                    json={
                        'id': _PREDECESSOR,
                        'status': 'awaiting_purpose',
                        'handled_at': None,
                    },
                ),
            ),
            (
                'execute_command',
                {},
                httpx.Response(
                    200,
                    json={
                        'id': _PREDECESSOR,
                        'status': 'awaiting_approval',
                        'handled_at': None,
                    },
                ),
            ),
            (
                'execute_command',
                {},
                httpx.Response(
                    200,
                    json={
                        'id': _PREDECESSOR,
                        'status': 'awaiting_approval',
                        'approval_lane': 'assignee',
                        'handled_at': None,
                    },
                ),
            ),
            (
                'execute_command_multi_server',
                {'server_ids': [_REFUSAL_SERVER_ID]},
                httpx.Response(200, json=_RUNNING),
            ),
        ],
        ids=[
            'running',
            'no-wait',
            'unreadable',
            'purpose',
            'approval',
            'assignee',
            'batch',
        ],
    )
    async def test_the_next_action_before_the_previous_steps_result(
        self,
        tool: str,
        arguments: ToolPayload,
        read: httpx.Response,
        patched_http_client,
        mock_token_for_integration,
        fake_clock,
    ) -> None:
        patched_http_client.set_handler(_plan_step_server([read], []))
        call = {**_COMMAND_ARGUMENTS, **arguments}
        if 'server_ids' in call:
            del call['server_id']

        result = _structured(await mcp.call_tool(tool, call))

        if 'server_ids' in call:
            entries = result['deploy_shell_results']
            assert isinstance(entries, dict)
            result = entries[_REFUSAL_SERVER_ID]
        assert result['status'] == 'held'
        next_action = str(result['next_action'])
        assert 'send this command again only if it succeeded' in next_action
        assert 'If it failed or never ran, tell the user' in next_action

    async def test_an_unreadable_previous_step_keeps_the_held_result(
        self, patched_http_client, mock_token_for_integration, fake_clock
    ) -> None:
        requests: list[tuple[str, str]] = []
        patched_http_client.set_handler(
            _plan_step_server(
                [httpx.Response(403, json={'code': 'permission_denied'})], requests
            )
        )

        body = _held(await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS))

        assert body['previous_command'] == {'command_id': _PREDECESSOR}
        assert 'could not be read' in str(body['message'])
        assert len(_one_submission(requests)) == 1

    @pytest.mark.parametrize('code', ['agent_blocked', 'workspace_agents_blocked'])
    async def test_a_read_refused_with_a_stop_step_is_the_result(
        self, code: str, patched_http_client, mock_token_for_integration, fake_clock
    ) -> None:
        requests: list[tuple[str, str]] = []
        refusal = {
            'code': code,
            'decision': 'denied',
            'reason_class': 'blocked',
            'next_step': {'kind': 'stop'},
        }
        patched_http_client.set_handler(
            _plan_step_server([httpx.Response(403, json=refusal)], requests)
        )

        result = _structured(await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS))

        assert result['status'] == 'error'
        assert result['error_code'] == code
        assert result['next_step'] == {'kind': 'stop'}
        assert {'previous_command', 'next_tool_call', 'command_id'}.isdisjoint(result)
        assert len(_one_submission(requests)) == 1

    async def test_a_slow_read_ends_with_the_wait(
        self, patched_http_client, mock_token_for_integration
    ) -> None:
        reads: list[str] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            if request.method == 'GET':
                reads.append(request.url.path)
                await asyncio.Event().wait()
            return httpx.Response(409, json=_PLAN_STEP_WAITING)

        patched_http_client.set_handler(handler)

        async with asyncio.timeout(5):
            body = _held(
                await mcp.call_tool(
                    'execute_command', {**_COMMAND_ARGUMENTS, 'timeout': 1}
                )
            )

        assert body['previous_command'] == {'command_id': _PREDECESSOR}
        assert reads == [_PREDECESSOR_PATH]
        assert 'check_command_status' in str(body['next_action'])

    async def test_a_previous_step_its_assignee_must_confirm_says_so(
        self, patched_http_client, mock_token_for_integration, fake_clock
    ) -> None:
        waiting = {
            'id': _PREDECESSOR,
            'status': 'awaiting_approval',
            'approval_lane': 'assignee',
            'handled_at': None,
        }
        patched_http_client.set_handler(
            _plan_step_server([httpx.Response(200, json=waiting)], [])
        )

        body = _held(await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS))

        assert body['previous_command'] == {
            'command_id': _PREDECESSOR,
            'status': 'awaiting_approval',
            'finished': False,
            'approval_lane': 'assignee',
        }
        next_action = str(body['next_action'])
        assert 'must confirm the previous step themselves' in next_action
        assert 'you cannot confirm it' in next_action
        assert fake_clock.sleeps == []

    @pytest.mark.parametrize(
        ('session', 'says', 'sends_later'),
        [
            ('paused', 'Only a person can resume', True),
            ('revoked', 'The Work Session has ended', False),
        ],
    )
    async def test_stops_when_the_work_session_is_paused(
        self,
        session: str,
        says: str,
        sends_later: bool,
        patched_http_client,
        mock_token_for_integration,
        fake_clock,
    ) -> None:
        requests: list[tuple[str, str]] = []
        queued = {
            'id': _PREDECESSOR,
            'status': 'queued',
            'handled_at': None,
            'work_session_paused': True,
            'work_session': {'id': _REFUSAL_SERVER_ID, 'status': session},
        }
        patched_http_client.set_handler(
            _plan_step_server([httpx.Response(200, json=queued)], requests)
        )

        body = _held(
            await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS),
            reads_again=False,
        )

        assert body['previous_command'] == {
            'command_id': _PREDECESSOR,
            'status': 'queued',
            'finished': False,
        }
        assert body['work_session_status'] == session
        assert session in str(body['message'])
        next_action = str(body['next_action'])
        assert says in next_action
        assert ('send this command again only if' in next_action) is sends_later
        assert len(_one_submission(requests)) == 1
        assert fake_clock.sleeps == []

    @pytest.mark.parametrize(
        ('session', 'command', 'says'),
        [
            ('paused', _RUNNING, 'Only a person can resume'),
            ('revoked', _RUNNING, 'The Work Session has ended'),
            (
                'completed',
                {
                    'id': _PREDECESSOR,
                    'status': 'success',
                    'handled_at': '2026-12-14T10:00:02Z',
                    'success': True,
                    'exit_code': 0,
                },
                'The Work Session has ended',
            ),
        ],
    )
    async def test_a_stopped_session_is_read_without_a_pause_marker(
        self,
        session: str,
        command: ToolPayload,
        says: str,
        patched_http_client,
        mock_token_for_integration,
        fake_clock,
    ) -> None:
        requests: list[tuple[str, str]] = []
        row = {**command, 'work_session': {'id': _REFUSAL_SERVER_ID, 'status': session}}
        patched_http_client.set_handler(
            _plan_step_server([httpx.Response(200, json=row)], requests)
        )

        body = _held(
            await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS),
            reads_again=False,
        )

        assert body['work_session_status'] == session
        assert 'work_session_paused' not in body
        assert session in str(body['message'])
        next_action = str(body['next_action'])
        assert says in next_action
        assert 'Send this command again only if' not in next_action
        assert len(_one_submission(requests)) == 1
        assert fake_clock.sleeps == []

    async def test_a_cancelled_previous_step_names_the_ended_session(
        self, patched_http_client, mock_token_for_integration, fake_clock
    ) -> None:
        row = {
            'id': _PREDECESSOR,
            'status': 'cancelled',
            'handled_at': None,
            'work_session': {'id': _REFUSAL_SERVER_ID, 'status': 'revoked'},
        }
        patched_http_client.set_handler(
            _plan_step_server([httpx.Response(200, json=row)], [])
        )

        body = _held(
            await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS),
            reads_again=False,
        )

        message = str(body['message'])
        assert 'ended as cancelled without running' in message
        assert 'The Work Session is revoked' in message
        assert 'records a Work Session pause' not in message

    async def test_a_session_read_cut_off_by_the_wait_keeps_the_held_result(
        self, patched_http_client, mock_token_for_integration
    ) -> None:
        reads: list[str] = []
        row = {
            **_RUNNING,
            'work_session_paused': True,
            'work_session_id': _REFUSAL_SERVER_ID,
        }

        async def handler(request: httpx.Request) -> httpx.Response:
            if request.method == 'POST':
                return httpx.Response(409, json=_PLAN_STEP_WAITING)
            reads.append(request.url.path)
            if request.url.path != _PREDECESSOR_PATH:
                await asyncio.Event().wait()
            return httpx.Response(200, json=row)

        patched_http_client.set_handler(handler)

        async with asyncio.timeout(5):
            body = _held(
                await mcp.call_tool(
                    'execute_command', {**_COMMAND_ARGUMENTS, 'timeout': 1}
                )
            )

        assert reads == [
            _PREDECESSOR_PATH,
            f'/api/work-sessions/sessions/{_REFUSAL_SERVER_ID}/',
        ]
        assert body['previous_command'] == {
            'command_id': _PREDECESSOR,
            'status': 'running',
            'finished': False,
        }

    async def test_a_past_pause_does_not_end_the_wait(
        self, patched_http_client, mock_token_for_integration, fake_clock
    ) -> None:
        resumed = {
            **_RUNNING,
            'work_session_paused': True,
            'work_session': {'id': _REFUSAL_SERVER_ID, 'status': 'active'},
        }
        finished = {
            'id': _PREDECESSOR,
            'status': 'success',
            'handled_at': '2026-12-14T10:00:02Z',
            'success': True,
            'exit_code': 0,
        }
        patched_http_client.set_handler(
            _plan_step_server(
                [httpx.Response(200, json=resumed), httpx.Response(200, json=finished)],
                [],
            )
        )

        body = _held(
            await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS),
            reads_again=False,
        )

        assert body['previous_command'] == {
            'command_id': _PREDECESSOR,
            'status': 'success',
            'finished': True,
            'exit_code': 0,
        }
        assert 'work_session_status' not in body
        assert fake_clock.sleeps == [1]

    @pytest.mark.parametrize(
        ('session', 'again'),
        [
            ('paused', 'send this command again only if'),
            ('expired', 'do not send this command again in this session'),
        ],
    )
    async def test_a_stopped_session_speaks_of_the_command_that_was_not_created(
        self,
        session: str,
        again: str,
        patched_http_client,
        mock_token_for_integration,
        fake_clock,
    ) -> None:
        running = {
            **_RUNNING,
            'work_session': {'id': _REFUSAL_SERVER_ID, 'status': session},
        }
        patched_http_client.set_handler(
            _plan_step_server([httpx.Response(200, json=running)], [])
        )

        body = _held(
            await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS),
            reads_again=False,
        )

        assert f'The Work Session is {session}.' in str(body['message'])
        assert 'Command status is' not in str(body['message'])
        assert again in str(body['next_action'])

    async def test_a_session_neither_paused_nor_ended_keeps_the_commands_state(
        self, patched_http_client, mock_token_for_integration, fake_clock
    ) -> None:
        running = {
            **_RUNNING,
            'work_session_paused': True,
            'work_session': {'id': _REFUSAL_SERVER_ID, 'status': 'approved'},
        }
        patched_http_client.set_handler(
            _plan_step_server([httpx.Response(200, json=running)], [])
        )

        body = _held(await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS))

        assert body['work_session_status'] == 'approved'
        assert 'had not finished after 60 seconds' in str(body['message'])

    async def test_a_paused_session_keeps_what_the_previous_step_waits_for(
        self, patched_http_client, mock_token_for_integration, fake_clock
    ) -> None:
        waiting = {
            'id': _PREDECESSOR,
            'status': 'awaiting_approval',
            'handled_at': None,
            'work_session_paused': True,
            'work_session': {'id': _REFUSAL_SERVER_ID, 'status': 'paused'},
        }
        patched_http_client.set_handler(
            _plan_step_server([httpx.Response(200, json=waiting)], [])
        )

        body = _held(
            await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS),
            reads_again=False,
        )

        next_action = str(body['next_action'])
        assert 'Only a person can resume' in next_action
        assert 'A person must approve the previous step' in next_action

    @pytest.mark.parametrize(
        ('row', 'session', 'says', 'next_actions'),
        [
            (
                {'status': 'rejected', 'success': False},
                'paused',
                ('ended as rejected without running', 'The Work Session is paused.'),
                ('Only a person can resume', 'The previous step did not run'),
            ),
            (
                {'status': 'rejected', 'success': False},
                'revoked',
                ('ended as rejected without running', 'The Work Session is revoked'),
                ('The Work Session has ended',),
            ),
            (
                {'status': 'cancelled', 'success': None},
                'paused',
                ('ended as cancelled without running', 'The Work Session is paused.'),
                ('The previous step did not run',),
            ),
            (
                {'status': 'success', 'success': True, 'exit_code': 0},
                'paused',
                ('finished with exit code 0', 'The Work Session is paused.'),
                ('Only a person can resume', 'still the step to run'),
            ),
        ],
    )
    async def test_a_settled_previous_step_also_reports_the_pause(
        self,
        row: dict[str, object],
        session: str,
        says: tuple[str, ...],
        next_actions: tuple[str, ...],
        patched_http_client,
        mock_token_for_integration,
        fake_clock,
    ) -> None:
        settled = {
            'id': _PREDECESSOR,
            'handled_at': '2026-12-14T10:00:02Z',
            'work_session_paused': True,
            'work_session': {'id': _REFUSAL_SERVER_ID, 'status': session},
            **row,
        }
        patched_http_client.set_handler(
            _plan_step_server([httpx.Response(200, json=settled)], [])
        )

        body = _held(
            await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS),
            reads_again=False,
        )

        assert body['work_session_status'] == session
        for part in says:
            assert part in str(body['message'])
        for part in next_actions:
            assert part in str(body['next_action'])
        assert fake_clock.sleeps == []

    async def test_wait_false_returns_without_reading_the_previous_step(
        self, patched_http_client, mock_token_for_integration, fake_clock
    ) -> None:
        requests: list[tuple[str, str]] = []
        patched_http_client.set_handler(
            _plan_step_server([httpx.Response(200, json=_RUNNING)], requests)
        )

        body = _held(
            await mcp.call_tool(
                'execute_command', {**_COMMAND_ARGUMENTS, 'wait': False}
            )
        )

        assert body['previous_command'] == {'command_id': _PREDECESSOR}
        assert _one_submission(requests) == []

    @pytest.mark.parametrize('parallel', [True, False])
    async def test_a_batch_entry_is_held_without_waiting(
        self, parallel: bool, patched_http_client, mock_token_for_integration
    ) -> None:
        requests: list[tuple[str, str]] = []
        patched_http_client.set_handler(
            _plan_step_server([httpx.Response(200, json=_RUNNING)], requests)
        )
        arguments = {k: v for k, v in _COMMAND_ARGUMENTS.items() if k != 'server_id'}

        result = _structured(
            await mcp.call_tool(
                'execute_command_multi_server',
                {
                    **arguments,
                    'server_ids': [_REFUSAL_SERVER_ID],
                    'parallel': parallel,
                },
            )
        )

        entries = result['deploy_shell_results']
        assert isinstance(entries, dict)
        entry = entries[_REFUSAL_SERVER_ID]
        assert entry['status'] == 'held'
        assert entry['code'] == 'command_execution_plan_step_waiting'
        assert entry['previous_command'] == {'command_id': _PREDECESSOR}
        assert entry['next_tool_call'] == _NEXT_TOOL_CALL
        assert 'error_code' not in entry
        assert (result['successful_count'], result['failed_count']) == (0, 1)
        assert requests == [('POST', '/api/events/commands/')]

    @pytest.mark.parametrize(
        'body',
        [
            {k: v for k, v in _PLAN_STEP_WAITING.items() if k != 'decision'},
            {**_PLAN_STEP_WAITING, 'decision': 'denied'},
        ],
        ids=['no-decision', 'other-decision'],
    )
    async def test_a_conflict_the_server_does_not_hold_is_not_waited_on(
        self,
        body: ToolPayload,
        patched_http_client,
        mock_token_for_integration,
    ) -> None:
        requests: list[tuple[str, str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append((request.method, request.url.path))
            return httpx.Response(409, json=body)

        patched_http_client.set_handler(handler)

        result = _structured(await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS))

        assert result['status'] == 'error'
        assert result['error_code'] == 'command_execution_plan_step_waiting'
        assert result['next_tool_call'] == _NEXT_TOOL_CALL
        assert 'previous_command' not in result
        assert requests == [('POST', '/api/events/commands/')]

    async def test_an_unrelated_conflict_keeps_its_plain_error(
        self, patched_http_client, mock_token_for_integration
    ) -> None:
        requests: list[tuple[str, str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append((request.method, request.url.path))
            return httpx.Response(409, json={'code': 'command_conflict'})

        patched_http_client.set_handler(handler)

        result = await mcp.call_tool('execute_command', _COMMAND_ARGUMENTS)

        _assert_wire_result(
            result,
            {
                **_COMMAND_FAILURE,
                'status_code': 409,
                'error_code': 'command_conflict',
            },
        )
        assert requests == [('POST', '/api/events/commands/')]


class TestPublishedSchema:
    """Every test above awaits the coroutine directly and never reaches the
    pydantic validation the SDK puts in front of it. These go through ``mcp``.
    """

    async def test_no_tool_publishes_a_catch_all_parameter(self):
        functions = _tool_functions()
        tools = await mcp.list_tools()

        assert len(tools) >= len(functions), (
            f'registration looks broken: {len(tools)} tools for '
            f'{len(functions)} decorated functions'
        )
        unresolved = sorted(t.name for t in tools if t.name not in functions)
        assert not unresolved, f'no backing function found for: {unresolved}'

        leaking = {}
        for tool in tools:
            signature = inspect.signature(inspect.unwrap(functions[tool.name]))
            catch_alls = {
                p.name
                for p in signature.parameters.values()
                if p.kind is inspect.Parameter.VAR_KEYWORD
            }
            published = catch_alls & set(tool.input_schema.get('properties', {}))
            if published:
                leaking[tool.name] = sorted(published)

        assert not leaking, (
            f'These publish the token-injection catch-all as a client-facing '
            f'field: {leaking}'
        )

    async def test_the_documented_arguments_survive_the_filter(self):
        _tool_functions()
        schemas = {t.name: t.input_schema for t in await mcp.list_tools()}

        assert set(schemas['list_servers']['properties']) == {
            'workspace',
            'region',
            'page',
            'page_size',
            'tags',
        }
        assert schemas['list_servers']['required'] == ['workspace']
        # kwargs was the only required field list_workspaces had, so the whole
        # key is gone from its schema rather than just the one entry.
        assert set(schemas['list_workspaces']['properties']) == {'region'}
        assert 'required' not in schemas['list_workspaces']

    async def test_call_tool_takes_the_documented_arguments_alone(
        self, patched_http_client, mock_token_for_integration, sample_api_responses
    ):
        servers_payload = sample_api_responses()['servers_list']

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(HTTPStatus.OK, json=servers_payload)

        patched_http_client.set_handler(handler)

        structured = _structured(
            await mcp.call_tool(
                'list_servers', {'workspace': 'testworkspace', 'region': 'ap1'}
            )
        )
        assert structured['status'] == 'success'

        # The workaround the broken schema forced on clients still goes through:
        # The SDK's argument model leaves pydantic's extra='ignore' in place.
        with_workaround = _structured(
            await mcp.call_tool(
                'list_servers',
                {'workspace': 'testworkspace', 'region': 'ap1', 'kwargs': ''},
            )
        )
        assert with_workaround['status'] == 'success'

    async def test_call_tool_with_no_arguments(self):
        """The shape #211 was reported as: list_workspaces has no required field."""
        structured = _structured(await mcp.call_tool('list_workspaces', {}))

        assert structured['status'] == 'success'

    async def test_every_tool_advertises_the_served_regions_as_optional(self):
        # Given every registered tool's schema
        _tool_functions()
        schemas = {t.name: t.input_schema for t in await mcp.list_tools()}

        # When collecting each region property
        regions = {
            name: (s['properties']['region'], s.get('required', []))
            for name, s in schemas.items()
            if 'region' in s.get('properties', {})
        }

        # Then each offers ap1/us1 as optional, described by what an omission means
        def expected(name: str) -> dict[str, object]:
            return {
                'anyOf': [{'enum': ['ap1', 'us1'], 'type': 'string'}, {'type': 'null'}],
                'default': None,
                'description': ALL_REGIONS_DESCRIPTION
                if name == 'list_workspaces'
                else REGION_DESCRIPTION,
                'title': 'Region',
            }

        assert set(schemas) - set(regions) == {'health_check'}  # answers before any JWT
        assert not {
            name: schema
            for name, (schema, required) in regions.items()
            if schema != expected(name) or 'region' in required
        }

    async def test_region_description_says_what_an_omitted_region_means(self):
        # Given every registered tool
        _tool_functions()
        tools = {t.name: t for t in await mcp.list_tools()}

        # When reading list_servers' and list_workspaces' region properties
        scoped = tools['list_servers'].input_schema['properties']['region']
        unscoped = tools['list_workspaces'].input_schema['properties']['region']

        # Then one names both sources and the failure, the other every region,
        # and no tool description restates the rule
        for phrase in ('JWT', 'token.json', 'cannot be determined'):
            assert phrase in scoped['description']
        assert 'every region' in unscoped['description']
        assert not [
            name
            for name, t in tools.items()
            for phrase in ("workspace's region", 'cannot be determined')
            if phrase in (t.description or '')
        ]

    async def test_every_server_id_says_uuid_never_a_name(self):
        # Given every registered tool
        _tool_functions()
        tools = await mcp.list_tools()

        # When collecting each server_id property and whether it is required
        server_ids = {
            t.name: (
                t.input_schema['properties']['server_id'],
                'server_id' in t.input_schema.get('required', []),
            )
            for t in tools
            if 'server_id' in t.input_schema.get('properties', {})
        }

        # Then every one carries the rule, an optional one stays nullable,
        # and no tool description restates the rule
        assert {'get_server', 'execute_command', 'list_alerts'} <= set(server_ids)
        assert not {
            name: prop
            for name, (prop, _) in server_ids.items()
            if prop.get('description') != SERVER_ID_DESCRIPTION
        }
        assert server_ids['list_alerts'][1] is False
        assert not [
            name
            for name, (prop, required) in server_ids.items()
            if not required and {'type': 'null'} not in prop.get('anyOf', [])
        ]
        published = server_ids['get_server'][0]['description']
        assert 'never a server name' in published
        assert 'list_servers' in published
        assert not [
            t.name for t in tools if 'never a server name' in (t.description or '')
        ]

    async def test_every_work_session_id_carries_audit_gate_and_fallback(self):
        # Given every registered tool
        _tool_functions()
        tools = await mcp.list_tools()

        # When collecting the tools that take work_session_id
        carriers = {
            t.name: (
                t.input_schema['properties']['work_session_id'],
                t.description or '',
            )
            for t in tools
            if 'work_session_id' in t.input_schema.get('properties', {})
        }

        # Then the parameter carries the rule and the tool description drops it
        assert {'execute_command', 'execute_file', 'webftp_session_create'} <= set(
            carriers
        )
        assert not {
            name: prop
            for name, (prop, _) in carriers.items()
            if prop.get('description') != WORK_SESSION_ID_DESCRIPTION
        }
        published = carriers['execute_command'][0]['description']
        for phrase in ('audit', 'MCP OAuth', 'ALPACON_WORK_SESSION', 'explicit'):
            assert phrase in published
        assert not [
            name
            for name, (_, text) in carriers.items()
            for phrase in (
                'for audit',
                'MCP OAuth',
                'browser-based',
                'ALPACON_WORK_SESSION',
            )
            if phrase in text
        ]

    async def test_every_workspace_names_where_the_value_comes_from(self):
        # Given every registered tool
        _tool_functions()
        tools = await mcp.list_tools()

        # When collecting each workspace property
        carriers = {
            t.name: t.input_schema['properties']['workspace']
            for t in tools
            if 'workspace' in t.input_schema.get('properties', {})
        }

        # Then every one carries the rule, and list_workspaces takes none
        assert {'get_server', 'execute_command', 'list_alerts'} <= set(carriers)
        assert not {
            name: prop
            for name, prop in carriers.items()
            if prop.get('description') != WORKSPACE_DESCRIPTION
        }
        assert 'list_workspaces' not in carriers
        assert 'list_workspaces' in WORKSPACE_DESCRIPTION
        assert not [
            t.name for t in tools if WORKSPACE_DESCRIPTION in (t.description or '')
        ]

    async def test_every_servers_list_says_uuid_never_a_name(self):
        # Given every registered tool
        _tool_functions()
        tools = await mcp.list_tools()

        # When collecting each servers and server_ids property
        carriers = {
            (t.name, key): (t.input_schema['properties'][key], t.description or '')
            for t in tools
            for key in ('servers', 'server_ids')
            if key in t.input_schema.get('properties', {})
        }

        # Then every one carries the rule, an optional one stays nullable, and
        # no tool description restates it
        assert {
            ('work_session_create', 'servers'),
            ('execute_command_multi_server', 'server_ids'),
            ('preview_alert_rule', 'servers'),
        } <= set(carriers)
        assert not {
            key: prop
            for key, (prop, _) in carriers.items()
            if prop.get('description') != SERVER_IDS_DESCRIPTION
        }
        assert {'type': 'null'} in carriers[('preview_alert_rule', 'servers')][0][
            'anyOf'
        ]
        assert 'never server names' in SERVER_IDS_DESCRIPTION
        assert 'list_servers' in SERVER_IDS_DESCRIPTION
        assert not [
            key
            for key, (_, text) in carriers.items()
            if 'server UUIDs' in text or 'never server names' in text
        ]

    async def test_every_session_id_says_work_session_uuid(self):
        # Given every registered tool
        _tool_functions()
        tools = await mcp.list_tools()

        # When collecting each session_id property
        carriers = {
            t.name: (t.input_schema['properties']['session_id'], t.description or '')
            for t in tools
            if 'session_id' in t.input_schema.get('properties', {})
        }

        # Then all eight work_session_* tools carry it and no description restates it
        assert len(carriers) == 8
        assert all(name.startswith('work_session_') for name in carriers)
        assert not {
            name: prop
            for name, (prop, _) in carriers.items()
            if prop.get('description') != SESSION_ID_DESCRIPTION
        }
        assert 'Work Session UUID' in SESSION_ID_DESCRIPTION
        assert not [
            name for name, (_, text) in carriers.items() if 'Work Session UUID' in text
        ]

    @pytest.mark.parametrize('region', ['dev', '', 'AP1'])
    async def test_call_tool_refuses_a_region_outside_the_served_set(
        self, region, patched_http_client, mock_token_for_integration
    ):
        sent: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(request)
            return httpx.Response(HTTPStatus.OK, json={})

        patched_http_client.set_handler(handler)

        with pytest.raises(ToolError, match="region\n  Input should be 'ap1' or 'us1'"):
            await mcp.call_tool(
                'list_servers', {'workspace': 'testworkspace', 'region': region}
            )

        assert not sent

    async def test_call_tool_resolves_an_omitted_region(
        self, patched_http_client, mock_token_for_integration, sample_api_responses
    ):
        servers_payload = sample_api_responses()['servers_list']
        hosts: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            hosts.append(request.url.host)
            return httpx.Response(HTTPStatus.OK, json=servers_payload)

        patched_http_client.set_handler(handler)

        structured = _structured(
            await mcp.call_tool('list_servers', {'workspace': 'testworkspace'})
        )

        assert structured['status'] == 'success'
        assert hosts == ['testworkspace.ap1.alpacon.io']


def _list_servers_under(deployment: str) -> MCPServer[None]:
    """list_servers re-decorated as an import under ALPACON_MCP_ENV=deployment would,
    on a server of its own so the shared one stays as is."""
    with patch.dict('os.environ', {'ALPACON_MCP_ENV': deployment}):
        tool = decorators.with_logging(
            decorators.with_token_validation(
                decorators.with_error_handling(inspect.unwrap(list_servers))
            )
        )
    server: MCPServer[None] = MCPServer('dev-region-test')
    server.tool(name='list_servers')(tool)
    return server


async def _region_enum(server: MCPServer[None]) -> object:
    tools = {t.name: t for t in await server.list_tools()}
    return tools['list_servers'].input_schema['properties']['region']['anyOf'][0][
        'enum'
    ]


@pytest.fixture
def dev_region_server() -> MCPServer[None]:
    return _list_servers_under('staging')


class TestDevRegionDeployment:
    @pytest.mark.parametrize('deployment', ['staging', 'dev', 'STAGING', ' dev '])
    async def test_staging_or_dev_deployment_offers_dev(self, deployment):
        assert await _region_enum(_list_servers_under(deployment)) == [
            'ap1',
            'us1',
            'dev',
        ]

    @pytest.mark.parametrize('deployment', ['', 'prod', 'production', 'development'])
    async def test_any_other_deployment_offers_the_served_regions_only(
        self, deployment
    ):
        assert await _region_enum(_list_servers_under(deployment)) == ['ap1', 'us1']

    async def test_call_tool_sends_region_dev_to_the_dev_host(
        self,
        dev_region_server,
        patched_http_client,
        mock_token_for_integration,
        sample_api_responses,
    ):
        # Given a dev deployment answering the server list
        servers_payload = sample_api_responses()['servers_list']
        hosts: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            hosts.append(request.url.host)
            return httpx.Response(HTTPStatus.OK, json=servers_payload)

        patched_http_client.set_handler(handler)

        # When a client passes region=dev, as list_workspaces reported it
        structured = _structured(
            await dev_region_server.call_tool(
                'list_servers', {'workspace': 'testworkspace', 'region': 'dev'}
            )
        )

        # Then the call reaches the dev host
        assert structured['status'] == 'success'
        assert hosts == ['testworkspace.dev.alpacon.io']

    @pytest.mark.parametrize('region', ['', 'AP1', 'DEV'])
    async def test_call_tool_still_refuses_a_region_outside_the_accepted_set(
        self, region, dev_region_server, patched_http_client, mock_token_for_integration
    ):
        # Given a dev deployment recording every request
        sent: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(request)
            return httpx.Response(HTTPStatus.OK, json={})

        patched_http_client.set_handler(handler)

        # When a client passes a region the schema does not list
        with pytest.raises(ToolError, match="Input should be 'ap1', 'us1' or 'dev'"):
            await dev_region_server.call_tool(
                'list_servers', {'workspace': 'testworkspace', 'region': region}
            )

        # Then nothing is sent
        assert not sent


class TestLoggedParameterSurface:
    """The entry log keeps an argument's value only if its name is in
    _LOGGED_VERBATIM_KEYS; others keep the key and log type and size.
    """

    # Reviewed out of the verbatim set: a value here can carry a credential
    # or text a person wrote, and the log keeps its size alone (#311).
    NEVER_VERBATIM = frozenset(
        {
            'command',
            'commands',
            'search',
            'search_query',
            'groupname_filter',
            'username_filter',
            'tag',
            'notify_email',
            'token',
            'password',
            'secret',
            'key',
            'content',
            'data',
            'file_content',
            'description',
            'purpose',
            'reason',
            'requested_reason',
            'url',
            'front_url',
            'package_proxy',
            'email',
            'env',
            'args',
        }
    )

    @staticmethod
    def _declared_parameters() -> dict[str, set[str]]:
        """Every parameter on the tool surface, mapped to the tools declaring it."""
        declared: dict[str, set[str]] = {}
        for name, func in _tool_functions().items():
            for parameter in inspect.signature(
                inspect.unwrap(func)
            ).parameters.values():
                if parameter.kind is inspect.Parameter.VAR_KEYWORD:
                    continue
                declared.setdefault(parameter.name, set()).add(name)
        return declared

    async def test_no_credential_bearing_name_is_verbatim(self):
        overlap = decorators._LOGGED_VERBATIM_KEYS & self.NEVER_VERBATIM
        assert not overlap, (
            f'These can carry a credential or free text and must be logged by '
            f'size: {sorted(overlap)}'
        )

    async def test_the_verbatim_set_is_current(self):
        stale = decorators._LOGGED_VERBATIM_KEYS - set(self._declared_parameters())
        assert not stale, (
            f'No tool declares these any more; drop them from '
            f'_LOGGED_VERBATIM_KEYS: {sorted(stale)}'
        )


class TestCatchAllForwarding:
    """Pins, at any log level, that no tool forwards its own **kwargs (#211).
    with_logging catches it only while INFO is on; the catch-all holds the credential.
    """

    async def test_no_tool_forwards_its_catch_all_to_another_tool(self):
        tool_names = set(_tool_functions())

        offenders = set()
        for imported in _tool_modules():
            tree = ast.parse(inspect.getsource(imported))
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                catch_all = node.args.kwarg
                if catch_all is None:
                    continue
                for call in ast.walk(node):
                    if not isinstance(call, ast.Call):
                        continue
                    callee = getattr(call.func, 'id', None) or getattr(
                        call.func, 'attr', None
                    )
                    if callee not in tool_names:
                        continue
                    if any(
                        keyword.arg is None
                        and isinstance(keyword.value, ast.Name)
                        and keyword.value.id == catch_all.arg
                        for keyword in call.keywords
                    ):
                        offenders.add(
                            f'{imported.__name__}.{node.name} -> {callee} '
                            f'(line {call.lineno})'
                        )

        assert not offenders, (
            f'These forward their own catch-all, which holds the resolved '
            f'credential, into another tool: {sorted(offenders)}'
        )
