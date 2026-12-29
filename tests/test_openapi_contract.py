import asyncio
import importlib
import json
from copy import deepcopy
from inspect import signature
from pathlib import Path
from typing import cast
from unittest.mock import AsyncMock
from urllib.parse import urlsplit

import httpx
import pytest
from mcp.types import CallToolResult, Tool

from scripts import refresh_openapi_snapshot
from scripts.refresh_openapi_snapshot import body_options, reduce_paths
from server import TOOLS_PACKAGE, _modules_to_load, mcp
from tests.conftest import VALID_SERVER_ID, work_session_body
from tests.contract.openapi import Contract, Mismatch, Request
from tests.contract.request_items import item_errors
from utils.http_client import AlpaconHTTPClient
from utils.ledger_auth import ledger_authorizer
from utils.types import JsonValue, QueryParams, RequestBody

SNAPSHOT = Path(__file__).with_name('contract') / 'alpacon_openapi_snapshot.json'
TRANSFER_URL = 'https://presigned.example.test/file'
DOWNLOAD_PATH = f'/api/webftp/downloads/{VALID_SERVER_ID}/'
DOWNLOAD_LINK_PATH = f'{DOWNLOAD_PATH}download-link/'
LEDGER_HOST = 'ledger.example.test'
# '-' names the caller's own workspace or user, 'token-install' the registration guide.
PATH_VALUES = {VALID_SERVER_ID, '-', 'token-install'}
FAILURE_HINT = (
    'Fix the request first. If the server is newer than the snapshot, or a tool calls a '
    'new endpoint, refresh it (CONTRIBUTING.md, "Refreshing the Alpacon OpenAPI '
    'snapshot"). Put a sample value a tool rejects in TOOL_VALUES, and a mismatch '
    'verified against the server in KNOWN_MISMATCHES with its reason.'
)
EXCLUDED_TOOLS = {
    'explain_approval_decision': 'Returns local human-approval guidance.',
    'health_check': 'Reports the MCP process and local configuration.',
    'list_workspaces': 'Reads local token configuration or the caller’s JWT claims.',
}


KNOWN_MISMATCHES: dict[Mismatch, tuple[set[str], str]] = {
    (
        'create_iam_group',
        'POST',
        '/api/iam/groups/',
        'required',
        'display_name',
    ): (
        {'minimal'},
        'The create schema requires a display name, which the tool can omit.',
    ),
    (
        'create_registration_token',
        'POST',
        '/api/servers/registration-tokens/',
        'body',
        'description',
    ): ({'full'}, 'The registration-token create serializer has no description field.'),
    (
        'execute_command',
        'POST',
        '/api/events/commands/',
        'body',
        'shell',
    ): (
        {'extra-1', 'full', 'minimal'},
        'The command create serializer no longer exposes shell.',
    ),
    (
        'execute_command_multi_server',
        'POST',
        '/api/events/commands/',
        'body',
        'shell',
    ): ({'full', 'minimal'}, 'The command create serializer no longer exposes shell.'),
    (
        'get_disk_io',
        'GET',
        '/api/metrics/realtime/disk-io/device/',
        'query',
        'server',
    ): (
        {'minimal'},
        'The disk device action reads server from the query but omits it from OpenAPI.',
    ),
    (
        'get_disk_usage',
        'GET',
        '/api/metrics/realtime/disk-usage/device/',
        'query',
        'server',
    ): (
        {'minimal'},
        'The disk device action reads server from the query but omits it from OpenAPI.',
    ),
    (
        'get_registration_guide',
        'POST',
        '/api/servers/registration-methods/{id}/guide/',
        'body',
        'platform',
    ): (
        {'full', 'minimal'},
        "OpenAPI omits the guide action's dynamic request serializer.",
    ),
    (
        'get_registration_guide',
        'POST',
        '/api/servers/registration-methods/{id}/guide/',
        'body',
        'registration_token',
    ): (
        {'full', 'minimal'},
        "OpenAPI omits the guide action's dynamic request serializer.",
    ),
    (
        'get_registration_guide',
        'POST',
        '/api/servers/registration-methods/{id}/guide/',
        'body',
        'server_name',
    ): ({'full'}, "OpenAPI omits the guide action's dynamic request serializer."),
    (
        'get_registration_guide',
        'POST',
        '/api/servers/registration-methods/{id}/guide/',
        'query',
        'response_type',
    ): ({'full', 'minimal'}, "OpenAPI omits the guide action's query serializer."),
    (
        'list_activity_logs',
        'GET',
        '/api/audit/activity/',
        'query',
        'cursor',
    ): ({'full'}, 'OpenAPI omits the Elasticsearch pagination parameters.'),
    (
        'list_activity_logs',
        'GET',
        '/api/audit/activity/',
        'query',
        'page_size',
    ): ({'full'}, 'OpenAPI omits the Elasticsearch pagination parameters.'),
    (
        'list_server_logs',
        'GET',
        '/api/history/logs/',
        'query',
        'cursor',
    ): ({'full'}, 'OpenAPI omits the Elasticsearch pagination parameters.'),
    (
        'list_server_logs',
        'GET',
        '/api/history/logs/',
        'query',
        'page_size',
    ): ({'full'}, 'OpenAPI omits the Elasticsearch pagination parameters.'),
    (
        'list_server_logs',
        'GET',
        '/api/history/logs/',
        'query',
        'server',
    ): ({'full'}, 'OpenAPI omits the host-log Elasticsearch server filter.'),
    (
        'list_webftp_logs',
        'GET',
        '/api/history/webftp-logs/',
        'query',
        'cursor',
    ): ({'full'}, 'OpenAPI omits the Elasticsearch pagination parameters.'),
    (
        'list_webftp_logs',
        'GET',
        '/api/history/webftp-logs/',
        'query',
        'page_size',
    ): ({'full'}, 'OpenAPI omits the Elasticsearch pagination parameters.'),
    (
        'list_webftp_logs',
        'GET',
        '/api/history/webftp-logs/',
        'query',
        'server',
    ): ({'full'}, 'OpenAPI omits the WebFTP log Elasticsearch server filter.'),
    (
        'show_mfa',
        'GET',
        '/api/auth0/mfa/',
        'query',
        'location',
    ): ({'full'}, "OpenAPI omits the MFA link action's query fields."),
    (
        'show_mfa',
        'GET',
        '/api/auth0/mfa/',
        'query',
        'workspace',
    ): ({'full'}, "OpenAPI omits the MFA link action's query fields."),
    (
        'unregister_server',
        'DELETE',
        '/api/servers/servers/{id}/',
        'query',
        'auto',
    ): ({'full', 'minimal'}, 'OpenAPI omits the server delete query serializer.'),
    (
        'unregister_server',
        'DELETE',
        '/api/servers/servers/{id}/',
        'query',
        'purge_provisioned_accounts',
    ): ({'full', 'minimal'}, 'OpenAPI omits the server delete query serializer.'),
    (
        'update_iam_user',
        'PATCH',
        '/api/iam/users/{id}/',
        'body',
        'email',
    ): (
        {'full', 'minimal'},
        'The Auth0 schema omits email from the user update serializer.',
    ),
    (
        'update_server',
        'PATCH',
        '/api/servers/servers/{id}/',
        'body',
        'description',
    ): ({'full'}, 'The server update serializer has no description field.'),
    (
        'update_workspace_preferences',
        'PATCH',
        '/api/workspaces/preferences/{workspace}/',
        'body',
        'billing_email',
    ): (
        {'full'},
        'The serializer omits billing_email when payment service is unavailable.',
    ),
    (
        'work_session_analyze',
        'POST',
        '/api/work-sessions/sessions/{id}/analyze/',
        'query',
        'force',
    ): ({'full'}, 'The analyze action reads force directly from the query.'),
    (
        'work_session_analyze',
        'POST',
        '/api/work-sessions/sessions/{id}/analyze/',
        'required',
        'description',
    ): (
        {'full', 'minimal'},
        'OpenAPI assigns the Work Session create body to the bodyless analyze action.',
    ),
    (
        'work_session_analyze',
        'POST',
        '/api/work-sessions/sessions/{id}/analyze/',
        'required',
        'requester_type',
    ): (
        {'full', 'minimal'},
        'OpenAPI assigns the Work Session create body to the bodyless analyze action.',
    ),
    (
        'work_session_analyze',
        'POST',
        '/api/work-sessions/sessions/{id}/analyze/',
        'required',
        'scopes',
    ): (
        {'full', 'minimal'},
        'OpenAPI assigns the Work Session create body to the bodyless analyze action.',
    ),
    (
        'work_session_close',
        'POST',
        '/api/work-sessions/sessions/{id}/complete/',
        'required',
        'description',
    ): (
        {'full'},
        'OpenAPI assigns the Work Session create body to the bodyless complete action.',
    ),
    (
        'work_session_close',
        'POST',
        '/api/work-sessions/sessions/{id}/complete/',
        'required',
        'requester_type',
    ): (
        {'full'},
        'OpenAPI assigns the Work Session create body to the bodyless complete action.',
    ),
    (
        'work_session_close',
        'POST',
        '/api/work-sessions/sessions/{id}/complete/',
        'required',
        'scopes',
    ): (
        {'full'},
        'OpenAPI assigns the Work Session create body to the bodyless complete action.',
    ),
    (
        'work_session_timeline',
        'GET',
        '/api/work-sessions/sessions/{id}/timeline/',
        'query',
        'include_records',
    ): (
        {'full', 'minimal'},
        'The client still sends this flag for servers that predate cursor paging.',
    ),
    (
        'work_session_update',
        'PATCH',
        '/api/work-sessions/sessions/{id}/',
        'body',
        'sudo_policies',
    ): (
        {'full', 'extra-1'},
        (
            'OpenAPI documents the pending-session update body; only the modification '
            'body of an approved or active session accepts sudo_policies.'
        ),
    ),
}

PLAN_STEP: dict[str, object] = {
    'server': VALID_SERVER_ID,
    'username': 'deploy',
    'line': 'systemctl status nginx',
    'proposed_class': 'read',
}
PLAN_FILE: dict[str, object] = {
    'interpreter': '/bin/sh',
    'path': '/tmp/sample.sh',
    'content': 'true',
    'args': ['sample'],
}

VALUES: dict[str, object] = {
    'execution_plan': [
        PLAN_STEP
        | {'groupname': 'deploy', 'shell': 'system', 'expected_result': 'nginx is up'},
        {
            'server': VALID_SERVER_ID,
            'username': 'deploy',
            'file': PLAN_FILE,
            'proposed_class': 'write',
            'evidence_steps': [0],
        },
    ],
    'sudo_policies': [
        {
            'id': VALID_SERVER_ID,
            'commands': ['systemctl status nginx'],
            'session_authorized': False,
            'reason': 'contract sample',
            'valid_until': '2026-09-02T00:00:00Z',
            'users': [VALID_SERVER_ID],
        },
        {'commands': ['systemctl restart nginx']},
    ],
    'action_type': 'checked',
    'agent_rollout_policy': {'mode': 'latest'},
    'allowed_groups': [VALID_SERVER_ID],
    'billing_email': 'billing@example.test',
    'domain_list': ['host.example.test'],
    'front_url': 'https://example.test',
    'ip_list': ['192.0.2.1'],
    'notify_email': 'admins',
    'role': 'member',
    'service_type': 'automation',
    'target': 'disk-usage',
    'transfer_type': 'download',
    'alert_type': 'cpu',
    'command': 'true',
    'condition': 'gt',
    'content': 'contract sample',
    'device': 'sda',
    'email': 'user@example.test',
    'end_date': '2026-09-01T01:00:00Z',
    'expires_at': '2026-09-02T00:00:00Z',
    'file_content': 'dGVzdA==',
    'interface': 'eth0',
    'interpreter': '/bin/sh',
    'metric_type': 'cpu',
    'path': '/tmp/sample.txt',
    'platform': 'debian',
    'provider': 'custom',
    'region': 'ap1',
    'remote_directory': '/tmp',
    'remote_file_path': '/tmp/sample.txt',
    'remote_paths': ['/tmp/sample.txt'],
    'scheduled_at': '2026-09-01T00:00:00Z',
    'scopes': ['command:execute'],
    'start_date': '2026-09-01T00:00:00Z',
    'status': 'active',
    'url': 'https://webhook.example.test/receiver',
    'valid_from': '2026-09-01T00:00:00Z',
    'valid_until': '2026-09-02T00:00:00Z',
    'workspace': 'contract-test',
}

MINIMAL_FIELDS = {
    'bulk_server_acl': ('api_token_id',),
    'create_command_acl': ('api_token_id',),
    'create_file_acl': ('api_token_id',),
    'create_server_acl': ('api_token_id',),
    'create_sign_request': ('domain_list',),
    'execute_file': ('content',),
    'preview_alert_rule': ('rule_id',),
    'update_alert_rule': ('name',),
    'update_api_token': ('name',),
    'update_certificate_authority': ('default_valid_days',),
    'update_command_acl': ('command',),
    'update_file_acl': ('path',),
    'update_iam_application': ('description',),
    'update_iam_group': ('display_name',),
    'update_iam_user': ('email',),
    'update_rule_override': ('threshold',),
    'update_server': ('name',),
    'update_server_acl': ('server_id',),
    'update_server_note': ('content',),
    'update_webhook': ('name',),
    'update_workspace_preferences': ('language',),
    'webftp_download_file': ('local_file_path',),
    'work_session_update': ('title',),
}
TOOL_VALUES: dict[str, dict[str, object]] = {
    'bulk_server_acl': {'action': 'add', 'service_token_id': None},
    'create_command_acl': {'service_token_id': None},
    'create_file_acl': {'action': 'upload', 'service_token_id': None},
    'create_server_acl': {'service_token_id': None},
    'execute_file': {'read_from_server': False},
    'get_top_servers': {'metric_types': 'cpu,memory,disk_io,traffic'},
    'list_command_acls': {'service_token_id': None},
    'list_file_acls': {'service_token_id': None},
    'list_latest_metrics': {'state': 'stale', 'ordering': '-sampled_at'},
    'list_server_acls': {'service_token_id': None},
    'list_servers': {'tags': ['env:prod']},
    'update_api_token': {'clear_expires_at': False},
    'update_file_acl': {'action': 'upload'},
    'update_server_acl': {'service_token_id': None},
    'work_session_create': {'scopes': ['command']},
    'work_session_preview_update': {'scopes': ['command', 'sudo']},
    'work_session_timeline': {'include_records': None},
    'work_session_update': {
        'scopes': ['command', 'sudo'],
        'sudo_commands': None,
        'sudo_reason': None,
    },
}
EXTRA_VARIANTS: dict[str, list[dict[str, object]]] = {
    'bulk_server_acl': [
        {'action': 'remove', 'api_token_id': None, 'service_token_id': VALID_SERVER_ID}
    ],
    'execute_command': [{'scheduled_at': None, 'run_after': None, 'wait': True}],
    'execute_file': [
        {
            'scheduled_at': None,
            'run_after': None,
            'write_file': False,
            'overwrite': False,
        },
        {
            'read_from_server': True,
            'content': '',
            'write_file': False,
            'overwrite': False,
        },
    ],
    'preview_alert_rule': [{'rule_id': None}],
    'update_api_token': [{'expires_at': None, 'clear_expires_at': True}],
    'webftp_check_status': [{'transfer_type': 'upload'}],
    'webftp_download_file': [{'resource_type': 'folder'}],
    'work_session_update': [
        {
            'sudo_policies': None,
            'sudo_commands': ['systemctl restart nginx'],
            'sudo_reason': 'Reload configuration',
        }
    ],
}


def example_value(name, schema, definitions):
    if '$ref' in schema:
        return example_value(
            name, definitions[schema['$ref'].rsplit('/', 1)[1]], definitions
        )
    if 'const' in schema:
        return schema['const']
    if 'enum' in schema:
        return schema['enum'][0]
    if 'anyOf' in schema:
        branch = next(part for part in schema['anyOf'] if part.get('type') != 'null')
        return example_value(
            name, {**branch, 'default': schema.get('default')}, definitions
        )

    kind = schema['type']
    if kind == 'boolean':
        return schema.get('default') is not True
    if name in VALUES:
        return VALUES[name]
    match kind:
        case 'array':
            return [example_value(name.removesuffix('s'), schema['items'], definitions)]
        case 'object':
            if 'properties' in schema:
                return {
                    key: example_value(key, value, definitions)
                    for key, value in schema['properties'].items()
                }
            return {'EXAMPLE': 'sample'}
        case 'integer' | 'number':
            return max(2, schema.get('minimum', 2))
        case 'string':
            return (
                VALID_SERVER_ID
                if name.endswith('_id') or name == 'server'
                else 'sample'
            )
        case _:
            raise AssertionError(f'No sample for {name}: {schema}')


def argument_variants(name, schema, local_file):
    properties = schema['properties']
    required = set(schema.get('required', ()))
    required.update(MINIMAL_FIELDS.get(name, ()))
    choices = {
        key: example_value(key, value, schema.get('$defs', {}))
        for key, value in properties.items()
    }
    choices.update(TOOL_VALUES.get(name, {}))
    for key in ('local_file_path', 'local_file_paths'):
        if key in properties:
            choices[key] = (
                [str(local_file)] if key.endswith('paths') else str(local_file)
            )

    full = choices
    minimal = {
        key: value
        for key, value in choices.items()
        if key in required or key == 'region'
    }
    variants = (
        [('full', full)] if full == minimal else [('minimal', minimal), ('full', full)]
    )
    variants.extend(
        (f'extra-{index}', full | overrides)
        for index, overrides in enumerate(EXTRA_VARIANTS.get(name, ()), start=1)
    )
    if 'service_token_id' in TOOL_VALUES.get(name, {}) and name != 'bulk_server_acl':
        variants.append(
            (
                'service-token',
                full | {'api_token_id': None, 'service_token_id': VALID_SERVER_ID},
            )
        )
    return [
        (label, {key: value for key, value in variant.items() if key in properties})
        for label, variant in variants
    ]


def canned_response(tool, method, path, params) -> JsonValue:
    if path == '/api/auth0/mfa/':
        return {'mfa_url': 'https://login.example.test/mfa'}
    if path == '/api/auth0/mfa/completion/':
        return {'completed': True}
    if tool == 'get_server_metrics_summary':
        if path == '/api/proc/partitions/':
            return {'results': [{'id': VALID_SERVER_ID, 'mount_points': ['/']}]}
        if path == '/api/proc/interfaces/' and 'page' not in (params or {}):
            return {
                'results': [{'id': VALID_SERVER_ID, 'name': 'eth0', 'is_up': True}],
                'next': 2,
            }
    if path.endswith('/device/'):
        return {'devices': ['sda']}
    if tool.startswith('work_session_') and method != 'GET':
        return cast(JsonValue, work_session_body())
    if tool == 'work_session_update' and method == 'GET':
        return {
            'id': VALID_SERVER_ID,
            'status': 'active',
            'scopes': ['command'],
            'sudo_policies': [],
        }
    if tool == 'work_session_get':
        return cast(JsonValue, work_session_body(id=VALID_SERVER_ID))
    if tool == 'get_approval_request':
        return {'id': VALID_SERVER_ID, 'status': 'approved'}
    if path.startswith('/api/events/commands/'):
        return {
            'id': VALID_SERVER_ID,
            'handled_at': '2026-09-01T00:00:00Z',
            'status': 'success',
            'success': True,
            'result': 'sample',
        }
    if path == '/api/auth/env/':
        return {
            'command_acl_surface': 'ai',
            'auth0': {
                'method': 'auth0',
                'domain': 'login.example.test',
                'client_id': 'sample',
                'schema_name': 'contract-test',
                'workspace_id': VALID_SERVER_ID,
            },
        }
    if path.startswith('/api/webftp/'):
        if path == DOWNLOAD_LINK_PATH:
            return {
                'url': TRANSFER_URL,
                'link_expires_at': '2026-09-01T00:05:00Z',
                'available_until': '2026-09-01T01:00:00Z',
            }
        if method == 'POST' or path == DOWNLOAD_PATH:
            transfer: dict[str, JsonValue] = {
                'id': VALID_SERVER_ID,
                'upload_url': TRANSFER_URL,
                'download_url': TRANSFER_URL,
                'download_link_path': DOWNLOAD_LINK_PATH,
                'command': VALID_SERVER_ID,
            }
            return [transfer] if tool == 'webftp_bulk_upload' else transfer
        return {'count': 0, 'results': [], 'success': True}
    if method == 'GET':
        return {'id': VALID_SERVER_ID, 'count': 0, 'next': None, 'results': []}
    return {'id': VALID_SERVER_ID}


def mismatch_failures(
    observed: set[tuple[Mismatch, str]],
    allowlist: dict[Mismatch, tuple[set[str], str]],
) -> list[str]:
    expected = {
        (mismatch, variant)
        for mismatch, (variants, _) in allowlist.items()
        for variant in variants
    }
    return [
        *(f'Unexpected mismatch: {item!r}' for item in sorted(observed - expected)),
        *(f'Stale mismatch: {item!r}' for item in sorted(expected - observed)),
    ]


@pytest.mark.asyncio
async def test_registered_tools_conform_to_the_tenant_request_contract(
    monkeypatch,
    tmp_path,
    mock_token_manager,
):
    monkeypatch.delenv('ALPACON_MCP_AUTH_ENABLED', raising=False)
    monkeypatch.delenv('ALPACON_WORK_SESSION', raising=False)
    monkeypatch.setenv('ALPACON_MCP_TRANSPORT', 'stdio')
    monkeypatch.setenv('ALPACON_MCP_LEDGER_URL', f'https://{LEDGER_HOST}')
    monkeypatch.delenv('ALPACON_MCP_REMOTE_LEDGER', raising=False)
    monkeypatch.setattr(
        ledger_authorizer,
        'token_for',
        AsyncMock(return_value='ledger.test.token'),
    )
    mock_token_manager.get_token.return_value = 'test.header.signature'
    local_file = tmp_path / 'sample.txt'
    local_file.write_text('sample', encoding='utf-8')
    for module in sorted(_modules_to_load(None, remote_mode=True)):
        importlib.import_module(f'{TOOLS_PACKAGE}.{module}')
    tools: list[Tool] = await mcp.list_tools()
    contract = Contract(
        json.loads(SNAPSHOT.read_text(encoding='utf-8'))['paths'], PATH_VALUES
    )
    mismatches: set[tuple[Mismatch, str]] = set()
    execution_errors = []

    def presigned_response(request):
        assert str(request.url) == TRANSFER_URL, (
            f'Unexpected direct HTTP request: {request.url}'
        )
        return httpx.Response(200, content=b'sample')

    async def presigned_request(self, request):
        return presigned_response(request)

    monkeypatch.setattr(
        httpx.AsyncHTTPTransport, 'handle_async_request', presigned_request
    )
    # Bulk uploads stream each file through a synchronous client.
    monkeypatch.setattr(
        httpx.HTTPTransport,
        'handle_request',
        lambda self, request: presigned_response(request),
    )
    covered = set()
    requests: list[Request] = []
    tool_name = ''

    async def record(
        self,
        method: str,
        url: str,
        token: str | None = None,
        headers: dict[str, str] | None = None,
        json_data: RequestBody | None = None,
        params: QueryParams | None = None,
        timeout: float | None = None,
        *,
        reauth_on_401: bool = True,
    ) -> JsonValue:
        recorded_params: dict[str, object] | None = (
            dict(params) if params is not None else None
        )
        requests.append(
            Request(
                method.upper(),
                url,
                deepcopy(recorded_params),
                deepcopy(json_data),
            )
        )
        address = urlsplit(url)
        if address.hostname == LEDGER_HOST:
            return {'id': VALID_SERVER_ID, 'workspace_id': VALID_SERVER_ID}
        return canned_response(tool_name, method.upper(), address.path, params)

    assert signature(record) == signature(AlpaconHTTPClient.request)
    monkeypatch.setattr(AlpaconHTTPClient, 'request', record)
    for tool in tools:
        tool_name = tool.name
        for variant, arguments in argument_variants(
            tool.name, tool.input_schema, local_file
        ):
            requests.clear()
            try:
                async with asyncio.timeout(2):
                    result = await mcp.call_tool(tool.name, arguments)
            except Exception as exc:
                execution_errors.append(f'{tool.name} [{variant}] {arguments}: {exc!r}')
                continue
            # The ACL ledger has its own contract. Tenant discovery is still checked.
            tenant_requests = [
                request
                for request in requests
                if urlsplit(request.url).hostname != LEDGER_HOST
            ]
            if tool.name in EXCLUDED_TOOLS:
                if requests:
                    execution_errors.append(
                        f'Stale exclusion: {tool.name} [{variant}] made a request'
                    )
                continue
            if not isinstance(result, CallToolResult):
                execution_errors.append(
                    f'{tool.name} [{variant}]: unexpected input request'
                )
                continue
            data = result.structured_content or {}
            if result.is_error or data.get('status') == 'error' or not tenant_requests:
                execution_errors.append(
                    f'{tool.name} [{variant}] {arguments}: {data.get("message", result)}'
                )
            if tenant_requests:
                covered.add(tool.name)
            for request in tenant_requests:
                execution_errors.extend(
                    f'{tool.name} [{variant}]: {error}'
                    for error in item_errors(request.json_data)
                )
                mismatches.update(
                    (mismatch, variant)
                    for mismatch in contract.compare(tool.name, request)
                )

    registered = {tool.name for tool in tools}
    failures = [
        *execution_errors,
        *(
            f'Uncovered tool: {name}'
            for name in sorted(registered - covered - EXCLUDED_TOOLS.keys())
        ),
        *(
            f'Stale exclusion: {name}'
            for name in sorted(EXCLUDED_TOOLS.keys() - registered)
        ),
        *mismatch_failures(mismatches, KNOWN_MISMATCHES),
        *(
            f'Snapshot operation no tool calls, remove it: {method} {path}'
            for method, path in sorted(contract.unused)
        ),
    ]
    assert not failures, '\n'.join(['', *failures, FAILURE_HINT])


@pytest.mark.asyncio
async def test_samples_with_sudo_policies_carry_the_sudo_scope():
    for module in sorted(_modules_to_load(None, remote_mode=True)):
        importlib.import_module(f'{TOOLS_PACKAGE}.{module}')
    samples = [
        (tool.name, variant, arguments)
        for tool in await mcp.list_tools()
        for variant, arguments in argument_variants(
            tool.name, tool.input_schema, 'sample.txt'
        )
        if arguments.get('sudo_policies')
    ]

    assert {name for name, _, _ in samples} == {
        'work_session_preview_update',
        'work_session_update',
    }
    for name, variant, arguments in samples:
        assert 'sudo' in arguments['scopes'], f'{name} [{variant}]'


def test_mismatch_in_an_unlisted_variant_fails_even_when_another_variant_is_allowlisted():
    mismatch = ('sample', 'POST', '/api/items/', 'required', 'name')
    allowlist = {mismatch: ({'minimal'}, 'The minimal call can omit the name.')}
    observed = {(mismatch, 'minimal'), (mismatch, 'full')}

    failures = mismatch_failures(observed, allowlist)

    assert failures == [f'Unexpected mismatch: {(mismatch, "full")!r}']


def test_mismatch_that_disappears_from_only_one_allowlisted_variant_fails():
    mismatch = ('sample', 'POST', '/api/items/', 'required', 'name')
    allowlist = {mismatch: ({'minimal', 'full'}, 'Both calls can omit the name.')}
    observed = {(mismatch, 'minimal')}

    failures = mismatch_failures(observed, allowlist)

    assert failures == [f'Stale mismatch: {(mismatch, "full")!r}']


@pytest.mark.parametrize('keyword', ['oneOf', 'anyOf'])
def test_body_options_merge_common_writable_and_required_fields_into_each_alternative(
    keyword,
):
    schema = {
        'properties': {'name': {}, 'id': {'readOnly': True}},
        'required': ['name', 'id'],
        'allOf': [{'properties': {'owner': {}}, 'required': ['owner']}],
        keyword: [
            {'properties': {'email': {}, 'id': {}}, 'required': ['email', 'id']},
            {'properties': {'phone': {}, 'owner': {'readOnly': True}}},
        ],
    }

    options = body_options({}, schema)

    assert options == [
        {
            'properties': ['email', 'name', 'owner'],
            'required': ['email', 'name', 'owner'],
        },
        {'properties': ['name', 'phone'], 'required': ['name']},
    ]


@pytest.mark.parametrize(
    'method, path',
    [
        ('PATCH', '/api/items/item/detail/'),
        ('POST', '/api/items/extra/item/detail/'),
        ('POST', '/api/items/special/detail/'),
        ('POST', '/api/items/removed-action/detail/'),
    ],
)
def test_contract_rejects_unknown_methods_and_paths(method, path):
    contract = Contract(
        {
            '/api/items/{id}/detail/': {'POST': {}},
            '/api/items/special/detail/': {'GET': {}},
        },
        {'item'},
    )
    request = Request(method, path, None, None)

    findings = list(contract.compare('sample', request))

    assert len(findings) == 1
    assert findings[0][3] == 'operation'


def test_contract_reports_undeclared_keys_and_missing_required_body_and_query_fields():
    path = '/api/items/{id}/'
    contract = Contract(
        {
            path: {
                'POST': {
                    'query': {
                        'properties': ['declared', 'moment'],
                        'required': ['declared', 'moment'],
                    },
                    'body': [{'properties': ['name'], 'required': ['name']}],
                }
            }
        },
        {'item'},
    )
    request = Request(
        'POST',
        '/api/items/item/?inline=',
        {'declared': 1, 'param': 2},
        {'title': 'sample'},
    )

    findings = set(contract.compare('sample', request))

    assert findings == {
        ('sample', 'POST', path, 'body', 'title'),
        ('sample', 'POST', path, 'required', 'name'),
        ('sample', 'POST', path, 'query', 'inline'),
        ('sample', 'POST', path, 'query', 'param'),
        ('sample', 'POST', path, 'required_query', 'moment'),
    }


def test_snapshot_keeps_only_selected_operations_with_json_bodies_and_required_query():
    schema = {'properties': {'name': {}}, 'required': ['name']}
    document = {
        'paths': {
            '/api/items/{id}/': {
                'parameters': [{'name': 'moment', 'in': 'query'}],
                'post': {
                    'parameters': [
                        {'name': 'moment', 'in': 'query', 'required': True},
                        {'name': 'page', 'in': 'query'},
                        {'name': 'id', 'in': 'path', 'required': True},
                    ],
                    'requestBody': {
                        'content': {
                            'application/json': {'schema': schema},
                            'multipart/form-data': {'schema': schema},
                        }
                    },
                },
                'delete': {},
            },
            '/api/unused/': {'post': {}},
        }
    }

    paths = reduce_paths(document, {('POST', '/api/items/{id}/')})

    assert paths == {
        '/api/items/{id}/': {
            'POST': {
                'query': {'properties': ['moment', 'page'], 'required': ['moment']},
                'body': [{'properties': ['name'], 'required': ['name']}],
            }
        }
    }


def test_contract_reports_an_empty_json_body_for_an_operation_without_json():
    contract = Contract({'/api/items/': {'POST': {'body': []}}}, {'item'})

    findings = list(
        contract.compare('sample', Request('POST', '/api/items/', None, {}))
    )

    assert findings == [
        ('sample', 'POST', '/api/items/', 'media_type', 'application/json')
    ]


def test_refresh_keeps_the_snapshot_when_the_server_schema_is_empty(
    monkeypatch, tmp_path, capsys
):
    snapshot = tmp_path / 'snapshot.json'
    original = '{"paths": {"/api/items/": {"GET": {}}}}'
    snapshot.write_text(original, encoding='utf-8')
    (tmp_path / 'manage.py').touch()

    def write_empty_schema(command, **kwargs):
        Path(command[-1]).write_text('paths: {}', encoding='utf-8')

    monkeypatch.setattr(refresh_openapi_snapshot, 'SNAPSHOT', snapshot)
    monkeypatch.setattr('subprocess.run', write_empty_schema)
    monkeypatch.setattr('sys.argv', ['refresh', str(tmp_path), '--commit', 'a' * 40])

    with pytest.raises(SystemExit) as exit_info:
        refresh_openapi_snapshot.main()

    assert exit_info.value.code == 2
    assert 'none of the snapshot operations' in capsys.readouterr().err
    assert snapshot.read_text(encoding='utf-8') == original


@pytest.mark.parametrize(
    ('field', 'entry', 'refused'),
    [
        (
            'execution_plan',
            PLAN_STEP | {'file': PLAN_FILE},
            'a step runs either a line or a file',
        ),
        (
            'execution_plan',
            PLAN_STEP | {'proposed_class': 'sample'},
            'execution_plan.0.proposed_class',
        ),
        (
            'sudo_policies',
            {'commands': ['true'], 'users': ['sample']},
            'sudo_policies.0.users.0',
        ),
    ],
)
def test_an_entry_alpacon_would_refuse_is_reported(field, entry, refused):
    assert any(refused in error for error in item_errors({field: [entry]}))
