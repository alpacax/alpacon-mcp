"""Contract for naming sudo commands on a Work Session."""

import json
import logging
from typing import TypedDict

import httpx
import pytest

from server import mcp
from tests.conftest import http_client_fixture
from tools.work_session_tools import work_session_create, work_session_update
from utils.http_client import AlpaconHTTPClient

mock_http_client = http_client_fixture('tools.work_session_tools')
pytestmark = pytest.mark.asyncio

SERVER = '550e8400-e29b-41d4-a716-446655440001'
SESSION = '550e8400-e29b-41d4-a716-446655440020'
COMMAND = 'systemctl restart rsyslog'
REASON = 'Reload the configuration'
LOGS = 'journalctl -u rsyslog'


class Target(TypedDict):
    workspace: str
    region: str


class CreateArgs(TypedDict):
    scopes: list[str]
    servers: list[str]
    expires_at: str
    description: str


class UpdateArgs(Target):
    session_id: str
    sudo_commands: list[str]


TARGET: Target = {'workspace': 'testworkspace', 'region': 'ap1'}
CREATE: CreateArgs = {
    'scopes': ['command'],
    'servers': [SERVER],
    'expires_at': '2027-05-19T13:00:00Z',
    'description': 'Apply the logging configuration',
}
PENDING = {'id': SESSION, 'status': 'pending'}
POLICY = {
    'commands': [COMMAND],
    'reason': REASON,
    'session_authorized': True,
    'allow_bypass_mfa': True,
}


@pytest.mark.parametrize('field', ['sudo_policies', 'proposed_sudo_policies'])
async def test_create_matches_cli_inline_policy(
    mock_http_client, mock_token_manager, field
):
    commands = [COMMAND, 'tail -n 2 /var/log/a,b']
    policy = {**POLICY, 'commands': commands.copy()}
    mock_http_client.post.return_value = {**PENDING, field: [policy]}
    scopes = ['command']
    result = await work_session_create(
        **TARGET,
        **(CREATE | {'scopes': scopes}),
        sudo_commands=commands,
        sudo_reason=REASON,
    )
    assert scopes == ['command']
    assert mock_http_client.post.call_args.kwargs['data'] == {
        'requester_type': 'agent',
        **CREATE,
        'scopes': ['command', 'sudo'],
        'sudo_policies': [policy],
    }
    assert result['status'] == 'pending_approval'
    for command in commands:
        assert command in result['next_action']
    assert 'Could not confirm' not in result['next_action']


async def test_create_without_commands_keeps_body(mock_http_client, mock_token_manager):
    mock_http_client.post.return_value = PENDING
    await work_session_create(**TARGET, **CREATE)
    assert json.dumps(mock_http_client.post.call_args.kwargs['data']) == json.dumps(
        {'requester_type': 'agent', **CREATE}
    )


async def test_create_unrecorded_commands(mock_http_client, mock_token_manager):
    mock_http_client.post.return_value = PENDING
    result = await work_session_create(
        **TARGET, **(CREATE | {'scopes': ['command', 'sudo']}), sudo_commands=[COMMAND]
    )
    data = mock_http_client.post.call_args.kwargs['data']
    assert data['scopes'] == ['command', 'sudo']
    assert data['sudo_policies'] == [
        {'commands': [COMMAND], 'session_authorized': True, 'allow_bypass_mfa': True}
    ]
    assert 'Could not confirm' in result['next_action']
    assert 'Each command may need approval when it runs.' in result['next_action']


@pytest.mark.parametrize(
    'options',
    [
        {'sudo_commands': [' ']},
        {'sudo_commands': [COMMAND, ' sudo\tid']},
        {'sudo_reason': 'Apply changes'},
    ],
)
async def test_invalid_create_never_posts(
    mock_http_client, mock_token_manager, options
):
    result = await work_session_create(**TARGET, **CREATE, **options)
    assert result['status'] == 'error'
    assert 'sudo_commands' in result['message']
    mock_http_client.post.assert_not_called()


async def test_sudo_arguments_and_exceptions_stay_out_of_logs(
    mock_http_client, mock_token_manager, caplog
):
    mock_http_client.post.side_effect = ValueError(COMMAND)
    with caplog.at_level(logging.INFO):
        result = await work_session_create(
            **TARGET, **CREATE, sudo_commands=[COMMAND], sudo_reason=REASON
        )
    assert result['status'] == 'error'
    assert COMMAND not in caplog.text
    assert REASON not in caplog.text


OLD = {
    'id': '550e8400-e29b-41d4-a716-446655440002',
    'commands': [LOGS],
    'reason': 'Read the logs',
    'session_authorized': False,
    'allow_bypass_mfa': False,
}
ACTIVE = {
    'id': SESSION,
    'status': 'active',
    'scopes': ['command', 'sudo'],
    'sudo_policies': [OLD],
}
UPDATE: UpdateArgs = {'session_id': SESSION, **TARGET, 'sudo_commands': [COMMAND]}
QUEUED = {
    **ACTIVE,
    'pending_modification_request': {'changes': {'sudo_policies': [OLD, POLICY]}},
}


@pytest.mark.parametrize(
    ('session', 'hint'),
    [
        (PENDING, 'once the session is active'),
        (QUEUED, 'Wait'),
        ({**ACTIVE, 'id': SERVER}, 'work_session_get'),
        ({**ACTIVE, 'id': 'invalid'}, 'work_session_get'),
        ({**ACTIVE, 'status': 'closed'}, 'status'),
        ({**ACTIVE, 'status': 'completed'}, 'status'),
        ({**ACTIVE, 'status': 'paused'}, 'status'),
        ({**ACTIVE, 'sudo_policies': [OLD, OLD]}, 'web console'),
        ({**ACTIVE, 'scopes': ['command']}, 'every scope'),
        ({**ACTIVE, 'sudo_policies': [{**OLD, 'commands': []}]}, 'web console'),
        ({**ACTIVE, 'sudo_policies': [{}]}, 'web console'),
        (
            {**ACTIVE, 'sudo_policies': [{**OLD, 'session_authorized': True}]},
            'web console',
        ),
        ({**ACTIVE, 'sudo_policies': None}, 'web console'),
        ({'error': 'Forbidden', 'status_code': 403}, 'work_session_get'),
    ],
)
async def test_incomplete_or_blocked_read_never_patches(
    mock_http_client, mock_token_manager, session, hint
):
    mock_http_client.get.return_value = session
    result = await work_session_update(**UPDATE)
    assert result['status'] == 'error'
    assert hint in result['next_action']
    mock_http_client.patch.assert_not_called()


@pytest.mark.parametrize('scopes', [None, ['command', 'sudo']])
async def test_update_preserves_policy_and_only_sends_explicit_scopes(
    mock_http_client, mock_token_manager, scopes
):
    mock_http_client.get.return_value = {
        **ACTIVE,
        'scopes': ['command'] if scopes else ACTIVE['scopes'],
        'sudo_policies': [
            {**OLD, 'users': ['alice'], 'valid_until': CREATE['expires_at']}
        ],
    }
    mock_http_client.patch.return_value = QUEUED
    result = await work_session_update(**UPDATE, sudo_reason=REASON, scopes=scopes)
    mock_http_client.get.assert_awaited_once()
    mock_http_client.patch.assert_awaited_once()
    assert (
        mock_http_client.get.call_args.kwargs['endpoint']
        == f'/api/work-sessions/sessions/{SESSION}/'
    )
    expected = {'sudo_policies': [OLD, POLICY]}
    if scopes:
        expected['scopes'] = scopes
    assert mock_http_client.patch.call_args.kwargs['data'] == expected
    assert result['status'] == 'pending_approval'
    assert COMMAND in result['next_action']
    assert 'data.sudo_policies' in result['next_action']
    assert 'refused or cancelled' in result['next_action']
    assert 'reject this request' not in result['next_action']
    assert 'Slack' not in result['message'] + result['next_action']


async def test_update_without_commands_keeps_body(mock_http_client, mock_token_manager):
    mock_http_client.patch.return_value = ACTIVE
    await work_session_update(
        **TARGET, session_id=SESSION, scopes=['command'], description='Read logs'
    )
    mock_http_client.get.assert_not_called()
    assert json.dumps(mock_http_client.patch.call_args.kwargs['data']) == json.dumps(
        {'description': 'Read logs', 'scopes': ['command']}
    )


@pytest.mark.parametrize('recorded', [True, False])
async def test_update_checks_live_commands(
    mock_http_client, mock_token_manager, recorded
):
    mock_http_client.get.return_value = ACTIVE
    mock_http_client.patch.return_value = {
        **ACTIVE,
        'sudo_policies': [OLD, POLICY] if recorded else [OLD],
    }
    result = await work_session_update(**UPDATE)
    assert ('Could not confirm' in result.get('next_action', '')) is not recorded


@pytest.mark.parametrize(
    'changed',
    [
        [],
        [{**OLD, 'commands': [LOGS, 'tail /var/log/messages']}],
        [{**OLD, 'session_authorized': True, 'allow_bypass_mfa': True}],
    ],
)
async def test_unexpected_policy_change_needs_rejection(
    mock_http_client, mock_token_manager, changed
):
    mock_http_client.get.return_value = ACTIVE
    mock_http_client.patch.return_value = {
        **ACTIVE,
        'pending_modification_request': {
            'id': 'change-1',
            'changes': {'sudo_policies': [*changed, POLICY]},
        },
    }
    result = await work_session_update(**UPDATE)
    assert 'reject this request' in result['next_action']
    assert 'next_tool_call' not in result
    assert LOGS in result['next_action']
    if changed:
        assert all(c in result['next_action'] for c in changed[0]['commands'])
    mock_http_client.patch.assert_awaited_once()


@pytest.mark.parametrize(
    ('code', 'hint'),
    [
        ('work_session_sudo_policy_id_not_bound', 'retry once'),
        ('work_session_sudo_policy_too_many', '10'),
        ('work_session_mod_already_pending', 'Wait'),
        (
            'sudo_policy_bypass_agent_session_needs_presence',
            'sign in with MFA and run the command',
        ),
        ('work_session_sudo_bypass_console_only', 'Ask a person to run the command.'),
        ('sudo_policy_pattern_has_sudo_prefix', 'Leave out `sudo` and its options'),
        ('work_session_sudo_policy_without_scope', 'every scope to keep plus "sudo"'),
        (
            'acl_command_not_allowed',
            'one plain command per item, no pipes or operators',
        ),
        (
            'acl_command_unsupported_syntax',
            'one plain command per item, no pipes or operators',
        ),
    ],
)
async def test_update_refusal(mock_http_client, mock_token_manager, code, hint):
    mock_http_client.get.return_value = ACTIVE
    mock_http_client.patch.return_value = {
        'error': 'HTTP error',
        'status_code': 400,
        'response': json.dumps({'code': code}),
    }
    result = await work_session_update(**UPDATE)
    assert result['error_code'] == code
    assert hint in result['next_action']
    mock_http_client.patch.assert_awaited_once()


async def test_create_console_only(mock_http_client, mock_token_manager):
    mock_http_client.post.return_value = {
        'error': 'HTTP error',
        'status_code': 403,
        'response': '{"code":"work_session_sudo_bypass_console_only"}',
    }
    result = await work_session_create(**TARGET, **CREATE, sudo_commands=[COMMAND])
    assert 'without sudo_commands' in result['next_action']
    assert 'Once active, run the command' in result['next_action']
    assert 'sudo scope' in result['next_action']


async def test_create_flags_broad_commands(mock_http_client, mock_token_manager):
    mock_http_client.post.return_value = {
        **PENDING,
        'proposed_sudo_policies': [{'commands': ['*'], 'broad_patterns': ['*']}],
    }
    result = await work_session_create(**TARGET, **CREATE, sudo_commands=['*'])
    assert 'broad' in result['next_action']
    assert 'next_tool_call' not in result
    assert 'Slack' not in result['message'] + result['next_action']


async def test_sudo_tool_help():

    tools = {tool.name: tool for tool in await mcp.list_tools()}
    for name in ('work_session_create', 'work_session_update'):
        tool = tools[name]
        assert tool.description is not None
        assert 'sudo_commands' in tool.description
        fields = tool.input_schema['properties']
        if name == 'work_session_create':
            assert 'or Slack' in tool.description
        assert (
            'Leave out `sudo` and its options' in fields['sudo_commands']['description']
        )
        assert 'sudo_commands' in fields['sudo_reason']['description']


@pytest.mark.parametrize('failure', ['request', 'unexpected', 'refusal', 'connect'])
async def test_http_logs_omit_commands(failure, caplog):

    def handle(request):
        if failure == 'connect':
            raise httpx.ConnectError(COMMAND)
        if failure == 'request':
            raise httpx.ReadError(COMMAND)
        if failure == 'unexpected':
            raise ValueError(COMMAND)
        return httpx.Response(400, json={'message': COMMAND})

    async with AlpaconHTTPClient(transport=httpx.MockTransport(handle)) as client:
        client.max_retries = 1
        with caplog.at_level(logging.DEBUG):
            await client.post(
                **TARGET,
                endpoint='/api/work-sessions/sessions/',
                token='test',
                data={'sudo_policies': [POLICY]},
            )
    if failure == 'connect':
        assert 'Network error after all retries' in caplog.text
    assert COMMAND not in caplog.text


async def test_rating_wait_is_not_an_approval_request(
    mock_http_client, mock_token_manager
):
    mock_http_client.post.return_value = {
        **PENDING,
        'risk_band_pending': True,
        'proposed_sudo_policies': [POLICY],
    }
    result = await work_session_create(**TARGET, **CREATE, sudo_commands=[COMMAND])
    assert result['requires_human_approval'] is False
    assert 'No approver' in result['next_action']
    assert 'awaiting approval' not in result['next_action']
    assert COMMAND in result['next_action']


async def test_repeating_an_update_can_add_a_second_policy(
    mock_http_client, mock_token_manager
):

    update = next(t for t in await mcp.list_tools() if t.name == 'work_session_update')
    mock_http_client.get.return_value = ACTIVE
    mock_http_client.patch.return_value = QUEUED
    await work_session_update(**TARGET, session_id=SESSION, sudo_commands=[LOGS])
    entries = mock_http_client.patch.call_args.kwargs['data']['sudo_policies']
    assert len(entries) == 2
    assert entries[1]['commands'] == [LOGS]
    assert update.annotations is not None
    assert update.annotations.idempotent_hint is False


async def test_update_keeps_legacy_flag_and_omits_server_fields(
    mock_http_client, mock_token_manager
):
    legacy = {key: value for key, value in OLD.items() if key != 'session_authorized'}
    mock_http_client.get.return_value = {**ACTIVE, 'sudo_policies': [legacy]}
    mock_http_client.patch.return_value = QUEUED
    await work_session_update(**UPDATE)
    assert mock_http_client.patch.call_args.kwargs['data']['sudo_policies'][0] == OLD


async def test_reject_warning_does_not_ask_for_approval(
    mock_http_client, mock_token_manager
):
    mock_http_client.get.return_value = ACTIVE
    mock_http_client.patch.return_value = {
        **ACTIVE,
        'pending_modification_request': {'changes': {'sudo_policies': [POLICY]}},
    }
    result = await work_session_update(**UPDATE)
    assert 'reject' in result['message']
    assert 'needs a person' not in result['next_action']
    assert COMMAND in result['next_action']


async def test_update_explicit_scope_removal_never_patches(
    mock_http_client, mock_token_manager
):
    mock_http_client.get.return_value = ACTIVE
    result = await work_session_update(**UPDATE, scopes=['command'])
    assert 'every scope' in result['next_action']
    mock_http_client.patch.assert_not_called()


async def test_pending_update_clearing_does_not_promise_approval(
    mock_http_client, mock_token_manager
):
    mock_http_client.patch.return_value = QUEUED
    result = await work_session_update(
        **TARGET, session_id=SESSION, scopes=['command', 'sudo']
    )
    assert 'rejected' in result['message']


async def test_create_trims_commands(mock_http_client, mock_token_manager):
    commands = [COMMAND, LOGS]
    mock_http_client.post.return_value = {
        **PENDING,
        'proposed_sudo_policies': [{**POLICY, 'commands': commands}],
    }
    result = await work_session_create(
        **TARGET, **CREATE, sudo_commands=[f' {COMMAND} ', f'{LOGS} ']
    )
    assert 'Could not confirm' not in result['next_action']
    assert (
        mock_http_client.post.call_args.kwargs['data']['sudo_policies'][0]['commands']
        == commands
    )


@pytest.mark.parametrize('options', [{'sudo_reason': ''}, {'sudo_commands': []}])
async def test_create_ignores_empty_options(
    mock_http_client, mock_token_manager, options
):
    mock_http_client.post.return_value = PENDING
    result = await work_session_create(**TARGET, **CREATE, **options)
    assert result['status'] == 'pending_approval'
    assert mock_http_client.post.call_args.kwargs['data'] == {
        'requester_type': 'agent',
        **CREATE,
    }


async def test_update_only_adds_commands(mock_http_client, mock_token_manager):
    result = await work_session_update(**TARGET, session_id=SESSION, sudo_commands=[])
    assert 'only adds commands' in result['message']
    mock_http_client.get.assert_not_called()
    mock_http_client.patch.assert_not_called()


@pytest.mark.parametrize(
    'command', [' sudo id', '/usr/bin/sudo id', ' -u postgres psql']
)
async def test_omit_sudo_and_options(mock_http_client, mock_token_manager, command):
    result = await work_session_create(**TARGET, **CREATE, sudo_commands=[command])
    assert 'Leave out `sudo` and its options' in result['message']
    mock_http_client.post.assert_not_called()


@pytest.mark.parametrize(
    'char',
    [
        '\t',
        '\n',
        '\x00',
        '\N{ZERO WIDTH SPACE}',
        '\N{LINE SEPARATOR}',
        '\N{PARAGRAPH SEPARATOR}',
        '\N{NO-BREAK SPACE}',
    ],
)
async def test_plain_visible_characters(mock_http_client, mock_token_manager, char):
    result = await work_session_create(
        **TARGET, **CREATE, sudo_commands=[COMMAND, LOGS + char]
    )
    assert (
        'Use plain visible characters. Leave that command out. It may need approval when it runs.'
        in result['message']
    )
    mock_http_client.post.assert_not_called()


async def test_update_compares_session_uuids(mock_http_client, mock_token_manager):
    mock_http_client.get.return_value = ACTIVE
    mock_http_client.patch.return_value = QUEUED
    result = await work_session_update(
        **TARGET, session_id=SESSION.upper(), sudo_commands=[COMMAND]
    )
    assert result['status'] == 'pending_approval'
    mock_http_client.patch.assert_awaited_once()


async def test_live_policy_requires_session_authorization(
    mock_http_client, mock_token_manager
):
    mock_http_client.get.return_value = ACTIVE
    mock_http_client.patch.return_value = ACTIVE
    result = await work_session_update(
        **TARGET, session_id=SESSION, sudo_commands=[LOGS]
    )
    assert 'Could not confirm' in result['next_action']
    assert LOGS in result['next_action']


async def test_unknown_outcome_precedes_retry_hint(
    mock_http_client, mock_token_manager
):
    mock_http_client.get.return_value = ACTIVE
    mock_http_client.patch.return_value = {
        'error': 'Timeout',
        'outcome_unknown': True,
        'error_code': 'work_session_sudo_policy_id_not_bound',
    }
    result = await work_session_update(**UPDATE)
    assert result['outcome_unknown'] is True
    assert result['error_code'] == 'work_session_sudo_policy_id_not_bound'
    assert 'retry once' not in result.get('next_action', '')


@pytest.mark.parametrize('commands', [None, [COMMAND]])
async def test_create_timeout_checks_list(
    mock_http_client, mock_token_manager, commands
):
    mock_http_client.post.return_value = {'error': 'Timeout', 'outcome_unknown': True}
    result = await work_session_create(**TARGET, **CREATE, sudo_commands=commands)
    assert result['outcome_unknown'] is True
    assert 'work_session_list before trying again' in result['next_action']
    mock_http_client.post.assert_awaited_once()


@pytest.mark.parametrize('case', ['trimmed', 'timeout', 'added'])
async def test_update_transport(monkeypatch, mock_token_manager, case):
    requests: list[httpx.Request] = []
    added = 'cat /var/log/messages'

    def handle(request):
        requests.append(request)
        if request.method == 'GET':
            return httpx.Response(200, json=ACTIVE)
        if case == 'timeout':
            raise httpx.ReadTimeout('Timed out')
        if case == 'added':
            extra = {
                **OLD,
                'id': '550e8400-e29b-41d4-a716-446655440003',
                'commands': [added],
            }
            return httpx.Response(202, json={**QUEUED, 'sudo_policies': [OLD, extra]})
        return httpx.Response(202, json=QUEUED)

    async with AlpaconHTTPClient(transport=httpx.MockTransport(handle)) as client:
        monkeypatch.setattr('tools.work_session_tools.http_client', client)
        command = f' {COMMAND} ' if case == 'trimmed' else COMMAND
        result = await work_session_update(
            **TARGET, session_id=SESSION, sudo_commands=[command], sudo_reason=REASON
        )
    assert [r.method for r in requests] == ['GET', 'PATCH']
    assert all(
        r.url.path == f'/api/work-sessions/sessions/{SESSION}/' for r in requests
    )
    assert json.loads(requests[1].content) == {'sudo_policies': [OLD, POLICY]}
    if case == 'timeout':
        assert result['outcome_unknown'] is True
        assert 'work_session_get before trying again' in result['next_action']
    elif case == 'added':
        assert 'reject this request' in result['next_action']
        assert added in result['next_action']
    else:
        assert 'Could not confirm' not in result['next_action']
        assert COMMAND in result['next_action']


@pytest.mark.parametrize('policies', [[], [{'commands': [LOGS]}]])
async def test_update_rejects_adding_and_replacing_together(
    mock_http_client, mock_token_manager, policies
):
    mock_http_client.get.return_value = ACTIVE
    mock_http_client.patch.return_value = QUEUED
    result = await work_session_update(**UPDATE, sudo_policies=policies)
    assert result['status'] == 'error'
    assert 'sudo_commands' in result['message']
    assert 'sudo_policies' in result['message']
    mock_http_client.get.assert_not_called()
    mock_http_client.patch.assert_not_called()


@pytest.mark.parametrize(
    'policy',
    [
        {**OLD, 'commands': [LOGS, 'tail /var/log/messages']},
        {**OLD, 'session_authorized': True, 'allow_bypass_mfa': True},
    ],
)
async def test_update_policy_review_message(
    mock_http_client, mock_token_manager, policy
):
    mock_http_client.get.return_value = ACTIVE
    mock_http_client.patch.return_value = {**QUEUED, 'sudo_policies': [policy]}
    result = await work_session_update(**UPDATE)
    assert 'reject this request' in result['message']
    assert 'needs approval' not in result['next_action']
    assert all(command in result['next_action'] for command in policy['commands'])


async def test_update_command_summary(mock_http_client, mock_token_manager):
    mock_http_client.get.return_value = ACTIVE
    mock_http_client.patch.return_value = QUEUED
    result = await work_session_update(
        **TARGET, session_id=SESSION, sudo_commands=[LOGS]
    )
    action = result['next_action']
    assert 'Sudo commands awaiting approval' not in action
    assert f'Could not confirm that the session\'s approval covers ["{LOGS}"]' in action
    assert 'Each command may need approval when it runs.' in action


@pytest.mark.parametrize(
    ('fields', 'channel'),
    [
        ({'sudo_commands': [COMMAND]}, 'web console'),
        (
            {'sudo_policies': [{'commands': [COMMAND], 'session_authorized': True}]},
            'web console',
        ),
        ({'sudo_policies': []}, 'web console'),
        ({'scopes': ['command', 'sudo']}, 'web console or Slack'),
    ],
)
async def test_update_approval_channel(
    mock_http_client, mock_token_manager, fields, channel
):
    mock_http_client.get.return_value = ACTIVE
    mock_http_client.patch.return_value = QUEUED
    result = await work_session_update(**TARGET, session_id=SESSION, **fields)
    for key in ('message', 'next_action'):
        assert channel in result[key]
        assert ('Slack' in result[key]) == ('Slack' in channel)
