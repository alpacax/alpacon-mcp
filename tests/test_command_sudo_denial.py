"""Tests for sudo denial and held-approval guidance."""

from pathlib import Path
from unittest.mock import ANY, MagicMock, patch

import pytest

from server import mcp
from tests.command_support import mock_http_client as mock_http_client
from tests.conftest import VALID_SERVER_ID, tool_descriptions
from tools.command.submission import _CommandRecord
from tools.command.sudo_denial import (
    _CANCELLED_GRANT_HINT,
    _HELD_HARD_NOTE,
    _OTHER_DENIAL_NOTE,
    _SETTLED_GRANT_HINTS,
    _SUDO_DENIAL_HINTS,
    _UNBOUND_GRANT_HINT,
    _attach_sudo_denial,
    _sudo_denial_codes,
)
from tools.command_tools import (
    _COMMAND_DESCRIPTION,
    check_command_status,
    execute_command,
    list_commands,
)
from utils.common import _NEXT_ACTION_BY_CATEGORY, pending_approval_response
from utils.types import JsonValue, ToolResponse


class TestSudoDenialHint:
    """The exec-sudo denial code -> agent guidance mapping."""

    @staticmethod
    def _hint(result: _CommandRecord) -> str | None:
        codes = _sudo_denial_codes(result)
        return _SUDO_DENIAL_HINTS[codes[0]] if codes else None

    def test_presence_required(self):
        out = {'result': 'Alpacon denied this sudo command (SUDO_PRESENCE_REQUIRED).\n'}
        hint = self._hint(out)
        assert hint is not None
        assert 'step-up' in hint

    def test_approval_required(self):
        out = {'result': 'Alpacon denied this sudo command (SUDO_APPROVAL_REQUIRED).\n'}
        hint = self._hint(out)
        assert hint is not None
        assert 'approv' in hint

    def test_risk_denied_no_score_disclosed(self):
        out = {'result': 'Alpacon denied this sudo command (SUDO_RISK_DENIED).\n'}
        hint = self._hint(out)
        assert hint is not None
        assert 'risk' in hint
        # Disclosure: never echo a score / reasoning, only the category.
        assert 'score' not in hint

    def test_policy_mfa_required(self):
        out = {
            'result': 'Alpacon denied this sudo command (SUDO_POLICY_MFA_REQUIRED).\n'
        }
        hint = self._hint(out)
        assert hint is not None
        # A policy matched, but it does not authorize sudo for the session.
        assert 'session-authorized sudo policy' in hint
        assert 'work_session_update' in hint
        assert 'sudo_commands' in hint
        assert 'approve in the web console' in hint

    def test_intent_deviation(self):
        out = {'result': 'Alpacon denied this sudo command (SUDO_INTENT_DEVIATION).\n'}
        hint = self._hint(out)
        assert hint is not None
        # 'queue' keeps the restated-description path from reading as approval-free.
        assert 'work_session_update' in hint
        assert 'queue' in hint
        assert 'even for an admin' in hint
        assert 'advisory' in hint
        assert 'title' in hint

    def test_session_missing(self):
        out = {'result': 'Alpacon denied this sudo command (SUDO_SESSION_MISSING).\n'}
        hint = self._hint(out)
        assert hint is not None
        assert 'approv' not in hint

    def test_no_authority(self):
        out = {'result': 'Alpacon denied this sudo command (SUDO_NO_AUTHORITY).\n'}
        hint = self._hint(out)
        assert hint is not None
        assert 'local' in hint
        assert 'approv' not in hint

    def test_command_not_authorized(self):
        out = {
            'result': 'Alpacon denied this sudo command '
            '(SUDO_COMMAND_NOT_AUTHORIZED).\n'
        }
        hint = self._hint(out)
        assert hint is not None
        assert 'approv' not in hint

    def test_work_session_scope_not_allowed(self):
        out = {
            'result': 'Alpacon denied this sudo command '
            '(WORK_SESSION_SCOPE_NOT_ALLOWED).\n'
        }
        hint = self._hint(out)
        assert hint is not None
        assert 'scope' in hint
        # The agent can start this itself; saying "a human must" would send it
        # to wait instead. 'queue' keeps that from reading as approval-free.
        assert 'work_session_update' in hint
        assert 'queue' in hint
        assert 'even for an admin' in hint
        assert 'advisory' in hint
        assert 'title' in hint

    @pytest.mark.parametrize(
        ('code', 'tool'),
        [
            ('WORK_SESSION_SERVER_NOT_ALLOWED', 'work_session_update(servers='),
            ('WORK_SESSION_EXPIRED', 'work_session_create'),
            ('WORK_SESSION_NOT_ACTIVE', 'work_session_get'),
        ],
    )
    def test_session_refusal_names_the_tool_and_files_no_approval(self, code, tool):
        out: dict[str, JsonValue] = {
            'result': f'Alpacon denied this sudo command ({code}).\n'
        }
        _attach_sudo_denial(out)
        assert tool in str(out['sudo_hint'])
        # No request exists for these, so a sudo_denial would have the agent wait.
        assert 'sudo_denial' not in out

    @pytest.mark.parametrize(
        'code',
        [
            'WORK_SESSION_SERVER_NOT_ALLOWED',
            'WORK_SESSION_EXPIRED',
            'WORK_SESSION_NOT_ACTIVE',
        ],
    )
    def test_session_refusal_beside_a_rejected_approval_advises_no_rerun(self, code):
        out: dict[str, JsonValue] = {
            'result': 'Alpacon denied this sudo command (SUDO_APPROVAL_REQUIRED).\n'
            f'Alpacon denied this sudo command ({code}).\n',
            'sudo_grant_status': 'rejected',
        }
        _attach_sudo_denial(out, command_id=VALID_SERVER_ID)
        hint = str(out['sudo_hint']).lower()
        assert 're-run' not in hint
        assert 're-submit' not in hint

    def test_server_hint_warns_that_the_list_is_replaced(self):
        out = {
            'result': 'Alpacon denied this sudo command '
            '(WORK_SESSION_SERVER_NOT_ALLOWED).\n'
        }
        hint = self._hint(out)
        assert hint is not None
        assert 'every server the session keeps' in hint

    def test_workspace_sudo_with_mfa_disabled(self):
        out = {
            'result': 'Alpacon denied this sudo command '
            '(WORKSPACE_SUDO_WITH_MFA_DISABLED).\n'
        }
        hint = self._hint(out)
        assert hint is not None
        assert 'workspace' in hint
        assert 'approv' not in hint

    def test_no_denial(self):
        assert self._hint({'result': 'uid=0(root)\n'}) is None
        assert self._hint({'result': ''}) is None
        assert self._hint({'result': None}) is None
        assert self._hint({}) is None

    def test_bare_code_is_not_a_false_positive(self):
        # A command that merely prints the code (no denial line) is not a hit.
        assert self._hint({'result': 'echo SUDO_RISK_DENIED\n'}) is None

    def test_unmapped_code_yields_no_hint(self):
        # The line parses but the code is unknown: no hint rather than a wrong
        # one. This is the gap the mapping closes code by code.
        out = {'result': 'Alpacon denied this sudo command (SUDO_SOMETHING_NEW).\n'}
        assert _sudo_denial_codes(out) == []

    def test_forged_parenthesized_token_is_not_a_false_positive(self):
        # A command whose own output prints the parenthesized token, without the
        # plugin's denial line, must not forge a hint (the command succeeded).
        forged = {'result': 'echo "(SUDO_RISK_DENIED)"\n(SUDO_RISK_DENIED)\n'}
        assert self._hint(forged) is None

    def test_closing_period_is_required(self):
        # Every emitter ends the line with a period; requiring it narrows what a
        # command's own output can forge.
        out = {'result': 'Alpacon denied this sudo command (SUDO_RISK_DENIED)\n'}
        assert self._hint(out) is None

    def test_matches_when_appended_to_a_partial_line(self):
        # The plugin writes to stderr, so the denial lands mid-line whenever the
        # command's own output left no trailing newline. Anchoring to a line
        # start would drop a real denial here—the failure this mapping exists to
        # prevent.
        out = {
            'result': 'writing...Alpacon denied this sudo command (SUDO_RISK_DENIED).\n'
        }
        assert self._hint(out) is not None

    @pytest.mark.parametrize(
        'code', ['SUDO_SESSION_MISSING', 'SUDO_NO_WORKSESSION_POLICY']
    )
    def test_invocation_wording_is_matched(self, code):
        # pam_sm_authenticate's hard-deny path says "invocation", not "command",
        # and is scoped to the deploy shell execute_command produces. Matching
        # only the "command" wording lost that denial's hint entirely.
        out = {'result': f'Alpacon denied this sudo invocation ({code}).\n'}
        assert self._hint(out) is not None


class TestListCommandsSudoDenialAnnotation:
    """execute_command_multi_server only submits, so denials surface only here."""

    @staticmethod
    def _denied(command_id: str, code: str) -> dict[str, str]:
        return {
            'id': command_id,
            'result': f'Alpacon denied this sudo command ({code}).\n',
        }

    @pytest.mark.asyncio
    async def test_annotates_entry_with_hint(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'count': 1,
            'results': [self._denied('cmd-1', 'SUDO_RISK_DENIED')],
        }

        result = await list_commands(workspace='testworkspace')

        entry = result['data']['results'][0]
        assert 'risk' in entry['sudo_hint']
        assert 'sudo_denial' not in entry

    @pytest.mark.asyncio
    async def test_annotates_entry_with_pending_block(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'count': 1,
            'results': [self._denied('cmd-2', 'SUDO_APPROVAL_REQUIRED')],
        }

        result = await list_commands(workspace='testworkspace')

        entry = result['data']['results'][0]
        assert entry['sudo_denial']['status'] == 'pending_approval'
        assert entry['sudo_denial']['category'] == 'SUDO_APPROVAL_REQUIRED'

    @pytest.mark.asyncio
    async def test_only_denied_entries_are_annotated(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'count': 2,
            'results': [
                {'id': 'cmd-3', 'result': 'uid=0(root)\n'},
                self._denied('cmd-4', 'SUDO_PRESENCE_REQUIRED'),
            ],
        }

        result = await list_commands(workspace='testworkspace')

        clean, denied = result['data']['results']
        assert 'sudo_hint' not in clean
        assert denied['sudo_denial']['category'] == 'SUDO_PRESENCE_REQUIRED'

    @pytest.mark.asyncio
    async def test_non_list_results_are_tolerated(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'detail': 'no results key'}

        result = await list_commands(workspace='testworkspace')

        assert result['status'] == 'success'

    @pytest.mark.asyncio
    async def test_non_dict_entry_is_skipped(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'count': 2,
            'results': ['unexpected', self._denied('cmd-5', 'SUDO_RISK_DENIED')],
        }

        result = await list_commands(workspace='testworkspace')

        assert result['status'] == 'success'
        assert 'sudo_hint' in result['data']['results'][1]


class TestSudoGuidanceInToolDescriptions:
    """MCP prompts are opt-in—clients that read only tool schemas (Codex) must
    still learn what a sudo inside a command does to it.
    """

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'tool_name', ['execute_command', 'execute_command_multi_server']
    )
    async def test_description_states_the_sudo_cost(self, tool_name):
        descriptions = await tool_descriptions()
        text = descriptions[tool_name]
        # The carve-out and both denial paths qualify the parameter's sudo rule;
        # pin them on the tool so neither regresses.
        assert 'sudo policy already covers' in text
        assert 'denied at once' in text
        assert 'sudo_denial' in text
        assert 'with no sudo_denial' in text

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'tool_name',
        ['execute_command', 'execute_command_multi_server', 'execute_file'],
    )
    async def test_description_does_not_promise_a_sudo_that_resumes(self, tool_name):
        # A denied sudo is over when the command finishes, so the agent reruns.
        text = (await tool_descriptions())[tool_name]

        assert 'until a human acts' not in text
        assert 'routes to human' not in text
        assert 'rerun' in text.lower()

    @pytest.mark.asyncio
    async def test_execute_file_names_the_status_it_returns(self):
        text = (await tool_descriptions())['execute_file']

        assert 'awaiting_approval' not in text
        assert 'status of pending_approval' in text
        assert 'COMMAND_AWAITING_APPROVAL' in text

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'tool_name', ['execute_command', 'execute_command_multi_server']
    )
    async def test_command_parameter_carries_the_sudo_rule(self, tool_name):
        # Given the published tool list
        tools = {t.name: t for t in await mcp.list_tools()}
        descriptions = await tool_descriptions()

        # When reading the command property
        command = tools[tool_name].input_schema['properties']['command']

        # Then the parameter carries the rule and the tool description does not
        assert command['description'] == _COMMAND_DESCRIPTION
        assert 'whitespace-only' in command['description']
        assert 'with sudo by default' in command['description']
        assert _COMMAND_DESCRIPTION not in descriptions[tool_name]
        assert 'with sudo by default' not in descriptions[tool_name]
        assert 'use sudo only when' not in descriptions[tool_name].lower()


def test_no_worksession_policy_hint_names_the_request_tool():
    """The hint must not claim a policy cannot be asked for through MCP anymore."""
    hint = _SUDO_DENIAL_HINTS['SUDO_NO_WORKSESSION_POLICY']

    assert 'work_session_update' in hint
    assert 'sudo_commands' in hint
    assert 'no MCP tool' not in hint
    assert 'approve' in hint


def test_no_worksession_policy_next_action_names_the_request_tool():
    """The structured next action carries the same route as the hint."""
    next_action = _NEXT_ACTION_BY_CATEGORY['SUDO_NO_WORKSESSION_POLICY']

    assert 'work_session_update' in next_action
    assert 'sudo_commands' in next_action
    assert 'web console' in next_action


_HELD_COMMAND_ID = '0a6f4d9c-2232-4703-b924-b370229ba52f'
_HELD_REQUEST_ID = '6f1c1a52-8d0e-4a0b-9c55-0d7f1f6f2b11'
_HELD_STATUS_PATH = f'/api/events/commands/{_HELD_COMMAND_ID}/'
_HELD_DEADLINE = '2999-11-06T17:20:00+09:00'
_PASSED_DEADLINE = '2000-11-06T17:20:00+09:00'


def _held(**fields: JsonValue) -> dict[str, JsonValue]:
    held: dict[str, JsonValue] = {
        'approval_request': _HELD_REQUEST_ID,
        'expires_at': _HELD_DEADLINE,
        'status_path': _HELD_STATUS_PATH,
    }
    held.update(fields)
    return held


def _sudo_held_row(**fields: JsonValue) -> dict[str, JsonValue]:
    """A finished command whose sudo the plugin denied pending approval."""
    row: dict[str, JsonValue] = {
        'id': _HELD_COMMAND_ID,
        'status': 'completed',
        'success': False,
        'exit_code': 1,
        'result': 'Alpacon denied this sudo command (SUDO_APPROVAL_REQUIRED).\n',
        'handled_at': '2026-11-06T17:10:01+09:00',
        'sudo_approval_request_id': _HELD_REQUEST_ID,
        'sudo_grant_status': 'pending_approval',
    }
    row.update(fields)
    return row


def _denial_lines(*codes: str) -> str:
    return ''.join(f'Alpacon denied this sudo command ({code}).\n' for code in codes)


# Both lines in the output mean both sudo calls ran; `&&` would stop at the first.
_HARD_AND_PENDING = [
    ['SUDO_RISK_DENIED', 'SUDO_APPROVAL_REQUIRED'],
    ['SUDO_APPROVAL_REQUIRED', 'SUDO_RISK_DENIED'],
]
_HARD_AND_PENDING_IDS = ['sudo hard || sudo pending', 'sudo pending; sudo hard']

_OUTRIGHT_RISK = _HELD_HARD_NOTE.format(code='SUDO_RISK_DENIED')
_TODAYS_SUDO_DENIAL = pending_approval_response(
    _SUDO_DENIAL_HINTS['SUDO_APPROVAL_REQUIRED'], category='SUDO_APPROVAL_REQUIRED'
)


@pytest.mark.parametrize(
    'request_id', [None, _HELD_REQUEST_ID], ids=['policy', 'approved']
)
@pytest.mark.parametrize('session', ['paused', 'expired', 'completed'])
@pytest.mark.asyncio
async def test_successful_sudo_keeps_its_result(
    mock_http_client, mock_token_manager, request_id, session
):
    row = _sudo_held_row(
        status='success',
        success=True,
        exit_code=0,
        result='uid=0(root)\n',
        held=None,
        sudo_grant_status='authorized',
        sudo_approval_request_id=request_id,
        work_session={'status': session},
    )
    mock_http_client.get.return_value = row
    response = await check_command_status(
        command_id=_HELD_COMMAND_ID, workspace='testworkspace', region='ap1'
    )
    assert response == {
        'status': 'success',
        'data': row,
        'command_id': _HELD_COMMAND_ID,
        'workspace': 'testworkspace',
        'region': 'ap1',
    }


@pytest.mark.asyncio
async def test_sudo_retry_warning_reaches_agents():
    warning = 'If an earlier part of the command already ran and is unsafe to repeat, ask the user first.'
    plugin = Path(__file__).parents[1] / 'plugins/alpacon/skills/using-alpacon'
    for page in ('SKILL.md', 'references/approvals.md'):
        assert warning in (plugin / page).read_text(encoding='utf-8')
    descriptions = await tool_descriptions()
    for tool in (
        'check_command_status',
        'execute_command',
        'execute_file',
        'execute_command_multi_server',
        'state_command_purpose',
        'list_commands',
    ):
        assert warning in descriptions[tool]
    assert warning in _NEXT_ACTION_BY_CATEGORY['SUDO_APPROVAL_REQUIRED']


class TestHeldSudoApproval:
    """The command detail's `held` rides the sudo pending result (#469)."""

    @staticmethod
    async def _check(mock_http_client: MagicMock, row: object) -> ToolResponse:
        mock_http_client.get.return_value = row
        return await check_command_status(
            command_id=_HELD_COMMAND_ID, workspace='testworkspace', region='ap1'
        )

    @pytest.mark.asyncio
    async def test_partial_execution_requires_confirmation_before_unsafe_repeat(
        self, mock_http_client, mock_token_manager
    ):
        warning = 'If an earlier part of the command already ran and is unsafe to repeat, ask the user first.'
        row = _sudo_held_row(
            command='sudo systemctl restart app && sudo systemctl restart worker',
            result='Restarted app.\n' + _denial_lines('SUDO_APPROVAL_REQUIRED'),
            held=_held(),
        )
        pending = await self._check(mock_http_client, row)
        hint = pending['sudo_denial']['wait_hint']
        assert hint.index(warning) < hint.index('re-submit the whole command')
        row.update(held=None, sudo_grant_status='authorized')
        authorized = await self._check(mock_http_client, row)
        action = authorized['sudo_denial']['next_action']
        assert action.index(warning) < action.index('re-submit the whole command')
        assert warning in authorized['sudo_hint']
        mock_http_client.post.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_check_command_status_carries_the_held_approval(
        self, mock_http_client, mock_token_manager
    ):
        result = await self._check(mock_http_client, _sudo_held_row(held=_held()))

        denial = result['sudo_denial']
        assert result['status'] == 'success'
        assert denial['status'] == 'pending_approval'
        assert denial['approvable_by_agent'] is False
        assert denial['held'] == _held()
        assert f'decided by {_HELD_DEADLINE}' in denial['wait_hint']
        assert (
            'reads authorized only after that time, ask the user' in denial['wait_hint']
        )
        assert (
            f'check_command_status with command_id {_HELD_COMMAND_ID}'
            in denial['wait_hint']
        )
        assert 'sudo_grant_status' in denial['wait_hint']
        assert 're-submit the whole command' in denial['wait_hint']
        assert (
            'held turning null while it still reads pending_approval means the '
            'request was cancelled' in denial['wait_hint']
        )
        assert 'not a place to wait' in denial['wait_hint']
        assert 'denied outright' not in denial['wait_hint']
        assert 'follow the newest' not in denial['wait_hint']
        mock_http_client.get.assert_awaited_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=_HELD_STATUS_PATH,
            token=ANY,
        )

    @pytest.mark.asyncio
    async def test_execute_command_carries_the_held_approval(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = _sudo_held_row(held=_held())

        with patch(
            'tools.command_tools._submit_command',
            return_value={'id': _HELD_COMMAND_ID},
        ):
            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='sudo systemctl restart nginx',
                workspace='testworkspace',
                timeout=10,
            )

        assert result['status'] == 'success'
        assert result['sudo_denial']['held'] == _held()
        assert _HELD_COMMAND_ID in result['sudo_denial']['wait_hint']

    @pytest.mark.asyncio
    async def test_an_older_server_without_held_keeps_todays_sudo_denial(
        self, mock_http_client, mock_token_manager
    ):
        result = await self._check(mock_http_client, _sudo_held_row())

        assert result['status'] == 'success'
        assert result['sudo_denial'] == _TODAYS_SUDO_DENIAL
        assert result['data']['sudo_grant_status'] == 'pending_approval'

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'codes',
        [['SUDO_APPROVAL_REQUIRED'], ['SUDO_RISK_DENIED', 'SUDO_APPROVAL_REQUIRED']],
        ids=['alone', 'beside a hard denial'],
    )
    @pytest.mark.parametrize(
        'grant',
        [
            {},
            {
                'sudo_grant_status': 'expired',
                'sudo_grant_reason': 'approval_cancelled',
                'sudo_approval_request_id': None,
            },
        ],
        ids=['an older server keeps it pending', 'the grant ended'],
    )
    async def test_a_cancelled_request_stops_the_wait_and_asks_the_user(
        self, grant, codes, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(held=None, result=_denial_lines(*codes), **grant)

        result = await self._check(mock_http_client, row)

        denial = result['sudo_denial']
        assert result['status'] == 'success'
        assert 'held' not in denial
        assert denial['next_action'].startswith(_CANCELLED_GRANT_HINT)
        assert denial['message'] == denial['next_action']
        assert 'Wait for approval' not in denial['next_action']

    @pytest.mark.asyncio
    async def test_a_null_expiry_is_reported_as_no_known_deadline(
        self, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(held=_held(expires_at=None))

        result = await self._check(mock_http_client, row)

        denial = result['sudo_denial']
        assert result['status'] == 'success'
        assert denial['held'] == _held(expires_at=None)
        assert 'no deadline' in denial['wait_hint']
        assert 'check_command_status' in denial['wait_hint']

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'expires_at',
        ['next tuesday', '2999-11-06T17:20:00', 42],
        ids=['not a datetime', 'no offset', 'not a string'],
    )
    async def test_an_unreadable_expiry_is_not_reported_as_a_deadline(
        self, expires_at, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(held=_held(expires_at=expires_at))

        result = await self._check(mock_http_client, row)

        denial = result['sudo_denial']
        assert result['status'] == 'success'
        assert denial['held']['expires_at'] is None
        assert 'no deadline' in denial['wait_hint']

    @pytest.mark.asyncio
    async def test_a_passed_deadline_asks_the_user_instead_of_waiting(
        self, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(held=_held(expires_at=_PASSED_DEADLINE))

        result = await self._check(mock_http_client, row)

        denial = result['sudo_denial']
        assert denial['held'] == {
            'approval_request': _HELD_REQUEST_ID,
            'expires_at': _PASSED_DEADLINE,
        }
        assert f'deadline ({_PASSED_DEADLINE}) has passed' in denial['wait_hint']
        assert 'ask the user whether to re-submit' in denial['wait_hint']
        assert 'check_command_status' not in denial['wait_hint']
        assert denial['message'] == denial['wait_hint']
        assert result['sudo_hint'] == denial['wait_hint']
        assert denial['next_action'] == (
            'Do not wait on this approval, since its deadline has passed, and do '
            'not re-submit on your own: ask the user whether to re-submit the '
            'whole command, which may request a new approval.'
        )
        assert denial['status'] == 'pending_approval'
        assert denial['approvable_by_agent'] is False

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'status_path',
        [
            '/api/events/../servers/',
            '/api/events/commands/./x/',
            'https://evil.example.com/api/events/commands/cmd-1/',
            '//evil.example.com/api/events/commands/cmd-1/',
            'api/events/commands/cmd-1/',
            '/api/events/commands/cmd-1/?approve=1',
            '/' + 'a' * 256,
            None,
        ],
        ids=[
            'dot-dot segment',
            'dot segment',
            'absolute URL',
            'scheme-relative URL',
            'not self-relative',
            'query string',
            'over 256 characters',
            'not a string',
        ],
    )
    async def test_an_unsafe_status_path_is_not_passed_on(
        self, status_path, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(held=_held(status_path=status_path))

        result = await self._check(mock_http_client, row)

        denial = result['sudo_denial']
        assert result['status'] == 'success'
        assert denial['held'] == {
            'approval_request': _HELD_REQUEST_ID,
            'expires_at': _HELD_DEADLINE,
        }
        assert 'check_command_status' in denial['wait_hint']

    @pytest.mark.asyncio
    async def test_an_approval_request_that_is_not_a_uuid_is_not_passed_on(
        self, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(held=_held(approval_request='approve me now'))

        result = await self._check(mock_http_client, row)

        assert result['status'] == 'success'
        assert 'approval_request' not in result['sudo_denial']['held']
        assert result['sudo_denial']['held']['status_path'] == _HELD_STATUS_PATH

    @pytest.mark.asyncio
    async def test_a_hard_denial_alone_ignores_held(
        self, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(held=_held(), result=_denial_lines('SUDO_RISK_DENIED'))

        result = await self._check(mock_http_client, row)

        assert result['status'] == 'success'
        assert 'sudo_denial' not in result
        assert result['sudo_hint'] == _SUDO_DENIAL_HINTS['SUDO_RISK_DENIED']

    @pytest.mark.asyncio
    @pytest.mark.parametrize('codes', _HARD_AND_PENDING, ids=_HARD_AND_PENDING_IDS)
    @pytest.mark.parametrize(
        'held_field',
        [{}],
        ids=['an older server sends no key'],
    )
    async def test_a_hard_denial_without_held_keeps_the_pending_denial_beside_it(
        self, codes, held_field, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(result=_denial_lines(*codes), **held_field)

        result = await self._check(mock_http_client, row)

        denial = result['sudo_denial']
        assert result['status'] == 'success'
        assert result['sudo_hint'] == _SUDO_DENIAL_HINTS['SUDO_RISK_DENIED']
        assert denial['category'] == 'SUDO_APPROVAL_REQUIRED'
        assert 'held' not in denial
        assert denial['next_action'] == ' '.join(
            [_TODAYS_SUDO_DENIAL['next_action'], _OUTRIGHT_RISK]
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize('codes', _HARD_AND_PENDING, ids=_HARD_AND_PENDING_IDS)
    async def test_a_hard_denial_beside_a_held_approval_keeps_the_approval(
        self, codes, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(held=_held(), result=_denial_lines(*codes))

        result = await self._check(mock_http_client, row)

        denial = result['sudo_denial']
        assert result['status'] == 'success'
        assert result['sudo_hint'] == _SUDO_DENIAL_HINTS['SUDO_RISK_DENIED']
        assert denial['category'] == 'SUDO_APPROVAL_REQUIRED'
        assert denial['next_action'] == ' '.join(
            [_TODAYS_SUDO_DENIAL['next_action'], _OUTRIGHT_RISK]
        )
        assert denial['held'] == _held()
        assert denial['wait_hint'].endswith(_OUTRIGHT_RISK)
        assert 'follow the newest' not in denial['wait_hint']

    @pytest.mark.asyncio
    @pytest.mark.parametrize('codes', _HARD_AND_PENDING, ids=_HARD_AND_PENDING_IDS)
    @pytest.mark.parametrize('grant_status', ['authorized', 'rejected', 'expired'])
    @pytest.mark.parametrize(
        'held_field',
        [{}, {'held': None}],
        ids=['an older server sends no key', 'held null after the decision'],
    )
    async def test_a_hard_denial_beside_a_settled_grant_keeps_the_settled_denial(
        self, codes, grant_status, held_field, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(
            result=_denial_lines(*codes), sudo_grant_status=grant_status, **held_field
        )

        result = await self._check(mock_http_client, row)

        denial = result['sudo_denial']
        assert result['status'] == 'success'
        assert result['sudo_hint'] == _SUDO_DENIAL_HINTS['SUDO_RISK_DENIED']
        assert denial['category'] == 'SUDO_APPROVAL_REQUIRED'
        assert denial['next_action'] == denial['message']
        assert 'held' not in denial
        assert denial['next_action'] == ' '.join(
            [_SETTLED_GRANT_HINTS[grant_status], _OUTRIGHT_RISK]
        )

    @pytest.mark.asyncio
    async def test_a_hard_denial_beside_a_lapsed_approval_keeps_asking_the_user(
        self, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(
            held=_held(expires_at=_PASSED_DEADLINE),
            result=_denial_lines('SUDO_RISK_DENIED', 'SUDO_APPROVAL_REQUIRED'),
        )

        result = await self._check(mock_http_client, row)

        denial = result['sudo_denial']
        assert result['status'] == 'success'
        assert result['sudo_hint'] == _SUDO_DENIAL_HINTS['SUDO_RISK_DENIED']
        assert 'ask the user whether to re-submit' in denial['next_action']
        assert 'ask the user whether to re-submit' in denial['message']
        assert 'denied outright (SUDO_RISK_DENIED)' in denial['wait_hint']

    @pytest.mark.asyncio
    async def test_several_pending_denials_say_held_names_only_the_newest(
        self, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(
            held=_held(),
            result=_denial_lines('SUDO_INTENT_DEVIATION', 'SUDO_APPROVAL_REQUIRED'),
        )

        result = await self._check(mock_http_client, row)

        denial = result['sudo_denial']
        assert result['status'] == 'success'
        assert denial['category'] == 'SUDO_APPROVAL_REQUIRED'
        assert result['sudo_hint'] == denial['message']
        assert (
            'more than one approval (SUDO_INTENT_DEVIATION, SUDO_APPROVAL_REQUIRED)'
            in denial['wait_hint']
        )
        assert 'follow the newest' in denial['next_action']
        assert 'denied outright' not in denial['wait_hint']

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('grant_status', 'says'),
        [
            ('authorized', 'If an earlier result for this command carried held'),
            ('rejected', 'Do not re-submit the command; tell the user.'),
            ('expired', 'ask the user whether to re-submit'),
        ],
    )
    async def test_a_settled_grant_replaces_the_wait_once_held_is_null(
        self, grant_status, says, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(held=None, sudo_grant_status=grant_status)

        result = await self._check(mock_http_client, row)

        denial = result['sudo_denial']
        assert result['status'] == 'success'
        assert denial['category'] == 'SUDO_APPROVAL_REQUIRED'
        assert says in denial['message']
        assert denial['next_action'] == denial['message']
        assert result['sudo_hint'] == denial['message']
        assert 'held' not in denial

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('grant_status', 'reason'),
        [
            ('expired', 'approval_expired'),
            ('expired', 'a_new_code'),
            ('expired', None),
            ('rejected', 'approval_cancelled'),
        ],
    )
    async def test_another_reason_keeps_the_settled_hint(
        self, grant_status, reason, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(
            held=None, sudo_grant_status=grant_status, sudo_grant_reason=reason
        )

        result = await self._check(mock_http_client, row)

        assert result['sudo_denial']['message'] == _SETTLED_GRANT_HINTS[grant_status]

    @pytest.mark.asyncio
    async def test_a_settled_grant_after_several_pending_denials_warns_of_the_others(
        self, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(
            held=None,
            sudo_grant_status='authorized',
            result=_denial_lines('SUDO_INTENT_DEVIATION', 'SUDO_APPROVAL_REQUIRED'),
        )

        result = await self._check(mock_http_client, row)

        denial = result['sudo_denial']
        assert result['status'] == 'success'
        assert denial['next_action'].startswith(_SETTLED_GRANT_HINTS['authorized'])
        assert 'follow the newest' in denial['next_action']

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'grant_status',
        [None, 'used'],
        ids=['grant moved to a re-submission', 'grant used'],
    )
    async def test_an_unbound_grant_stops_the_wait_and_asks_the_user(
        self, grant_status, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(held=None, sudo_grant_status=grant_status)

        result = await self._check(mock_http_client, row)

        denial = result['sudo_denial']
        assert result['status'] == 'success'
        assert denial['next_action'] == _UNBOUND_GRANT_HINT
        assert denial['message'] == _UNBOUND_GRANT_HINT
        assert result['sudo_hint'] == _UNBOUND_GRANT_HINT

    @pytest.mark.asyncio
    async def test_an_older_server_without_the_grant_field_keeps_todays_denial(
        self, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row()
        del row['sudo_grant_status']

        result = await self._check(mock_http_client, row)

        assert result['status'] == 'success'
        assert result['sudo_denial'] == _TODAYS_SUDO_DENIAL

    @pytest.mark.asyncio
    async def test_a_settled_grant_wins_over_a_malformed_held(
        self, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(held={}, sudo_grant_status='rejected')

        result = await self._check(mock_http_client, row)

        denial = result['sudo_denial']
        assert result['status'] == 'success'
        assert 'held' not in denial
        assert denial['next_action'] == _SETTLED_GRANT_HINTS['rejected']

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'codes',
        [
            ['SUDO_PRESENCE_REQUIRED', 'SUDO_APPROVAL_REQUIRED'],
            ['SUDO_APPROVAL_REQUIRED', 'SUDO_PRESENCE_REQUIRED'],
            ['SUDO_NO_WORKSESSION_POLICY', 'SUDO_APPROVAL_REQUIRED'],
        ],
        ids=['after an MFA denial', 'before an MFA denial', 'after a missing policy'],
    )
    async def test_held_and_category_name_the_same_approval(
        self, codes, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(held=_held(), result=_denial_lines(*codes))

        result = await self._check(mock_http_client, row)

        denial = result['sudo_denial']
        assert result['status'] == 'success'
        assert denial['category'] == 'SUDO_APPROVAL_REQUIRED'
        assert denial['held'] == _held()
        other = next(c for c in codes if c != 'SUDO_APPROVAL_REQUIRED')
        note = _OTHER_DENIAL_NOTE.format(
            code=other,
            hint=_SUDO_DENIAL_HINTS[other],
            spent=' and uses up this approval',
        )
        assert denial['next_action'].endswith(note)
        assert denial['wait_hint'].endswith(note)
        assert 'follow the newest' not in denial['next_action']

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'codes',
        [
            ['SUDO_NO_WORKSESSION_POLICY', 'SUDO_PRESENCE_REQUIRED'],
            ['SUDO_POLICY_MFA_REQUIRED', 'SUDO_PRESENCE_REQUIRED'],
        ],
        ids=['missing policy then MFA', 'policy MFA then MFA'],
    )
    async def test_denials_without_an_approval_name_no_approval_to_use_up(
        self, codes, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(
            held=None, sudo_grant_status='pending_mfa', result=_denial_lines(*codes)
        )

        result = await self._check(mock_http_client, row)

        denial = result['sudo_denial']
        note = _OTHER_DENIAL_NOTE.format(
            code=codes[1], hint=_SUDO_DENIAL_HINTS[codes[1]], spent=''
        )
        assert result['status'] == 'success'
        assert denial['category'] == codes[0]
        assert denial['next_action'].endswith(note)
        assert result['sudo_hint'] == denial['message']
        assert 'approval' not in note

    @pytest.mark.asyncio
    @pytest.mark.parametrize('codes', _HARD_AND_PENDING, ids=_HARD_AND_PENDING_IDS)
    async def test_list_commands_keeps_a_pending_denial_beside_a_hard_one(
        self, codes, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'count': 1,
            'results': [_sudo_held_row(held=_held(), result=_denial_lines(*codes))],
        }

        result = await list_commands(workspace='testworkspace')

        entry = result['data']['results'][0]
        assert result['status'] == 'success'
        assert entry['sudo_hint'] == _SUDO_DENIAL_HINTS['SUDO_RISK_DENIED']
        assert 'held' not in entry['sudo_denial']
        assert entry['sudo_denial']['next_action'].endswith(_OUTRIGHT_RISK)

    @pytest.mark.asyncio
    @pytest.mark.parametrize('grant_status', ['rejected', 'expired'])
    async def test_a_decided_grant_after_several_approvals_adds_no_resubmit_note(
        self, grant_status, mock_http_client, mock_token_manager
    ):
        row = _sudo_held_row(
            held=None,
            sudo_grant_status=grant_status,
            result=_denial_lines('SUDO_INTENT_DEVIATION', 'SUDO_APPROVAL_REQUIRED'),
        )

        result = await self._check(mock_http_client, row)

        assert result['status'] == 'success'
        assert (
            result['sudo_denial']['next_action'] == _SETTLED_GRANT_HINTS[grant_status]
        )

    @pytest.mark.asyncio
    async def test_an_authorized_grant_of_another_sudo_call_is_not_read_as_approval(
        self, mock_http_client, mock_token_manager
    ):
        # sudo a; sudo b: a filed an approval, b ran under a session policy.
        row = _sudo_held_row(
            held=None,
            sudo_grant_status='authorized',
            result=_denial_lines('SUDO_APPROVAL_REQUIRED') + 'uid=0(root)\n',
        )

        result = await self._check(mock_http_client, row)

        next_action = result['sudo_denial']['next_action']
        assert result['status'] == 'success'
        assert 'If none did' in next_action
        assert 'do not re-submit; ask the user' in next_action

    @pytest.mark.asyncio
    async def test_list_commands_keeps_todays_denial_for_a_settled_grant(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'count': 1,
            'results': [_sudo_held_row(sudo_grant_status='rejected')],
        }

        result = await list_commands(workspace='testworkspace')

        assert result['status'] == 'success'
        assert result['data']['results'][0]['sudo_denial'] == _TODAYS_SUDO_DENIAL

    @pytest.mark.asyncio
    async def test_list_commands_keeps_its_result_even_when_a_row_carries_held(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'count': 1,
            'results': [_sudo_held_row(held=_held())],
        }

        result = await list_commands(workspace='testworkspace')

        assert result['status'] == 'success'
        assert result['data']['results'][0]['sudo_denial'] == _TODAYS_SUDO_DENIAL
