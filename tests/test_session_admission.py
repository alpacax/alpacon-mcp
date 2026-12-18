"""How the session tools name where a Work Session's admission stands."""

import asyncio
import json
from collections.abc import Mapping
from copy import deepcopy
from pathlib import Path

import pytest

from tests.command_support import _GATE_ENVELOPE_NOT_ACTIVE, HTTP_CLIENT_MODULES
from tests.conftest import http_client_fixture, tool_descriptions
from tests.json_assertions import json_object, json_string
from tools.command_tools import (
    execute_command,
    execute_command_multi_server,
    execute_file,
)
from tools.webftp_tools import webftp_download_file
from tools.work_session_tools import (
    work_session_create,
    work_session_extend,
    work_session_get,
    work_session_list,
    work_session_update,
)
from utils import local_signal
from utils.common import work_session_gate_response
from utils.decorators import _attach_refused_session_wait
from utils.error_handler import MfaStepUpRequired, UpstreamAuthError
from utils.session_admission import admission_state
from utils.types import ToolResponse

mock_http_client = http_client_fixture(
    'tools.work_session_tools',
    'tools.webftp_tools',
    'utils.decorators',
    *HTTP_CLIENT_MODULES,
)

# Session bodies the Alpacon API returned to an MCP credential, by scenario, cut to
# the fields that identify the session and say how it was admitted; ids are replaced.
RECORDED: dict[str, dict[str, object]] = json.loads(
    Path(__file__).with_name('work_session_admission.json').read_text()
)
SKILL = Path(__file__).parents[1] / 'plugins/alpacon/skills/using-alpacon'
SESSION_ID = '550e8400-e29b-41d4-a716-446655440020'
SERVER_ID = '550e8400-e29b-41d4-a716-446655440001'
# What a server that predates the state fields leaves out.
NEW_FIELDS = ('risk_band_pending', 'rejection_gate', 'next_step')

STATES = {
    'created_waiting_for_rating': 'risk_band_pending',
    'waiting_for_rating': 'risk_band_pending',
    'created_waiting_for_approver': 'approval_pending',
    'rated_waiting_for_approver': 'approval_pending',
    'opened_by_rule_after_rating': 'opened_by_rule',
    'opened_by_rule_at_create': 'opened_by_rule',
    'approved_by_person': 'approved_by_person',
    'approved_by_person_then_extended_by_rule': 'approved_by_person',
    'rejected_by_rule': 'rejected_by_rule',
}
UNNAMED = ('rejected_by_person', 'opened_under_advisory')


def recorded(scenario: str, **fields: object) -> dict[str, object]:
    return {**deepcopy(RECORDED[scenario]), **fields}


def from_older_server(scenario: str) -> dict[str, object]:
    return {k: v for k, v in recorded(scenario).items() if k not in NEW_FIELDS}


# The same refusal as a 403 that names its gate.
FORBIDDEN_BY_GATE: dict[str, object] = {
    **_GATE_ENVELOPE_NOT_ACTIVE,
    'status_code': 403,
    'response': '{"code":"work_session_not_active","gate":"work_session"}',
}

# An admitted session whose decision is not in the shape the server documents.
MALFORMED = recorded(
    'opened_by_rule_after_rating',
    admission_decision={'layer': 'custom', 'clamps': [None]},
)


async def create(mock_http_client, body: dict[str, object]) -> ToolResponse:
    mock_http_client.post.return_value = body
    return await work_session_create(
        workspace='testworkspace',
        scopes=['command'],
        servers=[SERVER_ID],
        expires_at='2026-12-15T13:00:00+00:00',
        description='Restart nginx after the configuration check.',
        region='ap1',
    )


async def get(mock_http_client, body: dict[str, object]) -> ToolResponse:
    mock_http_client.get.return_value = body
    return await work_session_get(
        session_id=SESSION_ID, workspace='testworkspace', region='ap1'
    )


async def run_refused(
    mock_http_client,
    session: dict[str, object] | None,
    work_session_id: str = SESSION_ID,
    refusal: Mapping[str, object] = _GATE_ENVELOPE_NOT_ACTIVE,
) -> ToolResponse:
    """Run a command the server refuses because ``session`` is not active yet."""
    mock_http_client.post.return_value = refusal
    mock_http_client.get.return_value = session
    return await execute_command(
        server_id=SERVER_ID,
        command='ls',
        workspace='testworkspace',
        region='ap1',
        work_session_id=work_session_id,
    )


class TestAdmissionState:
    @pytest.mark.parametrize(('scenario', 'state'), STATES.items())
    def test_names_each_recorded_state(self, scenario, state):
        assert admission_state(recorded(scenario)) == state

    @pytest.mark.parametrize('scenario', UNNAMED)
    def test_claims_no_state_it_cannot_tell(self, scenario):
        assert admission_state(recorded(scenario)) is None

    @pytest.mark.parametrize('scenario', RECORDED)
    def test_names_nothing_for_an_older_server(self, scenario):
        assert admission_state(from_older_server(scenario)) is None

    @pytest.mark.parametrize(
        'decision',
        [
            None,
            {},
            # No rule decided: the engine's own answer.
            {'layer': None, 'lane': 'auto_approve', 'clamps': []},
            # A person extended a session a rule opened: neither is the whole story.
            {'layer': 'custom', 'lane': 'single_approver', 'clamps': []},
            {
                'layer': 'custom',
                'lane': 'auto_approve',
                'clamps': [
                    {
                        'kind': 'account_floor',
                        'from': 'auto_approve',
                        'to': 'single_approver',
                    }
                ],
            },
        ],
    )
    def test_an_open_session_without_an_allowing_rule_gets_no_state(self, decision):
        body = recorded('opened_by_rule_at_create', admission_decision=decision)

        assert admission_state(body) is None

    @pytest.mark.parametrize('body', [None, [], 'active', {'status': 'pending'}])
    def test_ignores_a_body_that_is_not_a_session_with_the_state_fields(self, body):
        assert admission_state(body) is None


class TestCreate:
    @pytest.mark.asyncio
    async def test_waiting_for_the_rating_is_not_waiting_for_an_approver(
        self, mock_http_client, mock_token_manager
    ):
        body = recorded('created_waiting_for_rating')

        result = await create(mock_http_client, body)

        assert result['status'] == 'pending_approval'
        assert result['category'] == 'WORK_SESSION_PENDING'
        assert result['admission_state'] == 'risk_band_pending'
        assert result['requires_human_approval'] is False
        assert result['approvable_by_agent'] is False
        assert 'No approver has been asked yet' in json_string(result['message'])
        assert 'work_session_get' in json_string(result['next_action'])
        assert 'to change its rating' in json_string(result['next_action'])
        assert 'A human must approve' not in json_string(
            result['message']
        ) + json_string(result['next_action'])

    @pytest.mark.asyncio
    async def test_waiting_for_an_approver_keeps_the_approval_result(
        self, mock_http_client, mock_token_manager
    ):
        result = await create(
            mock_http_client, recorded('created_waiting_for_approver')
        )

        assert result['status'] == 'pending_approval'
        assert result['admission_state'] == 'approval_pending'
        assert result['requires_human_approval'] is True
        assert 'pending human approval' in json_string(result['message'])

    @pytest.mark.asyncio
    async def test_waiting_for_an_approver_adds_only_the_state(
        self, mock_http_client, mock_token_manager
    ):
        scenario = 'created_waiting_for_approver'
        before = await create(mock_http_client, from_older_server(scenario))

        result = await create(mock_http_client, recorded(scenario))

        assert result == {
            **before,
            'admission_state': 'approval_pending',
            'data': recorded(scenario),
        }

    @pytest.mark.asyncio
    async def test_a_session_a_rule_opened_says_so(
        self, mock_http_client, mock_token_manager
    ):
        result = await create(mock_http_client, recorded('opened_by_rule_at_create'))

        assert result['status'] == 'success'
        assert result['admission_state'] == 'opened_by_rule'

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'scenario', ['created_waiting_for_rating', 'opened_by_rule_at_create']
    )
    async def test_an_older_server_keeps_its_result(
        self, mock_http_client, mock_token_manager, scenario
    ):
        body = from_older_server(scenario)

        result = await create(mock_http_client, body)

        assert 'admission_state' not in result
        assert result['data'] == body
        if body['status'] == 'pending':
            assert result['requires_human_approval'] is True
            assert 'pending human approval' in json_string(result['message'])


class TestGet:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(('scenario', 'state'), STATES.items())
    async def test_names_the_state_and_passes_the_session_through(
        self, mock_http_client, mock_token_manager, scenario, state
    ):
        body = recorded(scenario)

        result = await get(mock_http_client, deepcopy(body))

        assert result['status'] == 'success'
        assert result['admission_state'] == state
        assert result['data'] == body

    @pytest.mark.asyncio
    async def test_tells_the_model_to_wait_for_the_rating(
        self, mock_http_client, mock_token_manager
    ):
        result = await get(mock_http_client, recorded('waiting_for_rating'))

        assert 'No approver has been asked yet' in json_string(result['next_action'])
        assert 'to change its rating' in json_string(result['next_action'])
        assert result['requires_human_approval'] is False

    @pytest.mark.asyncio
    async def test_tells_the_model_an_approver_decides(
        self, mock_http_client, mock_token_manager
    ):
        result = await get(mock_http_client, recorded('rated_waiting_for_approver'))

        assert result['requires_human_approval'] is True
        assert 'A human must approve this Work Session' in json_string(
            result['next_action']
        )
        assert 'retry' not in json_string(result['next_action'])

    @pytest.mark.asyncio
    async def test_a_rule_rejection_returns_the_gate_and_the_next_step(
        self, mock_http_client, mock_token_manager
    ):
        result = await get(mock_http_client, recorded('rejected_by_rule'))

        data = json_object(result['data'])
        assert data['rejection_gate'] == 'approval'
        assert data['next_step'] == {'kind': 'stop'}
        assert 'risk_level' not in json_object(data['ai_suggestion'])
        assert json_string(result['next_action']).startswith(
            'A workspace rule rejected'
        )
        assert 'Stop' in json_string(result['next_action'])
        assert 'requires_human_approval' not in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('scenario', 'rated'),
        [
            ('rated_waiting_for_approver', False),
            ('opened_by_rule_after_rating', True),
            ('approved_by_person', True),
        ],
    )
    async def test_the_rating_is_only_what_the_server_returned(
        self, mock_http_client, mock_token_manager, scenario, rated
    ):
        result = await get(mock_http_client, recorded(scenario))

        assert (
            'risk_level' in json_object(json_object(result['data'])['ai_suggestion'])
        ) is rated
        assert 'risk_level' not in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize('scenario', [*STATES, *UNNAMED])
    async def test_an_older_server_keeps_its_result(
        self, mock_http_client, mock_token_manager, scenario
    ):
        body = from_older_server(scenario)

        result = await get(mock_http_client, deepcopy(body))

        assert result == {
            'status': 'success',
            'data': body,
            'session_id': SESSION_ID,
            'region': 'ap1',
            'workspace': 'testworkspace',
        }

    @pytest.mark.asyncio
    async def test_a_pause_keeps_its_own_next_action(
        self, mock_http_client, mock_token_manager
    ):
        result = await get(
            mock_http_client, recorded('approved_by_person', status='paused')
        )

        assert result['admission_state'] == 'approved_by_person'
        assert result['requires_human_approval'] is True
        assert json_string(result['next_action']).startswith(
            'The Work Session is paused.'
        )


class TestUpdateAndList:
    @pytest.mark.asyncio
    async def test_an_edit_of_a_pending_session_reports_where_it_waits(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.patch.return_value = recorded('waiting_for_rating')

        result = await work_session_update(
            session_id=SESSION_ID,
            workspace='testworkspace',
            title='Restart nginx',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['admission_state'] == 'risk_band_pending'
        assert result['requires_human_approval'] is False
        assert 'No approver has been asked yet' in json_string(result['next_action'])

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('scenario', 'state'),
        [
            ('opened_by_rule_after_rating', 'opened_by_rule'),
            ('approved_by_person', 'approved_by_person'),
        ],
    )
    async def test_a_queued_edit_names_how_the_session_opened(
        self, mock_http_client, mock_token_manager, scenario, state
    ):
        mock_http_client.patch.return_value = recorded(
            scenario, pending_modification_request={'id': 'request-1'}
        )

        result = await work_session_update(
            session_id=SESSION_ID,
            workspace='testworkspace',
            servers=[SERVER_ID],
            region='ap1',
        )

        assert result['admission_state'] == state
        assert result['status'] == 'pending_approval'
        assert result['category'] == 'WORK_SESSION_MOD_PENDING'
        assert result['requires_human_approval'] is True
        assert 'queued as a modification request' in json_string(result['message'])

    @pytest.mark.asyncio
    async def test_an_applied_edit_is_not_to_be_sent_again(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.patch.return_value = recorded('rated_waiting_for_approver')

        result = await work_session_update(
            session_id=SESSION_ID,
            workspace='testworkspace',
            servers=[SERVER_ID],
            region='ap1',
        )

        assert result['admission_state'] == 'approval_pending'
        assert 'work_session_get' in json_string(result['next_action'])
        assert 'retry' not in json_string(result['next_action'])

    @pytest.mark.asyncio
    async def test_a_list_names_the_state_of_each_session(
        self, mock_http_client, mock_token_manager
    ):
        page = {
            'count': 3,
            'results': [
                recorded('waiting_for_rating', id='session-1'),
                recorded('approved_by_person', id='session-2'),
                recorded('rejected_by_person', id='session-3'),
            ],
        }
        mock_http_client.get.return_value = deepcopy(page)

        result = await work_session_list(workspace='testworkspace', region='ap1')

        assert result['admission_states'] == {
            'session-1': 'risk_band_pending',
            'session-2': 'approved_by_person',
        }
        assert result['data'] == page

    @pytest.mark.asyncio
    async def test_a_list_from_an_older_server_gains_nothing(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'count': 1,
            'results': [from_older_server('waiting_for_rating')],
        }

        result = await work_session_list(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        assert result['data'] == {
            'count': 1,
            'results': [from_older_server('waiting_for_rating')],
        }
        assert 'admission_states' not in result


class TestMalformedDecision:
    """A decision that cannot be read names no state and keeps the result."""

    @pytest.mark.parametrize('clamps', [[None], ['advisory'], {'kind': 'advisory'}, 3])
    def test_names_no_state(self, clamps):
        session = recorded(
            'opened_by_rule_after_rating',
            admission_decision={
                'layer': 'custom',
                'lane': 'auto_approve',
                'clamps': clamps,
            },
        )

        assert admission_state(session) is None

    @pytest.mark.asyncio
    async def test_a_created_session_keeps_its_id(
        self, mock_http_client, mock_token_manager
    ):
        result = await create(mock_http_client, MALFORMED)

        assert result['status'] == 'success'
        assert json_object(result['data'])['id'] == SESSION_ID

    @pytest.mark.asyncio
    async def test_a_read_and_an_edit_succeed(
        self, mock_http_client, mock_token_manager
    ):
        assert (await get(mock_http_client, MALFORMED))['status'] == 'success'

        mock_http_client.patch.return_value = MALFORMED
        edited = await work_session_update(
            session_id=SESSION_ID,
            workspace='testworkspace',
            title='Restart nginx',
            region='ap1',
        )
        assert edited['status'] == 'success'

    @pytest.mark.asyncio
    async def test_a_list_names_the_sessions_it_can_read(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'results': [MALFORMED, None, recorded('approved_by_person', id='session-2')]
        }

        result = await work_session_list(workspace='testworkspace', region='ap1')

        assert result['admission_states'] == {'session-2': 'approved_by_person'}


class TestRefusedWhileTheSessionWaits:
    """A refusal that says the session is not active yet names the same wait."""

    @pytest.mark.asyncio
    async def test_a_command_refused_during_the_rating_asks_for_no_person(
        self, mock_http_client, mock_token_manager
    ):
        result = await run_refused(mock_http_client, recorded('waiting_for_rating'))

        assert result['status'] == 'pending_approval'
        assert result['category'] == 'WORK_SESSION_PENDING'
        assert result['admission_state'] == 'risk_band_pending'
        assert result['requires_human_approval'] is False
        assert 'A human must approve' not in json_string(
            result['message']
        ) + json_string(result['next_action'])
        assert 'no approver has been asked yet' in json_string(result['message'])
        assert 'to change its rating' in json_string(result['next_action'])
        assert 'retry' in json_string(result['next_action'])

    @pytest.mark.asyncio
    async def test_a_command_refused_after_the_rating_asks_for_a_person(
        self, mock_http_client, mock_token_manager
    ):
        await run_refused(mock_http_client, recorded('waiting_for_rating'))
        result = await run_refused(
            mock_http_client, recorded('rated_waiting_for_approver')
        )

        assert result['admission_state'] == 'approval_pending'
        assert result['requires_human_approval'] is True
        assert 'A human must approve' in json_string(result['message'])
        assert 'A human must approve' in json_string(result['next_action'])

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'session',
        [
            from_older_server('waiting_for_rating'),
            from_older_server('opened_by_rule_after_rating'),
            from_older_server('rejected_by_rule'),
            {'error': 'HTTP Error', 'status_code': 404},
            None,
        ],
        ids=['older-server', 'older-active', 'older-rejected', 'unreadable', 'empty'],
    )
    async def test_an_unknown_wait_keeps_the_refusal(
        self, mock_http_client, mock_token_manager, session
    ):
        result = await run_refused(mock_http_client, session)

        assert 'admission_state' not in result
        assert result['requires_human_approval'] is True
        assert 'A human must approve' in json_string(result['message'])

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('scenario', 'state'),
        [
            ('opened_by_rule_after_rating', 'opened_by_rule'),
            ('approved_by_person', 'approved_by_person'),
            ('opened_under_advisory', None),
        ],
    )
    async def test_a_session_opened_since_the_refusal_asks_only_for_a_retry(
        self, mock_http_client, mock_token_manager, scenario, state
    ):
        result = await run_refused(mock_http_client, recorded(scenario))

        assert result.get('admission_state') == state
        assert result['status'] == 'error'
        assert result['code'] == 'work_session_not_active'
        assert 'category' not in result
        assert result['requires_human_approval'] is False
        assert 'A human must approve' not in json_string(
            result['message']
        ) + json_string(result['next_action'])
        assert 'retry' in json_string(result['next_action'])

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('session', 'state'),
        [
            (recorded('rejected_by_rule'), 'rejected_by_rule'),
            (recorded('rejected_by_person'), None),
            (recorded('waiting_for_rating', status='cancelled'), None),
            (recorded('approved_by_person', status='expired'), 'approved_by_person'),
        ],
        ids=['by-rule', 'by-person', 'cancelled', 'expired'],
    )
    async def test_a_session_ended_since_the_refusal_stops_the_model(
        self, mock_http_client, mock_token_manager, session, state
    ):
        result = await run_refused(mock_http_client, session)

        assert result.get('admission_state') == state
        assert result['status'] == 'error'
        assert 'category' not in result
        assert result['requires_human_approval'] is False
        assert 'A human must approve' not in json_string(
            result['message']
        ) + json_string(result['next_action'])
        assert f'is {session["status"]}' in json_string(result['message'])
        assert json_string(result['next_action']).startswith('Stop')

    @pytest.mark.asyncio
    async def test_a_session_paused_since_the_refusal_waits_for_a_person_to_resume(
        self, mock_http_client, mock_token_manager
    ):
        result = await run_refused(
            mock_http_client, recorded('approved_by_person', status='paused')
        )

        assert result['status'] == 'error'
        assert result['requires_human_approval'] is True
        assert 'A human must approve' not in json_string(
            result['message']
        ) + json_string(result['next_action'])
        assert 'Only a person can resume' in json_string(result['next_action'])

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'read',
        [
            {'return_value': MALFORMED},
            {'return_value': ['unexpected']},
            {'side_effect': RuntimeError('unreadable')},
        ],
        ids=['malformed', 'not-a-session', 'raises'],
    )
    async def test_a_failed_read_keeps_what_each_server_answered(
        self, mock_http_client, mock_token_manager, read
    ):
        accepted, refused = SERVER_ID, '550e8400-e29b-41d4-a716-446655440002'
        mock_http_client.post.side_effect = [
            {'id': 'command-1'},
            _GATE_ENVELOPE_NOT_ACTIVE,
        ]
        mock_http_client.get.configure_mock(**read)

        result = await execute_command_multi_server(
            server_ids=[accepted, refused],
            command='ls',
            workspace='testworkspace',
            region='ap1',
            parallel=False,
            work_session_id=SESSION_ID,
        )

        entries = json_object(result['deploy_shell_results'])
        assert result['successful_count'] == 1
        assert json_object(entries[accepted])['command_id'] == 'command-1'
        assert json_object(entries[refused])['message']

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'required',
        [
            MfaStepUpRequired('command'),
            UpstreamAuthError(mfa_required=False, source='command'),
        ],
        ids=['mfa', 'login'],
    )
    async def test_a_read_that_needs_a_login_still_asks_for_it(
        self, mock_http_client, required
    ):
        mock_http_client.get.side_effect = required

        with pytest.raises(type(required)):
            await _attach_refused_session_wait(
                {None: work_session_gate_response('work_session_not_active')},
                {
                    'workspace': 'testworkspace',
                    'region': 'ap1',
                    'work_session_id': SESSION_ID,
                },
                {},
            )

    @pytest.mark.asyncio
    async def test_a_raising_read_keeps_the_refusal(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.side_effect = RuntimeError('unreadable')

        result = await run_refused(mock_http_client, None)

        assert result['status'] == 'pending_approval'
        assert result['requires_human_approval'] is True

    @pytest.mark.asyncio
    @pytest.mark.parametrize('session_id', ['', '../../iam/users'])
    async def test_reads_no_session_without_a_usable_id(
        self, mock_http_client, mock_token_manager, monkeypatch, session_id
    ):
        monkeypatch.delenv('ALPACON_WORK_SESSION', raising=False)

        result = await run_refused(
            mock_http_client,
            recorded('waiting_for_rating'),
            work_session_id=session_id,
        )

        assert result['status'] == 'pending_approval'
        assert 'admission_state' not in result
        mock_http_client.get.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('scenario', 'state', 'status'),
        [
            ('waiting_for_rating', 'risk_band_pending', 'pending_approval'),
            ('opened_by_rule_after_rating', 'opened_by_rule', 'error'),
        ],
    )
    async def test_each_refused_server_uses_the_state_from_one_read(
        self, mock_http_client, mock_token_manager, scenario, state, status
    ):
        servers = [SERVER_ID, '550e8400-e29b-41d4-a716-446655440002']
        mock_http_client.post.return_value = _GATE_ENVELOPE_NOT_ACTIVE
        mock_http_client.get.return_value = recorded(scenario)

        result = await execute_command_multi_server(
            server_ids=servers,
            command='ls',
            workspace='testworkspace',
            region='ap1',
            work_session_id=SESSION_ID,
            parallel=False,
        )

        entries = json_object(result['deploy_shell_results'])
        assert list(entries) == servers
        for server in servers:
            entry = json_object(entries[server])
            assert entry['status'] == status
            assert entry['admission_state'] == state
            assert ('category' in entry) is (status == 'pending_approval')
        mock_http_client.get.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_a_refused_file_transfer_names_the_wait_too(
        self, mock_http_client, mock_token_manager, tmp_path
    ):
        mock_http_client.post.return_value = _GATE_ENVELOPE_NOT_ACTIVE
        mock_http_client.get.return_value = recorded('waiting_for_rating')

        result = await webftp_download_file(
            server_id=SERVER_ID,
            remote_file_path='/etc/hosts',
            local_file_path=str(tmp_path / 'hosts'),
            workspace='testworkspace',
            region='ap1',
            work_session_id=SESSION_ID,
        )

        assert result['admission_state'] == 'risk_band_pending'
        assert result['requires_human_approval'] is False

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('scenario', 'state', 'step'),
        [
            ('opened_by_rule_after_rating', 'opened_by_rule', 'retry this operation'),
            ('rejected_by_rule', 'rejected_by_rule', 'Stop'),
        ],
    )
    async def test_a_file_transfer_refused_before_the_decision_follows_it(
        self, mock_http_client, mock_token_manager, tmp_path, scenario, state, step
    ):
        mock_http_client.post.return_value = _GATE_ENVELOPE_NOT_ACTIVE
        mock_http_client.get.return_value = recorded(scenario)

        result = await webftp_download_file(
            server_id=SERVER_ID,
            remote_file_path='/etc/hosts',
            local_file_path=str(tmp_path / 'hosts'),
            workspace='testworkspace',
            region='ap1',
            work_session_id=SESSION_ID,
        )

        assert result['status'] == 'error'
        assert result['admission_state'] == state
        assert result['requires_human_approval'] is False
        assert step in json_string(result['next_action'])

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('scenario', 'explanation'),
        [
            ('waiting_for_rating', 'The attached Work Session is not active yet. It '),
            (
                'opened_by_rule_after_rating',
                'The attached Work Session was not active ',
            ),
            ('rejected_by_rule', 'The attached Work Session is rejected '),
        ],
    )
    async def test_a_refused_host_file_write_still_says_what_failed(
        self, mock_http_client, mock_token_manager, scenario, explanation
    ):
        mock_http_client.post.return_value = _GATE_ENVELOPE_NOT_ACTIVE
        mock_http_client.get.return_value = recorded(scenario)

        result = await execute_file(
            server_id=SERVER_ID,
            path='/opt/deploy.sh',
            content='uptime',
            write_file=True,
            workspace='testworkspace',
            region='ap1',
            work_session_id=SESSION_ID,
        )

        assert json_string(result['message']).startswith(
            'Could not write /opt/deploy.sh on the host, so nothing was submitted: '
            + explanation
        )

    @pytest.mark.asyncio
    async def test_a_rule_rejection_names_its_gate(
        self, mock_http_client, mock_token_manager
    ):
        result = await run_refused(mock_http_client, recorded('rejected_by_rule'))

        assert result['rejection_gate'] == 'approval'


async def drain_signals() -> None:
    if local_signal._tasks:
        await asyncio.gather(*local_signal._tasks)


class TestLocalSignal:
    """The desktop signal tells the person the same states apart."""

    @pytest.fixture
    def signals(self, desktop_notifications):
        async def sent() -> list[tuple[str, str]]:
            await drain_signals()
            return [call.args[:2] for call in desktop_notifications.call_args_list]

        with local_signal.stdio_transport():
            yield sent

    @pytest.mark.asyncio
    async def test_waiting_for_the_rating(
        self, mock_http_client, mock_token_manager, signals
    ):
        await create(mock_http_client, recorded('created_waiting_for_rating'))

        assert await signals() == [
            (
                'Alpacon: risk rating pending',
                (
                    f'Work Session {SESSION_ID} is waiting for its AI risk rating. '
                    'No approver has been asked yet.'
                ),
            )
        ]

    @pytest.mark.asyncio
    async def test_waiting_for_an_approver_reads_as_before(
        self, mock_http_client, mock_token_manager, signals
    ):
        await create(mock_http_client, recorded('created_waiting_for_approver'))

        assert await signals() == [
            (
                'Alpacon: approval pending',
                (
                    f'Work Session {SESSION_ID} is waiting for approval. '
                    'Open the approval or wait for an approver.'
                ),
            )
        ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('scenario', 'title', 'body'),
        [
            (
                'rated_waiting_for_approver',
                'Alpacon: approval pending',
                'is waiting for approval. Open the approval or wait for an approver.',
            ),
            (
                'opened_by_rule_after_rating',
                'Alpacon: session opened by a rule',
                'was opened by a workspace rule. No person approved it.',
            ),
            (
                'approved_by_person',
                'Alpacon: session approved',
                'was approved by a person.',
            ),
            (
                'rejected_by_rule',
                'Alpacon: session rejected by a rule',
                'was rejected by a workspace rule at the approval gate.',
            ),
        ],
    )
    async def test_the_end_of_a_wait_is_announced_once(
        self, mock_http_client, mock_token_manager, signals, scenario, title, body
    ):
        await create(mock_http_client, recorded('created_waiting_for_rating'))
        # Each signal is sent from its own thread: let the first one land.
        created = await signals()
        assert [sent for sent, _ in created] == ['Alpacon: risk rating pending']
        await get(mock_http_client, recorded('waiting_for_rating'))
        await get(mock_http_client, recorded(scenario))
        await get(mock_http_client, recorded(scenario))

        assert await signals() == [
            *created,
            (title, f'Work Session {SESSION_ID} {body}'),
        ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize('scenario', [*STATES, *UNNAMED])
    async def test_reading_a_session_nobody_waited_on_is_silent(
        self, mock_http_client, mock_token_manager, signals, scenario
    ):
        await get(mock_http_client, recorded(scenario))

        assert await signals() == []

    @pytest.mark.asyncio
    async def test_a_session_a_rule_opens_at_once_is_silent(
        self, mock_http_client, mock_token_manager, signals
    ):
        await create(mock_http_client, recorded('opened_by_rule_at_create'))

        assert await signals() == []

    @pytest.mark.asyncio
    async def test_a_command_refused_during_the_rating_asks_for_no_approver(
        self, mock_http_client, mock_token_manager, signals
    ):
        await create(mock_http_client, recorded('created_waiting_for_rating'))
        assert len(await signals()) == 1
        await run_refused(mock_http_client, recorded('waiting_for_rating'))

        assert [title for title, _ in await signals()] == [
            'Alpacon: risk rating pending'
        ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize('change', ['modification', 'extension'])
    async def test_a_later_change_request_still_asks_for_approval(
        self, mock_http_client, mock_token_manager, signals, change
    ):
        await create(mock_http_client, recorded('created_waiting_for_rating'))
        assert len(await signals()) == 1
        queued = recorded(
            'opened_by_rule_after_rating',
            **{f'pending_{change}_request': {'id': 'request-1'}},
        )
        if change == 'modification':
            mock_http_client.patch.return_value = queued
            await work_session_update(
                session_id=SESSION_ID,
                workspace='testworkspace',
                servers=[SERVER_ID],
                region='ap1',
            )
        else:
            mock_http_client.post.return_value = queued
            await work_session_extend(
                session_id=SESSION_ID,
                workspace='testworkspace',
                expires_at='2026-12-15T14:00:00+00:00',
                reason='More time',
                region='ap1',
            )

        assert [title for title, _ in await signals()] == [
            'Alpacon: risk rating pending',
            'Alpacon: approval pending',
        ]
        await get(mock_http_client, queued)
        assert [title for title, _ in (await signals())[2:]] == [
            'Alpacon: session opened by a rule'
        ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('scenario', 'ended'),
        [
            (
                'rejected_by_rule',
                (
                    'Alpacon: session rejected by a rule',
                    (
                        f'Work Session {SESSION_ID} was rejected by a workspace rule '
                        'at the approval gate.'
                    ),
                ),
            ),
            (
                'opened_by_rule_after_rating',
                (
                    'Alpacon: session opened by a rule',
                    (
                        f'Work Session {SESSION_ID} was opened by a workspace rule. '
                        'No person approved it.'
                    ),
                ),
            ),
        ],
    )
    async def test_a_refusal_that_finds_the_decision_announces_it_once(
        self, mock_http_client, mock_token_manager, signals, scenario, ended
    ):
        await create(mock_http_client, recorded('created_waiting_for_rating'))
        assert len(await signals()) == 1
        await run_refused(mock_http_client, recorded(scenario))
        assert (await signals())[1:] == [ended]

        await run_refused(mock_http_client, recorded(scenario))
        await get(mock_http_client, recorded(scenario))
        assert len(await signals()) == 2

    @pytest.mark.asyncio
    async def test_a_rule_rejection_signals_its_own_gate_over_the_refusal_s(
        self, mock_http_client, mock_token_manager, signals
    ):
        await create(mock_http_client, recorded('created_waiting_for_rating'))
        assert len(await signals()) == 1
        await run_refused(
            mock_http_client, recorded('rejected_by_rule'), refusal=FORBIDDEN_BY_GATE
        )

        ((_, body),) = (await signals())[1:]
        assert body.endswith('rejected by a workspace rule at the approval gate.')

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'scenario',
        ['opened_by_rule_after_rating', 'opened_under_advisory', 'rejected_by_rule'],
    )
    async def test_a_decision_this_process_never_waited_for_is_not_a_denial(
        self, mock_http_client, mock_token_manager, signals, scenario
    ):
        result = await run_refused(
            mock_http_client, recorded(scenario), refusal=FORBIDDEN_BY_GATE
        )

        assert result['status_code'] == 403
        assert await signals() == []

    @pytest.mark.asyncio
    async def test_a_refusal_that_finds_an_approver_asked_is_not_announced_again(
        self, mock_http_client, mock_token_manager, signals
    ):
        await create(mock_http_client, recorded('created_waiting_for_rating'))
        assert len(await signals()) == 1
        await run_refused(mock_http_client, recorded('rated_waiting_for_approver'))
        assert [title for title, _ in (await signals())[1:]] == [
            'Alpacon: approval pending'
        ]

        # As once the window that drops a repeated signal is over.
        local_signal._limiter._pending.clear()
        local_signal._limiter._windows.clear()
        await get(mock_http_client, recorded('rated_waiting_for_approver'))
        assert len(await signals()) == 2

    @pytest.mark.asyncio
    async def test_a_refusal_in_a_session_decided_elsewhere_asks_for_no_approval(
        self, mock_http_client, mock_token_manager, signals
    ):
        await run_refused(mock_http_client, recorded('rejected_by_rule'))

        assert await signals() == []

    @pytest.mark.asyncio
    async def test_an_older_server_keeps_the_approval_signal_only(
        self, mock_http_client, mock_token_manager, signals
    ):
        await create(mock_http_client, from_older_server('created_waiting_for_rating'))
        await get(mock_http_client, from_older_server('approved_by_person'))

        assert [title for title, _ in await signals()] == ['Alpacon: approval pending']


@pytest.mark.asyncio
async def test_guidance_tells_the_model_to_wait_and_not_to_recreate():
    descriptions = await tool_descriptions()

    for tool in ('work_session_create', 'work_session_get'):
        assert 'admission_state' in descriptions[tool]
        for state in set(STATES.values()):
            assert state in descriptions[tool]
    assert 'to change its rating' in descriptions['work_session_create']


@pytest.mark.parametrize(
    ('path', 'start'),
    [
        ('SKILL.md', 'A person approves Work Sessions'),
        ('references/approvals.md', 'A person decides every access approval'),
        ('references/approvals.md', '- `WORK_SESSION_PENDING`:'),
    ],
)
def test_the_skill_does_not_send_every_waiting_session_to_a_person(path, start):
    lines = (SKILL / path).read_text().splitlines()
    (guidance,) = (line for line in lines if line.startswith(start))

    assert '`admission_state`' in guidance
