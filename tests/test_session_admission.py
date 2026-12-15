"""How the session tools name where a Work Session's admission stands."""

import asyncio
import json
from copy import deepcopy
from pathlib import Path

import pytest

from tests.conftest import http_client_fixture, tool_descriptions
from tools.work_session_tools import (
    work_session_create,
    work_session_get,
    work_session_list,
    work_session_update,
)
from utils import local_signal
from utils.common import work_session_gate_response
from utils.session_admission import admission_state
from utils.types import ToolResponse

mock_http_client = http_client_fixture('tools.work_session_tools')

# Session bodies the Alpacon API returned to an MCP credential, by scenario, cut to
# the fields that identify the session and say how it was admitted; ids are replaced.
RECORDED: dict[str, dict[str, object]] = json.loads(
    Path(__file__).with_name('work_session_admission.json').read_text()
)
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
        assert 'No approver has been asked yet' in result['message']
        assert 'work_session_get' in result['next_action']
        assert 'to change its rating' in result['next_action']
        assert 'A human must approve' not in result['message'] + result['next_action']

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
        assert 'pending human approval' in result['message']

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
            assert 'pending human approval' in result['message']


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

        assert 'No approver has been asked yet' in result['next_action']
        assert 'to change its rating' in result['next_action']
        assert 'requires_human_approval' not in result

    @pytest.mark.asyncio
    async def test_tells_the_model_an_approver_decides(
        self, mock_http_client, mock_token_manager
    ):
        result = await get(mock_http_client, recorded('rated_waiting_for_approver'))

        assert result['requires_human_approval'] is True
        assert 'A human must approve this Work Session' in result['next_action']

    @pytest.mark.asyncio
    async def test_a_rule_rejection_returns_the_gate_and_the_next_step(
        self, mock_http_client, mock_token_manager
    ):
        result = await get(mock_http_client, recorded('rejected_by_rule'))

        assert result['data']['rejection_gate'] == 'approval'
        assert result['data']['next_step'] == {'kind': 'stop'}
        assert 'risk_level' not in result['data']['ai_suggestion']
        assert result['next_action'].startswith('A workspace rule rejected')
        assert 'Stop' in result['next_action']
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

        assert ('risk_level' in result['data']['ai_suggestion']) is rated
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
        assert result['next_action'].startswith('The Work Session is paused.')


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
        assert 'No approver has been asked yet' in result['next_action']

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

        assert 'admission_states' not in result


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
        await get(mock_http_client, recorded('waiting_for_rating'))
        await get(mock_http_client, recorded(scenario))
        await get(mock_http_client, recorded(scenario))

        assert (await signals())[1:] == [(title, f'Work Session {SESSION_ID} {body}')]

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
        local_signal.signal_result(
            work_session_gate_response('work_session_not_active'),
            {
                'work_session_id': SESSION_ID,
                'workspace': 'testworkspace',
                'region': 'ap1',
            },
            tool_name='execute_command',
        )

        assert [title for title, _ in await signals()] == [
            'Alpacon: risk rating pending'
        ]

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
