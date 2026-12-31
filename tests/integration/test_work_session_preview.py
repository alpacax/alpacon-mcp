"""work_session_preview_update end to end over MockTransport: the registered
tool, its decorators and the real HTTP client, with Alpacon faked at the
transport boundary.
"""

import json
from collections.abc import Callable, Mapping
from http import HTTPStatus

import httpx
import pytest
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import CallToolResult, InputRequiredResult, TextContent

from server import mcp
from tests.integration.conftest import SERVER_ID
from tools.work_session_tools import work_session_preview_update

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]

_TOOL = work_session_preview_update.__name__

_SESSION_ID = '7c9e6679-7425-40de-944b-e07fc1f90ae7'
_PREVIEW_PATH = f'/api/work-sessions/sessions/{_SESSION_ID}/modification-preview/'
_DIGEST = 'sha256:' + '3f' * 32
_SUDO_POLICY_ID = '0b5c1e5e-3c43-4b6f-9d2a-6f1f0d7e2a11'

_PLAN = [
    {
        'server': SERVER_ID,
        'username': 'deploy',
        'line': 'sudo systemctl status nginx',
        'proposed_class': 'read',
        'expected_result': 'nginx is active',
    },
    {
        'server': SERVER_ID,
        'username': 'deploy',
        'line': "sudo systemctl restart nginx && sudo sh -c 'rm -f /tmp/a; ls /tmp'",
        'proposed_class': 'destructive',
        'expected_result': 'nginx restarts and /tmp/a is gone',
    },
]

_STEPS = [
    {
        'order': 0,
        'proposed_class': 'read',
        'effective_class': 'read',
        'risk_level': 'LOW',
        'approved': True,
    },
    {
        'order': 1,
        'proposed_class': 'destructive',
        'effective_class': 'destructive',
        'risk_level': 'MEDIUM',
        'approved': True,
    },
]

_SUCCESS_CONTEXT = {
    'status': 'success',
    'region': 'ap1',
    'workspace': 'testworkspace',
    'session_id': _SESSION_ID,
}


def _preview_handler(
    answer_status: int, answer: Mapping[str, object], sent: list[dict[str, object]]
) -> Callable[[httpx.Request], httpx.Response]:
    """Answer the preview route alone, recording each body it was sent."""

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == 'POST'
        assert request.url.path == _PREVIEW_PATH
        sent.append(json.loads(request.content))
        return httpx.Response(answer_status, json=answer)

    return handler


def _structured(result: CallToolResult | InputRequiredResult) -> dict[str, object]:
    """The result a client reads, checked to match its text block."""
    assert isinstance(result, CallToolResult)
    assert isinstance(result.structured_content, dict)
    (content,) = result.content
    assert isinstance(content, TextContent)
    assert json.loads(content.text) == result.structured_content
    return result.structured_content


class TestWorkSessionPreviewUpdate:
    async def test_gaps_and_advice_come_back_as_the_server_sent_them(
        self, patched_http_client, mock_token_for_integration
    ) -> None:
        answer = {
            'work_session_id': _SESSION_ID,
            'plan_digest': _DIGEST,
            'decision': 'allowed',
            'steps': _STEPS,
            'sudo_gaps': [
                {'step': 0, 'pattern': 'systemctl status nginx'},
                {'step': 1, 'pattern': 'systemctl restart nginx'},
                {'step': 1, 'pattern': None},
            ],
            'advice': [
                {
                    'code': 'destructive_without_evidence',
                    'step': 1,
                    'detail': 'A destructive step names no earlier dry run or backup.',
                }
            ],
            'next_step': {'kind': 'amend_purpose', 'session_id': _SESSION_ID},
        }
        sent: list[dict[str, object]] = []
        patched_http_client.set_handler(_preview_handler(HTTPStatus.OK, answer, sent))

        result = await mcp.call_tool(
            _TOOL,
            {
                'session_id': _SESSION_ID,
                'workspace': 'testworkspace',
                'region': 'ap1',
                'execution_plan': _PLAN,
                'servers': [SERVER_ID],
            },
        )

        assert _structured(result) == {**_SUCCESS_CONTEXT, 'data': answer}
        assert sent == [{'execution_plan': _PLAN, 'servers': [SERVER_ID]}]

    async def test_a_plan_with_no_gap_gets_no_next_step(
        self, patched_http_client, mock_token_for_integration
    ) -> None:
        # A file step goes out as given: no args, shell or groupname added.
        plan = [
            {
                'server': SERVER_ID,
                'username': 'root',
                'file': {
                    'interpreter': '/bin/sh',
                    'path': '/opt/tools/restart.sh',
                    'content': 'systemctl restart nginx\n',
                },
                'proposed_class': 'write',
                'expected_result': 'nginx restarts',
            }
        ]
        answer = {
            'work_session_id': _SESSION_ID,
            'plan_digest': _DIGEST,
            'decision': 'allowed',
            'steps': [
                {**_STEPS[0], 'proposed_class': 'write', 'effective_class': 'write'}
            ],
            'sudo_gaps': [],
            'advice': [],
        }
        sent: list[dict[str, object]] = []
        patched_http_client.set_handler(_preview_handler(HTTPStatus.OK, answer, sent))

        result = await mcp.call_tool(
            _TOOL,
            {
                'session_id': _SESSION_ID,
                'workspace': 'testworkspace',
                'region': 'ap1',
                'execution_plan': plan,
                'title': 'Restart nginx',
                'scopes': ['command'],
            },
        )

        structured = _structured(result)
        assert structured == {**_SUCCESS_CONTEXT, 'data': answer}
        data = structured['data']
        assert isinstance(data, dict)
        assert 'next_step' not in data
        assert sent == [
            {'execution_plan': plan, 'title': 'Restart nginx', 'scopes': ['command']}
        ]

    async def test_a_plan_refusal_carries_the_whole_server_body(
        self, patched_http_client, mock_token_for_integration
    ) -> None:
        # The 400 Alpacon answers when the evaluation denies step 1 as CRITICAL.
        refusal = {
            'code': 'work_session_execution_plan_risk_denied',
            'steps': [1],
            'decision': 'denied',
            'reason_class': 'risk',
            'next_step': {'kind': 'stop'},
        }
        sent: list[dict[str, object]] = []
        patched_http_client.set_handler(
            _preview_handler(HTTPStatus.BAD_REQUEST, refusal, sent)
        )

        result = await mcp.call_tool(
            _TOOL,
            {
                'session_id': _SESSION_ID,
                'workspace': 'testworkspace',
                'region': 'ap1',
                'execution_plan': _PLAN,
            },
        )

        assert _structured(result) == {
            'status': 'error',
            'message': 'Failed to preview the Work Session modification',
            'status_code': HTTPStatus.BAD_REQUEST,
            'error_code': 'work_session_execution_plan_risk_denied',
            'region': 'ap1',
            'workspace': 'testworkspace',
            'session_id': _SESSION_ID,
            'details': refusal,
        }
        assert sent == [{'execution_plan': _PLAN}]

    @pytest.mark.parametrize(
        'plan',
        [
            pytest.param(
                [{'carried': 0}, {'carried': 1}, {**_PLAN[1], 'evidence_steps': [1]}],
                id='before-new-steps',
            ),
            # Alpacon refuses these, so they have to reach it as written: without
            # the other key, a completed step would go out as a new one.
            pytest.param([{'carried': 0, 'rerun': True}, _PLAN[1]], id='unknown-key'),
            pytest.param([{'carried': 0, **_PLAN[0]}, _PLAN[1]], id='whole-step'),
            pytest.param([{'carried': 0}], id='no-new-step'),
        ],
    )
    async def test_carried_steps_go_out_as_given(
        self, patched_http_client, mock_token_for_integration, plan
    ) -> None:
        answer = {'decision': 'allowed', 'sudo_gaps': [], 'advice': []}
        sent: list[dict[str, object]] = []
        patched_http_client.set_handler(_preview_handler(HTTPStatus.OK, answer, sent))

        result = await mcp.call_tool(
            _TOOL,
            {
                'session_id': _SESSION_ID,
                'workspace': 'testworkspace',
                'region': 'ap1',
                'execution_plan': plan,
            },
        )

        assert _structured(result) == {**_SUCCESS_CONTEXT, 'data': answer}
        assert sent == [{'execution_plan': plan}]

    async def test_a_carried_flag_is_not_read_as_an_order(
        self, patched_http_client, mock_token_for_integration
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            pytest.fail(f'Unexpected {request.method} to {request.url.path}')

        patched_http_client.set_handler(handler)

        with pytest.raises(
            ToolError, match=r'carried\s+Input should be a valid integer'
        ):
            await mcp.call_tool(
                _TOOL,
                {
                    'session_id': _SESSION_ID,
                    'workspace': 'testworkspace',
                    'region': 'ap1',
                    'execution_plan': [{'carried': True}, _PLAN[1]],
                },
            )

    @pytest.mark.parametrize('orders', [[0, 2], []])
    async def test_a_carried_steps_mismatch_names_the_right_orders(
        self, patched_http_client, mock_token_for_integration, orders
    ) -> None:
        refusal = {
            'code': 'work_session_execution_plan_carried_steps_mismatch',
            'carried_steps': orders,
        }
        sent: list[dict[str, object]] = []
        patched_http_client.set_handler(
            _preview_handler(HTTPStatus.CONFLICT, refusal, sent)
        )

        result = await mcp.call_tool(
            _TOOL,
            {
                'session_id': _SESSION_ID,
                'workspace': 'testworkspace',
                'region': 'ap1',
                'execution_plan': [{'carried': 1}, _PLAN[1]],
            },
        )

        body = _structured(result)
        assert body['status'] == 'error'
        assert body['status_code'] == HTTPStatus.CONFLICT
        assert body['error_code'] == refusal['code']
        assert body['details'] == refusal
        assert 'details.carried_steps' in str(body['message'])
        assert len(sent) == 1

    @pytest.mark.parametrize(
        'item',
        [
            pytest.param({'carried': 1, 'rerun': True}, id='proposed'),
            pytest.param({'carried': 1}, id='left-out'),
            # Alpacon refuses these, so they have to reach it as written.
            pytest.param({'carried': 1, 'rerun': False}, id='false'),
            pytest.param({'carried': 1, 'rerun': 'true'}, id='text'),
            pytest.param({'carried': 1, 'rerun': None}, id='null'),
            pytest.param(
                {'carried': 1, 'rerun': 'true', **_PLAN[0]}, id='text-on-a-whole-step'
            ),
        ],
    )
    async def test_a_proposed_rerun_goes_out_as_given(
        self, patched_http_client, mock_token_for_integration, item
    ) -> None:
        answer = {'decision': 'allowed', 'sudo_gaps': [], 'advice': []}
        sent: list[dict[str, object]] = []
        patched_http_client.set_handler(_preview_handler(HTTPStatus.OK, answer, sent))
        plan = [{'carried': 0}, item, _PLAN[1]]

        result = await mcp.call_tool(
            _TOOL,
            {
                'session_id': _SESSION_ID,
                'workspace': 'testworkspace',
                'region': 'ap1',
                'execution_plan': plan,
            },
        )

        assert _structured(result) == {**_SUCCESS_CONTEXT, 'data': answer}
        assert sent == [{'execution_plan': plan}]

    async def test_the_carried_item_publishes_an_optional_rerun(self) -> None:
        (tool,) = [t for t in await mcp.list_tools() if t.name == _TOOL]
        item = tool.input_schema['$defs']['ExecutionPlanCarriedStepInput']

        assert item['properties']['rerun']['type'] == 'boolean'
        assert item['properties']['rerun']['description']
        assert item['required'] == ['carried']

    async def test_a_rerun_of_a_running_step_names_the_step(
        self, patched_http_client, mock_token_for_integration
    ) -> None:
        refusal = {
            'code': 'work_session_execution_plan_rerun_running',
            'steps': [0],
        }
        sent: list[dict[str, object]] = []
        patched_http_client.set_handler(
            _preview_handler(HTTPStatus.CONFLICT, refusal, sent)
        )

        result = await mcp.call_tool(
            _TOOL,
            {
                'session_id': _SESSION_ID,
                'workspace': 'testworkspace',
                'region': 'ap1',
                'execution_plan': [{'carried': 0, 'rerun': True}, _PLAN[1]],
            },
        )

        body = _structured(result)
        assert body['status'] == 'error'
        assert body['status_code'] == HTTPStatus.CONFLICT
        assert body['error_code'] == refusal['code']
        assert body['details'] == refusal
        assert 'details.steps' in str(body['message'])
        assert len(sent) == 1

    async def test_sudo_policies_go_out_as_given(
        self, patched_http_client, mock_token_for_integration
    ) -> None:
        # The patterns the previous preview's sudo_gaps named, proposed with the
        # plan; the server measures the gaps against this set.
        policies = [
            {'commands': ['systemctl status nginx']},
            {
                'id': _SUDO_POLICY_ID,
                'commands': ['systemctl restart nginx'],
                'session_authorized': False,
                'reason': 'Restart the web server',
                'valid_until': None,
            },
        ]
        answer = {
            'work_session_id': _SESSION_ID,
            'plan_digest': _DIGEST,
            'decision': 'allowed',
            'steps': _STEPS,
            'sudo_gaps': [{'step': 1, 'pattern': None}],
            'advice': [],
            'next_step': {'kind': 'amend_purpose', 'session_id': _SESSION_ID},
        }
        sent: list[dict[str, object]] = []
        patched_http_client.set_handler(_preview_handler(HTTPStatus.OK, answer, sent))

        result = await mcp.call_tool(
            _TOOL,
            {
                'session_id': _SESSION_ID,
                'workspace': 'testworkspace',
                'region': 'ap1',
                'execution_plan': _PLAN,
                'sudo_policies': policies,
            },
        )

        assert _structured(result) == {**_SUCCESS_CONTEXT, 'data': answer}
        assert sent == [{'execution_plan': _PLAN, 'sudo_policies': policies}]

    @pytest.mark.parametrize(
        ('policy', 'field'),
        [
            pytest.param({'reason': 'no patterns'}, 'commands', id='no-commands'),
            pytest.param({'commands': [7]}, r'commands\.0', id='non-string-pattern'),
            pytest.param(
                {'commands': ['uptime'], 'users': 'everyone'}, 'users', id='bare-users'
            ),
        ],
    )
    async def test_a_malformed_sudo_policy_is_refused_before_any_request(
        self, patched_http_client, mock_token_for_integration, policy, field
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            pytest.fail(f'Unexpected {request.method} to {request.url.path}')

        patched_http_client.set_handler(handler)

        with pytest.raises(ToolError, match=rf'sudo_policies\.0\.{field}'):
            await mcp.call_tool(
                _TOOL,
                {
                    'session_id': _SESSION_ID,
                    'workspace': 'testworkspace',
                    'region': 'ap1',
                    'execution_plan': _PLAN,
                    'sudo_policies': [policy],
                },
            )

    async def test_the_request_outlasts_the_servers_evaluation(
        self, patched_http_client, mock_token_for_integration
    ) -> None:
        timeouts: list[float] = []

        def handler(request: httpx.Request) -> httpx.Response:
            timeouts.append(request.extensions['timeout']['read'])
            return httpx.Response(HTTPStatus.OK, json={'decision': 'allowed'})

        patched_http_client.set_handler(handler)

        await mcp.call_tool(
            _TOOL,
            {
                'session_id': _SESSION_ID,
                'workspace': 'testworkspace',
                'execution_plan': _PLAN,
            },
        )

        (read_timeout,) = timeouts
        assert read_timeout > 90

    async def test_a_timed_out_preview_says_nothing_was_applied(
        self, patched_http_client, mock_token_for_integration
    ) -> None:
        sent: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(request)
            raise httpx.ReadTimeout('no answer', request=request)

        patched_http_client.set_handler(handler)

        result = await mcp.call_tool(
            _TOOL,
            {
                'session_id': _SESSION_ID,
                'workspace': 'testworkspace',
                'execution_plan': _PLAN,
            },
        )

        assert len(sent) == 1
        body = _structured(result)
        assert body['status'] == 'error'
        next_action = str(body['next_action'])
        assert 'Nothing was applied' in next_action
        assert 'AI usage' in next_action
