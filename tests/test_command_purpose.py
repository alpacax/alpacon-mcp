"""Tests for command purpose demands and answers."""

from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from unittest.mock import patch

import httpx
import pytest

from server import mcp
from tests.command_support import mock_http_client as mock_http_client
from tests.conftest import VALID_SERVER_ID, tool_descriptions
from tests.json_assertions import json_object, json_string
from tools.command.submission import (
    PURPOSE_MAX_LENGTH,
    _answer_purpose_demand,
    _submit_command,
)
from tools.command_tools import (
    execute_command,
    execute_command_multi_server,
    state_command_purpose,
)
from utils.types import JsonValue, ToolResponse


class TestPurposeDemand:
    """The client half of the ADR 0052 purpose gate."""

    @pytest.mark.asyncio
    async def test_execute_command_declares_demand_support(
        self, mock_http_client, mock_token_manager
    ):
        # The gate arms only for a client that declares it answers. Without
        # this field the server feature is unreachable from MCP.
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-500'}
            mock_poll.return_value = {
                'id': 'cmd-500',
                'handled_at': '2026-04-03T03:00:01Z',
            }

            await execute_command(
                server_id=VALID_SERVER_ID,
                command='ls -la',
                workspace='testworkspace',
                timeout=10,
            )

        assert mock_submit.call_args.kwargs['purpose_demand_supported'] is True

    @pytest.mark.asyncio
    async def test_multi_server_does_not_declare_demand_support(
        self, mock_http_client, mock_token_manager
    ):
        # Nothing waits on a fleet submission, so a demand would park every
        # command for the deadline with no one to answer it.
        with patch('tools.command_tools._submit_command') as mock_submit:
            mock_submit.return_value = {'id': 'cmd-501'}

            await execute_command_multi_server(
                server_ids=[VALID_SERVER_ID],
                command='uptime',
                workspace='testworkspace',
                purpose='Confirm the reboot window actually took.',
            )

        assert mock_submit.call_args.kwargs.get('purpose_demand_supported') is None
        assert (
            mock_submit.call_args.kwargs['purpose']
            == 'Confirm the reboot window actually took.'
        )

    @pytest.mark.asyncio
    async def test_submit_sends_purpose_and_capability(self, mock_http_client):
        mock_http_client.post.return_value = {'id': 'cmd-502'}

        await _submit_command(
            server_id=VALID_SERVER_ID,
            command='systemctl restart chronyd',
            workspace='testworkspace',
            purpose='The host clock is 40s ahead, so the cert reads as not-yet-valid.',
            purpose_demand_supported=True,
            region='ap1',
            token='test-token',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/commands/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'shell': 'system',
                'line': 'systemctl restart chronyd',
                'purpose': (
                    'The host clock is 40s ahead, so the cert reads as not-yet-valid.'
                ),
                'purpose_demand_supported': True,
            },
        )

    @pytest.mark.asyncio
    async def test_submit_truncates_purpose_to_the_server_ceiling(
        self, mock_http_client
    ):
        # A purpose over the ceiling is a 400, and a 400 costs the command its
        # one demand—so trim rather than let the server refuse.
        mock_http_client.post.return_value = {'id': 'cmd-503'}

        await _submit_command(
            server_id=VALID_SERVER_ID,
            command='true',
            workspace='testworkspace',
            purpose='x' * (PURPOSE_MAX_LENGTH + 500),
            region='ap1',
            token='test-token',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/commands/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'shell': 'system',
                'line': 'true',
                'purpose': 'x' * PURPOSE_MAX_LENGTH,
            },
        )

    @pytest.mark.asyncio
    async def test_submit_treats_a_blank_purpose_as_unstated(self, mock_http_client):
        # Whitespace is truthy, so without a strip this reaches the server as a
        # purpose, earns a 400, and the 400 spends the command's one demand. The
        # arming check reads absence, so it has to be an absent field.
        mock_http_client.post.return_value = {'id': 'cmd-509'}

        await _submit_command(
            server_id=VALID_SERVER_ID,
            command='true',
            workspace='testworkspace',
            purpose='   \n\t ',
            purpose_demand_supported=True,
            region='ap1',
            token='test-token',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/commands/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'shell': 'system',
                'line': 'true',
                'purpose_demand_supported': True,
            },
        )

    @pytest.mark.asyncio
    async def test_state_purpose_omits_metadata_it_was_never_given(
        self, mock_http_client, mock_token_manager
    ):
        # This caller knows neither the server nor the command line. An empty
        # string reads as a real value, so the keys must be absent instead.
        with (
            patch('tools.command_tools._answer_purpose_demand') as mock_answer,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_answer.return_value = {'status': 'success', 'status_code': 202}
            mock_poll.return_value = {
                'id': 'cmd-510',
                'status': 'success',
                'handled_at': '2026-04-03T03:00:01Z',
            }

            result = await state_command_purpose(
                command_id='cmd-510',
                purpose='chronyd drifted 40s.',
                workspace='testworkspace',
                timeout=10,
            )

        assert 'server_id' not in result
        assert 'command' not in result
        assert 'shell' not in result
        # The polled row carries both anyway, which is why dropping the echo
        # loses the caller nothing.
        assert json_object(result['data'])['id'] == 'cmd-510'

    @pytest.mark.asyncio
    async def test_execute_command_still_echoes_what_it_knows(
        self, mock_http_client, mock_token_manager
    ):
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-511'}
            mock_poll.return_value = {
                'id': 'cmd-511',
                'handled_at': '2026-04-03T03:00:01Z',
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='ls -la',
                workspace='testworkspace',
                timeout=10,
            )

        assert result['server_id'] == VALID_SERVER_ID
        assert result['command'] == 'ls -la'
        assert result['shell'] == 'system'

    @pytest.mark.asyncio
    async def test_awaiting_purpose_is_the_agents_move_not_a_humans(
        self, mock_http_client, mock_token_manager
    ):
        # No ApprovalRequest exists while the demand is open, so an agent that
        # reads this as "wait for a human" strands a command nobody was asked
        # about. The flags must say the opposite of the approval shape.
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-504'}
            mock_poll.return_value = {
                'id': 'cmd-504',
                'status': 'awaiting_purpose',
                'handled_at': None,
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='bash /tmp/rotate.sh',
                workspace='testworkspace',
                timeout=10,
            )

        assert result['status'] == 'purpose_required'
        assert result['category'] == 'COMMAND_PURPOSE_REQUIRED'
        assert result['requires_human_approval'] is False
        assert result['answerable_by_agent'] is True
        assert result['command_id'] == 'cmd-504'
        assert 'state_command_purpose' in json_string(result['next_action'])
        # No timestamp on this row, so no deadline is invented for it.
        assert 'deadline_seconds' not in result

    @pytest.mark.asyncio
    async def test_awaiting_purpose_returns_without_burning_the_window(
        self, mock_http_client, mock_token_manager
    ):
        # One poll, then out. Sleeping through a 60s demand spends the only
        # chance the command gets to be explained.
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-505'}
            mock_poll.return_value = {
                'id': 'cmd-505',
                'status': 'awaiting_purpose',
                'handled_at': None,
            }

            await execute_command(
                server_id=VALID_SERVER_ID,
                command='bash /tmp/rotate.sh',
                workspace='testworkspace',
                timeout=10,
            )

        assert mock_poll.call_count == 1

    @pytest.mark.asyncio
    async def test_state_purpose_answers_then_waits_for_the_rejudgment(
        self, mock_http_client, mock_token_manager
    ):
        with (
            patch('tools.command_tools._answer_purpose_demand') as mock_answer,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_answer.return_value = {'status': 'success', 'status_code': 202}
            mock_poll.return_value = {
                'id': 'cmd-506',
                'status': 'success',
                'handled_at': '2026-04-03T03:00:01Z',
                'result': 'ok',
            }

            result = await state_command_purpose(
                command_id='cmd-506',
                purpose='chronyd drifted 40s, so the renewed cert reads as future-dated.',
                workspace='testworkspace',
                timeout=10,
            )

        assert result['status'] == 'success'
        assert mock_answer.call_args.kwargs['command_id'] == 'cmd-506'
        # The wait after the answer is the same wait a never-parked command gets.
        assert mock_poll.call_count == 1

    @pytest.mark.asyncio
    async def test_state_purpose_rejects_a_blank_answer_before_spending_the_demand(
        self, mock_http_client, mock_token_manager
    ):
        with patch('tools.command_tools._answer_purpose_demand') as mock_answer:
            result = await state_command_purpose(
                command_id='cmd-507',
                purpose='   ',
                workspace='testworkspace',
            )

        assert result['status'] == 'error'
        mock_answer.assert_not_called()

    @pytest.mark.asyncio
    async def test_state_purpose_refusal_does_not_tell_the_agent_to_resubmit(
        self, mock_http_client, mock_token_manager, make_client
    ):
        # A settled command and a bystander's answer share one error code, so
        # the guidance cannot claim which happened—and must not send the agent
        # into a resubmission, which needs its own approval and may run twice.
        refused = httpx.Response(
            HTTPStatus.BAD_REQUEST, json={'code': 'command_purpose_not_demanded'}
        )
        client = make_client(httpx.MockTransport(lambda _: refused))
        with (
            patch('tools.command_tools._answer_purpose_demand') as mock_answer,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_answer.return_value = await client.request(
                'POST', 'https://ws.ap1.alpacon.io/api/events/commands/cmd-508/purpose/'
            )

            result = await state_command_purpose(
                command_id='cmd-508',
                purpose='Too late.',
                workspace='testworkspace',
            )

        assert result['status'] == 'error'
        assert result['status_code'] == HTTPStatus.BAD_REQUEST
        assert result['error_code'] == 'command_purpose_not_demanded'
        assert 'Do not resubmit' in json_string(result['message'])
        assert 'check_command_status' in json_string(result['message'])
        mock_poll.assert_not_called()

    @pytest.mark.asyncio
    async def test_tool_descriptions_teach_the_demand(self):
        descriptions = await tool_descriptions()

        exec_text = descriptions['execute_command']
        assert 'purpose_required' in exec_text
        assert 'state_command_purpose' in exec_text

        answer_text = descriptions['state_command_purpose']
        assert 'one demand per command' in answer_text

    @pytest.mark.asyncio
    async def test_purpose_parameters_teach_what_makes_a_purpose_useful(self):
        tools = {t.name: t for t in await mcp.list_tools()}

        for name in ('execute_command', 'state_command_purpose'):
            purpose = tools[name].input_schema['properties']['purpose']['description']
            assert 'local to this host' in purpose
            assert 'cannot lower' in purpose
            assert 'local to this host' not in (tools[name].description or '')


class TestPurposeDemandWindow:
    """What the response says about how long is left."""

    @staticmethod
    def _parked(expires_at: str | None) -> dict[str, JsonValue]:
        row: dict[str, JsonValue] = {
            'id': 'cmd-600',
            'status': 'awaiting_purpose',
            'handled_at': None,
        }
        if expires_at is not None:
            row['purpose_expires_at'] = expires_at
        return row

    async def _demand(self, row: dict[str, JsonValue]) -> ToolResponse:
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-600'}
            mock_poll.return_value = row
            return await execute_command(
                server_id=VALID_SERVER_ID,
                command='bash /tmp/rotate.sh',
                workspace='testworkspace',
                timeout=10,
            )

    @pytest.mark.asyncio
    async def test_the_window_measures_against_the_servers_expiry(
        self, mock_http_client, mock_token_manager
    ):
        # The server derives the expiry because the window's length is a
        # setting no endpoint publishes, so this client has no length to assume
        # and cannot be wrong about one.
        expiry = datetime.now(UTC) + timedelta(seconds=30)
        result = await self._demand(self._parked(expiry.isoformat()))

        deadline = result['deadline_seconds']
        assert isinstance(deadline, int)
        assert abs(deadline - 30) <= 2
        assert result['deadline_at'] == expiry.isoformat()
        assert (
            f'If no purpose arrives by {expiry.isoformat()} '
            f'(about {result["deadline_seconds"]} s), the command is judged again '
            'without one: it runs, waits for a human approver (who is notified '
            'then), or is refused. Read the result with check_command_status; do not '
            'resubmit.'
        ) in json_string(result['message'])

    @pytest.mark.asyncio
    async def test_an_elapsed_window_reports_zero_not_a_negative(
        self, mock_http_client, mock_token_manager
    ):
        expiry = datetime.now(UTC) - timedelta(hours=1)
        result = await self._demand(self._parked(expiry.isoformat()))

        assert result['deadline_seconds'] == 0
        assert result['deadline_at'] == expiry.isoformat()
        assert (
            f'If no purpose arrives by {expiry.isoformat()} (about 0 s), '
            'the command is judged again without one: it runs, waits for a '
            'human approver (who is notified then), or is refused. Read the '
            'result with check_command_status; do not resubmit.'
        ) in json_string(result['message'])

    @pytest.mark.asyncio
    async def test_no_expiry_means_no_deadline_rather_than_a_guess(
        self, mock_http_client, mock_token_manager
    ):
        # Inventing one would publish a deadline that does not exist on a
        # workspace which raised COMMAND_PURPOSE_DEADLINE.
        result = await self._demand(self._parked(None))

        assert 'deadline_seconds' not in result
        assert 'deadline_at' not in result
        assert 'the command is judged again without one' in json_string(
            result['message']
        )
        assert (
            'Read the result with check_command_status; do not resubmit.'
            in json_string(result['message'])
        )

    @pytest.mark.asyncio
    async def test_an_unparseable_expiry_is_not_a_crash(
        self, mock_http_client, mock_token_manager
    ):
        result = await self._demand(self._parked('not-a-timestamp'))

        assert result['status'] == 'purpose_required'
        assert 'deadline_seconds' not in result
        assert 'deadline_at' not in result


class TestPurposeDemandHonesty:
    """The declaration and the trimming both have to be true when made."""

    @pytest.mark.asyncio
    async def test_a_scheduled_command_does_not_declare_support(
        self, mock_http_client, mock_token_manager
    ):
        # Verification runs at delivery, not submission
        # (`Command.execute_all_scheduled` filters `scheduled_at__lte=now`), so
        # this call is long gone by the time a demand could open. Declaring
        # support would park the command for the full deadline with nobody left
        # to answer, then drop it into the human queue.
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-601'}
            mock_poll.return_value = {
                'id': 'cmd-601',
                'handled_at': '2026-04-03T03:00:01Z',
            }

            await execute_command(
                server_id=VALID_SERVER_ID,
                command='uptime',
                workspace='testworkspace',
                scheduled_at='2099-01-01T00:00:00Z',
                timeout=10,
            )

        assert mock_submit.call_args.kwargs['purpose_demand_supported'] is False

    @pytest.mark.asyncio
    async def test_a_run_after_chain_does_not_declare_support(
        self, mock_http_client, mock_token_manager
    ):
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-602'}
            mock_poll.return_value = {
                'id': 'cmd-602',
                'handled_at': '2026-04-03T03:00:01Z',
            }

            await execute_command(
                server_id=VALID_SERVER_ID,
                command='uptime',
                workspace='testworkspace',
                run_after=['cmd-100'],
                timeout=10,
            )

        assert mock_submit.call_args.kwargs['purpose_demand_supported'] is False

    @pytest.mark.asyncio
    async def test_execute_command_forwards_the_stated_purpose(
        self, mock_http_client, mock_token_manager
    ):
        # The capability flag was pinned; the value itself was not, so the
        # wiring could have broken silently.
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-603'}
            mock_poll.return_value = {
                'id': 'cmd-603',
                'handled_at': '2026-04-03T03:00:01Z',
            }

            await execute_command(
                server_id=VALID_SERVER_ID,
                command='systemctl restart chronyd',
                workspace='testworkspace',
                purpose='The host clock is 40s ahead of the cert window.',
                timeout=10,
            )

        assert (
            mock_submit.call_args.kwargs['purpose']
            == 'The host clock is 40s ahead of the cert window.'
        )

    @pytest.mark.asyncio
    async def test_a_trimmed_purpose_is_reported_as_trimmed(
        self, mock_http_client, mock_token_manager
    ):
        # The assessor judges what was sent. A caller that is not told its
        # sentence was cut reads a verdict on words it did not write.
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-604'}
            mock_poll.return_value = {
                'id': 'cmd-604',
                'handled_at': '2026-04-03T03:00:01Z',
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='true',
                workspace='testworkspace',
                purpose='x' * (PURPOSE_MAX_LENGTH + 1),
                timeout=10,
            )

        assert result['purpose_truncated'] is True

    @pytest.mark.asyncio
    async def test_a_purpose_within_the_ceiling_is_not_flagged(
        self, mock_http_client, mock_token_manager
    ):
        with (
            patch('tools.command_tools._submit_command') as mock_submit,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_submit.return_value = {'id': 'cmd-605'}
            mock_poll.return_value = {
                'id': 'cmd-605',
                'handled_at': '2026-04-03T03:00:01Z',
            }

            result = await execute_command(
                server_id=VALID_SERVER_ID,
                command='true',
                workspace='testworkspace',
                purpose='short',
                timeout=10,
            )

        assert 'purpose_truncated' not in result

    @pytest.mark.asyncio
    async def test_the_answer_path_trims_the_same_way_the_submit_path_does(
        self, mock_http_client
    ):
        # Both write paths strip first, so leading whitespace never eats into
        # the 2000-character budget on one path and not the other.
        mock_http_client.post.return_value = {'status': 'success', 'status_code': 202}

        await _answer_purpose_demand(
            command_id='cmd-606',
            purpose='   ' + 'x' * (PURPOSE_MAX_LENGTH + 10),
            workspace='testworkspace',
            region='ap1',
            token='test-token',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/events/commands/cmd-606/purpose/',
            token='test-token',
            data={'purpose': 'x' * PURPOSE_MAX_LENGTH},
        )

    @pytest.mark.asyncio
    async def test_a_rejudgment_that_still_needs_a_human_says_so(
        self, mock_http_client, mock_token_manager
    ):
        # The tool description promises "an approval-pending result when a
        # human is still needed"; nothing held it to that.
        with (
            patch('tools.command_tools._answer_purpose_demand') as mock_answer,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_answer.return_value = {'status': 'success', 'status_code': 202}
            mock_poll.return_value = {
                'id': 'cmd-607',
                'status': 'awaiting_approval',
                'handled_at': None,
            }

            result = await state_command_purpose(
                command_id='cmd-607',
                purpose='chronyd drifted 40s.',
                workspace='testworkspace',
                timeout=10,
            )

        assert result['status'] == 'pending_approval'
        assert result['requires_human_approval'] is True

    @pytest.mark.asyncio
    async def test_the_fleet_tool_reports_its_own_truncation(
        self, mock_http_client, mock_token_manager
    ):
        # The flag is computed near the top and attached after the dispatch
        # loop, which is the shape most likely to come apart in a later edit.
        with patch('tools.command_tools._submit_command') as mock_submit:
            mock_submit.return_value = {'id': 'cmd-608'}

            result = await execute_command_multi_server(
                server_ids=[VALID_SERVER_ID],
                command='uptime',
                workspace='testworkspace',
                purpose='x' * (PURPOSE_MAX_LENGTH + 1),
            )

        assert result['purpose_truncated'] is True

    @pytest.mark.asyncio
    async def test_the_fleet_tool_does_not_flag_a_purpose_that_fits(
        self, mock_http_client, mock_token_manager
    ):
        with patch('tools.command_tools._submit_command') as mock_submit:
            mock_submit.return_value = {'id': 'cmd-609'}

            result = await execute_command_multi_server(
                server_ids=[VALID_SERVER_ID],
                command='uptime',
                workspace='testworkspace',
                purpose='short',
            )

        assert 'purpose_truncated' not in result

    @pytest.mark.asyncio
    async def test_the_answer_path_reports_its_own_truncation(
        self, mock_http_client, mock_token_manager
    ):
        # This is the command's one chance and the verdict returns in the same
        # call, so a caller reading a denial has to know which sentence was
        # judged: the one it wrote, or the one that survived the cut.
        with (
            patch('tools.command_tools._answer_purpose_demand') as mock_answer,
            patch('tools.command.results._get_command_result') as mock_poll,
        ):
            mock_answer.return_value = {'status': 'success', 'status_code': 202}
            mock_poll.return_value = {
                'id': 'cmd-610',
                'status': 'success',
                'handled_at': '2026-04-03T03:00:01Z',
            }

            result = await state_command_purpose(
                command_id='cmd-610',
                purpose='x' * (PURPOSE_MAX_LENGTH + 1),
                workspace='testworkspace',
                timeout=10,
            )

        assert result['purpose_truncated'] is True
