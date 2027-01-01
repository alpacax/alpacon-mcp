"""Unit tests for audit and logging tools."""

import copy
import inspect

import pytest

from tests.conftest import (
    HTTP_ERROR_ENVELOPE,
    http_client_fixture,
    published_rule,
    tool_descriptions,
)
from tools.audit_tools import (
    get_activity_log,
    get_session_analysis_detail,
    list_activity_logs,
    list_server_logs,
    list_session_analyses,
    list_webftp_logs,
)
from utils.cursor_pagination import CURSOR_DESCRIPTION

mock_http_client = http_client_fixture('tools.audit_tools')

SERVER_ID = '550e8400-e29b-41d4-a716-446655440123'


LIST_ENDPOINTS = {
    list_activity_logs: '/api/audit/activity/',
    list_server_logs: '/api/history/logs/',
    list_webftp_logs: '/api/history/webftp-logs/',
    list_session_analyses: '/api/history/session-analyses/',
}

# list_activity_logs takes no server_id, so it sits out the rename test below.
SERVER_FILTER_TOOLS = [list_server_logs, list_webftp_logs, list_session_analyses]


@pytest.mark.parametrize(
    'func, endpoint',
    LIST_ENDPOINTS.items(),
    ids=[f.__name__ for f in LIST_ENDPOINTS],
)
@pytest.mark.asyncio
async def test_list_sends_no_params_when_no_filter_given(
    func, endpoint, mock_http_client, mock_token_manager
):
    mock_http_client.get.return_value = {'next': None, 'results': []}

    result = await func(workspace='test-ws', region='ap1')

    assert result['status'] == 'success'
    mock_http_client.get.assert_called_once_with(
        region='ap1',
        workspace='test-ws',
        endpoint=endpoint,
        token='test-token',
        params={},
    )


class TestGetActivityLog:
    @pytest.mark.asyncio
    async def test_success(self, mock_http_client, mock_token_manager):
        mock_http_client.get.return_value = {'id': 'log-1'}

        result = await get_activity_log(
            log_id='log-1', workspace='test-ws', region='ap1'
        )

        assert result['status'] == 'success'
        assert result['log_id'] == 'log-1'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='test-ws',
            endpoint='/api/audit/activity/log-1/',
            token='test-token',
        )


class TestGetSessionAnalysisDetail:
    @pytest.mark.asyncio
    async def test_success(self, mock_http_client, mock_token_manager):
        mock_http_client.get.return_value = {'id': 'analysis-1'}

        result = await get_session_analysis_detail(
            analysis_id='analysis-1', workspace='test-ws', region='ap1'
        )

        assert result['status'] == 'success'
        assert result['analysis_id'] == 'analysis-1'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='test-ws',
            endpoint='/api/history/session-analyses/analysis-1/',
            token='test-token',
        )


@pytest.mark.parametrize(
    'func', SERVER_FILTER_TOOLS, ids=[f.__name__ for f in SERVER_FILTER_TOOLS]
)
@pytest.mark.asyncio
async def test_server_id_is_sent_as_server(func, mock_http_client, mock_token_manager):
    mock_http_client.get.return_value = {'next': None, 'results': []}

    result = await func(workspace='test-ws', region='ap1', server_id=SERVER_ID)

    assert result['status'] == 'success'
    mock_http_client.get.assert_called_once_with(
        region='ap1',
        workspace='test-ws',
        endpoint=LIST_ENDPOINTS[func],
        token='test-token',
        params={'server': SERVER_ID},
    )


# All audit endpoints are GET reads, so one case covers every error-envelope path.
ERROR_CASES = [
    (list_activity_logs, {}),
    (get_activity_log, {'log_id': 'log-1'}),
    (list_server_logs, {}),
    (list_webftp_logs, {}),
    (list_session_analyses, {}),
    (get_session_analysis_detail, {'analysis_id': 'analysis-1'}),
]


@pytest.mark.parametrize(
    'func, kwargs', ERROR_CASES, ids=[f.__name__ for f, _ in ERROR_CASES]
)
@pytest.mark.asyncio
async def test_http_error_returns_error(
    func, kwargs, mock_http_client, mock_token_manager
):
    mock_http_client.get.return_value = HTTP_ERROR_ENVELOPE

    result = await func(workspace='test-ws', region='ap1', **kwargs)

    assert result['status'] == 'error'


class TestListSessionAnalysesFilterRule:
    @pytest.mark.asyncio
    async def test_supplied_but_falsy_filters_are_forwarded(
        self, mock_http_client, mock_token_manager
    ):
        """A supplied filter reaches the server even when falsy. Dropping it would
        silently widen the listing instead of letting the server reject it.
        """
        mock_http_client.get.return_value = {'next': None, 'results': []}

        result = await list_session_analyses(
            workspace='test-ws', region='ap1', status='', risk_score=''
        )

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='test-ws',
            endpoint='/api/history/session-analyses/',
            token='test-token',
            params={'status': '', 'risk_score': ''},
        )


# /api/audit/activity/, /api/history/logs/ and /api/history/webftp-logs/ are
# paginated by alpacon-server's history.pagination.ESCursorPagination, which
# reads `cursor` and `page_size` and has no `page` at all (#325).
CURSOR_TOOLS = [list_activity_logs, list_server_logs, list_webftp_logs]


@pytest.mark.parametrize('func', CURSOR_TOOLS, ids=[f.__name__ for f in CURSOR_TOOLS])
def test_cursor_tool_offers_cursor_and_not_page(func):
    """A `page` argument would be a promise the endpoint does not keep.
    The server ignores unknown query params, so page two would answer with page one.
    """
    params = inspect.signature(func).parameters

    assert 'cursor' in params
    assert 'page' not in params


@pytest.mark.parametrize('func', CURSOR_TOOLS, ids=[f.__name__ for f in CURSOR_TOOLS])
@pytest.mark.asyncio
async def test_cursor_tool_follows_the_cursor(
    func, mock_http_client, mock_token_manager
):
    mock_http_client.get.side_effect = [
        {'count': 2, 'next': 'cursor-2', 'previous': None, 'results': [{'id': 'a'}]},
        {'count': 2, 'next': None, 'previous': None, 'results': [{'id': 'b'}]},
    ]

    result = await func(workspace='test-ws', region='ap1')

    assert result['status'] == 'success'
    assert result['data']['results'] == [{'id': 'a'}, {'id': 'b'}]
    assert result['pagination']['complete'] is True
    sent = [call.kwargs['params'] for call in mock_http_client.get.await_args_list]
    assert sent == [{}, {'cursor': 'cursor-2'}]


@pytest.mark.asyncio
async def test_activity_logs_ignore_history_start(
    mock_http_client, mock_token_manager
) -> None:
    page = {'count': 1, 'next': None, 'results': [{'id': 'a'}]}
    mock_http_client.get.side_effect = [
        page,
        {**page, 'history_start': '2026-10-01T00:00:00Z'},
    ]

    original = await list_activity_logs(workspace='test-ws', region='ap1')
    with_history_start = await list_activity_logs(workspace='test-ws', region='ap1')

    assert original['pagination']['complete'] is True
    assert with_history_start == original


@pytest.mark.parametrize('func', CURSOR_TOOLS, ids=[f.__name__ for f in CURSOR_TOOLS])
@pytest.mark.asyncio
async def test_cursor_tool_resumes_from_a_supplied_cursor(
    func, mock_http_client, mock_token_manager
):
    mock_http_client.get.return_value = {'count': 1, 'next': None, 'results': []}

    result = await func(workspace='test-ws', region='ap1', cursor='resume-me')

    assert result['status'] == 'success'
    mock_http_client.get.assert_called_once_with(
        region='ap1',
        workspace='test-ws',
        endpoint=LIST_ENDPOINTS[func],
        token='test-token',
        params={'cursor': 'resume-me'},
    )


@pytest.mark.parametrize('func', CURSOR_TOOLS, ids=[f.__name__ for f in CURSOR_TOOLS])
@pytest.mark.asyncio
async def test_cursor_tool_refuses_a_page_with_no_next(
    func, mock_http_client, mock_token_manager
):
    """Only the timeline opts in; a `success` here means opt-in became the default."""
    mock_http_client.get.return_value = {'count': 2, 'results': [{'id': 'a'}]}

    result = await func(workspace='test-ws', region='ap1')

    assert result['status'] == 'error'
    assert 'next' in result['message']
    assert 'data' not in result


class TestListSessionAnalysesStaysPageNumbered:
    """/api/history/session-analyses/ is a plain model list on the default
    page-number paginator, so `page` is the parameter it does honor."""

    @pytest.mark.asyncio
    async def test_page_is_forwarded(self, mock_http_client, mock_token_manager):
        mock_http_client.get.return_value = {'count': 0, 'next': None, 'results': []}

        result = await list_session_analyses(workspace='test-ws', region='ap1', page=2)

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='test-ws',
            endpoint='/api/history/session-analyses/',
            token='test-token',
            params={'page': 2},
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'tool_name', ['list_activity_logs', 'list_server_logs', 'list_webftp_logs']
)
async def test_cursor_resume_rule_lives_on_the_parameter(tool_name):
    # Given a cursor-paginated tool

    # When reading the published cursor and tool description
    on_parameter, on_tool = await published_rule(tool_name, 'cursor')

    # Then the parameter says how to resume and the tool keeps the walk behavior
    assert on_parameter == CURSOR_DESCRIPTION
    assert 'pagination.next_cursor' in on_parameter
    assert 'pagination.next_cursor' not in on_tool
    assert 'pagination.complete' in on_tool


class TestUnreachedServersAreCounted:
    """#480: an analysis names only the session's servers its reader reaches."""

    SESSION_ID = '550e8400-e29b-41d4-a716-446655440020'

    def _analysis(self, hidden: object) -> dict[str, object]:
        return {
            'id': 'analysis-1',
            'work_session': self.SESSION_ID,
            'work_session_detail': {
                'id': self.SESSION_ID,
                'servers': [{'id': SERVER_ID, 'name': 'web-01'}],
                'servers_hidden': hidden,
            },
        }

    @pytest.mark.asyncio
    async def test_detail_keeps_the_body_and_notes_the_count(
        self, mock_http_client, mock_token_manager
    ):
        body = self._analysis(2)
        mock_http_client.get.return_value = copy.deepcopy(body)

        result = await get_session_analysis_detail(
            analysis_id='analysis-1', workspace='test-ws', region='ap1'
        )

        assert result['status'] == 'success'
        assert result['data'] == body
        assert '`work_session_detail.servers_hidden`' in result['hidden_targets_note']
        assert '2 more servers' in result['hidden_targets_note']

    @pytest.mark.asyncio
    async def test_detail_without_counts_adds_no_note(
        self, mock_http_client, mock_token_manager
    ):
        body = self._analysis(0)
        mock_http_client.get.return_value = copy.deepcopy(body)

        result = await get_session_analysis_detail(
            analysis_id='analysis-1', workspace='test-ws', region='ap1'
        )

        assert result['status'] == 'success'
        assert result['data'] == body
        assert 'hidden_targets_note' not in result

    @pytest.mark.asyncio
    async def test_list_names_each_partial_row(
        self, mock_http_client, mock_token_manager
    ):
        fully_named = self._analysis(0) | {'id': 'analysis-0'}
        page = {'count': 2, 'next': None, 'results': [fully_named, self._analysis(1)]}
        mock_http_client.get.return_value = copy.deepcopy(page)

        result = await list_session_analyses(workspace='test-ws', region='ap1')

        assert result['status'] == 'success'
        assert result['data'] == page
        assert (
            f'analysis analysis-1 of session {self.SESSION_ID} (1 more server)'
            in result['hidden_targets_note']
        )
        assert 'analysis-0' not in result['hidden_targets_note']

    @pytest.mark.asyncio
    async def test_descriptions_name_the_counts(self):
        descriptions = await tool_descriptions()

        for name in ('get_session_analysis_detail', 'list_session_analyses'):
            assert 'servers_hidden' in descriptions[name]
            assert 'hidden_targets_note' in descriptions[name]
