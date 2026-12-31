"""Unit tests for webftp_tools: sessions, uploads, downloads, and transfer history."""

import asyncio
import base64
import binascii
import os
import time
from collections.abc import Awaitable
from http import HTTPStatus
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pybase64
import pytest

from server import MAX_REQUEST_BODY_SIZE
from tests.conftest import (
    VALID_SERVER_ID,
    http_client_fixture,
    published_rule,
    tool_descriptions,
)
from tools.webftp_tools import (
    _MAX_UPLOAD_CONTENT_BYTES,
    _STATUS_ERROR,
    _ensure_parent_dir,
    _LocalSaveError,
    _S3DownloadError,
    _save_stream,
    webftp_bulk_download,
    webftp_bulk_upload,
    webftp_check_status,
    webftp_download_file,
    webftp_downloads_list,
    webftp_session_create,
    webftp_sessions_list,
    webftp_upload_content,
    webftp_upload_file,
    webftp_uploads_list,
)
from utils.webftp_storage import (
    DownloadVerifier,
    StorageError,
    UploadTarget,
    put_object,
)

mock_http_client = http_client_fixture('tools.webftp_tools')

SECOND_SERVER_ID = '550e8400-e29b-41d4-a716-446655440002'  # listings span two servers

_DOWNLOAD_URL = 'https://s3.example.com/file?sig=abc'
_DOWNLOAD_ROW = {'id': 'dl-abc', 'download_url': _DOWNLOAD_URL, 'command': 'cmd-dl'}
_COMMAND_RUNNING = {'status': 'running', 'handled_at': None}
_COMMAND_DONE = {
    'status': 'success',
    'success': True,
    'handled_at': '2026-10-26T00:00:01Z',
}
_TRANSFER_DONE = {'success': True, 'message': None}
_SCOPE_REFUSAL = {
    'error': 'HTTP Error',
    'status_code': HTTPStatus.FORBIDDEN,
    'response': '{"code":"api_token_scope_missing"}',
}


def _default_file_mode():
    umask = os.umask(0)
    os.umask(umask)
    return 0o666 & ~umask


def _route_download(commands=(_COMMAND_DONE,), statuses=(_TRANSFER_DONE,), log=None):
    """Answer the download command and status GETs in order, the last answer repeating."""
    answers = {
        '/api/events/commands/cmd-dl/': list(commands),
        '/api/webftp/downloads/dl-abc/status/': list(statuses),
    }

    async def _get(*, endpoint, **_):
        if log is not None:
            log.append(endpoint)
        queue = answers[endpoint]
        return queue.pop(0) if len(queue) > 1 else queue[0]

    return _get


@pytest.fixture
def mock_httpx():
    """Mock httpx for S3 operations."""
    with patch('httpx.AsyncClient') as mock_client_class:
        mock_client = AsyncMock()
        mock_client_class.return_value.__aenter__.return_value = mock_client
        yield mock_client


@pytest.fixture
def upload_accepted(mock_http_client, mock_httpx):
    """Stub the upload API and the S3 PUT so webftp_upload_content succeeds."""
    mock_http_client.post.return_value = {
        'id': 'upload-abc',
        'upload_url': 'https://s3.example.com/put?sig=abc',
        'download_url': 'https://s3.example.com/get?sig=abc',
    }
    mock_http_client.get.side_effect = lambda *, endpoint, **kw: (
        _TRANSFER_DONE if endpoint.endswith('/status/') else {}
    )
    put_resp = AsyncMock()
    put_resp.status_code = HTTPStatus.OK
    mock_httpx.put.return_value = put_resp


async def _max_loop_gap_during[T](coro: Awaitable[T]) -> tuple[float, T]:
    """Run coro and return (longest stretch the loop did not turn, coro's result)."""
    task = asyncio.ensure_future(coro)
    longest = 0.0
    last = time.perf_counter()
    while not task.done():
        await asyncio.sleep(0)
        now = time.perf_counter()
        longest = max(longest, now - last)
        last = now
    return longest, task.result()


class TestWebFtpSessionCreate:
    @pytest.mark.asyncio
    async def test_session_create_success(self, mock_http_client, mock_token_manager):
        # Mock successful response
        mock_http_client.post.return_value = {
            'id': 'session-123',
            'server': VALID_SERVER_ID,
            'username': 'testuser',
            'created_at': '2024-01-01T00:00:00Z',
        }

        result = await webftp_session_create(
            server_id=VALID_SERVER_ID,
            workspace='testworkspace',
            username='testuser',
            region='ap1',
        )

        # Verify response structure
        assert result['status'] == 'success'
        assert result['server_id'] == VALID_SERVER_ID
        assert result['username'] == 'testuser'
        assert result['region'] == 'ap1'
        assert result['workspace'] == 'testworkspace'
        assert 'data' in result

        # Verify HTTP client was called correctly
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/webftp/sessions/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'username': 'testuser',
            },
        )

    @pytest.mark.asyncio
    async def test_session_create_without_username(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {'id': 'session-123'}

        result = await webftp_session_create(
            server_id=VALID_SERVER_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['username'] is None

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/webftp/sessions/',
            token='test-token',
            data={'server': VALID_SERVER_ID},
        )

    @pytest.mark.asyncio
    async def test_session_create_no_token(self, mock_http_client, mock_token_manager):
        mock_token_manager.get_token.return_value = None

        result = await webftp_session_create(
            server_id=VALID_SERVER_ID, workspace='testworkspace'
        )

        assert result['status'] == _STATUS_ERROR
        assert 'No token found' in result['message']
        mock_http_client.post.assert_not_called()


class TestWebFtpSessionsList:
    @pytest.mark.asyncio
    async def test_sessions_list_success(self, mock_http_client, mock_token_manager):
        # Mock successful response
        mock_http_client.get.return_value = {
            'count': 2,
            'results': [
                {
                    'id': 'session-123',
                    'server': VALID_SERVER_ID,
                    'username': 'testuser1',
                    'created_at': '2024-01-01T00:00:00Z',
                },
                {
                    'id': 'session-124',
                    'server': SECOND_SERVER_ID,
                    'username': 'testuser2',
                    'created_at': '2024-01-01T00:01:00Z',
                },
            ],
        }

        result = await webftp_sessions_list(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        assert result['region'] == 'ap1'
        assert result['workspace'] == 'testworkspace'
        assert result['server_id'] is None
        assert result['data']['count'] == 2

        # Verify HTTP client was called correctly
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/webftp/sessions/',
            token='test-token',
            params={},
        )

    @pytest.mark.asyncio
    async def test_sessions_list_with_server_filter(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'count': 1, 'results': []}

        result = await webftp_sessions_list(
            workspace='testworkspace',
            server_id=VALID_SERVER_ID,
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['server_id'] == VALID_SERVER_ID
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/webftp/sessions/',
            token='test-token',
            params={'server': VALID_SERVER_ID},
        )

    @pytest.mark.asyncio
    async def test_sessions_list_no_token(self, mock_http_client, mock_token_manager):
        mock_token_manager.get_token.return_value = None

        result = await webftp_sessions_list(workspace='testworkspace')

        assert result['status'] == _STATUS_ERROR
        assert 'No token found' in result['message']
        mock_http_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_sessions_list_http_error(self, mock_http_client, mock_token_manager):
        mock_http_client.get.return_value = {
            'error': 'Forbidden',
            'message': 'Permission denied',
            'status_code': HTTPStatus.FORBIDDEN,
        }

        result = await webftp_sessions_list(workspace='testworkspace', region='ap1')

        assert result['status'] == _STATUS_ERROR
        assert 'Permission denied' in result['message']


class TestWebFtpUploadFile:
    @pytest.mark.asyncio
    async def test_upload_file_success_with_s3(
        self, mock_http_client, mock_token_manager
    ):
        # Mock file content
        file_content = b'test file content'

        with patch.object(Path, 'read_bytes', return_value=file_content):
            # Mock API response with S3 URL
            mock_http_client.post.return_value = {
                'id': 'upload-123',
                'name': 'test.txt',
                'upload_url': 'https://s3.amazonaws.com/bucket/presigned-url',
                'download_url': 'https://s3.amazonaws.com/bucket/download-url',
            }

            # Mock httpx directly within the context
            with patch('httpx.AsyncClient') as mock_httpx_class:
                mock_client = AsyncMock()
                mock_httpx_class.return_value.__aenter__.return_value = mock_client

                # Mock S3 upload response - use MagicMock not AsyncMock for response
                mock_s3_response = MagicMock()
                mock_s3_response.status_code = HTTPStatus.OK
                mock_s3_response.text = 'Success'
                mock_client.put = AsyncMock(return_value=mock_s3_response)

                # Mock upload trigger response
                mock_http_client.get.side_effect = [
                    {'status': 'processed'},
                    _TRANSFER_DONE,
                ]

                result = await webftp_upload_file(
                    server_id=VALID_SERVER_ID,
                    local_file_path='/local/test.txt',
                    remote_file_path='/remote/test.txt',
                    workspace='testworkspace',
                    username='testuser',
                    region='ap1',
                )

                assert result['status'] == 'success'
                assert 'uploaded successfully and processed' in result['message']
                assert result['server_id'] == VALID_SERVER_ID
                assert result['local_file_path'] == '/local/test.txt'
                assert result['remote_file_path'] == '/remote/test.txt'
                assert result['file_size'] == len(file_content)
                assert 'upload_url' not in result
                assert 'download_url' not in result
                assert result['upload_id'] == 'upload-123'

                # Verify API calls
                mock_http_client.post.assert_called_once()
                mock_client.put.assert_called_once_with(
                    'https://s3.amazonaws.com/bucket/presigned-url',
                    content=file_content,
                    headers={},
                )
                assert [
                    c.kwargs['endpoint'] for c in mock_http_client.get.await_args_list
                ] == [
                    '/api/webftp/uploads/upload-123/upload/',
                    '/api/webftp/uploads/upload-123/status/',
                ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize('upload_url', [None, ''])
    async def test_upload_file_without_upload_url_is_an_error(
        self, mock_http_client, mock_token_manager, upload_url
    ):
        # An upcoming server release leaves upload_url null for a token without
        # an upload scope; the create request carries no bytes, so nothing
        # reached the server.
        with patch.object(Path, 'read_bytes', return_value=b'test file content'):
            mock_http_client.post.return_value = {
                'id': 'upload-123',
                'name': 'test.txt',
                'upload_url': upload_url,
            }

            result = await webftp_upload_file(
                server_id=VALID_SERVER_ID,
                local_file_path='/local/test.txt',
                remote_file_path='/remote/test.txt',
                workspace='testworkspace',
            )

        assert result['status'] == 'error'
        assert 'uploaded_file:upload' in result['message']
        assert result['upload_id'] == 'upload-123'
        mock_http_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_upload_file_not_found(self, mock_http_client, mock_token_manager):
        with patch.object(
            Path,
            'read_bytes',
            side_effect=FileNotFoundError('File not found'),
        ):
            result = await webftp_upload_file(
                server_id=VALID_SERVER_ID,
                local_file_path='/nonexistent/test.txt',
                remote_file_path='/remote/test.txt',
                workspace='testworkspace',
            )

            assert result['status'] == _STATUS_ERROR
            assert 'Local file not found' in result['message']
            mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_upload_file_s3_error(
        self, mock_http_client, mock_token_manager, mock_httpx
    ):
        file_content = b'test file content'

        with patch.object(Path, 'read_bytes', return_value=file_content):
            mock_http_client.post.return_value = {
                'id': 'upload-123',
                'upload_url': 'https://s3.amazonaws.com/bucket/presigned-url',
            }

            # Mock S3 error response
            mock_s3_response = MagicMock()
            mock_s3_response.status_code = HTTPStatus.INTERNAL_SERVER_ERROR
            mock_s3_response.text = 'Internal Server Error'
            mock_httpx.put.return_value = mock_s3_response

            result = await webftp_upload_file(
                server_id=VALID_SERVER_ID,
                local_file_path='/local/test.txt',
                remote_file_path='/remote/test.txt',
                workspace='testworkspace',
            )

            assert result['status'] == _STATUS_ERROR
            assert 'Failed to upload to S3' in result['message']

    @pytest.mark.asyncio
    async def test_upload_file_no_token(self, mock_http_client, mock_token_manager):
        mock_token_manager.get_token.return_value = None

        result = await webftp_upload_file(
            server_id=VALID_SERVER_ID,
            local_file_path='/local/test.txt',
            remote_file_path='/remote/test.txt',
            workspace='testworkspace',
        )

        assert result['status'] == _STATUS_ERROR
        assert 'No token found' in result['message']


class TestWebFtpDownloadFile:
    @pytest.fixture(autouse=True)
    def _clock(self, fake_clock):
        return fake_clock

    @staticmethod
    def _stream_writing(body=b'new bytes', log=None, seen=None):
        """Stand in for the S3 GET, writing ``body`` where the tool asks."""

        async def _stream(url, path, *, timeout, verifier):
            if log is not None:
                log.append('GET ' + url)
            if seen is not None:
                seen.update(timeout=timeout, mode=Path(path).stat().st_mode & 0o777)
            Path(path).write_bytes(body)
            verifier.update(body)
            return len(body)

        return _stream

    @staticmethod
    async def _download(local_file_path, **kwargs):
        return await webftp_download_file(
            server_id=VALID_SERVER_ID,
            remote_file_path='/remote/test.txt',
            local_file_path=str(local_file_path),
            workspace='testworkspace',
            **kwargs,
        )

    @pytest.mark.asyncio
    async def test_download_file_success(
        self, mock_http_client, mock_token_manager, tmp_path
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        mock_http_client.get.side_effect = _route_download()
        dest = tmp_path / 'test.txt'
        seen: dict[str, int] = {}

        with (
            patch('tools.webftp_tools._DOWNLOAD_TIMEOUT', 5),
            patch(
                'tools.webftp_tools._stream_s3_to_file',
                new=self._stream_writing(seen=seen),
            ),
        ):
            result = await self._download(dest, username='testuser', region='ap1')

        assert result['status'] == 'success'
        assert 'downloaded successfully' in result['message']
        assert result['server_id'] == VALID_SERVER_ID
        assert result['remote_file_path'] == '/remote/test.txt'
        assert result['local_file_path'] == str(dest)
        assert result['file_size'] == len(b'new bytes')
        assert result['resource_type'] == 'file'
        assert dest.read_bytes() == b'new bytes'
        assert list(tmp_path.iterdir()) == [dest]
        assert seen == {'timeout': 5, 'mode': _default_file_mode()}

    @pytest.mark.asyncio
    async def test_download_folder_success(
        self, mock_http_client, mock_token_manager, tmp_path
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        mock_http_client.get.side_effect = _route_download()

        with patch('tools.webftp_tools._stream_s3_to_file', new=self._stream_writing()):
            result = await webftp_download_file(
                server_id=VALID_SERVER_ID,
                remote_file_path='/remote/folder',
                local_file_path=str(tmp_path / 'folder.zip'),
                workspace='testworkspace',
                resource_type='folder',
            )

        assert result['status'] == 'success'
        assert result['resource_type'] == 'folder'
        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/webftp/downloads/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'path': '/remote/folder',
                'name': 'folder.zip',
                'resource_type': 'folder',
            },
        )

    @pytest.mark.asyncio
    async def test_local_download_without_a_url_fails_naming_the_scope(
        self, mock_http_client, mock_token_manager, tmp_path
    ):
        mock_http_client.post.return_value = {**_DOWNLOAD_ROW, 'download_url': None}

        with patch('tools.webftp_tools._stream_s3_to_file') as mock_stream:
            result = await self._download(tmp_path / 'test.txt')

        assert result['status'] == _STATUS_ERROR
        assert result['code'] == 'download_failed'
        assert result['file_id'] == 'dl-abc'
        assert 'download scope' in result['message']
        mock_http_client.get.assert_not_called()
        mock_stream.assert_not_called()

    @pytest.mark.asyncio
    async def test_local_download_without_a_command_never_fetches(
        self, mock_http_client, mock_token_manager, tmp_path
    ):
        mock_http_client.post.return_value = {**_DOWNLOAD_ROW, 'command': None}

        with patch('tools.webftp_tools._stream_s3_to_file') as mock_stream:
            result = await self._download(tmp_path / 'test.txt')

        assert result['status'] == _STATUS_ERROR
        assert result['code'] == 'download_failed'
        assert result['file_id'] == 'dl-abc'
        mock_http_client.get.assert_not_called()
        mock_stream.assert_not_called()

    @pytest.mark.asyncio
    async def test_download_file_s3_error(
        self, mock_http_client, mock_token_manager, tmp_path
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        calls: list[str] = []
        mock_http_client.get.side_effect = _route_download(log=calls)

        with patch(
            'tools.webftp_tools._stream_s3_to_file',
            new=AsyncMock(side_effect=_S3DownloadError('404 - Not Found')),
        ):
            result = await self._download(tmp_path / 'test.txt')

        assert result['status'] == _STATUS_ERROR
        assert 'Failed to download from S3: 404 - Not Found' in result['message']
        assert calls == [
            '/api/events/commands/cmd-dl/',
            '/api/webftp/downloads/dl-abc/status/',
        ]
        assert list(tmp_path.iterdir()) == []

    @pytest.mark.asyncio
    async def test_download_file_save_error(
        self, mock_http_client, mock_token_manager, tmp_path
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        mock_http_client.get.side_effect = _route_download()

        with patch(
            'tools.webftp_tools._stream_s3_to_file',
            new=AsyncMock(side_effect=_LocalSaveError('Permission denied')),
        ):
            result = await self._download(tmp_path / 'test.txt')

        assert result['status'] == _STATUS_ERROR
        assert 'Failed to save file locally: Permission denied' in result['message']

    @pytest.mark.asyncio
    async def test_local_download_fetches_only_after_the_transfer_is_confirmed(
        self, mock_http_client, mock_token_manager, tmp_path
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        calls: list[str] = []
        mock_http_client.get.side_effect = _route_download(
            commands=(_COMMAND_RUNNING, _COMMAND_RUNNING, _COMMAND_DONE), log=calls
        )

        with patch(
            'tools.webftp_tools._stream_s3_to_file',
            new=self._stream_writing(log=calls),
        ):
            result = await self._download(tmp_path / 'test.txt')

        assert result['status'] == 'success'
        assert calls == [
            '/api/events/commands/cmd-dl/',
            '/api/events/commands/cmd-dl/',
            '/api/events/commands/cmd-dl/',
            '/api/webftp/downloads/dl-abc/status/',
            'GET ' + _DOWNLOAD_URL,
        ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('command', 'reason'),
        [
            pytest.param(
                {**_COMMAND_DONE, 'success': False, 'result': 'Permission denied'},
                'Permission denied',
                id='handled-and-failed',
            ),
            pytest.param(
                {**_COMMAND_DONE, 'success': False, 'result': None},
                'the host refused the download',
                id='handled-and-failed-silently',
            ),
            *(
                pytest.param(
                    {'status': status, 'handled_at': None},
                    f'the transfer command ended as {status}',
                    id=status,
                )
                for status in ('denied', 'rejected', 'stuck', 'cancelled')
            ),
        ],
    )
    async def test_local_download_is_not_fetched_when_the_host_command_fails(
        self, mock_http_client, mock_token_manager, tmp_path, command, reason
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        mock_http_client.get.side_effect = _route_download(commands=(command,))

        with patch('tools.webftp_tools._stream_s3_to_file') as mock_stream:
            result = await self._download(tmp_path / 'test.txt')

        assert result['status'] == _STATUS_ERROR
        assert result['code'] == 'download_failed'
        assert result['message'] == f'Server failed to process download: {reason}'
        mock_stream.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('status', 'code'),
        [
            pytest.param(
                {'success': False, 'message': 'upload to S3 failed'},
                'download_failed',
                id='failed',
            ),
            pytest.param({'success': None}, 'download_timeout', id='in-progress'),
        ],
    )
    async def test_an_unconfirmed_transfer_leaves_the_existing_file_untouched(
        self, mock_http_client, mock_token_manager, tmp_path, status, code
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        mock_http_client.get.side_effect = _route_download(statuses=(status,))
        dest = tmp_path / 'test.txt'
        dest.write_bytes(b'old bytes')

        with (
            patch('tools.webftp_tools._DOWNLOAD_TIMEOUT', 2),
            patch('tools.webftp_tools._stream_s3_to_file', new=self._stream_writing()),
        ):
            result = await self._download(dest)

        assert result['status'] == _STATUS_ERROR
        assert result['code'] == code
        assert dest.read_bytes() == b'old bytes'
        assert list(tmp_path.iterdir()) == [dest]

    @pytest.mark.asyncio
    async def test_a_confirmed_transfer_replaces_the_existing_file(
        self, mock_http_client, mock_token_manager, tmp_path
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        mock_http_client.get.side_effect = _route_download()
        dest = tmp_path / 'test.txt'
        dest.write_bytes(b'old bytes')
        dest.chmod(0o640)
        seen: dict[str, int] = {}

        with patch(
            'tools.webftp_tools._stream_s3_to_file',
            new=self._stream_writing(seen=seen),
        ):
            result = await self._download(dest)

        assert result['status'] == 'success'
        assert dest.read_bytes() == b'new bytes'
        assert seen['mode'] == 0o600
        assert dest.stat().st_mode & 0o777 == 0o640
        assert list(tmp_path.iterdir()) == [dest]

    @pytest.mark.asyncio
    async def test_a_token_that_cannot_read_the_command_fetches_after_the_transfer(
        self, mock_http_client, mock_token_manager, tmp_path
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        calls: list[str] = []
        mock_http_client.get.side_effect = _route_download(
            commands=(_SCOPE_REFUSAL,),
            statuses=({'success': None}, _TRANSFER_DONE),
            log=calls,
        )
        dest = tmp_path / 'test.txt'

        with patch(
            'tools.webftp_tools._stream_s3_to_file',
            new=self._stream_writing(log=calls),
        ):
            result = await self._download(dest)

        assert result['status'] == 'success'
        assert dest.read_bytes() == b'new bytes'
        assert calls == [
            '/api/events/commands/cmd-dl/',
            '/api/webftp/downloads/dl-abc/status/',
            '/api/webftp/downloads/dl-abc/status/',
            'GET ' + _DOWNLOAD_URL,
        ]

    @pytest.mark.asyncio
    async def test_a_token_that_cannot_read_the_command_never_fetches_a_failed_transfer(
        self, mock_http_client, mock_token_manager, tmp_path
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        mock_http_client.get.side_effect = _route_download(
            commands=(_SCOPE_REFUSAL,),
            statuses=({'success': False, 'message': 'upload to S3 failed'},),
        )

        with patch('tools.webftp_tools._stream_s3_to_file') as mock_stream:
            result = await self._download(tmp_path / 'test.txt')

        assert result['status'] == _STATUS_ERROR
        assert result['code'] == 'download_failed'
        assert 'upload to S3 failed' in result['message']
        mock_stream.assert_not_called()
        assert list(tmp_path.iterdir()) == []

    @pytest.mark.asyncio
    async def test_local_download_times_out_when_the_host_never_handles_the_command(
        self, mock_http_client, mock_token_manager, tmp_path
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        mock_http_client.get.side_effect = _route_download(commands=(_COMMAND_RUNNING,))

        with (
            patch('tools.webftp_tools._DOWNLOAD_TIMEOUT', 2),
            patch('tools.webftp_tools._stream_s3_to_file') as mock_stream,
        ):
            result = await self._download(tmp_path / 'test.txt')

        assert result['status'] == _STATUS_ERROR
        assert result['code'] == 'download_timeout'
        assert result['file_id'] == 'dl-abc'
        assert mock_http_client.get.call_count == 3  # at 0s, 1s and the 2s deadline
        mock_stream.assert_not_called()

    @pytest.mark.asyncio
    async def test_download_file_no_token(self, mock_http_client, mock_token_manager):
        mock_token_manager.get_token.return_value = None

        result = await webftp_download_file(
            server_id=VALID_SERVER_ID,
            remote_file_path='/remote/test.txt',
            local_file_path='/local/test.txt',
            workspace='testworkspace',
        )

        assert result['status'] == _STATUS_ERROR
        assert 'No token found' in result['message']


class TestWebFtpUploadsList:
    @pytest.mark.asyncio
    async def test_uploads_list_success(self, mock_http_client, mock_token_manager):
        # Mock successful response
        mock_http_client.get.return_value = {
            'count': 2,
            'results': [
                {
                    'id': 'upload-123',
                    'name': 'file1.txt',
                    'server': VALID_SERVER_ID,
                    'created_at': '2024-01-01T00:00:00Z',
                },
                {
                    'id': 'upload-124',
                    'name': 'file2.txt',
                    'server': SECOND_SERVER_ID,
                    'created_at': '2024-01-01T00:01:00Z',
                },
            ],
        }

        result = await webftp_uploads_list(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        assert result['region'] == 'ap1'
        assert result['workspace'] == 'testworkspace'
        assert result['data']['count'] == 2

        # Verify HTTP client was called correctly
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/webftp/uploads/',
            token='test-token',
            params={},
        )

    @pytest.mark.asyncio
    async def test_uploads_list_with_server_filter(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'count': 1, 'results': []}

        result = await webftp_uploads_list(
            workspace='testworkspace', server_id=VALID_SERVER_ID
        )

        assert result['status'] == 'success'
        assert result['server_id'] == VALID_SERVER_ID
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/webftp/uploads/',
            token='test-token',
            params={'server': VALID_SERVER_ID},
        )

    @pytest.mark.asyncio
    async def test_uploads_list_no_token(self, mock_http_client, mock_token_manager):
        mock_token_manager.get_token.return_value = None

        result = await webftp_uploads_list(workspace='testworkspace')

        assert result['status'] == _STATUS_ERROR
        assert 'No token found' in result['message']
        mock_http_client.get.assert_not_called()


class TestWebFtpDownloadsList:
    @pytest.mark.asyncio
    async def test_downloads_list_success(self, mock_http_client, mock_token_manager):
        # Mock successful response
        mock_http_client.get.return_value = {
            'count': 2,
            'results': [
                {
                    'id': 'download-123',
                    'name': 'file1.txt',
                    'server': VALID_SERVER_ID,
                    'created_at': '2024-01-01T00:00:00Z',
                },
                {
                    'id': 'download-124',
                    'name': 'file2.txt',
                    'server': SECOND_SERVER_ID,
                    'created_at': '2024-01-01T00:01:00Z',
                },
            ],
        }

        result = await webftp_downloads_list(workspace='testworkspace', region='ap1')

        assert result['status'] == 'success'
        assert result['region'] == 'ap1'
        assert result['workspace'] == 'testworkspace'
        assert result['data']['count'] == 2

        # Verify HTTP client was called correctly
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/webftp/downloads/',
            token='test-token',
            params={},
        )

    @pytest.mark.asyncio
    async def test_downloads_list_with_server_filter(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'count': 1, 'results': []}

        result = await webftp_downloads_list(
            workspace='testworkspace', server_id=VALID_SERVER_ID
        )

        assert result['status'] == 'success'
        assert result['server_id'] == VALID_SERVER_ID
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/webftp/downloads/',
            token='test-token',
            params={'server': VALID_SERVER_ID},
        )

    @pytest.mark.asyncio
    async def test_downloads_list_no_token(self, mock_http_client, mock_token_manager):
        mock_token_manager.get_token.return_value = None

        result = await webftp_downloads_list(workspace='testworkspace')

        assert result['status'] == _STATUS_ERROR
        assert 'No token found' in result['message']
        mock_http_client.get.assert_not_called()


class TestWebFtpListPagination:
    @pytest.mark.parametrize(
        ('tool', 'endpoint'),
        [
            pytest.param(webftp_sessions_list, '/api/webftp/sessions/', id='sessions'),
            pytest.param(webftp_uploads_list, '/api/webftp/uploads/', id='uploads'),
            pytest.param(
                webftp_downloads_list, '/api/webftp/downloads/', id='downloads'
            ),
        ],
    )
    @pytest.mark.asyncio
    async def test_list_sends_page_and_page_size(
        self, tool, endpoint, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'count': 70, 'results': []}

        result = await tool(
            workspace='testworkspace',
            server_id=VALID_SERVER_ID,
            page=2,
            page_size=50,
            region='ap1',
        )

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint=endpoint,
            token='test-token',
            params={'page': 2, 'page_size': 50, 'server': VALID_SERVER_ID},
        )

    @pytest.mark.parametrize(
        'tool', [webftp_sessions_list, webftp_uploads_list, webftp_downloads_list]
    )
    @pytest.mark.parametrize(('field', 'value'), [('page', 0), ('page_size', -1)])
    @pytest.mark.asyncio
    async def test_list_rejects_a_non_positive_page_or_page_size(
        self, tool, field, value, mock_http_client, mock_token_manager
    ):
        result = await tool(workspace='testworkspace', region='ap1', **{field: value})

        assert result['status'] == 'error'
        assert result['field'] == field
        mock_http_client.get.assert_not_called()


class TestWebFtpCheckStatus:
    @pytest.mark.asyncio
    async def test_check_status_upload_success(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'id': 'file-123',
            'success': True,
            'file_path': '/home/user/file.txt',
        }

        result = await webftp_check_status(
            file_id='file-123',
            transfer_type='upload',
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['file_id'] == 'file-123'
        assert result['transfer_type'] == 'upload'

    @pytest.mark.asyncio
    async def test_check_status_says_in_progress_while_success_is_null(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'success': None, 'message': None}

        result = await webftp_check_status(
            file_id='file-123',
            transfer_type='download',
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['message'] == 'Download still in progress; check again shortly'
        assert result['data'] == {'success': None, 'message': None}

    @pytest.mark.asyncio
    async def test_check_status_says_completed_when_success_is_true(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'success': True, 'message': None}

        result = await webftp_check_status(
            file_id='file-123',
            transfer_type='upload',
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['message'] == 'Upload completed'

    @pytest.mark.asyncio
    async def test_check_status_failure_carries_the_server_message(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'success': False,
            'message': 'Permission denied',
        }

        result = await webftp_check_status(
            file_id='file-123',
            transfer_type='upload',
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['message'] == 'Upload failed: Permission denied'

    @pytest.mark.asyncio
    async def test_check_status_failure_without_server_message(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'success': False, 'message': None}

        result = await webftp_check_status(
            file_id='file-123',
            transfer_type='download',
            workspace='testworkspace',
            region='ap1',
        )

        assert result['message'] == 'Download failed'

    @pytest.mark.asyncio
    async def test_check_status_invalid_transfer_type(
        self, mock_http_client, mock_token_manager
    ):
        result = await webftp_check_status(
            file_id='file-123',
            transfer_type='invalid',
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == _STATUS_ERROR
        assert 'Invalid transfer_type' in result['message']
        mock_http_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_check_status_http_error(self, mock_http_client, mock_token_manager):
        mock_http_client.get.return_value = {
            'error': 'Not found',
            'message': 'File not found',
            'status_code': HTTPStatus.NOT_FOUND,
        }

        result = await webftp_check_status(
            file_id='file-nonexistent',
            transfer_type='download',
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == _STATUS_ERROR
        assert 'File not found' in result['message']


class TestWebFtpBulkUpload:
    @pytest.fixture(autouse=True)
    def _settled(self, mock_http_client):
        mock_http_client.get.return_value = _TRANSFER_DONE

    @staticmethod
    def _patch_local_file_checks():
        """Patch path/access/stat checks so validation passes."""
        stat_result = MagicMock()
        stat_result.st_size = 100
        return (
            patch('pathlib.Path.is_file', return_value=True),
            patch('tools.webftp_tools.os.access', return_value=True),
            patch('tools.webftp_tools.os.stat', return_value=stat_result),
        )

    @staticmethod
    def _bulk_create_response(count: int) -> list[dict[str, str]]:
        return [
            {'id': f'upload-{i}', 'upload_url': f'https://s3.example.com/p{i}'}
            for i in range(count)
        ]

    @pytest.mark.asyncio
    async def test_bulk_upload_success_all(self, mock_http_client, mock_token_manager):
        """All three uploads succeed; counts reflect that."""

        mock_http_client.post.side_effect = [self._bulk_create_response(3), None]

        is_file, os_access, os_stat = self._patch_local_file_checks()
        with (
            is_file,
            os_access,
            os_stat,
            patch('tools.webftp_tools.put_object', return_value=100),
        ):
            result = await webftp_bulk_upload(
                server_id=VALID_SERVER_ID,
                local_file_paths=['/local/a.txt', '/local/b.txt', '/local/c.txt'],
                remote_directory='/remote/',
                workspace='ws',
            )

        assert result['status'] == 'success'
        assert result['successful_count'] == 3
        assert result['failed_count'] == 0
        assert all(r['status'] == 'uploaded' for r in result['data'])

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'wrap',
        [
            lambda items: items,
            lambda items: {'results': items},
            lambda items: items[0],
        ],
        ids=['list', 'paginated-object', 'single-object'],
    )
    async def test_bulk_upload_reads_every_create_response_shape(
        self, wrap, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.side_effect = [
            wrap(self._bulk_create_response(1)),
            None,
        ]

        is_file, os_access, os_stat = self._patch_local_file_checks()
        with (
            is_file,
            os_access,
            os_stat,
            patch('tools.webftp_tools.put_object', return_value=100),
        ):
            result = await webftp_bulk_upload(
                server_id=VALID_SERVER_ID,
                local_file_paths=['/local/a.txt'],
                remote_directory='/remote/',
                workspace='ws',
            )

        assert result['status'] == 'success'
        assert result['successful_count'] == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize('body', ['ok', 42])
    async def test_bulk_upload_scalar_create_response_is_an_error(
        self, body, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = body

        is_file, os_access, os_stat = self._patch_local_file_checks()
        with is_file, os_access, os_stat:
            result = await webftp_bulk_upload(
                server_id=VALID_SERVER_ID,
                local_file_paths=['/local/a.txt'],
                remote_directory='/remote/',
                workspace='ws',
            )

        assert result['status'] == 'error'
        assert 'JSON object' in result['message']

    @pytest.mark.asyncio
    async def test_bulk_upload_slot_with_a_non_string_id_is_an_error(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = [
            {'id': 7, 'upload_url': 'https://s3.example.com/p0'}
        ]

        is_file, os_access, os_stat = self._patch_local_file_checks()
        with is_file, os_access, os_stat, patch('httpx.AsyncClient') as httpx_cls:
            result = await webftp_bulk_upload(
                server_id=VALID_SERVER_ID,
                local_file_paths=['/local/a.txt'],
                remote_directory='/remote/',
                workspace='ws',
            )

        assert result['status'] == 'error'
        assert '0.id: ' in result['message']
        httpx_cls.assert_not_called()

    @pytest.mark.asyncio
    async def test_bulk_upload_refuses_files_that_would_overwrite_each_other(
        self, mock_http_client, mock_token_manager
    ):
        is_file, os_access, os_stat = self._patch_local_file_checks()
        with is_file, os_access, os_stat:
            result = await webftp_bulk_upload(
                server_id=VALID_SERVER_ID,
                local_file_paths=['/one/app.conf', '/two/app.conf', '/two/b.txt'],
                remote_directory='/remote/',
                workspace='ws',
            )

        assert result['status'] == 'error'
        assert 'app.conf' in result['message']
        assert 'b.txt' not in result['message']
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_bulk_upload_partial_success(
        self, mock_http_client, mock_token_manager
    ):
        """One S3 PUT returns 500; counts split accordingly."""

        mock_http_client.post.side_effect = [self._bulk_create_response(3), None]

        is_file, os_access, os_stat = self._patch_local_file_checks()
        with (
            is_file,
            os_access,
            os_stat,
            patch(
                'tools.webftp_tools.put_object',
                side_effect=[100, StorageError('500'), 100],
            ),
        ):
            result = await webftp_bulk_upload(
                server_id=VALID_SERVER_ID,
                local_file_paths=['/local/a.txt', '/local/b.txt', '/local/c.txt'],
                remote_directory='/remote/',
                workspace='ws',
            )

        assert result['successful_count'] == 2
        assert result['failed_count'] == 1
        statuses = [r['status'] for r in result['data']]
        assert statuses.count('uploaded') == 2
        assert statuses.count('failed') == 1

    class _FakeGather:
        """Close each coroutine in place of asyncio.gather, so none warns unawaited."""

        def __init__(self, return_value):
            self.return_value = return_value
            self.kwargs: dict[str, object] = {}

        async def __call__(self, *coros, **kwargs):
            self.kwargs = kwargs
            for coro in coros:
                close = getattr(coro, 'close', None)
                if callable(close):
                    close()
            return self.return_value

    @pytest.mark.asyncio
    async def test_bulk_upload_uses_return_exceptions(
        self, mock_http_client, mock_token_manager
    ):
        """asyncio.gather must be called with return_exceptions=True."""

        mock_http_client.post.side_effect = [self._bulk_create_response(2), None]

        is_file, os_access, os_stat = self._patch_local_file_checks()
        fake = self._FakeGather(
            [
                {
                    'file': 'a.txt',
                    'status': 'uploaded',
                    'file_id': 'upload-0',
                    'size': 100,
                },
                {
                    'file': 'b.txt',
                    'status': 'uploaded',
                    'file_id': 'upload-1',
                    'size': 100,
                },
            ]
        )
        with (
            is_file,
            os_access,
            os_stat,
            patch('httpx.AsyncClient'),
            patch('tools.webftp_tools.asyncio.gather', new=fake),
        ):
            await webftp_bulk_upload(
                server_id=VALID_SERVER_ID,
                local_file_paths=['/local/a.txt', '/local/b.txt'],
                remote_directory='/remote/',
                workspace='ws',
            )

        assert fake.kwargs.get('return_exceptions') is True

    @pytest.mark.asyncio
    async def test_bulk_upload_normalizes_exception_to_error_dict(
        self, mock_http_client, mock_token_manager
    ):
        """An Exception in gather output is normalized using the file index."""

        mock_http_client.post.side_effect = [self._bulk_create_response(3), None]

        is_file, os_access, os_stat = self._patch_local_file_checks()
        mixed_results = [
            {'file': 'a.txt', 'status': 'uploaded', 'file_id': 'upload-0', 'size': 100},
            RuntimeError('boom'),
            {'file': 'c.txt', 'status': 'uploaded', 'file_id': 'upload-2', 'size': 100},
        ]
        with (
            is_file,
            os_access,
            os_stat,
            patch('httpx.AsyncClient'),
            patch(
                'tools.webftp_tools.asyncio.gather',
                new=self._FakeGather(mixed_results),
            ),
        ):
            result = await webftp_bulk_upload(
                server_id=VALID_SERVER_ID,
                local_file_paths=['/local/a.txt', '/local/b.txt', '/local/c.txt'],
                remote_directory='/remote/',
                workspace='ws',
            )

        data = result['data']
        assert data[1]['status'] == _STATUS_ERROR
        assert data[1]['file'] == 'b.txt'
        assert data[1]['message'] == 'RuntimeError'
        assert result['successful_count'] == 2
        assert result['failed_count'] == 1

    @pytest.mark.asyncio
    async def test_bulk_upload_baseexception_propagates(
        self, mock_http_client, mock_token_manager
    ):
        """Non-Exception BaseException in gather output is re-raised, not swallowed."""

        mock_http_client.post.side_effect = [self._bulk_create_response(2), None]

        is_file, os_access, os_stat = self._patch_local_file_checks()
        with (
            is_file,
            os_access,
            os_stat,
            patch('httpx.AsyncClient'),
            patch(
                'tools.webftp_tools.asyncio.gather',
                new=self._FakeGather([KeyboardInterrupt(), {'file': 'b.txt'}]),
            ),
            pytest.raises(KeyboardInterrupt),
        ):
            await webftp_bulk_upload(
                server_id=VALID_SERVER_ID,
                local_file_paths=['/local/a.txt', '/local/b.txt'],
                remote_directory='/remote/',
                workspace='ws',
            )

    @pytest.mark.asyncio
    async def test_bulk_upload_empty_paths(self, mock_http_client, mock_token_manager):
        """Empty local_file_paths returns an error without API calls."""

        result = await webftp_bulk_upload(
            server_id=VALID_SERVER_ID,
            local_file_paths=[],
            remote_directory='/remote/',
            workspace='ws',
        )

        assert result['status'] == _STATUS_ERROR
        assert 'must not be empty' in result['message']
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_bulk_upload_invalid_path(self, mock_http_client, mock_token_manager):
        """A path-traversal local path is rejected by validation."""

        result = await webftp_bulk_upload(
            server_id=VALID_SERVER_ID,
            local_file_paths=['../../etc/passwd'],
            remote_directory='/remote/',
            workspace='ws',
        )

        assert result['status'] == _STATUS_ERROR
        mock_http_client.post.assert_not_called()


class TestWebFtpBulkDownload:
    @pytest.fixture(autouse=True)
    def _settled(self, mock_http_client):
        mock_http_client.get.return_value = _TRANSFER_DONE

    @pytest.mark.asyncio
    async def test_bulk_download_success(
        self, mock_http_client, mock_token_manager, tmp_path
    ):
        """Successful streaming download returns size and metadata."""

        mock_http_client.post.return_value = {
            'id': 'bulk-1',
            'download_url': 'https://s3.example.com/zip',
        }
        with patch(
            'tools.webftp_tools._stream_s3_to_file',
            new=AsyncMock(return_value=2048),
        ) as mock_stream:
            result = await webftp_bulk_download(
                server_id=VALID_SERVER_ID,
                remote_paths=['/remote/a.txt', '/remote/b.txt'],
                local_file_path=str(tmp_path / 'out.zip'),
                workspace='ws',
            )

        assert result['status'] == 'success'
        assert result['file_size'] == 2048
        assert result['local_file_path'] == str(tmp_path / 'out.zip')
        mock_stream.assert_called_once()

    @pytest.mark.asyncio
    async def test_bulk_download_s3_error(
        self, mock_http_client, mock_token_manager, tmp_path
    ):
        """Storage errors identify the transfer without returning a bearer URL."""

        mock_http_client.post.return_value = {
            'id': 'bulk-1',
            'download_url': 'https://s3.example.com/zip',
        }
        with patch(
            'tools.webftp_tools._stream_s3_to_file',
            new=AsyncMock(side_effect=_S3DownloadError('connection reset')),
        ):
            result = await webftp_bulk_download(
                server_id=VALID_SERVER_ID,
                remote_paths=['/remote/a.txt'],
                local_file_path=str(tmp_path / 'out.zip'),
                workspace='ws',
            )

        assert result['status'] == _STATUS_ERROR
        assert 'Failed to download from S3' in result['message']
        assert 'download_url' not in result and result['file_id'] == 'bulk-1'

    @pytest.mark.asyncio
    async def test_bulk_download_save_error(
        self, mock_http_client, mock_token_manager, tmp_path
    ):
        """A _LocalSaveError is surfaced separately from the S3 path."""

        mock_http_client.post.return_value = {
            'id': 'bulk-1',
            'download_url': 'https://s3.example.com/zip',
        }
        with patch(
            'tools.webftp_tools._stream_s3_to_file',
            new=AsyncMock(side_effect=_LocalSaveError('disk full')),
        ):
            result = await webftp_bulk_download(
                server_id=VALID_SERVER_ID,
                remote_paths=['/remote/a.txt'],
                local_file_path=str(tmp_path / 'out.zip'),
                workspace='ws',
            )

        assert result['status'] == _STATUS_ERROR
        assert 'Failed to save file locally' in result['message']

    @pytest.mark.asyncio
    async def test_save_stream_unlinks_partial_file_on_error(self):
        """Stream error mid-write triggers os.unlink on the partial file."""

        async def boom_chunks(chunk_size):
            del chunk_size
            yield b'partial'
            raise RuntimeError('mid-stream failure')

        response = MagicMock()
        response.aiter_bytes = boom_chunks

        with (
            patch('tools.webftp_tools.os.unlink') as mock_unlink,
            patch('tools.webftp_tools.open', MagicMock(), create=True),
        ):
            with pytest.raises(RuntimeError, match='mid-stream failure'):
                await _save_stream(
                    response, '/tmp/partial.zip', DownloadVerifier({'success': True})
                )

            mock_unlink.assert_called_once_with('/tmp/partial.zip')

    @pytest.mark.asyncio
    async def test_bulk_download_empty_paths(
        self, mock_http_client, mock_token_manager
    ):
        """Empty remote_paths returns an error without API calls."""

        result = await webftp_bulk_download(
            server_id=VALID_SERVER_ID,
            remote_paths=[],
            local_file_path='/local/out.zip',
            workspace='ws',
        )

        assert result['status'] == _STATUS_ERROR
        assert 'must not be empty' in result['message']
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_bulk_download_different_parents(
        self, mock_http_client, mock_token_manager
    ):
        """Paths in different parent directories are rejected."""

        result = await webftp_bulk_download(
            server_id=VALID_SERVER_ID,
            remote_paths=['/dir1/a.txt', '/dir2/b.txt'],
            local_file_path='/local/out.zip',
            workspace='ws',
        )

        assert result['status'] == _STATUS_ERROR
        assert 'same parent directory' in result['message']
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_bulk_download_async_processing(
        self, mock_http_client, mock_token_manager
    ):
        """API response without download_url returns processing-in-progress."""

        mock_http_client.post.return_value = {'id': 'bulk-1', 'status': 'queued'}

        result = await webftp_bulk_download(
            server_id=VALID_SERVER_ID,
            remote_paths=['/remote/a.txt'],
            local_file_path='/local/out.zip',
            workspace='ws',
        )

        assert result['status'] == 'success'
        assert 'processing in progress' in result['message']


class TestUploadContent:
    """Test webftp_upload_content: content-based upload for remote and local modes."""

    @pytest.mark.asyncio
    async def test_upload_content_success(
        self, mock_http_client, mock_token_manager, mock_httpx, upload_accepted
    ):
        """Happy path: base64 content is decoded, PUT to S3, server is triggered."""
        file_bytes = b'hello remote world'
        encoded = base64.b64encode(file_bytes).decode()

        result = await webftp_upload_content(
            server_id=VALID_SERVER_ID,
            file_content=encoded,
            remote_file_path='/remote/hello.txt',
            workspace='ws',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['file_size'] == len(file_bytes)
        mock_http_client.post.assert_called_once()
        mock_httpx.put.assert_called_once()

    @pytest.mark.asyncio
    async def test_upload_content_without_upload_url_is_an_error(
        self, mock_http_client, mock_token_manager, mock_httpx
    ):
        """A create response with no upload_url sent no bytes, so it fails."""
        mock_http_client.post.return_value = {'id': 'upload-9', 'upload_url': None}

        result = await webftp_upload_content(
            server_id=VALID_SERVER_ID,
            file_content=base64.b64encode(b'hello').decode(),
            remote_file_path='/remote/hello.txt',
            workspace='ws',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert 'uploaded_file:upload' in result['message']
        assert result['upload_id'] == 'upload-9'
        mock_httpx.put.assert_not_called()
        mock_http_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_upload_content_invalid_base64(
        self, mock_http_client, mock_token_manager
    ):
        """Invalid base64 input returns error with code='invalid_content' before any API call."""
        result = await webftp_upload_content(
            server_id=VALID_SERVER_ID,
            file_content='not-valid-base64!!!',
            remote_file_path='/remote/test.txt',
            workspace='ws',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result.get('code') == 'invalid_content'
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_upload_content_decodes_with_pybase64(
        self, mock_token_manager, mock_httpx, upload_accepted
    ):
        file_bytes = bytes(range(256)) * 4

        with patch(
            'tools.webftp_tools.asyncio.to_thread', wraps=asyncio.to_thread
        ) as spy:
            result = await webftp_upload_content(
                server_id=VALID_SERVER_ID,
                file_content=base64.b64encode(file_bytes).decode(),
                remote_file_path='/remote/blob.bin',
                workspace='ws',
                region='ap1',
            )

        assert result['status'] == 'success'
        assert spy.call_args_list[0].args[0] is pybase64.b64decode
        assert spy.call_args_list[0].kwargs == {'validate': True}
        assert mock_httpx.put.call_args.kwargs['content'] == file_bytes

    def test_pybase64_loads_its_c_extension(self):
        # The pure-Python fallback holds the GIL, so to_thread would stall the loop again.
        version = pybase64.get_version()

        assert 'C extension active' in version, version

    @pytest.mark.perf
    @pytest.mark.asyncio
    async def test_upload_content_decode_does_not_block_the_event_loop(
        self, mock_token_manager, upload_accepted, monkeypatch
    ):
        # Wall-clock timing flakes on a contended runner, hence perf; run with -m perf.
        # 32 MiB is large enough that an inline decode stalls the loop for milliseconds.
        monkeypatch.setenv('ALPACON_MCP_TRANSPORT', 'stdio')
        encoded = base64.b64encode(os.urandom(32 * 1024 * 1024)).decode()

        async def decode_inline():
            return pybase64.b64decode(encoded, validate=True)

        inline_gap = min(
            [(await _max_loop_gap_during(decode_inline()))[0] for _ in range(3)]
        )

        gaps = []
        for _ in range(3):
            gap, result = await _max_loop_gap_during(
                webftp_upload_content(
                    server_id=VALID_SERVER_ID,
                    file_content=encoded,
                    remote_file_path='/remote/big.bin',
                    workspace='ws',
                    region='ap1',
                )
            )
            assert result['status'] == 'success'
            gaps.append(gap)

        assert min(gaps) < inline_gap / 4, (gaps, inline_gap)

    @pytest.mark.parametrize(
        'payload',
        [b'', b'QQ==', b'QUJD', b'QUI=', b'\x00\xff' * 1000],
    )
    def test_pybase64_matches_stdlib_on_valid_input(self, payload):
        encoded = base64.b64encode(payload)

        assert pybase64.b64decode(encoded, validate=True) == payload
        assert pybase64.b64decode(encoded, validate=True) == base64.b64decode(
            encoded, validate=True
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'content',
        [
            'QQ==QUJD',
            'not-valid-base64!!!',
            'QUJD\nREVG',
            'QUJD REVG',
            'QUJDR',
            'QUJ',
            'QUJD=',
            '=QUJ',
        ],
    )
    async def test_upload_content_malformed_base64_error_shape(
        self, mock_http_client, mock_token_manager, mock_httpx, content
    ):
        result = await webftp_upload_content(
            server_id=VALID_SERVER_ID,
            file_content=content,
            remote_file_path='/remote/test.txt',
            workspace='ws',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result['code'] == 'invalid_content'
        assert result['message'].startswith('Invalid base64 content: ')
        mock_http_client.post.assert_not_called()
        mock_httpx.put.assert_not_called()

    @pytest.mark.parametrize(
        'content',
        [b'QQ==QUJD', b'not-valid-base64!!!', b'QUJD\nREVG', b'QUJDR', b'QUJ'],
    )
    def test_pybase64_and_stdlib_both_raise_binascii_error(self, content):
        with pytest.raises(binascii.Error):
            base64.b64decode(content, validate=True)
        with pytest.raises(binascii.Error):
            pybase64.b64decode(content, validate=True)

    @pytest.mark.asyncio
    async def test_upload_content_over_size_limit_rejected_on_streamable_http(
        self, mock_http_client, mock_token_manager, monkeypatch
    ):
        """Decoded content over 3 MiB on streamable-http returns code='content_too_large' before any API call."""
        monkeypatch.setenv('ALPACON_MCP_TRANSPORT', 'streamable-http')
        oversized = base64.b64encode(b'x' * (3 * 1024 * 1024 + 1)).decode()

        result = await webftp_upload_content(
            server_id=VALID_SERVER_ID,
            file_content=oversized,
            remote_file_path='/remote/big.bin',
            workspace='ws',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result.get('code') == 'content_too_large'
        assert result['limit_bytes'] == 3 * 1024 * 1024
        assert result['content_bytes'] == 3 * 1024 * 1024 + 1
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_upload_content_over_size_limit_allowed_on_stdio(
        self, mock_http_client, mock_token_manager, upload_accepted, monkeypatch
    ):
        """Given stdio transport, when decoded content exceeds 3 MiB, then the upload proceeds unchecked."""
        monkeypatch.setenv('ALPACON_MCP_TRANSPORT', 'stdio')
        oversized = base64.b64encode(b'x' * (3 * 1024 * 1024 + 1)).decode()

        result = await webftp_upload_content(
            server_id=VALID_SERVER_ID,
            file_content=oversized,
            remote_file_path='/remote/big.bin',
            workspace='ws',
            region='ap1',
        )

        assert result['status'] == 'success'
        mock_http_client.post.assert_called_once()

    @pytest.mark.asyncio
    async def test_upload_content_invalid_path(
        self, mock_http_client, mock_token_manager
    ):
        """Path traversal in remote_file_path returns validation error before any API call."""
        result = await webftp_upload_content(
            server_id=VALID_SERVER_ID,
            file_content=base64.b64encode(b'data').decode(),
            remote_file_path='../etc/passwd',
            workspace='ws',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert result.get('field') == 'remote_file_path'
        mock_http_client.post.assert_not_called()


class TestRemoteModeUnsupported:
    @pytest.mark.asyncio
    async def test_upload_file_remote_mode(self, mock_http_client, mock_token_manager):
        """webftp_upload_file returns remote_mode_unsupported in remote mode. The
        decorator's auth check is bypassed, so the body's is_auth_enabled check runs.
        """
        with patch('tools.webftp_tools.is_auth_enabled', return_value=True):
            result = await webftp_upload_file(
                server_id=VALID_SERVER_ID,
                local_file_path='/local/test.txt',
                remote_file_path='/remote/test.txt',
                workspace='ws',
                region='ap1',
            )
        assert result['status'] == 'error'
        assert 'remote mode' in result['message']
        assert 'webftp_upload_content' in result['message']
        assert result.get('code') == 'remote_mode_unsupported'
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_bulk_upload_remote_mode(self, mock_http_client, mock_token_manager):
        """webftp_bulk_upload returns remote_mode_unsupported error in remote mode."""
        with patch('tools.webftp_tools.is_auth_enabled', return_value=True):
            result = await webftp_bulk_upload(
                server_id=VALID_SERVER_ID,
                local_file_paths=['/local/a.txt', '/local/b.txt'],
                remote_directory='/remote/',
                workspace='ws',
                region='ap1',
            )
        assert result['status'] == 'error'
        assert 'remote mode' in result['message']
        assert result.get('code') == 'remote_mode_unsupported'
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_bulk_download_remote_mode(
        self, mock_http_client, mock_token_manager
    ):
        """webftp_bulk_download returns remote_mode_unsupported error in remote mode."""
        with patch('tools.webftp_tools.is_auth_enabled', return_value=True):
            result = await webftp_bulk_download(
                server_id=VALID_SERVER_ID,
                remote_paths=['/remote/a.txt'],
                local_file_path='/local/out.zip',
                workspace='ws',
                region='ap1',
            )
        assert result['status'] == 'error'
        assert 'remote mode' in result['message']
        assert result.get('code') == 'remote_mode_unsupported'
        mock_http_client.post.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'tool_name',
        ['webftp_upload_file', 'webftp_bulk_upload', 'webftp_bulk_download'],
    )
    async def test_local_file_tool_description_advertises_remote_mode_unsupported(
        self, tool_name
    ):
        descriptions = await tool_descriptions()

        description = descriptions[tool_name]
        assert 'remote_mode_unsupported' in description
        assert 'ALPACON_MCP_AUTH_ENABLED=true' in description


class TestRemoteModeDownload:
    """Remote mode returns the ID. Only an explicit link request returns a URL."""

    @pytest.fixture(autouse=True)
    def _remote_mode(self, fake_clock):
        with patch('tools.webftp_tools.is_auth_enabled', return_value=True):
            yield fake_clock

    @staticmethod
    async def _download():
        return await webftp_download_file(
            server_id=VALID_SERVER_ID,
            remote_file_path='/remote/file.txt',
            workspace='ws',
            region='ap1',
        )

    @pytest.mark.asyncio
    async def test_remote_download_returns_the_id_once_the_transfer_succeeds(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        calls: list[str] = []
        mock_http_client.get.side_effect = _route_download(
            commands=(_COMMAND_RUNNING, _COMMAND_DONE),
            statuses=({'success': None, 'message': None}, _TRANSFER_DONE),
            log=calls,
        )

        result = await self._download()

        assert result['status'] == 'success'
        assert result['file_id'] == 'dl-abc'
        assert _DOWNLOAD_URL not in str(result)
        assert calls == [
            '/api/events/commands/cmd-dl/',
            '/api/events/commands/cmd-dl/',
            '/api/webftp/downloads/dl-abc/status/',
            '/api/webftp/downloads/dl-abc/status/',
        ]

    @pytest.mark.asyncio
    async def test_remote_download_times_out_while_the_transfer_is_in_progress(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        calls: list[str] = []
        mock_http_client.get.side_effect = _route_download(
            statuses=({'success': None},), log=calls
        )

        with patch('tools.webftp_tools._DOWNLOAD_TIMEOUT', 2):
            result = await self._download()

        assert result['status'] == 'error'
        assert result['code'] == 'download_timeout'
        assert result['file_id'] == 'dl-abc'
        assert result['file_id'] == 'dl-abc'
        assert _DOWNLOAD_URL not in str(result)
        assert result['message'].endswith(
            'Once ready, call webftp_download_link with the same file_id.'
        )
        assert calls == [
            '/api/events/commands/cmd-dl/',
            '/api/webftp/downloads/dl-abc/status/',
            '/api/webftp/downloads/dl-abc/status/',
            '/api/webftp/downloads/dl-abc/status/',
        ]

    @pytest.mark.asyncio
    async def test_remote_download_timing_out_on_the_command_still_hands_back_the_id(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        mock_http_client.get.side_effect = _route_download(commands=(_COMMAND_RUNNING,))

        with patch('tools.webftp_tools._DOWNLOAD_TIMEOUT', 2):
            result = await self._download()

        assert result['status'] == 'error'
        assert result['code'] == 'download_timeout'
        assert result['file_id'] == 'dl-abc'
        assert _DOWNLOAD_URL not in str(result)
        assert mock_http_client.get.call_count == 3

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('timeout', 'settles_at'),
        [
            pytest.param(3, 1.5, id='between-polls'),
            pytest.param(2.5, 2.4, id='after-the-last-whole-interval'),
            pytest.param(2.5, 2.5, id='at-the-deadline'),
        ],
    )
    async def test_a_transfer_settling_inside_the_window_is_not_a_timeout(
        self, mock_http_client, mock_token_manager, _remote_mode, timeout, settles_at
    ):
        clock = _remote_mode
        mock_http_client.post.return_value = _DOWNLOAD_ROW

        async def _get(*, endpoint, **_):
            if endpoint == '/api/events/commands/cmd-dl/':
                return _COMMAND_DONE
            return {'success': True if clock.now >= settles_at else None}

        mock_http_client.get.side_effect = _get

        with patch('tools.webftp_tools._DOWNLOAD_TIMEOUT', timeout):
            result = await self._download()

        assert result['status'] == 'success'
        assert result['file_id'] == 'dl-abc'
        assert _DOWNLOAD_URL not in str(result)
        assert clock.now <= timeout

    @pytest.mark.asyncio
    async def test_remote_download_checks_the_transfer_when_handled_at_the_deadline(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        calls: list[str] = []
        mock_http_client.get.side_effect = _route_download(
            commands=(_COMMAND_RUNNING, _COMMAND_DONE), log=calls
        )

        with patch('tools.webftp_tools._DOWNLOAD_TIMEOUT', 1):
            result = await self._download()

        assert result['status'] == 'success'
        assert result['file_id'] == 'dl-abc'
        assert _DOWNLOAD_URL not in str(result)
        assert calls == [
            '/api/events/commands/cmd-dl/',
            '/api/events/commands/cmd-dl/',
            '/api/webftp/downloads/dl-abc/status/',
        ]

    @pytest.mark.asyncio
    async def test_remote_download_reports_a_failed_transfer(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        mock_http_client.get.side_effect = _route_download(
            statuses=({'success': False, 'message': 'file not found on server'},)
        )

        result = await self._download()

        assert result['status'] == 'error'
        assert result['code'] == 'download_failed'
        assert result['message'] == (
            'Server failed to process download: file not found on server'
        )
        assert 'download_url' not in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize('outcome', ['denied', 'rejected', 'stuck', 'cancelled'])
    async def test_remote_download_reports_a_host_command_that_never_ran(
        self, mock_http_client, mock_token_manager, outcome
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        calls: list[str] = []
        mock_http_client.get.side_effect = _route_download(
            commands=({'status': outcome, 'handled_at': None},), log=calls
        )

        result = await self._download()

        assert result['status'] == 'error'
        assert result['code'] == 'download_failed'
        assert result['message'] == (
            f'Server failed to process download: the transfer command ended as {outcome}'
        )
        assert calls == ['/api/events/commands/cmd-dl/']

    @pytest.mark.asyncio
    async def test_remote_download_waits_on_the_transfer_when_the_command_is_hidden(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        calls: list[str] = []
        mock_http_client.get.side_effect = _route_download(
            commands=(_SCOPE_REFUSAL,), log=calls
        )

        result = await self._download()

        assert result['status'] == 'success'
        assert result['file_id'] == 'dl-abc'
        assert _DOWNLOAD_URL not in str(result)
        assert calls == [
            '/api/events/commands/cmd-dl/',
            '/api/webftp/downloads/dl-abc/status/',
        ]

    @pytest.mark.asyncio
    async def test_remote_download_reports_a_refused_command_poll(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        mock_http_client.get.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.INTERNAL_SERVER_ERROR,
        }

        result = await self._download()

        assert result['status'] == 'error'
        assert result['message'] == 'Failed to poll the download command'
        assert result['file_id'] == 'dl-abc'
        assert (result['region'], result['workspace']) == ('ap1', 'ws')
        assert result['status_code'] == HTTPStatus.INTERNAL_SERVER_ERROR
        assert mock_http_client.get.call_count == 1

    @pytest.mark.asyncio
    async def test_remote_download_without_a_url_fails_naming_the_scope(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {**_DOWNLOAD_ROW, 'download_url': None}

        result = await self._download()

        assert result['status'] == 'error'
        assert result['code'] == 'download_failed'
        assert result['file_id'] == 'dl-abc'
        assert 'download scope' in result['message']
        mock_http_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_remote_download_refuses_a_request_without_a_command(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {**_DOWNLOAD_ROW, 'command': None}

        result = await self._download()

        assert result['status'] == 'error'
        assert result['code'] == 'download_failed'
        assert result['file_id'] == 'dl-abc'
        mock_http_client.get.assert_not_called()


class TestSeekableUpload:
    @pytest.mark.asyncio
    async def test_file_put_has_a_length(self, tmp_path, monkeypatch):
        path = tmp_path / 'src.bin'
        payload = b'x' * 150000
        path.write_bytes(payload)
        received = []

        def route(self, req):
            received.append((req.headers, req.read()))
            return httpx.Response(200)

        monkeypatch.setattr(httpx.HTTPTransport, 'handle_request', route)
        assert await put_object(
            UploadTarget('https://store.example/object', None),
            path,
        ) == len(payload)
        ((headers, body),) = received
        assert body == payload
        assert headers['content-length'] == str(len(payload))
        assert 'transfer-encoding' not in headers

    @pytest.mark.asyncio
    async def test_file_put_closes_handle(self, tmp_path):
        path = tmp_path / 'src.bin'
        path.write_bytes(b'abc')
        source = path.open('rb')
        with (
            patch.object(Path, 'open', return_value=source),
            patch('httpx.Client.put', return_value=httpx.Response(403)),
        ):
            with pytest.raises(StorageError):
                await put_object(
                    UploadTarget('https://store.example/object', None),
                    path,
                )
        assert source.closed


class TestEnsureParentDir:
    @pytest.mark.asyncio
    async def test_ensure_parent_dir_wraps_oserror_as_local_save_error(self):
        """OSError from mkdir surfaces as _LocalSaveError with the OS message."""

        with patch('tools.webftp_tools.Path') as mock_path_cls:
            mock_path_cls.return_value.mkdir.side_effect = PermissionError('denied')
            with pytest.raises(_LocalSaveError, match='denied'):
                await _ensure_parent_dir('/forbidden/dir/file.txt')

    @pytest.mark.asyncio
    async def test_ensure_parent_dir_noop_when_no_parent(self):
        """No mkdir attempt when the path has no parent component."""

        with patch('tools.webftp_tools.Path') as mock_path_cls:
            await _ensure_parent_dir('file.txt')
            mock_path_cls.assert_not_called()


class TestWebFtpSessionCreateWithSession:
    @pytest.mark.asyncio
    async def test_session_create_includes_work_session(
        self, mock_http_client, mock_token_manager
    ):

        mock_http_client.post.return_value = {'id': 'ftp-sess-001', 'status': 'active'}

        await webftp_session_create(
            server_id=VALID_SERVER_ID,
            workspace='testworkspace',
            work_session_id='ws-uuid-abcd',
            region='ap1',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/webftp/sessions/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'work_session': 'ws-uuid-abcd',
            },
        )

    @pytest.mark.asyncio
    async def test_session_create_omits_work_session_when_none(
        self, mock_http_client, mock_token_manager
    ):

        mock_http_client.post.return_value = {'id': 'ftp-sess-002', 'status': 'active'}

        await webftp_session_create(
            server_id=VALID_SERVER_ID,
            workspace='testworkspace',
            region='ap1',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/webftp/sessions/',
            token='test-token',
            data={'server': VALID_SERVER_ID},
        )


class TestWebFtpUploadContentWithSession:
    @pytest.mark.asyncio
    async def test_upload_content_includes_work_session(
        self, mock_http_client, mock_token_manager
    ):

        mock_http_client.post.return_value = {
            'id': 'upload-001',
            'upload_url': None,
        }

        content_b64 = base64.b64encode(b'hello world').decode()

        await webftp_upload_content(
            server_id=VALID_SERVER_ID,
            file_content=content_b64,
            remote_file_path='/home/user/hello.txt',
            workspace='testworkspace',
            work_session_id='ws-uuid-abcd',
            region='ap1',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/webftp/uploads/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'name': 'hello.txt',
                'path': '/home/user/hello.txt',
                'allow_overwrite': True,
                'declared_size': 11,
                'expected_sha256': 'b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9',
                'work_session': 'ws-uuid-abcd',
            },
        )

    @pytest.mark.asyncio
    async def test_upload_content_omits_work_session_when_none(
        self, mock_http_client, mock_token_manager
    ):

        mock_http_client.post.return_value = {'id': 'upload-002', 'upload_url': None}

        content_b64 = base64.b64encode(b'hello').decode()

        await webftp_upload_content(
            server_id=VALID_SERVER_ID,
            file_content=content_b64,
            remote_file_path='/home/user/hello.txt',
            workspace='testworkspace',
            region='ap1',
        )

        mock_http_client.post.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/webftp/uploads/',
            token='test-token',
            data={
                'server': VALID_SERVER_ID,
                'name': 'hello.txt',
                'path': '/home/user/hello.txt',
                'allow_overwrite': True,
                'declared_size': 5,
                'expected_sha256': '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824',
            },
        )


class TestWebFtpSessionCreateGateTranslation:
    """Gate-code envelopes from http_client must be translated through webftp tools."""

    @pytest.mark.asyncio
    async def test_work_session_required_translated_through_session_create(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.BAD_REQUEST,
            'response': '{"code":"work_session_required"}',
        }

        result = await webftp_session_create(
            server_id=VALID_SERVER_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result.get('code') == 'work_session_required'
        assert 'next_action' in result


class TestUploadCapAgainstAsgiBodyLimit:
    """The only test linking _MAX_UPLOAD_CONTENT_BYTES to MAX_REQUEST_BODY_SIZE."""

    def test_upload_cap_leaves_room_under_the_asgi_body_limit(self):
        # Given the max upload, When base64-encoded, Then it fits under the ASGI cap.
        encoded = _MAX_UPLOAD_CONTENT_BYTES * 4 // 3

        assert encoded < MAX_REQUEST_BODY_SIZE
        assert encoded > MAX_REQUEST_BODY_SIZE // 2


class TestNonObjectResponseBodies:
    """Each boundary that reads fields off the body rejects list and scalar bodies."""

    BODIES = [[{'id': 'x'}], 'ok', 42, True]
    BODY_IDS = ['list', 'string', 'number', 'bool']

    @staticmethod
    def _assert_shape_error(result):
        assert result['status'] == 'error'
        assert 'Unexpected upstream response shape: <root>: ' in result['message']

    @pytest.mark.asyncio
    @pytest.mark.parametrize('body', BODIES, ids=BODY_IDS)
    async def test_upload_file_rejects_non_object_create_response(
        self, body, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = body

        with patch.object(Path, 'read_bytes', return_value=b'data'):
            result = await webftp_upload_file(
                server_id=VALID_SERVER_ID,
                local_file_path='/local/test.txt',
                remote_file_path='/remote/test.txt',
                workspace='ws',
                region='ap1',
            )

        self._assert_shape_error(result)

    @pytest.mark.asyncio
    async def test_upload_file_without_an_id_uploads_nothing(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = {'upload_url': 'https://s3.example.com/p'}

        with (
            patch.object(Path, 'read_bytes', return_value=b'data'),
            patch('tools.webftp_tools.put_bytes') as mock_upload,
        ):
            result = await webftp_upload_file(
                server_id=VALID_SERVER_ID,
                local_file_path='/local/test.txt',
                remote_file_path='/remote/test.txt',
                workspace='ws',
                region='ap1',
            )

        assert result['status'] == 'error'
        assert 'id: ' in result['message']
        mock_upload.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize('body', BODIES, ids=BODY_IDS)
    async def test_upload_content_rejects_non_object_create_response(
        self, body, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = body
        encoded = base64.b64encode(b'hello').decode()

        result = await webftp_upload_content(
            server_id=VALID_SERVER_ID,
            file_content=encoded,
            remote_file_path='/remote/hello.txt',
            workspace='ws',
            region='ap1',
        )

        self._assert_shape_error(result)

    @pytest.mark.asyncio
    @pytest.mark.parametrize('body', BODIES, ids=BODY_IDS)
    async def test_download_file_rejects_non_object_create_response(
        self, body, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = body

        result = await webftp_download_file(
            server_id=VALID_SERVER_ID,
            remote_file_path='/remote/test.txt',
            local_file_path='/local/test.txt',
            workspace='ws',
            region='ap1',
        )

        self._assert_shape_error(result)

    @pytest.mark.asyncio
    @pytest.mark.parametrize('body', BODIES, ids=BODY_IDS)
    async def test_remote_download_rejects_non_object_create_response(
        self, body, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = body

        with patch('tools.webftp_tools.is_auth_enabled', return_value=True):
            result = await webftp_download_file(
                server_id=VALID_SERVER_ID,
                remote_file_path='/remote/file.txt',
                workspace='ws',
                region='ap1',
            )

        self._assert_shape_error(result)
        mock_http_client.get.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize('body', BODIES, ids=BODY_IDS)
    @pytest.mark.parametrize('poll', ['commands', 'statuses'])
    async def test_remote_download_rejects_non_object_poll(
        self, body, poll, mock_http_client, mock_token_manager, fake_clock
    ):
        mock_http_client.post.return_value = _DOWNLOAD_ROW
        mock_http_client.get.side_effect = _route_download(**{poll: (body,)})

        with patch('tools.webftp_tools.is_auth_enabled', return_value=True):
            result = await webftp_download_file(
                server_id=VALID_SERVER_ID,
                remote_file_path='/remote/file.txt',
                workspace='ws',
                region='ap1',
            )

        self._assert_shape_error(result)

    @pytest.mark.asyncio
    @pytest.mark.parametrize('body', BODIES, ids=BODY_IDS)
    async def test_check_status_rejects_non_object_body(
        self, body, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = body

        result = await webftp_check_status(
            file_id='file-123',
            transfer_type='upload',
            workspace='ws',
            region='ap1',
        )

        self._assert_shape_error(result)

    @pytest.mark.asyncio
    @pytest.mark.parametrize('body', BODIES, ids=BODY_IDS)
    async def test_bulk_download_rejects_non_object_create_response(
        self, body, mock_http_client, mock_token_manager
    ):
        mock_http_client.post.return_value = body

        with patch('tools.webftp_tools._stream_s3_to_file') as mock_stream:
            result = await webftp_bulk_download(
                server_id=VALID_SERVER_ID,
                remote_paths=['/remote/a.txt'],
                local_file_path='/local/out.zip',
                workspace='ws',
            )

        self._assert_shape_error(result)
        mock_stream.assert_not_called()

    @pytest.mark.asyncio
    async def test_check_status_rejects_a_non_boolean_success(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'success': 'yes'}

        result = await webftp_check_status(
            file_id='file-123',
            transfer_type='upload',
            workspace='ws',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert 'success: ' in result['message']


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'tool_name, param, phrase, gone',
    [
        (
            'webftp_upload_content',
            'file_content',
            'Base64-encoded bytes',
            'must be base64-encoded',
        ),
        ('webftp_upload_content', 'file_content', '3 MiB decoded', '3 MiB'),
        ('webftp_download_file', 'resource_type', '"folder"', 'resource_type="folder"'),
    ],
)
async def test_webftp_argument_rule_lives_on_the_parameter(
    tool_name, param, phrase, gone
):
    # Given a tool whose argument rule used to sit in its description

    # When reading the published parameter and tool description
    on_parameter, on_tool = await published_rule(tool_name, param)

    # Then the parameter states the rule and the tool no longer does
    assert phrase in on_parameter
    assert gone not in on_tool


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'tool_name, param, phrase, gone',
    [
        (
            'webftp_upload_file',
            'local_file_path',
            'Absolute path',
            'Both local and remote',
        ),
        ('webftp_upload_file', 'remote_file_path', 'Absolute path', 'must be absolute'),
        (
            'webftp_bulk_download',
            'remote_paths',
            'same parent directory',
            'same parent directory',
        ),
    ],
)
async def test_webftp_path_rules_live_on_the_parameters(tool_name, param, phrase, gone):
    # Given a tool whose argument rule used to sit in its description

    # When reading the published parameter and tool description
    on_parameter, on_tool = await published_rule(tool_name, param)

    # Then the parameter states the rule and the tool no longer does
    assert phrase in on_parameter
    assert gone not in on_tool


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
