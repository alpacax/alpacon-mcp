"""Exercise the workspace and storage requests with redacted wire responses."""

import asyncio
import base64
import json
import logging
from pathlib import Path
from typing import TypedDict
from unittest.mock import patch

import httpx
import pytest

from server import mcp
from tests.conftest import VALID_SERVER_ID, http_client_fixture
from tools import webftp_tools as ftp
from tools.audit_tools import list_webftp_logs
from tools.command.host_file import FILE_CONTENT_MAX_BYTES
from tools.command_tools import execute_file
from tools.resources import build_resource_wrapper
from tools.work_session_tools import work_session_timeline
from utils.http_client import AlpaconHTTPClient

pytestmark = pytest.mark.asyncio
mock_http_client = http_client_fixture('tools.webftp_tools', 'tools.command.host_file')
WIRE = json.loads(Path(__file__).with_name('webftp_responses.json').read_text())
FILE = '10000000-0000-4000-8000-000000000003'
BASE = f'/api/webftp/downloads/{FILE}/'
CREATE = {'id': FILE, **WIRE['createResponseFields']['download']}
MINT = WIRE['mint']['response']['body']
LEGACY = WIRE['released']['downloadCreateResponses'][0]
READY = WIRE['statuses'][1]
WORKSPACE = 'ws.example.test'
BRIDGE = {
    **CREATE,
    'command': 'cmd',
    'download_url': 'https://legacy.example/key-638?signature-917',
}
SIGNED = 'https://files.example.test/key-127?signature-518'


COMMAND = '/api/events/commands/cmd/'
SCOPE_MISSING = {'code': 'api_token_scope_missing'}
RUNNING, COMPLETED, FAILED = [row['command'] for row in WIRE['bridgeCommandVisibility']]


class _Arguments(TypedDict):
    server_id: str
    workspace: str
    region: str


ARGS: _Arguments = {
    'server_id': VALID_SERVER_ID,
    'workspace': 'ws',
    'region': 'ap1',
}


async def _download(path):
    return await ftp.webftp_download_file(
        **ARGS, remote_file_path='/srv/abc.txt', local_file_path=str(path)
    )


@pytest.fixture
async def wire_client(mock_token_manager, mock_region_auto_detect, monkeypatch, caplog):
    """Run real workspace and storage clients against a recording transport."""
    mock_region_auto_detect.get_base_url_override.return_value = f'https://{WORKSPACE}'
    calls = []
    caplog.set_level(logging.DEBUG, logger='httpx')

    def record(handler):
        async def route(self, request):
            calls.append(request)
            if request.url.host == WORKSPACE and request.method != 'PUT':
                assert request.headers['authorization']
                assert 'session=workspace-only' in request.headers['cookie']
            else:
                assert {'authorization', 'cookie', 'referer'}.isdisjoint(
                    request.headers
                )
            return handler(request)

        monkeypatch.setattr(httpx.AsyncHTTPTransport, 'handle_async_request', route)
        return calls

    async with AlpaconHTTPClient() as client:
        pool = await client._get_client()
        pool.cookies.set('session', 'workspace-only', domain='.example.test')
        for module in (
            'tools.webftp_tools',
            'utils.host_transfer',
            'tools.command.host_file',
            'tools.audit_tools',
            'tools.work_session_tools',
            'utils.decorators',
        ):
            monkeypatch.setattr(f'{module}.http_client', client)
        yield record


@pytest.mark.parametrize('bulk', [False, True])
async def test_mint_after_settlement_with_isolated_get(
    wire_client, fake_clock, tmp_path, caplog, bulk
):
    # Only the workspace gets credentials.
    states = iter([WIRE['statuses'][0], READY])

    def route(request):
        if request.url.host == WORKSPACE:
            if request.url.path == COMMAND:
                return httpx.Response(200, json=RUNNING)
            if request.url.path.endswith('/status/'):
                assert request.method == 'GET' and not request.content
                return httpx.Response(200, json=next(states))
            if request.url.path == BASE + 'download-link/':
                assert request.method == 'POST'
                assert request.headers['content-type'] == 'application/json'
                assert request.content == b'{}'
                return httpx.Response(
                    200, json=MINT, headers={'Cache-Control': 'no-store'}
                )
            return httpx.Response(201, json=BRIDGE)
        assert str(request.url) == MINT['url']
        assert request.method == 'GET'
        return httpx.Response(200, content=b'')

    calls = wire_client(route)
    dest = tmp_path / 'result'
    if bulk:
        result = await ftp.webftp_bulk_download(
            **ARGS, remote_paths=['/srv/abc.txt'], local_file_path=str(dest)
        )
    else:
        result = await _download(dest)
    assert [call.url.path for call in calls] == [
        '/api/webftp/downloads/bulk/' if bulk else '/api/webftp/downloads/',
        BASE + 'status/',
        COMMAND,
        BASE + 'status/',
        BASE + 'download-link/',
        '/bucket/fixture/abc.txt',
    ]
    assert result['status'] == 'success' and dest.read_bytes() == b''
    assert result['file_size'] == 0
    assert 'fixture/abc.txt' not in str(result) + caplog.text
    assert 'X-Amz-' not in caplog.text


_ABC_SHA256 = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
_VERIFIED_ABC = {**READY, 'size': 3, 'sha256': _ABC_SHA256}


@pytest.mark.parametrize('kind', ['file', 'zip', 'script'])
@pytest.mark.parametrize(
    'state,accepted',
    [
        pytest.param(_VERIFIED_ABC, True, id='match'),
        pytest.param({**READY, 'sha256': None}, False, id='size-only'),
        pytest.param({**READY, 'size': None}, False, id='digest-only'),
        pytest.param({**READY, 'size': 3}, False, id='same-length'),
        pytest.param({**_VERIFIED_ABC, 'size': 4}, False, id='same-digest'),
        pytest.param({**READY, 'size': None, 'sha256': None}, True, id='no-values'),
        pytest.param({**READY, 'integrity': 'unverified'}, True, id='unverified'),
        pytest.param(WIRE['released']['status'], True, id='legacy'),
    ],
)
async def test_download_integrity(
    wire_client, tmp_path, monkeypatch, kind, state, accepted
):
    def route(req):
        if req.url.path.endswith('/status/'):
            return httpx.Response(200, json=state)
        if req.url.path.endswith('/download-link/'):
            return httpx.Response(200, json={**MINT, 'url': SIGNED})
        if req.url.host == WORKSPACE:
            return httpx.Response(201, json=BRIDGE)
        return httpx.Response(200, content=b'abc')

    calls = wire_client(route)
    monkeypatch.setattr(ftp, '_CHUNK_SIZE', 2)
    dest = tmp_path / 'target'
    original = b'original\x00\xff'
    dest.write_bytes(original)
    with (
        patch('tools.command_tools._submit_file_execution', return_value={}) as submit,
        patch(
            'tools.command_tools._settle_submission', return_value={'status': 'success'}
        ),
    ):
        if kind == 'script':
            result = await execute_file(
                **ARGS, path='/opt/script', read_from_server=True
            )
        elif kind == 'zip':
            result = await ftp.webftp_bulk_download(
                **ARGS, remote_paths=['/abc', '/other'], local_file_path=str(dest)
            )
        else:
            result = await _download(dest)
    assert [str(r.url) for r in calls if r.url.host != WORKSPACE] == [SIGNED]
    assert list(tmp_path.iterdir()) == [dest]
    assert dest.read_bytes() == (b'abc' if accepted and kind != 'script' else original)
    if kind == 'script' and accepted:
        assert submit.await_count == 1 and submit.call_args.kwargs['content'] == 'abc'
    else:
        submit.assert_not_called()
    if accepted:
        assert result['status'] == 'success'
    else:
        assert result['status'] == 'error'
        assert result['error_code'] == 'webftp_checksum_mismatch'
        assert result['file_id'] == FILE
        tool = {
            'file': 'webftp_download_file',
            'zip': 'webftp_bulk_download',
            'script': 'execute_file',
        }[kind]
        assert f'Re-run {tool}' in result['message']
        assert FILE in result['message']
        assert 'webftp_download_link' not in result['message']
        assert SIGNED not in str(result)
        if kind == 'script':
            assert result['download_id'] == FILE
        else:
            assert result['code'] == 'download_failed'


@pytest.mark.parametrize(
    'size,code',
    [
        (3, 'webftp_checksum_mismatch'),
        (FILE_CONTENT_MAX_BYTES + 2, 'file_exec_content_too_large'),
        (None, 'file_exec_content_too_large'),
    ],
)
async def test_script_over_limit(wire_client, size, code):
    def route(req):
        if req.url.path.endswith('/status/'):
            return httpx.Response(200, json={**_VERIFIED_ABC, 'size': size})
        if req.url.path.endswith('/download-link/'):
            return httpx.Response(200, json={**MINT, 'url': SIGNED})
        if req.url.host == WORKSPACE:
            return httpx.Response(201, json=BRIDGE)
        return httpx.Response(200, content=b'x' * (FILE_CONTENT_MAX_BYTES + 2))

    wire_client(route)
    with patch('tools.command_tools._submit_file_execution') as submit:
        result = await execute_file(**ARGS, path='/opt/script', read_from_server=True)
    submit.assert_not_called()
    assert result['error_code'] == code
    if code == 'webftp_checksum_mismatch':
        assert result['file_id'] == result['download_id'] == FILE
        assert 'Re-run execute_file' in result['message']


@pytest.mark.parametrize('verified', [True, False])
async def test_stop_at_first_chunk_over_verified_size(
    wire_client, tmp_path, monkeypatch, verified
):
    received = []

    async def chunks():
        for chunk in (b'ab', b'cd', b'ef'):
            received.append(chunk)
            yield chunk

    def route(req):
        if req.url.path.endswith('/status/'):
            return httpx.Response(
                200,
                json={
                    'success': True,
                    'size': 2,
                    'integrity': 'verified' if verified else 'unverified',
                },
            )
        if req.url.path.endswith('/download-link/'):
            return httpx.Response(200, json={**MINT, 'url': SIGNED})
        if req.url.host == WORKSPACE:
            return httpx.Response(201, json=BRIDGE)
        return httpx.Response(200, content=chunks())

    wire_client(route)
    monkeypatch.setattr(ftp, '_CHUNK_SIZE', 2)
    dest = tmp_path / 'target'
    dest.write_bytes(b'original')
    result = await _download(dest)
    assert list(tmp_path.iterdir()) == [dest]
    if verified:
        assert received == [b'ab', b'cd']
        assert dest.read_bytes() == b'original'
        assert result['error_code'] == 'webftp_checksum_mismatch'
        assert result['file_id'] == FILE
        assert 'Re-run webftp_download_file' in result['message']
    else:
        assert received == [b'ab', b'cd', b'ef']
        assert result['status'] == 'success'
        assert dest.read_bytes() == b'abcdef'


@pytest.mark.parametrize('legacy', WIRE['released']['downloadCreateResponses'])
async def test_legacy_discovery(mock_token_manager, mock_http_client, tmp_path, legacy):
    mock_http_client.post.return_value = {'id': FILE, 'command': 'cmd', **legacy}
    mock_http_client.get.side_effect = [
        {'handled_at': 'now'},
        WIRE['released']['status'],
    ]
    with patch.object(ftp, '_stream_s3_to_file', return_value=3) as stream:
        result = await _download(tmp_path / 'out')
    assert result['status'] == 'success'
    assert stream.call_args.args[0] == legacy['download_url']
    mock_http_client.post.assert_awaited_once()


@pytest.mark.parametrize(
    'status,code',
    [
        (403, 'permission_denied'),
        (404, 'webftp_file_not_found'),
        (409, 'webftp_not_ready'),
        (429, 'throttled'),
        (503, 'webftp_storage_unavailable'),
        (None, None),
    ],
)
async def test_mint_refusal_never_falls_back(
    wire_client, tmp_path, status, code, caplog
):
    # The old URL is present but unusable here.
    def route(request):
        if request.url.path == BASE + 'download-link/':
            if status is None:
                raise httpx.ReadTimeout('timeout')
            return httpx.Response(status, json={'code': code})
        if request.url.path == BASE + 'status/':
            return httpx.Response(200, json=READY)
        return httpx.Response(201, json=BRIDGE)

    calls = wire_client(route)
    result = await _download(tmp_path / 'out')
    assert result['status'] == 'error' and result['file_id'] == FILE
    if status:
        assert result['status_code'] == status
        assert result['error_code'] == code
    if status in (503, None):
        assert 'webftp_download_link' in result['message']
    if status == 429:
        assert 'Wait' in result['message']
    assert 'signature-917' not in str(result) + caplog.text
    assert [r.url.host for r in calls] == [WORKSPACE] * 3
    assert calls[-1].url.path == BASE + 'download-link/'
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize('failure', WIRE['errors'], ids=lambda f: f['code'])
@pytest.mark.parametrize('kind', ['upload', 'download'])
async def test_status_codes(
    mock_token_manager, mock_http_client, failure, kind, fake_clock
):
    state = {**WIRE['statuses'][2], 'error_code': failure['code'], 'message': None}
    mock_http_client.get.return_value = state
    result = await ftp.webftp_check_status(FILE, kind, 'ws')
    assert result['status'] == 'success'
    assert result['data']['success'] is False
    assert result['error_code'] == failure['code']
    assert result['message'].startswith(
        f'{kind.capitalize()} failed: {failure["message"]}'
    )
    mock_http_client.get.return_value = {
        'error': 'HTTP Error',
        'status_code': failure['status'],
        'response': json.dumps({'code': failure['code']}),
    }
    result = await ftp.webftp_check_status(FILE, kind, 'ws')
    if failure['code'] == 'webftp_not_ready':
        assert result['status'] == 'success' and result['data']['success'] is None
        assert 'still in progress' in result['message']
        assert not fake_clock.sleeps
    else:
        assert result['error_code'] == failure['code']
        assert result['message'] == failure['message']


async def test_upload_status_message(mock_http_client, mock_token_manager):
    mock_http_client.get.return_value = {'success': False, 'message': SIGNED}
    result = await ftp.webftp_check_status(FILE, 'upload', 'ws')
    assert result['message'] == 'Upload failed'
    assert result['data'] == {'success': False, 'message': None}


@pytest.mark.parametrize(
    'state,label', [(WIRE['statuses'][0], 'unknown'), (READY, '0 bytes')]
)
async def test_status_size(mock_token_manager, mock_http_client, state, label):
    mock_http_client.get.return_value = {**state, **LEGACY}
    result = await ftp.webftp_check_status(FILE, 'download', 'ws')
    assert label in result['message']
    assert result['data'] == state
    mock_http_client.post.assert_not_called()


@pytest.mark.parametrize(
    'slot', ['upload', 'unsignedS3Upload', 'legacyNullUpload', 'released']
)
async def test_upload_exact_body_and_headers(wire_client, slot, caplog, fake_clock):
    row = (
        WIRE['released']['uploadCreateResponse']
        if slot == 'released'
        else WIRE['createResponseFields'][slot]
    )
    states = iter([WIRE['statuses'][0], WIRE['released']['status']])

    def route(req):
        if req.method == 'POST':
            return httpx.Response(201, json={'id': FILE, **row})
        if req.url.path.endswith('/status/'):
            return httpx.Response(200, json=next(states))
        return httpx.Response(200, json={})

    calls = wire_client(route)
    result = await ftp.webftp_upload_content(
        **ARGS,
        file_content=base64.b64encode(b'abc').decode(),
        remote_file_path='/srv/abc.txt',
    )
    body = json.loads(calls[0].content)
    assert body['declared_size'] == 3
    assert (
        body['expected_sha256']
        == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    )
    assert result['status'] == 'success'
    assert [r.method for r in calls] == ['POST', 'PUT', 'GET', 'GET', 'GET']
    req = calls[1]
    assert str(req.url) == row['upload_url']
    assert req.content == b'abc' and req.headers['content-length'] == '3'
    assert {k: v for k, v in req.headers.items() if k.startswith('x-amz-')} == (
        row.get('upload_headers') or {}
    )
    assert {'authorization', 'cookie', 'referer'}.isdisjoint(req.headers)
    assert 'fixture/abc.txt' not in str(result) + caplog.text


@pytest.mark.parametrize('method', ['GET', 'PUT'])
@pytest.mark.parametrize('status', [307, 403])
async def test_storage_does_not_forward_or_echo(
    wire_client, method, status, caplog, tmp_path
):
    def route(req):
        if req.url.host == WORKSPACE:
            if req.url.path.endswith('/status/'):
                return httpx.Response(200, json=READY)
            if req.url.path.endswith('/download-link/'):
                return httpx.Response(200, json={**MINT, 'url': SIGNED})
            return httpx.Response(
                201,
                json={
                    **BRIDGE,
                    'upload_url': SIGNED,
                    'upload_headers': {'Authorization': 'hidden', 'Cookie': 'hidden'},
                },
            )
        return httpx.Response(
            403 if req.url.path == '/second-836' else status,
            headers={
                'Location': '/second-836?hidden-881',
                'Set-Cookie': 'sid=sample',
            },
            text='<Error><Code>SignatureDoesNotMatch</Code><SignatureProvided>echo-312</SignatureProvided><CanonicalRequest>canonical-121</CanonicalRequest></Error>',
        )

    calls = wire_client(route)
    if method == 'GET':
        result = await _download(tmp_path / 'out')
    else:
        result = await ftp.webftp_upload_content(
            **ARGS, file_content='YWJj', remote_file_path='/srv/abc.txt'
        )
    assert result['status'] == 'error'
    storage = [r for r in calls if r.url.host != WORKSPACE]
    assert [r.url.path for r in storage] == ['/key-127']
    assert str(status) in result['message']
    assert all(r.method == method for r in storage) and str(storage[0].url) == SIGNED
    assert 'SignatureDoesNotMatch' in result['message']
    for marker in (
        'key-127',
        'signature-518',
        'signature-917',
        'second-836',
        'hidden-881',
        'echo-312',
        'canonical-121',
    ):
        assert marker not in str(result) + caplog.text


async def test_script_uses_new_discovery(mock_token_manager, mock_http_client):
    mock_http_client.post.side_effect = [CREATE, MINT]
    mock_http_client.get.return_value = READY
    with patch('tools.command.host_file._get_capped', return_value=b'') as get:
        result = await execute_file(**ARGS, path='/opt/script', read_from_server=True)
    assert result['error_code'] == 'file_exec_empty_content'
    assert get.call_args.args[0] == MINT['url']


async def test_only_explicit_link_mints(wire_client, monkeypatch, caplog):
    monkeypatch.setattr(ftp, 'is_auth_enabled', lambda: True)
    # A display URL can outlive the
    # mint window. Reading a row must never issue a link.
    row = {**BRIDGE, **READY}

    def route(req):
        if req.url.path == BASE + 'download-link/':
            return httpx.Response(200, json={**MINT, 'url': SIGNED})
        if (
            req.url.path.endswith('/status/')
            or req.url.path == BASE
            or req.method == 'POST'
        ):
            return httpx.Response(200, json=row)
        return httpx.Response(200, json={'count': 1, 'results': [row], 'next': None})

    calls = wire_client(route)
    hosted = await ftp.webftp_download_file(**ARGS, remote_file_path='/abc')
    status = await ftp.webftp_check_status(FILE, 'download', 'ws')
    for result in (hosted, status):
        assert result['status'] == 'success' and result['file_id'] == FILE
        assert 'signature-917' not in str(result)
    resource = build_resource_wrapper(
        'alpacon://webftp/downloads/{region}/{workspace}',
        ftp.webftp_downloads_list,
        'webftp_downloads',
        None,
    )
    for read in (
        await ftp.webftp_downloads_list('ws'),
        await list_webftp_logs('ws'),
        (await resource('ap1', 'ws'))['content'],
        await work_session_timeline(FILE, 'ws'),
    ):
        assert read['data']['results'][0]['download_url'] == BRIDGE['download_url']
    assert [r.url.path for r in calls if r.method == 'POST'] == [
        '/api/webftp/downloads/'
    ]
    for _ in range(2):
        link = await ftp.webftp_download_link(FILE, 'ws')
        assert link['download_url'] == SIGNED
        assert link['link_expires_at'] == MINT['link_expires_at']
        assert link['available_until'] == MINT['available_until']
        assert [r.url.path for r in calls[-3:]] == [
            BASE + 'status/',
            BASE,
            BASE + 'download-link/',
        ]
    assert sum(r.url.path.endswith('/download-link/') for r in calls) == 2
    assert all(r.url.host == WORKSPACE for r in calls)
    assert 'signature-518' not in caplog.text and 'signature-917' not in caplog.text


@pytest.mark.parametrize('caller', ['hosted', 'local', 'zip', 'script', 'resume'])
@pytest.mark.parametrize('state', [WIRE['statuses'][2], WIRE['statuses'][0]])
async def test_no_fetch_before_success(
    wire_client, caller, state, monkeypatch, tmp_path, fake_clock
):
    def route(req):
        if req.url.path.startswith('/api/events/commands/'):
            return httpx.Response(200, json={'handled_at': 'now', 'success': True})
        if req.url.path.endswith('/status/'):
            return httpx.Response(200, json=state)
        return httpx.Response(201, json=BRIDGE)

    calls = wire_client(route)
    dest = tmp_path / 'file'
    dest.write_bytes(b'original')
    if caller == 'zip':
        result = await ftp.webftp_bulk_download(
            **ARGS, remote_paths=['/abc'], local_file_path=str(dest)
        )
    elif caller == 'script':
        result = await execute_file(**ARGS, path='/opt/script', read_from_server=True)
    elif caller == 'resume':
        result = await ftp.webftp_download_link(FILE, 'ws')
    else:
        monkeypatch.setattr(ftp, 'is_auth_enabled', lambda: caller == 'hosted')
        result = await _download(dest)
    assert result['status'] == 'error' and 'signature-917' not in str(result)
    assert result.get('file_id', result.get('download_id')) == FILE
    if state['success'] is False:
        assert result['error_code'] == 'webftp_checksum_mismatch'
    elif caller not in ('script', 'resume'):
        assert result['code'] == 'download_timeout'
    assert all(
        r.url.host == WORKSPACE and not r.url.path.endswith('/download-link/')
        for r in calls
    )
    assert dest.read_bytes() == b'original'


@pytest.mark.parametrize(
    'path',
    [
        '',
        '//other.example/path',
        'https://other.example/path',
        '/api/webftp/downloads/invalid/download-link/',
    ],
)
async def test_mint_bound_to_id(path, wire_client, tmp_path):
    calls = wire_client(
        lambda req: httpx.Response(
            200, json={**BRIDGE, **READY, 'download_link_path': path}
        )
    )
    result = await _download(tmp_path / 'file')
    assert result['status'] == 'error'
    assert [r.url.path for r in calls] == ['/api/webftp/downloads/', BASE + 'status/']


@pytest.mark.parametrize(
    'url',
    [
        'ftp://files.example/private-482',
        'https://user:private-482@files.example/',
        '/private-482',
    ],
)
async def test_reject_unsafe_link(url, wire_client, tmp_path, caplog):
    calls = wire_client(
        lambda req: httpx.Response(200, json={**BRIDGE, **READY, **MINT, 'url': url})
    )
    result = await _download(tmp_path / 'file')
    assert result['status'] == 'error'
    assert 'private-482' not in str(result) + caplog.text
    assert [r.url.host for r in calls] == [WORKSPACE] * 3


async def test_uncertain_create_has_no_retry_advice(wire_client, tmp_path):
    calls = wire_client(
        lambda req: httpx.Response(503, json={'code': 'webftp_storage_unavailable'})
    )
    result = await _download(tmp_path / 'file')
    assert (
        result['outcome_unknown']
        and result['error_code'] == 'webftp_storage_unavailable'
    )
    assert (
        'may already' in result['message'] and 'retry' not in result['message'].lower()
    )
    assert len(calls) == 1


@pytest.mark.parametrize(
    'slot',
    [
        WIRE['createResponseFields']['nonS3Upload'],
        {'upload_url': f'https://{WORKSPACE}/api/webftp/uploads/{FILE}/upload/'},
        {
            'upload_url': f'https://schema.example.test/api/webftp/uploads/{FILE}/upload/?k=1'
        },
        {
            'upload_url': 'http://other.example.test/api/webftp/uploads/another-id/upload/'
        },
        {'upload_url': 'https://schema.example.test/api/webftp/uploads/id/%75pload/'},
    ],
)
async def test_multipart_is_unsupported(slot, wire_client):
    calls = wire_client(lambda req: httpx.Response(201, json={'id': FILE, **slot}))
    result = await ftp.webftp_upload_content(
        **ARGS, file_content='YWJj', remote_file_path='/abc'
    )
    assert [r.method for r in calls] == ['POST']
    assert result['status'] == 'error' and 'Unsupported transport' in result['message']


@pytest.mark.parametrize(
    'path', ['/other/location?key=1', f'/api/webftp/uploads/{FILE}/upload/object']
)
async def test_storage_can_share_the_workspace_origin(wire_client, path):
    url = f'https://{WORKSPACE}{path}'

    def route(req):
        if req.method == 'POST':
            return httpx.Response(201, json={'id': FILE, 'upload_url': url})
        if req.method == 'PUT':
            assert str(req.url) == url and req.content == b'abc'
            return httpx.Response(200)
        return httpx.Response(200, json=READY)

    calls = wire_client(route)
    result = await ftp.webftp_upload_content(
        **ARGS, file_content='YWJj', remote_file_path='/abc'
    )
    assert [r.method for r in calls] == ['POST', 'PUT', 'GET', 'GET']
    assert result['status'] == 'success'


@pytest.mark.parametrize('bulk', [False, True])
async def test_empty_put_length(
    tmp_path,
    mock_http_client,
    mock_token_manager,
    mock_region_auto_detect,
    bulk,
    caplog,
):
    received = []
    caplog.set_level(logging.DEBUG, logger='httpcore')
    caplog.set_level(logging.DEBUG, logger='httpx')

    async def receive(reader, writer):
        received.append((await reader.readuntil(b'\r\n\r\n')).lower())
        writer.write(
            b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\nLocation: /marker-207\r\nConnection: close\r\n\r\n'
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    empty = tmp_path / 'empty'
    empty.touch()
    async with await asyncio.start_server(receive, '127.0.0.1', 0) as server:
        base = f'http://127.0.0.1:{server.sockets[0].getsockname()[1]}'
        mock_region_auto_detect.get_base_url_override.return_value = 'https://127.0.0.1'
        slot = {'id': FILE, 'upload_url': base + '/object'}
        if bulk:
            mock_http_client.post.side_effect = [[slot], {}]
            mock_http_client.get.return_value = READY
            result = await ftp.webftp_bulk_upload(
                **ARGS, local_file_paths=[str(empty)], remote_directory='/srv'
            )
        else:
            mock_http_client.post.return_value = slot
            mock_http_client.get.side_effect = [{}, READY]
            result = await ftp.webftp_upload_file(
                **ARGS, local_file_path=str(empty), remote_file_path='/srv/empty'
            )
            data = mock_http_client.post.call_args.kwargs['data']
            assert (
                data['declared_size'] == 0
                and data['expected_sha256']
                == 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
            )
    assert result['status'] == 'success'
    assert 'marker-207' not in caplog.text
    (headers,) = received
    assert b'content-length: 0\r\n' in headers and b'transfer-encoding:' not in headers


async def test_bulk_keeps_names_and_skips_failed_slots(
    mock_token_manager, mock_http_client, tmp_path
):
    paths = [tmp_path / name for name in ('first', 'second', 'third')]
    for path in paths:
        path.write_bytes(b'abc')
    mock_http_client.post.side_effect = [
        [
            {'id': 'one', **WIRE['createResponseFields']['upload']},
            {'id': 'two', **WIRE['createResponseFields']['nonS3Upload']},
            {'id': 'three', **WIRE['released']['uploadCreateResponse']},
        ],
        {},
    ]
    mock_http_client.get.side_effect = [WIRE['released']['status'], WIRE['statuses'][2]]
    with patch.object(ftp, 'put_object', return_value=3) as put:
        result = await ftp.webftp_bulk_upload(
            **ARGS, local_file_paths=list(map(str, paths)), remote_directory='/srv'
        )
    create, trigger = mock_http_client.post.call_args_list
    assert create.kwargs['data']['names'] == ['first', 'second', 'third']
    assert 'files' not in create.kwargs['data']
    assert trigger.kwargs['data'] == {'ids': ['one', 'three']}
    assert put.await_count == 2
    assert result['successful_count'] == 1 and result['failed_count'] == 2
    assert result['data'][2]['error_code'] == 'webftp_checksum_mismatch'


@pytest.mark.parametrize('kind', ['upload', 'legacy_single', 'legacy_zip'])
async def test_missing_status_scope(wire_client, kind, tmp_path):
    def route(req):
        if req.url.path == COMMAND:
            return httpx.Response(200, json=COMPLETED)
        if req.url.path.endswith('/status/'):
            return httpx.Response(403, json={'code': 'api_token_scope_missing'})
        if req.url.host != WORKSPACE:
            return httpx.Response(200)
        return httpx.Response(
            200,
            json={
                'id': FILE,
                'upload_url': SIGNED,
                'command': 'cmd',
                **LEGACY,
            },
        )

    calls = wire_client(route)
    if kind == 'upload':
        result = await ftp.webftp_upload_content(
            **ARGS, file_content='YWJj', remote_file_path='/abc'
        )
    elif kind == 'legacy_zip':
        result = await ftp.webftp_bulk_download(
            **ARGS, remote_paths=['/abc'], local_file_path=str(tmp_path / 'zip')
        )
    else:
        result = await _download(tmp_path / 'file')
    if kind == 'legacy_single':
        assert result['error_code'] == 'api_token_scope_missing'
        assert all(r.url.host == WORKSPACE for r in calls)
    else:
        assert result['status'] == 'success'
        assert sum(r.url.host != WORKSPACE for r in calls) == 1


async def test_script_mint_mfa_keeps_the_create(wire_client, monkeypatch):
    monkeypatch.setenv('ALPACON_MCP_AUTH_ENABLED', 'true')
    monkeypatch.setattr(
        'utils.decorators._get_jwt_token', lambda: 'header.payload.signature'
    )
    monkeypatch.setattr(
        'utils.decorators.get_token_workspaces',
        lambda *args: [{'schema_name': 'ws', 'region': 'ap1'}],
    )

    def route(req):
        if req.url.path == BASE + 'download-link/':
            return httpx.Response(
                401, json={'code': 'auth_mfa_required', 'source': 'webftp'}
            )
        if req.url.path == '/api/auth0/mfa/':
            return httpx.Response(200, json={'mfa_url': 'https://example.org/step-up'})
        if req.url.path.endswith('/status/'):
            return httpx.Response(200, json=READY)
        return httpx.Response(201, json=BRIDGE)

    calls = wire_client(route)
    result = await execute_file(**ARGS, path='/opt/script', read_from_server=True)
    assert result['status'] == 'mfa_required'
    assert result['already_sent'] == ['POST /api/webftp/downloads/']
    assert result['mfa_url'] == 'https://example.org/step-up'
    assert [r.url.path for r in calls if r.method == 'POST'] == [
        '/api/webftp/downloads/',
        BASE + 'download-link/',
    ]


@pytest.mark.parametrize('code', ['work_session_required', 'permission_denied'])
async def test_mint_keeps_structured_refusal(wire_client, tmp_path, code):
    def route(req):
        if req.url.path == BASE + 'download-link/':
            return httpx.Response(
                403, json={'code': code, 'gate': 'file_acl', 'missing': ['download']}
            )
        return httpx.Response(200, json={**BRIDGE, **READY})

    calls = wire_client(route)
    result = await _download(tmp_path / 'out')
    if code == 'work_session_required':
        assert result['code'] == code
    else:
        assert result['error_code'] == code and result['missing'] == ['download']
        assert result['gate'] == 'file_acl'
    assert all(r.url.host == WORKSPACE for r in calls)


@pytest.mark.parametrize(
    'state',
    [
        WIRE['statuses'][2],
        WIRE['statuses'][0],
        {'success': False, 'message': 'Command cancelled', 'error_code': None},
    ],
)
async def test_trigger_is_not_settlement(wire_client, state, fake_clock):
    def route(req):
        if req.url.path.endswith('/status/'):
            return httpx.Response(200, json=state)
        if req.method == 'POST':
            return httpx.Response(201, json={'id': FILE, 'upload_url': SIGNED})
        return httpx.Response(200, json=READY)

    calls = wire_client(route)
    result = await ftp.webftp_upload_content(
        **ARGS, file_content='YWJj', remote_file_path='/abc'
    )
    assert result['status'] == 'error' and result['upload_id'] == FILE
    if state['success'] is None:
        assert result['code'] == 'upload_timeout'
        assert (
            f'webftp_check_status(file_id="{FILE}", transfer_type="upload", workspace="ws", region="ap1")'
            in result['message']
        )
    elif state['error_code']:
        assert result['error_code'] == state['error_code']
    else:
        assert result['message'] == 'Command cancelled' and 'gate' not in result
    assert [r.method for r in calls if r.method != 'GET'] == ['POST', 'PUT']


@pytest.mark.parametrize('legacy', WIRE['released']['downloadCreateResponses'])
async def test_legacy_link_without_mint(legacy, wire_client):
    # Neither legacy nor non-S3 rows advertise a mint.
    refused = WIRE['refusedMint']['request']
    detail = refused['path'].removesuffix('download-link/')
    file_id = detail.split('/')[-2]

    def route(req):
        if req.url.path.endswith('/status/'):
            return httpx.Response(200, json=WIRE['released']['status'])
        return httpx.Response(200, json={'id': file_id, **legacy})

    calls = wire_client(route)
    result = await ftp.webftp_download_link(file_id, 'ws')
    assert result['download_url'] == legacy['download_url']
    assert result['link_expires_at'] is None and result['available_until'] is None
    assert [r.url.path for r in calls] == [detail + 'status/', detail]


async def test_withheld_upload_scope_sends_no_bytes(wire_client):
    # This response omits upload_headers entirely.
    slot = WIRE['createResponseFields']['s3UploadWithoutUploadScope']
    calls = wire_client(lambda req: httpx.Response(201, json={'id': FILE, **slot}))
    result = await ftp.webftp_upload_content(
        **ARGS, file_content='YWJj', remote_file_path='/abc'
    )
    assert result['status'] == 'error' and result['upload_id'] == FILE
    assert 'uploaded_file:upload' in result['message']
    assert [(r.method, r.url.path) for r in calls] == [('POST', '/api/webftp/uploads/')]


@pytest.mark.parametrize('caller', ['zip', 'single', 'hosted', 'resume', 'script'])
@pytest.mark.parametrize('initial', [RUNNING, {'success': None}, {}])
async def test_command_completion_without_status_scope(
    wire_client, caller, tmp_path, monkeypatch, fake_clock, initial
):
    # The agent can have reported while verification runs.
    commands = iter([{**initial, 'handled_at': 'now'}, COMPLETED])

    def route(req):
        if req.url.path == BASE + 'status/':
            return httpx.Response(403, json=SCOPE_MISSING)
        if req.url.path == COMMAND:
            return httpx.Response(200, json=next(commands))
        if req.url.path == BASE + 'download-link/':
            assert req.method == 'POST' and req.content == b'{}'
            return httpx.Response(200, json={**MINT, 'url': SIGNED})
        if req.url.host != WORKSPACE:
            assert str(req.url) == SIGNED
            return httpx.Response(200, content=b'')
        return httpx.Response(200, json=BRIDGE)

    calls = wire_client(route)
    dest = tmp_path / 'file'
    if caller == 'zip':
        result = await ftp.webftp_bulk_download(
            **ARGS, remote_paths=['/abc'], local_file_path=str(dest)
        )
    elif caller == 'resume':
        result = await ftp.webftp_download_link(FILE, 'ws')
    elif caller == 'script':
        result = await execute_file(**ARGS, path='/opt/script', read_from_server=True)
    else:
        monkeypatch.setattr(ftp, 'is_auth_enabled', lambda: caller == 'hosted')
        result = await _download(dest)
    if caller == 'script':
        assert result['error_code'] == 'file_exec_empty_content'
    else:
        assert result['status'] == 'success' and result['file_id'] == FILE
    assert 'signature-917' not in str(result)
    paths = [r.url.path for r in calls]
    assert paths.count(BASE + 'status/') == 1
    if caller == 'hosted':
        assert paths[-2:] == [COMMAND, COMMAND]
        assert BASE + 'download-link/' not in paths
        assert 'download_url' not in result
    elif caller == 'resume':
        assert paths == [
            BASE + 'status/',
            BASE,
            COMMAND,
            COMMAND,
            BASE + 'download-link/',
        ]
        assert result['download_url'] == SIGNED
    else:
        assert paths[-4:] == [COMMAND, COMMAND, BASE + 'download-link/', '/key-127']
        assert paths.count(BASE + 'download-link/') == 1
        if caller != 'script':
            assert dest.read_bytes() == b''


@pytest.mark.parametrize(
    'status,code',
    [
        (409, 'webftp_not_ready'),
        (403, 'permission_denied'),
        (404, 'webftp_file_not_found'),
        (429, 'throttled'),
    ],
)
async def test_zip_mint_is_final_after_command(wire_client, tmp_path, status, code):
    def route(req):
        if req.url.path == BASE + 'status/':
            return httpx.Response(403, json=SCOPE_MISSING)
        if req.url.path == COMMAND:
            return httpx.Response(200, json=COMPLETED)
        if req.url.path == BASE + 'download-link/':
            return httpx.Response(status, json={'code': code})
        return httpx.Response(201, json=BRIDGE)

    calls = wire_client(route)
    dest = tmp_path / 'zip'
    result = await ftp.webftp_bulk_download(
        **ARGS, remote_paths=['/abc'], local_file_path=str(dest)
    )
    assert result['error_code'] == code and result['file_id'] == FILE
    if status == 409:
        expected = next(row for row in WIRE['errors'] if row['code'] == code)
        assert result['message'] == expected['message']
    assert [r.url.path for r in calls] == [
        '/api/webftp/downloads/bulk/',
        BASE + 'status/',
        COMMAND,
        BASE + 'download-link/',
    ]
    assert all(r.url.host == WORKSPACE for r in calls)
    assert 'signature-917' not in str(result) and not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    'case',
    [
        'failed',
        'timeout',
        'handled',
        'no_command',
        'hidden',
        'forbidden',
        'status_only',
    ],
)
async def test_no_mint_without_completion(
    wire_client, case, tmp_path, fake_clock, monkeypatch
):
    monkeypatch.setattr(ftp, '_DOWNLOAD_TIMEOUT', 1)
    ready = False

    def route(req):
        if ready and req.url.path == BASE + 'download-link/':
            return httpx.Response(200, json={**MINT, 'url': SIGNED})
        if req.url.path == BASE + 'status/':
            return httpx.Response(
                403,
                json={'code': 'permission_denied'}
                if case == 'forbidden'
                else SCOPE_MISSING,
            )
        if req.url.path == COMMAND:
            if ready:
                return httpx.Response(200, json=COMPLETED)
            if case == 'hidden':
                return httpx.Response(403, json=SCOPE_MISSING)
            if case == 'handled':
                return httpx.Response(200, json={'handled_at': 'now', 'success': None})
            return httpx.Response(200, json=RUNNING if case == 'timeout' else FAILED)
        return httpx.Response(201, json=CREATE if case == 'no_command' else BRIDGE)

    calls = wire_client(route)
    if case == 'status_only':
        result = await ftp.webftp_check_status(FILE, 'download', 'ws')
    else:
        result = await _download(tmp_path / 'file')
    assert result['status'] == 'error' and result['file_id'] == FILE
    if case in ('failed', 'timeout', 'handled'):
        assert result['code'] == (
            'download_failed' if case == 'failed' else 'download_timeout'
        )
    else:
        assert result['error_code'] == (
            'permission_denied' if case == 'forbidden' else 'api_token_scope_missing'
        )
    assert sum(r.url.path == COMMAND for r in calls) == {
        'hidden': 1,
        'failed': 1,
        'timeout': 2,
        'handled': 2,
    }.get(case, 0)
    assert all(
        r.url.host == WORKSPACE and r.url.path != BASE + 'download-link/' for r in calls
    )
    if case in ('timeout', 'handled'):
        assert 'webftp_check_status' not in result['message']
        assert (
            f'webftp_download_link(file_id="{FILE}", workspace="ws", region="ap1")'
            in result['message']
        )
        ready = True
        resumed = await ftp.webftp_download_link(result['file_id'], 'ws')
        assert resumed['download_url'] == SIGNED
        assert [r.url.path for r in calls[-2:]] == [COMMAND, BASE + 'download-link/']


@pytest.mark.parametrize('mode', ['download', 'upload', 'bulk_upload'])
@pytest.mark.parametrize(
    'scheme,code,location',
    [
        ('http', 200, None),
        ('https', 307, '/next-119?continued-33'),
        ('https', 308, 'https://other.example.test/final-702'),
        ('https', 307, 'http://files.example.test/next-119'),
    ],
)
async def test_storage_sends_only_the_original_request(
    wire_client, mode, tmp_path, monkeypatch, caplog, scheme, code, location
):
    signed = f'{scheme}://files.example.test/first-837?key-418'
    storage = []

    def route(req):
        if req.url.host == WORKSPACE:
            if req.url.path.endswith('/download-link/'):
                return httpx.Response(200, json={**MINT, 'url': signed})
            if req.url.path.endswith('/status/'):
                return httpx.Response(200, json=_VERIFIED_ABC)
            if req.url.path.endswith('/downloads/'):
                return httpx.Response(201, json=BRIDGE)
            if req.url.path.endswith(('/uploads/', '/uploads/bulk/')):
                slot = {
                    'id': FILE,
                    'upload_url': signed,
                    'upload_headers': {
                        'x-amz-checksum-sha256': 'ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0='
                    },
                }
                return httpx.Response(
                    201, json=[slot] if mode == 'bulk_upload' else slot
                )
            return httpx.Response(200, json={})
        storage.append((req.url.host, req.method, req.headers, req.read()))
        if location and req.url.path == '/first-837':
            return httpx.Response(
                code,
                headers={
                    'Location': location,
                    'Set-Cookie': 'storage=private; Domain=.example.test; Path=/',
                },
            )
        return httpx.Response(200, content=b'abc')

    calls = wire_client(route)
    monkeypatch.setattr(
        httpx.HTTPTransport, 'handle_request', lambda self, req: route(req)
    )
    path = tmp_path / 'abc'
    if mode == 'download':
        result = await _download(path)
    elif mode == 'bulk_upload':
        path.write_bytes(b'abc')
        result = await ftp.webftp_bulk_upload(
            **ARGS, local_file_paths=[str(path)], remote_directory='/srv'
        )
    else:
        result = await ftp.webftp_upload_content(
            **ARGS, file_content='YWJj', remote_file_path='/abc'
        )
    assert [r[0] for r in storage] == ['files.example.test']
    assert result['status'] == ('error' if location else 'success')
    if location:
        assert str(code) in str(result)
    assert (
        'authorization' in calls[0].headers
        and 'workspace-only' in calls[0].headers['cookie']
    )
    for _, method, headers, body in storage:
        assert {'authorization', 'cookie', 'referer'}.isdisjoint(headers)
        if mode == 'download':
            assert method == 'GET'
            if location:
                assert not path.exists()
            else:
                assert path.read_bytes() == b'abc'
        else:
            assert (
                method == 'PUT' and body == b'abc' and headers['content-length'] == '3'
            )
            assert (
                headers['x-amz-checksum-sha256']
                == 'ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0='
            )
    for marker in ('first-837', 'key-418', 'next-119', 'continued-33', 'final-702'):
        assert marker not in caplog.text + str(result)


@pytest.mark.parametrize(
    'code,location',
    [
        (302, '/next'),
        (303, '/next'),
        (307, 'https://user:private-331@other.example.test/next'),
        (308, f'https://{WORKSPACE}/another-path'),
    ],
)
async def test_unsafe_upload_redirect_stops_before_second_request(
    wire_client, code, location, caplog
):
    def route(req):
        if req.url.host == WORKSPACE:
            return httpx.Response(201, json={'id': FILE, 'upload_url': SIGNED})
        return httpx.Response(code, headers={'Location': location})

    calls = wire_client(route)
    result = await ftp.webftp_upload_content(
        **ARGS, file_content='YWJj', remote_file_path='/abc'
    )
    assert result['status'] == 'error'
    assert [r.method for r in calls] == ['POST', 'PUT']
    assert 'private-331' not in str(result) + caplog.text


@pytest.mark.parametrize('kind', ['legacy_zip', 'advertised', 'upload', 'script_write'])
async def test_command_rejection_ends_pending_transfer(
    wire_client, kind, tmp_path, fake_clock
):
    def route(req):
        if req.url.path == COMMAND:
            return httpx.Response(200, json={'status': 'rejected', 'handled_at': None})
        if req.url.path.endswith('/status/'):
            return httpx.Response(200, json={'success': None, 'message': None})
        if req.url.path.endswith('/upload/'):
            return httpx.Response(200, json={'id': FILE, 'command': 'cmd'})
        if req.url.path.endswith('/uploads/'):
            return httpx.Response(201, json={'id': FILE, 'upload_url': SIGNED})
        if req.method == 'PUT':
            return httpx.Response(200)
        return httpx.Response(
            201,
            json={
                'id': FILE,
                'command': 'cmd',
                **(LEGACY if kind == 'legacy_zip' else BRIDGE),
            },
        )

    calls = wire_client(route)
    if kind == 'legacy_zip':
        result = await ftp.webftp_bulk_download(
            **ARGS, remote_paths=['/abc'], local_file_path=str(tmp_path / 'zip')
        )
    elif kind == 'upload':
        result = await ftp.webftp_upload_content(
            **ARGS, file_content='YWJj', remote_file_path='/abc'
        )
    elif kind == 'script_write':
        result = await execute_file(
            **ARGS, path='/opt/script', content='abc', write_file=True
        )
    else:
        result = await _download(tmp_path / 'file')
    assert (
        result['status'] == 'error' and 'command ended as rejected' in result['message']
    )
    assert len(fake_clock.sleeps) == 0
    assert calls[-1].url.path == COMMAND
    assert all(r.url.path != BASE + 'download-link/' for r in calls)


@pytest.mark.parametrize(
    'code,status', [('webftp_storage_unavailable', 503), ('webftp_not_ready', 409)]
)
@pytest.mark.parametrize('kind', ['upload', 'download'])
async def test_transient_status_read_uses_poll_budget(
    mock_token_manager, mock_http_client, fake_clock, tmp_path, code, status, kind
):
    transient = {
        'error': 'HTTP Error',
        'status_code': status,
        'response': json.dumps({'code': code}),
    }
    if kind == 'download':
        mock_http_client.post.side_effect = [CREATE, MINT]
        mock_http_client.get.side_effect = [transient, transient, READY]
        with patch.object(ftp, '_stream_s3_to_file', return_value=0):
            result = await _download(tmp_path / 'file')
        assert mock_http_client.post.await_count == 2
    else:
        mock_http_client.post.return_value = {'id': FILE, 'upload_url': SIGNED}
        mock_http_client.get.side_effect = [{}, transient, transient, READY]
        with patch.object(ftp, 'put_bytes', return_value=None):
            result = await ftp.webftp_upload_content(
                **ARGS, file_content='YWJj', remote_file_path='/abc'
            )
        assert mock_http_client.post.await_count == 1
    assert result['status'] == 'success' and fake_clock.sleeps == [1, 1]


@pytest.mark.parametrize(
    'status,code',
    [(409, 'webftp_transfer_conflict'), (503, 'webftp_storage_unavailable')],
)
@pytest.mark.parametrize('operation', ['check', 'link', 'timeout'])
async def test_status_get_retries_are_bounded(
    wire_client, status, code, operation, fake_clock, monkeypatch, tmp_path
):
    monkeypatch.setattr(ftp, '_DOWNLOAD_TIMEOUT', 1)
    reads = []

    def route(req):
        if req.url.path.endswith('/status/'):
            reads.append(req)
            if operation == 'timeout' or len(reads) == 1:
                return httpx.Response(status, json={'code': code})
            return httpx.Response(200, json=READY)
        if req.url.path.endswith('/download-link/'):
            return httpx.Response(200, json=MINT)
        return httpx.Response(200, json=CREATE)

    calls = wire_client(route)
    if operation == 'timeout':
        result = await _download(tmp_path / 'out')
        assert result['code'] == 'download_timeout' and result['file_id'] == FILE
    elif operation == 'link':
        result = await ftp.webftp_download_link(FILE, 'ws')
        assert result['download_url'] == MINT['url']
    else:
        result = await ftp.webftp_check_status(FILE, 'download', 'ws')
        assert result['data']['success'] is True
    assert len(reads) == 2 and fake_clock.sleeps == [1]
    assert sum(r.url.path.endswith('/download-link/') for r in calls) == int(
        operation == 'link'
    )


@pytest.mark.parametrize('operation', ['download', 'upload', 'link'])
async def test_status_not_ready_ends_transient_failures_as_pending(
    wire_client, operation, fake_clock
):
    responses = iter(
        [
            httpx.Response(503, json={'code': 'webftp_storage_unavailable'}),
            httpx.Response(409, json={'code': 'webftp_not_ready'}),
            httpx.Response(200, json=READY),
        ]
    )

    def route(req):
        if req.url.path.endswith('/status/'):
            return next(responses)
        if req.url.path.endswith('/download-link/'):
            return httpx.Response(200, json=MINT)
        return httpx.Response(200, json=CREATE)

    calls = wire_client(route)
    if operation == 'link':
        result = await ftp.webftp_download_link(FILE, 'ws')
    else:
        result = await ftp.webftp_check_status(FILE, operation, 'ws')
    assert len(calls) == 2 and fake_clock.sleeps == [1]
    assert all(req.url.path.endswith('/status/') for req in calls)
    assert result['file_id'] == FILE
    if operation == 'link':
        assert (
            result['error_code'] == 'webftp_not_ready' and 'download_url' not in result
        )
    else:
        assert result['status'] == 'success' and result['data']['success'] is None


@pytest.mark.parametrize('tool', ['webftp_check_status', 'webftp_download_link'])
async def test_transfer_id_schema(tool):
    published = {t.name: t for t in await mcp.list_tools()}[tool]
    field = published.input_schema['properties']['file_id']
    assert field.get('pattern') == '^[a-zA-Z0-9_-]+$'


@pytest.mark.parametrize('file_id', ['file.part', 'id~2'])
@pytest.mark.parametrize('operation', ['status', 'link'])
async def test_invalid_transfer_id_never_reaches_workspace(
    file_id, operation, mock_token_manager, mock_http_client
):
    mock_http_client.get.return_value = {'success': None}
    if operation == 'status':
        result = await ftp.webftp_check_status(file_id, 'download', 'ws')
    else:
        result = await ftp.webftp_download_link(file_id, 'ws')
    mock_http_client.get.assert_not_called()
    mock_http_client.post.assert_not_called()
    assert result['error_code'] == 'validation' and result['field'] == 'file_id'


@pytest.mark.parametrize(
    'discovery', [{}, {'download_url': None, 'download_link_path': None}]
)
async def test_queued_zip_preserves_create_result(discovery, wire_client, tmp_path):
    row = {'id': FILE, 'status': 'queued', **discovery}
    calls = wire_client(lambda req: httpx.Response(201, json=row))
    dest = tmp_path / 'file.zip'
    result = await ftp.webftp_bulk_download(
        **ARGS, remote_paths=['/abc'], local_file_path=str(dest)
    )
    assert result == {
        'status': 'success',
        'data': row,
        'message': 'Bulk download request created (file processing in progress)',
        'remote_paths': ['/abc'],
        **ARGS,
    }
    assert [req.method for req in calls] == ['POST']
    assert not dest.exists()


@pytest.mark.parametrize('size,expected', [(None, 3), (0, 0)])
async def test_bulk_upload_preserves_byte_count_and_sanitizes_message(
    size, expected, tmp_path, mock_token_manager, mock_http_client
):
    path = tmp_path / 'file'
    path.write_bytes(b'abc')
    mock_http_client.post.side_effect = [[{'id': FILE, 'upload_url': SIGNED}], {}]
    mock_http_client.get.return_value = {
        'success': True,
        'size': size,
        'message': f'Uploaded to {SIGNED}',
    }
    with patch.object(ftp, 'put_object', return_value=3):
        result = await ftp.webftp_bulk_upload(
            **ARGS, local_file_paths=[str(path)], remote_directory='/srv'
        )
    (row,) = result['data']
    assert row['size'] == expected
    assert row['message'] is None
    assert 'signature-518' not in str(result)
    assert row['status'] == 'uploaded' and row['success'] is True


async def test_local_upload_timeout_has_resolved_status_call(
    tmp_path, mock_http_client, mock_token_manager, fake_clock
):
    path = tmp_path / 'file'
    path.write_bytes(b'abc')
    mock_http_client.post.return_value = {'id': 'up_1-x', 'upload_url': SIGNED}
    mock_http_client.get.return_value = {'success': None}
    with patch.object(ftp, 'put_bytes', return_value=None):
        result = await ftp.webftp_upload_file(
            server_id=VALID_SERVER_ID,
            workspace='dev-team',
            region='us1',
            local_file_path=str(path),
            remote_file_path='/srv/file',
        )
    assert result['code'] == 'upload_timeout' and result['upload_id'] == 'up_1-x'
    assert sum(fake_clock.sleeps) == 60
    assert (
        'webftp_check_status(file_id="up_1-x", transfer_type="upload", workspace="dev-team", region="us1")'
        in result['message']
    )
    assert SIGNED not in str(result)


async def test_bulk_upload_status_response(
    mock_http_client, mock_token_manager, tmp_path
):
    ids = ['one', 'two', 'three']
    paths = [tmp_path / name for name in ids]
    for path in paths:
        path.write_bytes(b'abc')
    mock_http_client.post.side_effect = [
        [{'id': name, 'upload_url': SIGNED} for name in ids],
        {},
    ]
    mock_http_client.get.side_effect = [
        WIRE['released']['status'],
        {
            'error': 'HTTP Error',
            'status_code': 404,
            'response': '{"code":"webftp_transfer_not_found"}',
        },
    ]
    with patch.object(ftp, 'put_object', return_value=3):
        result = await ftp.webftp_bulk_upload(
            **ARGS, local_file_paths=list(map(str, paths)), remote_directory='/srv'
        )
    assert result['status_code'] == 404 and result['upload_id'] == 'two'
    assert result['error_code'] == 'webftp_transfer_not_found'
    assert [row['file_id'] for row in result['data']] == ids
    assert result['data'][0]['success'] is True
    assert all(row.get('success') is None for row in result['data'][1:])
    assert SIGNED not in str(result)
