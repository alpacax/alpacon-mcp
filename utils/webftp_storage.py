"""Send signed WebFTP requests without workspace credentials or URL diagnostics."""

import asyncio
import hashlib
import logging
import re
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from http.cookiejar import CookieJar
from pathlib import Path
from typing import NamedTuple

import httpx

from utils.logger import get_logger
from utils.webftp_shapes import TransferRequest, TransferState

logger = get_logger('webftp')
_in_storage = ContextVar('webftp_storage', default=False)


class _StorageLogFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return not _in_storage.get()


# HTTPX logs the full URL at INFO and httpcore traces Location at DEBUG.
# Filter only storage calls, even when another task uses the workspace API.
for _name in (
    'httpx',
    'httpcore.http11',
    'httpcore.http2',
    'httpcore.proxy',
    'httpcore.connection',
    'httpcore.socks',
):
    logging.getLogger(_name).addFilter(_StorageLogFilter())


class StorageError(Exception):
    """A storage failure safe to include in a tool result."""


class DownloadVerifier:
    """Check the received bytes against each verified value supplied by status."""

    def __init__(self, state: TransferState) -> None:
        verified = state.get('integrity') == 'verified'
        self._size = state.get('size') if verified else None
        self._sha256 = state.get('sha256') if verified else None
        self._digest = hashlib.sha256() if self._sha256 is not None else None

    def exceeds_size(self, received: int) -> bool:
        return self._size is not None and received > self._size

    def update(self, chunk: bytes) -> None:
        if self._digest is not None:
            self._digest.update(chunk)

    def mismatch(self, size: int, *, file_id: str, tool: str) -> str | None:
        if self._size is not None and size != self._size:
            field = 'size'
        elif self._digest is not None and self._digest.hexdigest() != self._sha256:
            field = 'SHA-256 digest'
        else:
            return None
        return (
            f'The downloaded bytes do not match the verified {field} for file {file_id}. '
            f'Re-run {tool} with the same arguments to fetch and check the file again.'
        )


def storage_url(url: str) -> httpx.URL | None:
    try:
        parsed = httpx.URL(url)
    except (httpx.InvalidURL, ValueError):
        return None
    if not parsed.host or parsed.userinfo or parsed.fragment:
        return None
    return parsed if parsed.scheme in {'http', 'https'} else None


class UploadTarget(NamedTuple):
    url: str
    headers: dict[str, str] | None


_UNSUPPORTED = 'Unsupported transport: WebFTP multipart uploads are unavailable.'


def upload_target(request: TransferRequest) -> UploadTarget | str:
    """Return the signed PUT target or a safe explanation for skipping the PUT."""
    url = request.get('upload_url')
    # A withheld URL omits the headers. Multipart storage sets them to null.
    if not url:
        if (
            url is None
            and 'upload_headers' in request
            and request['upload_headers'] is None
        ):
            return _UNSUPPORTED
        return (
            'Upload request created, but the server returned no upload_url, so no '
            'file content was sent. The token most likely lacks the uploaded_file:upload scope.'
        )
    target = storage_url(url)
    if target is None:
        return 'Invalid storage URL.'
    # The multipart trigger can use a different host from the workspace API.
    if re.fullmatch(r'/api/webftp/uploads/[^/]+/upload/', target.path):
        return _UNSUPPORTED
    return UploadTarget(url, request.get('upload_headers'))


class _DiscardCookies(CookieJar):
    """HTTPX installs a jar even with cookies=None. Never store a response cookie."""

    def extract_cookies(self, response: object, request: object) -> None:
        pass


def _guard_request(request: httpx.Request, method: str) -> None:
    if request.method != method:
        raise StorageError('Unexpected storage request method.')
    if storage_url(str(request.url)) is None:
        raise StorageError('Invalid storage URL.')
    for name in ('Authorization', 'Cookie', 'Referer'):
        request.headers.pop(name, None)
    logger.info('WebFTP storage host: %s', request.url.host)


@contextmanager
def _storage_request(url: str) -> Iterator[None]:
    parsed = storage_url(url)
    if parsed is None:
        raise StorageError('Invalid storage URL.')
    host = parsed.host
    guard = _in_storage.set(True)
    try:
        yield
    except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
        raise StorageError(f'{host} ({type(exc).__name__})') from None
    finally:
        _in_storage.reset(guard)


@asynccontextmanager
async def storage_client(
    url: str, *, method: str = 'GET'
) -> AsyncIterator[httpx.AsyncClient]:
    async def guard(request: httpx.Request) -> None:
        _guard_request(request, method)

    with _storage_request(url):
        async with httpx.AsyncClient(
            follow_redirects=False,
            cookies=_DiscardCookies(),
            event_hooks={'request': [guard]},
        ) as client:
            yield client


def storage_failure(response: httpx.Response) -> str:
    # Storage XML can echo the object key, canonical request and signature.
    for code in (
        'BadDigest',
        'SignatureDoesNotMatch',
        'ExpiredToken',
        'RequestExpired',
    ):
        if f'<Code>{code}</Code>' in response.text:
            return f'{response.status_code} ({code})'
    return str(response.status_code)


def declarations(data: bytes) -> dict[str, object]:
    return {
        'declared_size': len(data),
        'expected_sha256': hashlib.sha256(data).hexdigest(),
    }


def _put_file(target: UploadTarget, path: Path, headers: dict[str, str]) -> int:
    # HTTPX derives Content-Length from the seekable file.
    with _storage_request(target.url), path.open('rb') as source:

        def guard(request: httpx.Request) -> None:
            _guard_request(request, 'PUT')

        with httpx.Client(
            follow_redirects=False,
            cookies=_DiscardCookies(),
            event_hooks={'request': [guard]},
        ) as client:
            response = client.put(target.url, content=source, headers=headers)
            if not 200 <= response.status_code < 300:
                raise StorageError(storage_failure(response))
            return source.tell()


async def put_object(target: UploadTarget, data: bytes | Path) -> int:
    supplied = {
        k: v
        for k, v in (target.headers or {}).items()
        if k.lower().startswith('x-amz-')
    }
    if isinstance(data, Path):
        return await asyncio.to_thread(_put_file, target, data, supplied)
    async with storage_client(target.url, method='PUT') as client:
        response = await client.put(target.url, content=data, headers=supplied)
        if not 200 <= response.status_code < 300:
            raise StorageError(storage_failure(response))
        return len(data)


async def put_bytes(target: UploadTarget, data: bytes) -> str | None:
    try:
        await put_object(target, data)
    except StorageError as exc:
        return f'Failed to upload to S3: {exc}'
    return None
