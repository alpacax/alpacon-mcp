"""WebFTP response fields shared by the file and command tools."""

import re
from collections.abc import Mapping
from typing import Annotated, Required, TypedDict

from pydantic import Field, TypeAdapter

from utils.types import JsonValue

TRANSFER_MESSAGES = {
    'webftp_file_too_large': 'This file exceeds the 5,368,709,120-byte transfer limit.',
    'webftp_invalid_metadata': 'The file name, byte count, or SHA-256 metadata is invalid.',
    'webftp_not_ready': 'The file is still being prepared. Check its status again.',
    'webftp_checksum_mismatch': 'File integrity verification failed. Start a new transfer.',
    'webftp_file_not_found': 'This file has expired or is no longer available. Request it again.',
    'webftp_transfer_not_found': 'Transfer not found.',
    'webftp_transfer_conflict': 'This report conflicts with the recorded transfer. Check its status.',
    'webftp_storage_unavailable': 'Storage is temporarily unavailable. Retry this operation.',
}

# Legacy IDs can be opaque. They still have to stay within one path segment.
TransferId = Annotated[str, Field(pattern=r'^[a-zA-Z0-9_-]+$')]


class UploadTrigger(TypedDict, total=False):
    command: TransferId | None


class TransferRequest(UploadTrigger, total=False):
    id: Required[TransferId]
    upload_url: str | None
    upload_headers: dict[str, str] | None
    download_url: str | None
    download_link_path: str | None


class TransferState(TypedDict, total=False):
    success: Required[bool | None]
    message: str | None
    error_code: str | None
    size: Annotated[int, Field(ge=0)] | None
    integrity: str
    sha256: str | None
    available_until: str | None


class DownloadLink(TypedDict):
    url: str
    link_expires_at: str
    available_until: str


UPLOAD_TRIGGER = TypeAdapter(UploadTrigger)
TRANSFER_REQUEST = TypeAdapter(TransferRequest)
TRANSFER_STATE = TypeAdapter(TransferState)
DOWNLOAD_LINK = TypeAdapter(DownloadLink)


def safe_reason(text: str | None) -> str | None:
    if text and re.search(
        r'https?://|x-amz-(signature|security-token|credential)', text, re.I
    ):
        return 'The storage request failed.'
    return text


def settled_data(value: JsonValue, state: Mapping[str, object]) -> dict[str, object]:
    row = transfer_data(value)
    data: dict[str, object] = dict(row) if isinstance(row, dict) else {}
    data.update(state)
    if isinstance(message := data.get('message'), str):
        data['message'] = safe_reason(message)
    return data


def transfer_data(value: JsonValue) -> JsonValue:
    """Keep credentials out of transfer results. History has its own server policy."""
    if isinstance(value, list):
        return [transfer_data(item) for item in value]
    if isinstance(value, dict):
        return {
            key: safe_reason(item)
            if key == 'message' and isinstance(item, str)
            else transfer_data(item)
            for key, item in value.items()
            if key
            not in {'url', 'upload_url', 'download_url', 'upload_headers', 'content'}
        }
    return value
