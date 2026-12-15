"""Shared fixtures and data for command tool tests."""

from http import HTTPStatus

from tests.conftest import http_client_fixture
from utils.types import JsonValue

_GATE_ENVELOPE_REQUIRED = {
    'error': 'HTTP Error',
    'status_code': HTTPStatus.BAD_REQUEST,
    'response': '{"code":"work_session_required"}',
}

_GATE_ENVELOPE_NOT_ACTIVE = {
    'error': 'HTTP Error',
    'status_code': HTTPStatus.BAD_REQUEST,
    'response': '{"code":"work_session_not_active"}',
}


_FILE_SCRIPT = '#!/bin/bash\nset -euo pipefail\necho deploy\n'

mock_http_client = http_client_fixture(
    'tools.command_tools',
    'tools.command.submission',
    'tools.command.host_file',
    'tools.command.pause',
)


def _file_exec_envelope(code: str) -> dict[str, JsonValue]:
    return {
        'error': 'HTTP Error',
        'status_code': HTTPStatus.BAD_REQUEST,
        'response': f'{{"code":"{code}"}}',
    }
