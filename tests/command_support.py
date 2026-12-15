"""Shared fixtures and data for command tool tests."""

import importlib
import pkgutil
from http import HTTPStatus

import tools.command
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

# Every command module that holds `http_client`, so a new one is never left unpatched.
HTTP_CLIENT_MODULES = (
    'tools.command_tools',
    *(
        info.name
        for info in pkgutil.iter_modules(tools.command.__path__, 'tools.command.')
        if hasattr(importlib.import_module(info.name), 'http_client')
    ),
)

mock_http_client = http_client_fixture(*HTTP_CLIENT_MODULES)


def _file_exec_envelope(code: str) -> dict[str, JsonValue]:
    return {
        'error': 'HTTP Error',
        'status_code': HTTPStatus.BAD_REQUEST,
        'response': f'{{"code":"{code}"}}',
    }
