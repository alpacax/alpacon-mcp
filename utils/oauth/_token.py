"""The token endpoint: proxies code and refresh exchanges to Auth0."""

from http import HTTPStatus
from urllib.parse import parse_qs

import httpx
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from utils.ledger_grant import audiences_of, wrap_access_token
from utils.logger import escape_for_log
from utils.oauth._http import (
    _AUTH0_TIMEOUT_SECONDS,
    _AUTH0_TOKEN_PATH,
    _CACHE_CONTROL_NO_STORE,
    _ERROR_INVALID_CLIENT,
    _ERROR_INVALID_GRANT,
    _ERROR_INVALID_REQUEST,
    _ERROR_SERVER_ERROR,
    _ERROR_UNSUPPORTED_GRANT_TYPE,
    _FORM_HEADERS,
    _GRANT_AUTHORIZATION_CODE,
    _GRANT_REFRESH_TOKEN,
    _JSON_BODY_ERRORS,
    _JSON_CONTENT_TYPE,
    _MFA_SCOPE,
    _allow_browser_clients,
    _callback_url,
    _get_server_url,
    _oauth_error_response,
    _OAuthRequestError,
    _parse_json_body,
    _read_bounded_body,
    _require_oauth_config,
    logger,
)
from utils.oauth._ledger import _carried_ledger_grant, _strip_ledger_scopes
from utils.oauth._sealing import (
    _SEAL_KIND_CODE,
    _SEAL_KIND_REFRESH,
    _open_seal,
    _OpenedSeal,
    _registered_device_id,
    _reject_unsealed,
    _seal_refresh_token,
    _strip_device_scopes,
    ledger_grant_key,
)

_CLIENT_TOKEN_PARAMS = {
    _GRANT_AUTHORIZATION_CODE: (
        'grant_type',
        'client_id',
        'scope',
        'code',
        'code_verifier',
    ),
    _GRANT_REFRESH_TOKEN: ('grant_type', 'client_id', 'scope', 'refresh_token'),
}
_UNEXPECTED_FORMAT = 'Auth0 returned unexpected response format'


@_allow_browser_clients
async def oauth_token(request: Request) -> Response:
    """Proxy token exchange to Auth0, injecting client_id and client_secret; allows
    only authorization_code and refresh_token grants, over sealed values."""
    try:
        config = _require_oauth_config()
        body = await _parse_token_request(request)
        grant_type = _require_grant_type(body)
        params = {
            name: body[name]
            for name in _CLIENT_TOKEN_PARAMS[grant_type]
            if name in body
        }
        registered_device_id = _registered_device_id(params.get('client_id'))
        _inject_client_credentials(params, config)
        _strip_client_scope(params)
        grant = _unseal_grant(params, grant_type)
        if registered_device_id and registered_device_id != grant.device_id:
            raise _OAuthRequestError(
                _oauth_error_response(
                    _ERROR_INVALID_GRANT,
                    'The grant does not belong to this client registration',
                )
            )
        # Auth0 requires the redirect_uri /authorize sent, which is always ours.
        if grant_type == _GRANT_AUTHORIZATION_CODE:
            params['redirect_uri'] = _callback_url(_get_server_url(request))
            if not isinstance(params.get('code_verifier'), str):
                params.pop('code_verifier', None)
        return await _proxy_token_request(config, params, grant_type, grant)
    except _OAuthRequestError as e:
        return e.response


async def _parse_token_request(request: Request) -> dict[str, object]:
    """The token request's parameters, from a JSON object or a form body."""
    body = await _read_bounded_body(request)
    if body is None:
        raise _OAuthRequestError(
            _oauth_error_response(
                _ERROR_INVALID_REQUEST,
                'Request body is too large',
                status=HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            )
        )
    content_type = request.headers.get('content-type', '')

    if _JSON_CONTENT_TYPE in content_type:
        try:
            params = _parse_json_body(body)
        except _JSON_BODY_ERRORS:
            raise _OAuthRequestError(
                _oauth_error_response(_ERROR_INVALID_REQUEST, 'Invalid JSON')
            ) from None
        if not isinstance(params, dict):
            raise _OAuthRequestError(
                _oauth_error_response(
                    _ERROR_INVALID_REQUEST, 'Request body must be a JSON object'
                )
            )
        return params

    try:
        decoded_body = body.decode('utf-8')
    except UnicodeDecodeError:
        raise _OAuthRequestError(
            _oauth_error_response(
                _ERROR_INVALID_REQUEST, 'Request body must be UTF-8 encoded'
            )
        ) from None
    return {k: v[0] for k, v in parse_qs(decoded_body).items()}


def _require_grant_type(params: dict[str, object]) -> str:
    """The grant type, required: both unseal branches key off it, so an absent one
    would reach Auth0 with the client_secret and no seal check."""
    grant_type = params.get('grant_type', '')
    # A JSON body can send any type, and an unhashable one would raise on the
    # membership test rather than answer 400.
    if not isinstance(grant_type, str) or not grant_type:
        raise _OAuthRequestError(
            _oauth_error_response(
                _ERROR_INVALID_REQUEST, 'grant_type must be a non-empty string'
            )
        )
    if grant_type not in _CLIENT_TOKEN_PARAMS:
        raise _OAuthRequestError(
            _oauth_error_response(
                _ERROR_UNSUPPORTED_GRANT_TYPE,
                f'Grant type "{grant_type}" is not supported. '
                f'Allowed: {", ".join(sorted(_CLIENT_TOKEN_PARAMS))}',
            )
        )
    return grant_type


def _inject_client_credentials(
    params: dict[str, object], config: dict[str, str]
) -> None:
    """Accept registered installation ids, but send only the configured Auth0 client
    credentials upstream: this endpoint is no generic token proxy for arbitrary
    Auth0 clients."""
    configured_client_id = config['client_id']
    provided_client_id = params.get('client_id')
    if (
        provided_client_id
        and provided_client_id != configured_client_id
        and _registered_device_id(provided_client_id) is None
    ):
        logger.warning(
            'Rejected /oauth/token request with mismatched client_id: %s',
            escape_for_log(provided_client_id),
        )
        raise _OAuthRequestError(
            _oauth_error_response(
                _ERROR_INVALID_CLIENT, 'client_id is not allowed for this endpoint'
            )
        )
    params['client_id'] = configured_client_id
    params['client_secret'] = config['client_secret']


def _strip_client_scope(params: dict[str, object]) -> None:
    """Drop `device:` tokens, which the Auth0 action reads ahead of the sealed id, and
    the mfa and `ledger:` pseudo-scopes; a non-str or emptied scope goes entirely."""
    # httpx sends a JSON list the action cannot tell from a string, and RFC 6749
    # reads an omitted scope as the grant's own but says nothing of an empty one.
    scope = params.pop('scope', None)
    if isinstance(scope, str):
        stripped = ' '.join(
            part
            for part in _strip_ledger_scopes(_strip_device_scopes(scope)).split()
            if part != _MFA_SCOPE
        )
        if stripped:
            params['scope'] = stripped


def _unseal_grant(params: dict[str, object], grant_type: str) -> _OpenedSeal:
    """Swap the sealed code or refresh token in `params` for the Auth0 value. An
    unsealed one would refresh under a key every session of the user shares."""
    if grant_type == _GRANT_AUTHORIZATION_CODE:
        opened = _open_seal(_SEAL_KIND_CODE, params.get('code', ''))
        if opened is None:
            _reject_unsealed('authorization code', params.get('code'))
        params['code'] = opened.value
        return opened

    opened = _open_seal(_SEAL_KIND_REFRESH, params.get('refresh_token', ''))
    if opened is None:
        _reject_unsealed('refresh token', params.get('refresh_token'))
    params['refresh_token'] = opened.value
    # A refresh may omit scope, so the id rides the body field the action also reads.
    params['device_id'] = opened.device_id
    return opened


async def _proxy_token_request(
    config: dict[str, str],
    params: dict[str, object],
    grant_type: str,
    grant: _OpenedSeal,
) -> Response:
    logger.info(
        'Proxying token request to Auth0 - grant_type: %s, has_refresh_token: %s',
        grant_type,
        'refresh_token' in params,
    )
    try:
        async with httpx.AsyncClient(timeout=_AUTH0_TIMEOUT_SECONDS) as client:
            response = await client.post(
                f'{config["auth0_base_url"]}{_AUTH0_TOKEN_PATH}',
                data=params,
                headers=_FORM_HEADERS,
            )
        return _token_response(response, grant_type, grant, config['audience'])
    except httpx.HTTPError as e:
        logger.error('Auth0 token request failed: %s', e)
        raise _OAuthRequestError(
            _oauth_error_response(
                _ERROR_SERVER_ERROR,
                'Failed to communicate with Auth0',
                status=HTTPStatus.BAD_GATEWAY,
            )
        ) from e


def _token_response(
    response: httpx.Response,
    grant_type: str,
    grant: _OpenedSeal,
    audience: str,
) -> JSONResponse:
    """Auth0's answer, status kept: an error as `error` and `error_description`, a
    success, once the access token's `aud` is checked, with the ledger grant wrapped
    into the access token and the refresh token sealed."""
    succeeded = HTTPStatus.OK <= response.status_code < HTTPStatus.MULTIPLE_CHOICES
    try:
        response_data = response.json()
    except Exception:
        if succeeded or grant_type != _GRANT_REFRESH_TOKEN:
            logger.warning('Auth0 returned non-JSON response: %s', response.status_code)
        if succeeded:
            raise _OAuthRequestError(
                _oauth_error_response(
                    _ERROR_SERVER_ERROR,
                    _UNEXPECTED_FORMAT,
                    status=HTTPStatus.BAD_GATEWAY,
                )
            ) from None
        response_data = _error_body(None)

    if not succeeded:
        _log_token_failure(response.status_code, response_data, grant_type)
        return _token_json(_error_body(response_data), response.status_code)

    _require_configured_api(response_data, grant_type, audience)

    # The ledger allows no refresh, so a grant rides only until its own expiry
    # and a lapsed one is dropped here.
    carried = _carried_ledger_grant(grant.ledger, response_data['access_token'])
    if carried is not None:
        response_data['access_token'] = wrap_access_token(
            ledger_grant_key(), response_data['access_token'], carried
        )

    # Auth0 rotates refresh tokens, so every one that leaves here is sealed under
    # the grant's id or the next refresh loses it.
    if grant.device_id and isinstance(response_data.get('refresh_token'), str):
        response_data['refresh_token'] = _seal_refresh_token(
            response_data['refresh_token'],
            grant.device_id,
            grant.ledger if carried is not None else '',
        )

    _log_token_response(response.status_code, response_data, grant_type)
    return _token_json(response_data, response.status_code)


def _token_json(body: object, status: int) -> JSONResponse:
    return JSONResponse(
        body,
        status_code=status,
        headers={
            'Cache-Control': _CACHE_CONTROL_NO_STORE,
            'Pragma': 'no-cache',
        },
    )


def _error_body(response_data: object) -> dict[str, str]:
    """`error` and `error_description` of Auth0's error answer, or server_error for
    one that names no error."""
    if isinstance(response_data, dict):
        error = response_data.get('error')
        description = response_data.get('error_description')
        if isinstance(error, str) and error:
            if isinstance(description, str):
                return {'error': error, 'error_description': description}
            return {'error': error}
    return {'error': _ERROR_SERVER_ERROR, 'error_description': _UNEXPECTED_FORMAT}


def _log_token_failure(
    status_code: int, response_data: object, grant_type: str
) -> None:
    if grant_type != _GRANT_REFRESH_TOKEN:
        _log_token_response(status_code, response_data, grant_type)
        return
    data = response_data if isinstance(response_data, dict) else {}
    logger.warning(
        'Auth0 refresh failed - error: %s, description_class: %s, '
        'status: %s, grant_type: refresh_token, rotating: unknown',
        _refresh_log_error(data.get('error')),
        _refresh_log_description(data.get('error'), data.get('error_description')),
        status_code,
    )


def _require_configured_api(
    response_data: object, grant_type: str, audience: str
) -> None:
    """Check the access token's `aud` against the configured API, as Auth0TokenVerifier
    does; a mismatch answers invalid_grant, so the client signs in again."""
    access_token = (
        response_data.get('access_token') if isinstance(response_data, dict) else None
    )
    if isinstance(access_token, str) and audience in audiences_of(access_token):
        return
    logger.warning(
        'Token audience does not match the configured API - grant_type: %s',
        grant_type,
    )
    raise _OAuthRequestError(
        _oauth_error_response(
            _ERROR_INVALID_GRANT,
            'The token audience does not match this server; sign in again',
        )
    )


def _log_token_response(
    status_code: int, response_data: object, grant_type: str
) -> None:
    if isinstance(response_data, dict):
        if HTTPStatus.OK <= status_code < HTTPStatus.MULTIPLE_CHOICES:
            logger.debug(
                'Auth0 token response - grant_type: %s, '
                'has_access_token: %s, has_refresh_token: %s, '
                'expires_in: %s',
                grant_type,
                'access_token' in response_data,
                'refresh_token' in response_data,
                response_data.get('expires_in'),
            )
        else:
            logger.warning(
                'Auth0 token request failed - grant_type: %s, status: %s, error: %s',
                grant_type,
                status_code,
                escape_for_log(_error_body(response_data)['error']),
            )
    else:
        logger.warning(
            'Auth0 token response is not a dict - grant_type: %s, status: %s, type: %s',
            grant_type,
            status_code,
            type(response_data).__name__,
        )


def _refresh_log_error(value: object) -> str:
    # Return literals so response data cannot flow into the log.
    match value:
        case 'invalid_grant':
            return 'invalid_grant'
        case 'access_denied':
            return 'access_denied'
        case 'invalid_client':
            return 'invalid_client'
        case 'unauthorized_client':
            return 'unauthorized_client'
        case 'invalid_request':
            return 'invalid_request'
        case 'server_error':
            return 'server_error'
        case 'temporarily_unavailable':
            return 'temporarily_unavailable'
        case _:
            return 'unknown'


def _refresh_log_description(error: object, value: object) -> str:
    if error == 'access_denied':
        if value == 'signed_out':
            return 'action_denied_signed_out'
        return 'action_denied'
    if not isinstance(value, str):
        return 'other'
    description = value.lower()
    if 'reused' in description or 'refresh token reuse' in description:
        return 'refresh_token_reused'
    if 'expired' in description:
        return 'refresh_token_expired'
    if 'unknown or invalid refresh token' in description:
        return 'invalid_or_unknown_refresh_token'
    return 'other'
