"""Unit tests for utils.common WorkSession gate and denial-guidance helpers."""

import json
import traceback
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from typing import TypedDict
from unittest.mock import patch

import pytest
from pydantic import TypeAdapter

from utils.common import (
    _ERROR_CODE_HINT,
    _LIMIT_EXCEEDED_CODE_TO_AXIS,
    _MONTHLY_PLAN_LIMIT_AXES,
    _NEXT_ACTION_BY_CATEGORY,
    _PLAN_LIMIT_AXIS_NAME,
    _WORK_SESSION_GATE_CODES,
    COMMAND_ACL_MOVED_HINT,
    COMMAND_ACL_MOVED_STDIO_HINT,
    INLINE_CREDENTIAL_HINT,
    REFUSAL_GATE_HINT,
    RefusalRendering,
    UnexpectedResponseShapeError,
    _plan_limit_axis,
    _plan_limit_billing_link,
    build_list_params,
    exclude_none,
    expect_json_object,
    has_refusal_outcome_fields,
    json_records,
    pending_approval_response,
    plan_limit_response,
    resolve_time_window,
    resolve_work_session_id,
    unwrap_http_result,
    validate_response,
    work_session_gate_response,
)
from utils.types import JsonValue, ToolErrorResponse


def _unwrap_error(
    result: object, *, default_message: str, **id_context: object
) -> ToolErrorResponse:
    """unwrap_http_result on an envelope the test expects to be an error."""
    out = unwrap_http_result(result, default_message=default_message, **id_context)
    assert out is not None
    return out


_WAIT_STEP = {
    'kind': 'wait_for_command',
    'command': '5f0c6c1e-8f4a-4d7e-9a51-2b7c1d3e4f60',
    'status_path': '/api/events/commands/5f0c6c1e-8f4a-4d7e-9a51-2b7c1d3e4f60/',
}


@pytest.mark.parametrize(
    ('status_code', 'fields', 'expected'),
    [
        (
            403,
            {'code': 'work_session_not_active'},
            {
                'status': 'pending_approval',
                'category': 'WORK_SESSION_PENDING',
                'requires_human_approval': True,
                'approvable_by_agent': False,
            },
        ),
        (
            403,
            {'code': 'work_session_expired'},
            {
                'status': 'error',
                'code': 'work_session_expired',
                'requires_human_approval': False,
            },
        ),
        (
            402,
            {'code': 'server_limit_exceeded', 'gate': 'plan', 'axis': 'server'},
            {
                'status': 'error',
                'error_code': 'server_limit_exceeded',
                'gate': 'plan',
                'axis': 'server',
                'requires_human_approval': False,
            },
        ),
        (
            405,
            {'code': 'auth_session_principal_required'},
            {'status': 'error', 'error_code': 'auth_session_principal_required'},
        ),
    ],
)
def test_typed_outcome_preserves_specialized_envelopes(
    status_code: int, fields: dict[str, str], expected: dict[str, object]
) -> None:
    hint = 'Read the earlier command.'
    next_path = '/api/work-sessions/sessions/1/'
    envelope = {
        'error': 'HTTP Error',
        'status_code': status_code,
        'response': json.dumps(
            {
                **fields,
                'next': next_path,
                'hint': hint,
                'reason_class': 'execution_order',
                'next_step': _WAIT_STEP,
            }
        ),
    }

    with patch('server.tool_accepts_arguments', return_value=True):
        result = _unwrap_error(
            envelope, default_message='Refused', workspace='demo', region='ap1'
        )

    assert {key: result[key] for key in expected} == expected
    assert result['next'] == next_path
    assert result['hint'] == hint
    if status_code == 402:
        assert 'Do not retry.' in result['message']
        assert 'remove one no longer used or upgrade' in result['message']
        assert result['message'].endswith(hint)
    else:
        assert result['message'].endswith(hint)
        assert 'retry' not in result['message']
    assert 'next_action' not in result
    assert result['next_tool_call'] == {
        'tool': 'check_command_status',
        'arguments': {
            'command_id': _WAIT_STEP['command'],
            'workspace': 'demo',
            'region': 'ap1',
        },
    }


@pytest.mark.parametrize('region', ['', None])
def test_refusal_without_resolved_region_retains_only_metadata(region: object) -> None:
    result = _unwrap_error(
        {
            'error': 'HTTP Error',
            'status_code': 403,
            'response': json.dumps(
                {
                    'code': 'permission_denied',
                    'reason_class': 'execution_order',
                    'next_step': _WAIT_STEP,
                }
            ),
        },
        default_message='Refused',
        workspace='demo',
        region=region,
    )
    assert result['next_step'] == _WAIT_STEP
    assert 'next_tool_call' not in result


_PLAN_STEP_WAITING: dict[str, object] = {
    'code': 'command_execution_plan_step_waiting',
    'decision': 'held',
    'reason_class': 'execution_order',
    'next_step': _WAIT_STEP,
}


def _conflict(body: dict[str, object]) -> dict[str, object]:
    return {
        'error': 'HTTP Error',
        'status_code': HTTPStatus.CONFLICT,
        'response': json.dumps(body),
    }


def test_plan_step_conflict_is_read_as_a_typed_refusal() -> None:
    envelope = _conflict(_PLAN_STEP_WAITING)

    with patch('server.tool_accepts_arguments', return_value=True):
        result = _unwrap_error(
            envelope, default_message='Refused', workspace='demo', region='ap1'
        )

    assert result['status_code'] == HTTPStatus.CONFLICT
    assert result['error_code'] == 'command_execution_plan_step_waiting'
    assert result['decision'] == 'held'
    assert result['reason_class'] == 'execution_order'
    assert result['next_step'] == _WAIT_STEP
    assert result['next_tool_call'] == {
        'tool': 'check_command_status',
        'arguments': {
            'command_id': _WAIT_STEP['command'],
            'workspace': 'demo',
            'region': 'ap1',
        },
    }
    assert has_refusal_outcome_fields(envelope)


@pytest.mark.parametrize(
    'body',
    [
        {'code': 'server_pam_install_in_progress'},
        {
            key: value
            for key, value in _PLAN_STEP_WAITING.items()
            if key != 'reason_class'
        },
        {**_PLAN_STEP_WAITING, 'reason_class': 'Execution-Order'},
        {**_PLAN_STEP_WAITING, 'reason_class': ['execution_order']},
    ],
    ids=['unrelated', 'no-reason-class', 'invalid-reason-class', 'list-reason-class'],
)
def test_conflict_without_a_reason_class_stays_a_plain_error(
    body: dict[str, object],
) -> None:
    envelope = _conflict(body)

    with patch('server.tool_accepts_arguments', return_value=True):
        result = _unwrap_error(
            envelope, default_message='Refused', workspace='demo', region='ap1'
        )

    assert result == {
        'status': 'error',
        'message': 'Refused',
        'workspace': 'demo',
        'region': 'ap1',
        'status_code': HTTPStatus.CONFLICT,
        'error_code': body['code'],
    }
    assert not has_refusal_outcome_fields(envelope)


@pytest.mark.parametrize(
    ('decision', 'expected'),
    [('denied', {'decision': 'denied'}), ('Held!', {}), (['held'], {})],
)
def test_refusal_decision_is_validated_like_the_reason_class(
    decision: JsonValue, expected: dict[str, JsonValue]
) -> None:
    result = _unwrap_error(
        {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.FORBIDDEN,
            'response': json.dumps(
                {
                    'code': 'permission_denied',
                    'reason_class': 'role',
                    'decision': decision,
                }
            ),
        },
        default_message='Refused',
    )

    assert {key: result[key] for key in ('decision',) if key in result} == expected
    assert result['reason_class'] == 'role'


def test_server_reach_error_names_admin_without_obsolete_owner():
    envelope = {
        'error': 'HTTP Error',
        'status_code': HTTPStatus.FORBIDDEN,
        'response': json.dumps({'code': 'permission_denied', 'gate': 'server_reach'}),
    }

    response = _unwrap_error(envelope, default_message='Failed to read server')

    assert response['status'] == 'error'
    assert response['status_code'] == HTTPStatus.FORBIDDEN
    assert 'workspace admin' in response['message']
    assert 'owner' not in response['message']


class TestSudoDenialNextActions:
    """Falling through to _DEFAULT_NEXT_ACTION would tell the agent to wait on an
    approval request that, for some of these codes, does not exist.
    """

    @pytest.mark.parametrize(
        'category',
        [
            'SUDO_POLICY_MFA_REQUIRED',
            'SUDO_INTENT_DEVIATION',
            'WORK_SESSION_SCOPE_NOT_ALLOWED',
        ],
    )
    def test_category_has_own_next_action(self, category):
        assert _NEXT_ACTION_BY_CATEGORY[category].strip()

    def test_policy_mfa_required_names_the_policy_edit(self):
        # _DEFAULT_NEXT_ACTION is SUDO_APPROVAL_REQUIRED's own text, so a key
        # silently pointing at it still passes a non-emptiness check.
        text = _NEXT_ACTION_BY_CATEGORY['SUDO_POLICY_MFA_REQUIRED']
        assert 'session-authorized sudo policy' in text
        assert 'work_session_update' in text
        assert 'sudo_commands' in text
        assert 'approve in the web console' in text

    def test_intent_deviation_states_both_paths(self):
        text = _NEXT_ACTION_BY_CATEGORY['SUDO_INTENT_DEVIATION']
        assert 'work_session_update' in text
        # Saying otherwise sends the agent down a path it cannot finish.
        assert 'queue' in text
        assert 'even for an admin' in text
        assert 'advisory' in text
        assert 'title' in text

    def test_scope_not_allowed_wording_is_shared(self):
        # One denial, two transports; one string so the wording cannot drift.
        assert (
            _NEXT_ACTION_BY_CATEGORY['WORK_SESSION_SCOPE_NOT_ALLOWED']
            == work_session_gate_response('work_session_scope_not_allowed')[
                'next_action'
            ]
        )


class TestWorkSessionGateResponse:
    def test_not_active_maps_to_pending_approval(self):
        out = work_session_gate_response('work_session_not_active')
        assert out['status'] == 'pending_approval'
        assert out['category'] == 'WORK_SESSION_PENDING'
        assert out['requires_human_approval'] is True
        assert out['approvable_by_agent'] is False

    def test_required_maps_to_error_with_next_action(self):
        out = work_session_gate_response('work_session_required')
        assert out['status'] == 'error'
        assert out['code'] == 'work_session_required'
        assert 'work_session_create' in out['next_action']
        assert out['requires_human_approval'] is False

    @pytest.mark.parametrize(
        'code',
        [
            'work_session_not_usable',
            'work_session_expired',
            'work_session_scope_not_allowed',
            'work_session_server_not_allowed',
            'work_session_assignee_mismatch',
        ],
    )
    def test_other_codes_are_actionable_errors(self, code):
        out = work_session_gate_response(code)
        assert out['status'] == 'error'
        assert out['code'] == code
        assert out['next_action']

    def test_expired_session_is_replaced_not_extended(self):
        out = work_session_gate_response('work_session_expired')

        assert 'work_session_create' in out['next_action']
        assert 'cannot be extended' in out['next_action']
        assert 'with work_session_extend' not in out['next_action']

    def test_kwargs_are_passed_through(self):
        out = work_session_gate_response(
            'work_session_required', region='ap1', workspace='ws'
        )
        assert out['region'] == 'ap1'
        assert out['workspace'] == 'ws'

    def test_all_seven_codes_recognized(self):
        assert len(_WORK_SESSION_GATE_CODES) == 7

    def test_unknown_code_fails_loudly_instead_of_raising_key_error(self):
        # Mypy rejects this call; the ignore turns into [unused-ignore] if it ever stops.
        with pytest.raises(AssertionError):
            work_session_gate_response('work_session_unknown')  # type: ignore[arg-type]


class TestUnwrapHttpResultGate:
    def _envelope(self, code):
        return {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.BAD_REQUEST,
            'message': 'HTTP 400',
            'response': f'{{"code": "{code}"}}',
        }

    def test_gate_code_becomes_gate_response(self):
        out = _unwrap_error(
            self._envelope('work_session_required'),
            default_message='failed',
            region='ap1',
        )
        assert out['code'] == 'work_session_required'
        assert out['next_action']
        assert out['region'] == 'ap1'
        assert out['status_code'] == HTTPStatus.BAD_REQUEST

    def test_not_active_becomes_pending(self):
        out = _unwrap_error(
            self._envelope('work_session_not_active'), default_message='failed'
        )
        assert out['status'] == 'pending_approval'

    def test_non_gate_code_is_generic_error(self):
        out = _unwrap_error(
            self._envelope('some_other_error'), default_message='failed'
        )
        assert out['status'] == 'error'
        # Generic path does not route through the gate-response shape...
        assert 'code' not in out
        assert 'next_action' not in out
        # ...but the server's error code must still surface, not be dropped.
        assert out['error_code'] == 'some_other_error'

    def test_unknown_outcome_cannot_say_no_approver_was_asked(self):
        result = unwrap_http_result(
            {
                'error': 'HTTP Error',
                'status_code': HTTPStatus.INTERNAL_SERVER_ERROR,
                'error_code': 'work_session_recovery_required',
                'outcome_unknown': True,
                'message': 'Server error 500',
            },
            RefusalRendering(work_session_write=True),
            default_message='Failed to create Work Session',
        )
        assert result is not None
        assert result['outcome_unknown'] is True
        assert result['message'] == 'Server error 500'

    def test_non_json_body_is_generic_error(self):
        env = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.BAD_REQUEST,
            'response': '<html>500</html>',
        }
        out = _unwrap_error(env, default_message='failed')
        assert out['status'] == 'error'
        assert 'error_code' not in out

    def test_no_response_key_is_generic_error(self):
        env = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.INTERNAL_SERVER_ERROR,
            'message': 'boom',
        }
        out = _unwrap_error(env, default_message='failed')
        assert out['status'] == 'error'
        assert 'error_code' not in out
        assert out['message'] == 'boom'

    def test_success_envelope_returns_none(self):
        assert unwrap_http_result({'status': 'success'}, default_message='x') is None

    def test_command_inline_credential_gets_actionable_hint(self):
        out = _unwrap_error(
            self._envelope('command_inline_credential'), default_message='failed'
        )
        assert out['status'] == 'error'
        assert out['error_code'] == 'command_inline_credential'
        assert 'env' in out['message']
        assert 'audit log' in out['message']

    def test_removed_home_purge_gets_actionable_hint(self):
        out = _unwrap_error(
            self._envelope('home_purge_removed'), default_message='failed'
        )

        assert out['error_code'] == 'home_purge_removed'
        assert 'Omit the purge option' in out['message']
        assert 'archive_home=true' in out['message']

    def test_hint_starts_its_own_sentence_after_a_default_message(self):
        envelope = {
            'error': 'HTTP Error',
            'status_code': HTTPStatus.BAD_REQUEST,
            'response': '{"code":"command_inline_credential"}',
        }

        out = unwrap_http_result(envelope, default_message='Command execution failed')

        assert out is not None
        assert out['status_code'] == HTTPStatus.BAD_REQUEST
        assert out['message'].startswith('Command execution failed. ')

    def test_unhinted_code_has_no_hint_text_appended(self):
        out = _unwrap_error(
            self._envelope('some_other_error'), default_message='failed'
        )
        # No entry in _ERROR_CODE_HINT for this code: message is untouched.
        assert out['message'] == 'HTTP 400'

    def test_workspace_extension_plan_required_gets_actionable_hint(self):
        out = _unwrap_error(
            self._envelope('workspace_extension_plan_required'),
            default_message='failed',
        )
        assert out['status'] == 'error'
        assert out['error_code'] == 'workspace_extension_plan_required'
        assert 'plan' in out['message']
        assert 'upgrading' in out['message']

    def test_workspace_extension_not_enabled_gets_actionable_hint(self):
        out = _unwrap_error(
            self._envelope('workspace_extension_not_enabled'),
            default_message='failed',
        )
        assert out['status'] == 'error'
        assert out['error_code'] == 'workspace_extension_not_enabled'
        assert 'workspace admin' in out['message']
        assert 'workspace settings' in out['message']

    @pytest.mark.parametrize(
        ('code', 'expected_snippet'),
        [
            ('preferences_agent_rollout_policy_invalid', 'mode'),
            ('preferences_agent_rollout_mode_invalid', 'n_minus_1'),
            ('preferences_agent_rollout_mode_unavailable', 'pinned'),
            ('preferences_agent_rollout_window_days_invalid', 'window.days'),
            (
                'preferences_agent_rollout_window_start_hour_invalid',
                'window.start_hour',
            ),
            (
                'preferences_agent_rollout_window_length_invalid',
                'window.length_hours',
            ),
            (
                'preferences_agent_rollout_window_timezone_invalid',
                'window.timezone',
            ),
        ],
    )
    def test_agent_rollout_policy_codes_get_actionable_hints(
        self, code, expected_snippet
    ):
        out = _unwrap_error(self._envelope(code), default_message='failed')
        assert out['status'] == 'error'
        assert out['error_code'] == code
        assert expected_snippet in out['message']


class TestErrorCodeHint:
    # Four extensions share the workspace extension gate codes
    # (alpacax/alpacon-server#3559), so neither hint may name one of them, in
    # its display spelling or its identifier spelling.
    EXTENSION_NAMES = ('metrics', 'dns', 'proxy', 'private ssl', 'private_ssl')

    def test_command_inline_credential_names_env_and_reason(self):
        hint = _ERROR_CODE_HINT['command_inline_credential']
        assert 'env' in hint
        assert 'audit log' in hint
        # No new opt-in param: this hint must not tell the agent to pass one.
        assert 'credential_exposure_acknowledged' not in hint

    def test_workspace_extension_plan_required_names_the_upgrade_path(self):
        hint = _ERROR_CODE_HINT['workspace_extension_plan_required']
        assert 'plan' in hint
        assert 'upgrading' in hint
        for name in self.EXTENSION_NAMES:
            assert name not in hint.lower()

    def test_workspace_extension_not_enabled_names_the_admin_path(self):
        hint = _ERROR_CODE_HINT['workspace_extension_not_enabled']
        assert 'workspace admin' in hint
        assert 'workspace settings' in hint
        for name in self.EXTENSION_NAMES:
            assert name not in hint.lower()

    def test_gate_codes_have_no_hint_entries(self):
        # Gate codes are handled entirely by work_session_gate_response;
        # _ERROR_CODE_HINT is only consulted on the generic error path.
        assert not (set(_ERROR_CODE_HINT) & _WORK_SESSION_GATE_CODES)

    def test_mode_unavailable_names_pinned_upgrades_not_a_retry(self):
        hint = _ERROR_CODE_HINT['preferences_agent_rollout_mode_unavailable']
        assert 'pinned' in hint
        assert 'latest' in hint
        assert 'manual' in hint

    @pytest.mark.parametrize(
        'code',
        [
            'preferences_agent_rollout_policy_invalid',
            'preferences_agent_rollout_mode_invalid',
            'preferences_agent_rollout_mode_unavailable',
            'preferences_agent_rollout_window_days_invalid',
            'preferences_agent_rollout_window_start_hour_invalid',
            'preferences_agent_rollout_window_length_invalid',
            'preferences_agent_rollout_window_timezone_invalid',
        ],
    )
    def test_agent_rollout_policy_hints_are_registered_and_non_empty(self, code):
        assert _ERROR_CODE_HINT[code].strip()


class TestPlanLimitAxisClassification:
    """Classification rules for a plan-limit 402 (#296): rule 1 and rule 2."""

    @pytest.mark.parametrize('code', list(_LIMIT_EXCEEDED_CODE_TO_AXIS))
    def test_rule1_gate_plan_reads_axis_off_the_body_not_the_code(self, code):
        # Rule 1 reads `axis` straight off the body; a current server always
        # sends the matching code too, but here `axis` is deliberately made
        # to disagree with what the code table would say, to prove axis wins.
        assert (
            _plan_limit_axis({'code': code, 'gate': 'plan', 'axis': 'user'}, code)
            == 'user'
        )

    def test_rule1_gate_plan_without_axis_is_a_feature_lock(self):
        assert (
            _plan_limit_axis(
                {'gate': 'plan', 'code': 'workspace_enterprise_plan_required'}, None
            )
            is None
        )

    @pytest.mark.parametrize(
        ('code', 'expected_axis'), list(_LIMIT_EXCEEDED_CODE_TO_AXIS.items())
    )
    def test_rule2_gate_absent_legacy_code_maps_to_its_axis(self, code, expected_axis):
        assert _plan_limit_axis({'code': code}, code) == expected_axis

    def test_gate_absent_unrecognized_code_is_not_a_plan_limit(self):
        assert (
            _plan_limit_axis({'code': 'some_other_error'}, 'some_other_error') is None
        )

    def test_gate_present_but_not_plan_never_falls_back_to_rule2(self):
        # Even though the code matches the legacy table, a non-plan gate is a
        # different kind of 402 entirely (role, token_scope, approval, rate).
        assert (
            _plan_limit_axis(
                {'gate': 'role', 'code': 'server_limit_exceeded'},
                'server_limit_exceeded',
            )
            is None
        )

    def test_non_dict_body_is_not_a_plan_limit(self):
        assert _plan_limit_axis(None, 'server_limit_exceeded') is None

    def test_axis_must_be_a_non_empty_string(self):
        assert _plan_limit_axis({'gate': 'plan', 'axis': ''}, None) is None
        assert _plan_limit_axis({'gate': 'plan', 'axis': 5}, None) is None


class TestPlanLimitBillingLink:
    """The console billing link a plan-limit next_action carries (#296)."""

    def test_derived_cloud_host_resolves_a_link(self, mock_token_manager):
        mock_token_manager.get_base_url_override.return_value = None
        assert (
            _plan_limit_billing_link('us1', 'acme')
            == 'https://alpacon.io/acme/settings/billing'
        )

    def test_pinned_cloud_override_resolves_its_own_label(self, mock_token_manager):
        # ADR 0027: the pinned host, not the (possibly stale) workspace label.
        mock_token_manager.get_base_url_override.return_value = (
            'https://old-slug.us1.alpacon.io'
        )
        assert (
            _plan_limit_billing_link('us1', 'new-slug')
            == 'https://alpacon.io/old-slug/settings/billing'
        )

    def test_self_hosted_override_gets_words(self, mock_token_manager):
        mock_token_manager.get_base_url_override.return_value = (
            'https://onprem.acme-corp.internal'
        )
        assert (
            _plan_limit_billing_link('ap1', 'onprem')
            == 'Settings → Billing in your Alpacon console'
        )

    def test_missing_region_or_workspace_gets_words(self):
        assert (
            _plan_limit_billing_link(None, 'acme')
            == 'Settings → Billing in your Alpacon console'
        )
        assert (
            _plan_limit_billing_link('us1', None)
            == 'Settings → Billing in your Alpacon console'
        )


class TestPlanLimitResponse:
    def test_shape_and_fields(self):
        out = plan_limit_response(
            error_code='server_limit_exceeded',
            axis='server',
            next_value='/api/workspaces/workspaces/ws-1/entitlements/',
            region=None,
            workspace=None,
        )
        assert out['status'] == 'error'
        assert out['error_code'] == 'server_limit_exceeded'
        assert out['gate'] == 'plan'
        assert out['axis'] == 'server'
        assert out['next'] == '/api/workspaces/workspaces/ws-1/entitlements/'
        assert out['requires_human_approval'] is False
        assert out['next_action'].startswith('Do not retry.')

    def test_next_value_passes_through_none_unmodified(self):
        out = plan_limit_response(
            error_code='websh_limit_exceeded', axis='websh', next_value=None
        )
        assert out['next'] is None

    def test_extra_kwargs_are_carried_and_cannot_override_fixed_fields(self):
        out = plan_limit_response(
            error_code='server_limit_exceeded',
            axis='server',
            next_value=None,
            region='us1',
            workspace='acme',
            status_code=HTTPStatus.PAYMENT_REQUIRED,
            gate='role',  # a caller-supplied 'gate' must not leak through
        )
        assert out['region'] == 'us1'
        assert out['workspace'] == 'acme'
        assert out['status_code'] == HTTPStatus.PAYMENT_REQUIRED
        assert out['gate'] == 'plan'

    @pytest.mark.parametrize('axis', list(_PLAN_LIMIT_AXIS_NAME))
    def test_every_known_axis_gets_a_non_empty_next_action(self, axis):
        out = plan_limit_response(error_code='x', axis=axis, next_value=None)
        assert out['next_action']

    def test_unknown_axis_falls_back_to_the_raw_token(self):
        # Defensive: a server axis this client does not yet know about should
        # still produce a readable (if unpolished) next_action, not a KeyError.
        out = plan_limit_response(
            error_code='x', axis='brand-new-axis', next_value=None
        )
        assert 'brand-new-axis plan limit was reached' in out['next_action']


class TestUnwrapHttpResultPlanLimit:
    """unwrap_http_result on a plan-limit 402 (#296)."""

    def _envelope(
        self,
        *,
        code: str,
        gate: str | None = 'plan',
        axis: str | None = None,
        next: str | None = None,  # noqa: A002 - mirrors the body's own field name
        status_code: HTTPStatus = HTTPStatus.PAYMENT_REQUIRED,
    ) -> dict[str, JsonValue]:
        body: dict[str, JsonValue] = {'code': code}
        if gate is not None:
            body['gate'] = gate
        if axis is not None:
            body['axis'] = axis
        if next is not None:
            body['next'] = next
        return {
            'error': 'HTTP Error',
            'status_code': status_code,
            'message': f'HTTP {int(status_code)}',
            'response': json.dumps(body),
        }

    def test_current_server_envelope_becomes_plan_limit_response(
        self, mock_token_manager
    ):
        mock_token_manager.get_base_url_override.return_value = None
        out = _unwrap_error(
            self._envelope(
                code='server_limit_exceeded',
                axis='server',
                next='/api/workspaces/workspaces/ws-1/entitlements/',
            ),
            default_message='failed',
            region='us1',
            workspace='acme',
        )
        assert out['status'] == 'error'
        assert out['error_code'] == 'server_limit_exceeded'
        assert out['gate'] == 'plan'
        assert out['axis'] == 'server'
        assert out['next'] == '/api/workspaces/workspaces/ws-1/entitlements/'
        assert out['requires_human_approval'] is False
        assert out['region'] == 'us1'
        assert out['workspace'] == 'acme'
        assert out['status_code'] == HTTPStatus.PAYMENT_REQUIRED
        next_action = out['next_action']
        assert next_action.startswith('Do not retry.')
        assert 'servers plan limit was reached' in next_action
        assert 'https://alpacon.io/acme/settings/billing' in next_action
        assert 'https://www.alpacax.com/alpacon/pricing' in next_action
        # Re-registration guidance (C9) is server-axis only.
        assert 'delete the old server entry' in next_action

    def test_plan_stop_preserves_the_plan_limit_result(self, mock_token_manager):
        mock_token_manager.get_base_url_override.return_value = None
        envelope = self._envelope(code='server_limit_exceeded', axis='server')
        context = {'default_message': 'Failed', 'region': 'us1', 'workspace': 'acme'}
        legacy = _unwrap_error(envelope, **context)
        outcome = {'reason_class': 'plan', 'next_step': {'kind': 'stop'}}
        raw = envelope['response']
        assert isinstance(raw, str)
        envelope['response'] = json.dumps({**json.loads(raw), **outcome})

        assert _unwrap_error(envelope, **context) == {**legacy, **outcome}

    def test_a_non_string_next_is_reported_as_null(self, mock_token_manager):
        mock_token_manager.get_base_url_override.return_value = None
        envelope = self._envelope(code='server_limit_exceeded', axis='server')
        envelope['response'] = json.dumps(
            {
                'code': 'server_limit_exceeded',
                'gate': 'plan',
                'axis': 'server',
                'next': 7,
            }
        )

        out = _unwrap_error(
            envelope, default_message='failed', region='us1', workspace='acme'
        )

        assert out['gate'] == 'plan'
        assert out['axis'] == 'server'
        assert out['next'] is None

    def test_gate_less_legacy_code_becomes_the_same_shape(self, mock_token_manager):
        mock_token_manager.get_base_url_override.return_value = None
        out = _unwrap_error(
            self._envelope(code='user_limit_exceeded', gate=None),
            default_message='failed',
            region='ap1',
            workspace='corp',
        )
        assert out['status'] == 'error'
        assert out['error_code'] == 'user_limit_exceeded'
        assert out['gate'] == 'plan'
        assert out['axis'] == 'user'
        assert out['next'] is None
        assert out['requires_human_approval'] is False
        next_action = out['next_action']
        assert 'users (pending invitations count) plan limit was reached' in next_action
        assert 'https://alpacon.io/corp/settings/billing' in next_action

    def test_feature_lock_stays_on_the_generic_path(self):
        # gate:"plan" with no axis is a feature lock, not a plan limit: the
        # existing (402, "general") recovery-hint path (utils/recovery_hints.py,
        # applied by the decorator, not here) is what handles it.
        out = _unwrap_error(
            self._envelope(code='workspace_enterprise_plan_required'),
            default_message='failed',
        )
        assert out['status'] == 'error'
        assert out['error_code'] == 'workspace_enterprise_plan_required'
        assert 'axis' not in out
        assert 'next' not in out
        assert 'next_action' not in out
        assert 'requires_human_approval' not in out
        assert out['gate'] == 'plan'  # carried through as sent (#242)

    def test_feature_lock_keeps_its_existing_error_code_hint(self):
        # workspace_extension_plan_required already had a curated hint before
        # this change (a different, older feature lock); it must be unaffected.
        out = _unwrap_error(
            self._envelope(code='workspace_extension_plan_required'),
            default_message='failed',
        )
        assert 'axis' not in out
        assert 'plan' in out['message']
        assert 'upgrading' in out['message']

    def test_no_next_in_body_is_still_fine(self):
        out = _unwrap_error(
            self._envelope(code='application_limit_exceeded', axis='application'),
            default_message='failed',
        )
        assert out['next'] is None
        assert 'applications plan limit was reached' in out['next_action']
        assert 'remove one no longer used or upgrade' in out['next_action']

    @pytest.mark.parametrize('axis', sorted(_MONTHLY_PLAN_LIMIT_AXES))
    def test_monthly_axis_remedy_names_the_reset_not_a_day_count(self, axis):
        code = next(c for c, a in _LIMIT_EXCEEDED_CODE_TO_AXIS.items() if a == axis)
        out = _unwrap_error(
            self._envelope(code=code, axis=axis), default_message='failed'
        )
        assert 'resets at the end of the month' in out['next_action']
        # No fabricated day count: utils.http_client's error dict never
        # carries the Retry-After header.
        assert 'day' not in out['next_action']

    def test_self_hosted_host_gets_words_not_a_url(self, mock_token_manager):
        mock_token_manager.get_base_url_override.return_value = (
            'https://onprem.acme-corp.internal'
        )
        out = _unwrap_error(
            self._envelope(code='server_limit_exceeded', axis='server'),
            default_message='failed',
            region='ap1',
            workspace='onprem',
        )
        assert 'alpacon.io' not in out['next_action']
        assert 'Settings → Billing in your Alpacon console' in out['next_action']

    def test_missing_region_or_workspace_gets_words_not_a_url(self):
        out = _unwrap_error(
            self._envelope(code='server_limit_exceeded', axis='server'),
            default_message='failed',
        )
        assert 'alpacon.io' not in out['next_action']
        assert 'Settings → Billing in your Alpacon console' in out['next_action']

    def test_non_402_status_never_becomes_a_plan_limit_response(self):
        # The plan-limit contract is 402-specific; a different status that
        # happens to carry a similarly shaped body (gate/axis) must stay on
        # the generic error path, not be misread as a plan limit.
        out = _unwrap_error(
            self._envelope(
                code='server_limit_exceeded',
                axis='server',
                status_code=HTTPStatus.BAD_REQUEST,
            ),
            default_message='failed',
        )
        assert out['status'] == 'error'
        assert out['error_code'] == 'server_limit_exceeded'
        assert 'axis' not in out
        assert 'next_action' not in out
        assert out['gate'] == 'plan'  # carried through as sent (#242)

    def test_workspace_axis_does_not_crash(self):
        # workspace_free_limit_exceeded is not one of the six legacy codes
        # (rule 2), but a current server still sends gate:"plan"+axis (rule 1).
        out = _unwrap_error(
            self._envelope(code='workspace_free_limit_exceeded', axis='workspace'),
            default_message='failed',
        )
        assert out['axis'] == 'workspace'
        assert 'Free workspaces plan limit was reached' in out['next_action']


class TestPlanLimitDoesNotTouchOtherPaths:
    """Must NOT change: the work-session gate codes, _ERROR_CODE_HINT, 401/403 hints."""

    def test_legacy_limit_codes_are_not_work_session_gate_codes(self):
        assert not (set(_LIMIT_EXCEEDED_CODE_TO_AXIS) & _WORK_SESSION_GATE_CODES)

    def test_legacy_limit_codes_have_no_error_code_hint_entries(self):
        # They are classified structurally by _plan_limit_axis before
        # _ERROR_CODE_HINT is ever consulted; an entry here would be dead code.
        assert not (set(_LIMIT_EXCEEDED_CODE_TO_AXIS) & set(_ERROR_CODE_HINT))

    def test_work_session_gate_check_still_runs_first(self):
        # A WorkSession gate code takes that path even though it is unrelated
        # to plan limits, confirming the new check was inserted after it.
        out = _unwrap_error(
            {
                'error': 'HTTP Error',
                'status_code': HTTPStatus.BAD_REQUEST,
                'response': json.dumps({'code': 'work_session_required'}),
            },
            default_message='failed',
        )
        assert out['code'] == 'work_session_required'
        assert 'axis' not in out


class TestResolveWorkSessionId:
    def test_explicit_wins(self, monkeypatch):
        monkeypatch.setenv('ALPACON_WORK_SESSION', 'from-env')
        assert resolve_work_session_id('explicit-id') == 'explicit-id'

    def test_env_fallback(self, monkeypatch):
        monkeypatch.setenv('ALPACON_WORK_SESSION', 'from-env')
        assert resolve_work_session_id(None) == 'from-env'

    def test_none_when_neither_set(self, monkeypatch):
        monkeypatch.delenv('ALPACON_WORK_SESSION', raising=False)
        assert resolve_work_session_id(None) is None

    def test_empty_env_is_none(self, monkeypatch):
        monkeypatch.setenv('ALPACON_WORK_SESSION', '')
        assert resolve_work_session_id(None) is None

    def test_whitespace_only_env_is_none(self, monkeypatch):
        monkeypatch.setenv('ALPACON_WORK_SESSION', '   ')
        assert resolve_work_session_id(None) is None

    def test_whitespace_only_explicit_falls_back_to_env(self, monkeypatch):
        monkeypatch.setenv('ALPACON_WORK_SESSION', 'from-env')
        assert resolve_work_session_id('   ') == 'from-env'


class TestBuildListParams:
    """One rule for an omitted value, so no list tool re-derives its own."""

    def test_omitted_arguments_are_dropped(self):
        assert build_list_params() == {}

    def test_pagination_is_forwarded(self):
        assert build_list_params(page=2, page_size=50) == {'page': 2, 'page_size': 50}

    def test_filters_keep_the_api_field_name(self):
        assert build_list_params(server='srv-1', status='pending') == {
            'server': 'srv-1',
            'status': 'pending',
        }

    def test_none_filter_is_dropped_while_its_siblings_stay(self):
        assert build_list_params(page=1, server=None, status='failed') == {
            'page': 1,
            'status': 'failed',
        }

    @pytest.mark.parametrize('value', [False, 0, '', []])
    def test_falsy_but_supplied_values_are_forwarded(self, value):
        assert build_list_params(acknowledged=value) == {'acknowledged': value}


class TestExcludeNone:
    """Only None means omitted; every other value reaches the request."""

    def test_no_fields_give_an_empty_dict(self):
        assert exclude_none() == {}

    def test_none_field_is_dropped_while_its_siblings_stay(self):
        assert exclude_none(name='web', description=None, enabled=True) == {
            'name': 'web',
            'enabled': True,
        }

    @pytest.mark.parametrize('value', [False, 0, '', []])
    def test_falsy_values_are_kept(self, value):
        assert exclude_none(field=value) == {'field': value}

    def test_fields_keep_argument_order(self):
        assert list(exclude_none(c=3, a=None, b=2, d=4)) == ['c', 'b', 'd']


class TestResolveTimeWindow:
    """A metrics window always has a start; only the start gets a default."""

    def test_both_dates_are_returned_unchanged(self):
        assert resolve_time_window('2024-01-01T00:00:00Z', '2024-01-02T00:00:00Z') == (
            '2024-01-01T00:00:00Z',
            '2024-01-02T00:00:00Z',
        )

    def test_missing_end_stays_missing(self):
        start, end = resolve_time_window('2024-01-01T00:00:00Z', None)
        assert start == '2024-01-01T00:00:00Z'
        assert end is None

    def test_blank_end_is_returned_as_is(self):
        # The caller supplied it; build_list_params decides whether to send it.
        assert resolve_time_window('2024-01-01T00:00:00Z', '')[1] == ''

    @pytest.mark.parametrize('blank', [None, ''])
    def test_missing_start_defaults_to_12_hours_ago(self, blank):
        frozen = datetime(2024, 6, 1, 12, 0, tzinfo=UTC)
        with patch('utils.common.datetime') as mock_datetime:
            mock_datetime.now.return_value = frozen

            start, _ = resolve_time_window(blank, None)

        assert start == (frozen - timedelta(hours=12)).isoformat()
        assert start == '2024-06-01T00:00:00+00:00'


class TestExpectJsonObject:
    def test_object_is_returned_unchanged(self):
        body: JsonValue = {'id': 'x', 'results': [1]}

        assert expect_json_object(body) is body

    @pytest.mark.parametrize('body', [[{'id': 'x'}], 'ok', 42, 1.5, True, None])
    def test_non_object_body_raises(self, body):
        with pytest.raises(UnexpectedResponseShapeError, match='JSON object'):
            expect_json_object(body)


class TestJsonRecords:
    def test_list_body_is_the_records(self):
        records: JsonValue = [{'id': 'a'}, {'id': 'b'}]

        assert json_records(records) is records

    def test_paginated_object_yields_results(self):
        assert json_records({'results': [{'id': 'a'}], 'next': None}) == [{'id': 'a'}]

    def test_object_without_results_is_empty(self):
        body: JsonValue = {'detail': 'x'}

        assert json_records(body) == []

    def test_object_without_results_is_one_record_when_asked(self):
        body: JsonValue = {'id': 'a', 'upload_url': 'u'}

        assert json_records(body, single_object_as_record=True) == [body]

    def test_results_key_wins_over_single_record_flag(self):
        body: JsonValue = {'results': [{'id': 'a'}]}

        assert json_records(body, single_object_as_record=True) == [{'id': 'a'}]

    @pytest.mark.parametrize('body', ['ok', 42, None])
    def test_scalar_body_raises(self, body):
        with pytest.raises(UnexpectedResponseShapeError):
            json_records(body)

    @pytest.mark.parametrize('results', [None, {}, {'id': 'a'}, 'x', 3])
    def test_non_list_results_raises(self, results):
        with pytest.raises(UnexpectedResponseShapeError, match='results'):
            json_records({'results': results})


class _Row(TypedDict, total=False):
    id: str
    size: int


_ROW = TypeAdapter(_Row)
_ROWS = TypeAdapter(list[_Row])


class TestValidateResponse:
    def test_declared_fields_are_returned(self):
        body: JsonValue = {'id': 'a', 'size': 3}

        assert validate_response(_ROW, body) == {'id': 'a', 'size': 3}

    def test_missing_optional_fields_are_allowed(self):
        body: JsonValue = {}

        assert validate_response(_ROW, body) == {}

    def test_undeclared_keys_are_dropped(self):
        body: JsonValue = {'id': 'a', 'extra': 'x'}

        assert validate_response(_ROW, body) == {'id': 'a'}

    def test_wrong_field_type_names_the_field(self):
        body: JsonValue = {'id': 5}

        with pytest.raises(UnexpectedResponseShapeError, match='id: '):
            validate_response(_ROW, body)

    def test_null_is_rejected_for_a_non_nullable_field(self):
        body: JsonValue = {'id': None}

        with pytest.raises(UnexpectedResponseShapeError, match='id: '):
            validate_response(_ROW, body)

    def test_nested_shape_error_names_the_full_path(self):
        body: JsonValue = [{'id': 'a'}, {'id': 5}]

        with pytest.raises(UnexpectedResponseShapeError, match=r'1\.id: '):
            validate_response(_ROWS, body)

    def test_every_problem_is_reported(self):
        body: JsonValue = {'id': 5, 'size': 'x'}

        with pytest.raises(UnexpectedResponseShapeError) as excinfo:
            validate_response(_ROW, body)

        assert 'id: ' in str(excinfo.value)
        assert 'size: ' in str(excinfo.value)

    def test_numeric_string_is_not_coerced(self):
        body: JsonValue = {'size': '3'}

        with pytest.raises(UnexpectedResponseShapeError, match='size: '):
            validate_response(_ROW, body)

    def test_message_leaves_out_the_rejected_value(self):
        body: JsonValue = {'id': ['https://bucket/key?X-Amz-Signature=SECRET']}

        with pytest.raises(UnexpectedResponseShapeError) as excinfo:
            validate_response(_ROW, body)

        assert 'SECRET' not in str(excinfo.value)
        assert excinfo.value.__suppress_context__
        assert 'SECRET' not in ''.join(traceback.format_exception(excinfo.value))

    @pytest.mark.parametrize('body', [[{'id': 'a'}], 'ok', 42, None])
    def test_non_object_body_raises(self, body):
        with pytest.raises(UnexpectedResponseShapeError, match='<root>'):
            validate_response(_ROW, body)


def _refusal(status_code=HTTPStatus.FORBIDDEN, **body: object) -> dict[str, object]:
    """An http_client error envelope whose body is `body` as JSON."""
    return {
        'error': 'HTTP Error',
        'status_code': status_code,
        'message': f'HTTP {int(status_code)}',
        'response': json.dumps(body),
    }


class TestUnwrapHttpResultRefusalFields:
    """The refusal envelope's gate, missing, next and hint (#242)."""

    def test_gate_and_missing_scope_are_named_without_an_endpoint_to_create_it(self):
        out = _unwrap_error(
            _refusal(
                code='auth_token_scope_insufficient',
                gate='token_scope',
                missing='scope:command:execute',
            ),
            default_message='failed',
        )

        assert out['status'] == 'error'
        assert out['status_code'] == HTTPStatus.FORBIDDEN
        assert out['gate'] == 'token_scope'
        assert out['missing'] == 'scope:command:execute'
        assert 'lacks the command:execute scope' in out['message']
        assert 'create_' not in out['message']
        assert 'hint' not in out

    def test_missing_class_outranks_the_gate(self):
        out = _unwrap_error(
            _refusal(
                code='command_not_preapproved',
                gate='command_acl',
                missing='command_preapproval',
            ),
            default_message='failed',
        )

        assert out['status'] == 'error'
        assert out['error_code'] == 'command_not_preapproved'
        assert 'No command pre-approval admits this' in out['message']
        assert 'create_command_acl' not in out['message']

    def test_several_scope_literals_are_all_named(self):
        out = _unwrap_error(
            _refusal(gate='token_scope', missing=['scope:a:read', 'scope:b:write']),
            default_message='failed',
        )

        assert out['missing'] == ['scope:a:read', 'scope:b:write']
        assert 'lacks the a:read, b:write scope' in out['message']

    def test_server_hint_passes_through_and_replaces_the_local_code_hint(self):
        server_hint = 'Ask a Command ACL admin on the web console.'

        out = _unwrap_error(
            _refusal(
                status_code=HTTPStatus.METHOD_NOT_ALLOWED,
                code='command_acl_moved',
                hint=server_hint,
            ),
            default_message='failed',
        )

        assert out['status'] == 'error'
        assert out['hint'] == server_hint
        assert out['message'] == f'HTTP 405. {server_hint}'
        assert COMMAND_ACL_MOVED_HINT not in out['message']

    def test_server_hint_outranks_the_stdio_code_hint(
        self, monkeypatch, ledger_tool_selection
    ):
        monkeypatch.setenv('ALPACON_MCP_TRANSPORT', 'stdio')
        ledger_tool_selection(True)

        out = _unwrap_error(
            _refusal(
                status_code=HTTPStatus.METHOD_NOT_ALLOWED,
                code='command_acl_moved',
                hint='Ask.',
            ),
            default_message='failed',
        )

        assert out['status_code'] == HTTPStatus.METHOD_NOT_ALLOWED
        assert out['message'] == 'HTTP 405. Ask.'
        assert COMMAND_ACL_MOVED_STDIO_HINT not in out['message']

    def test_stdio_code_hint_outranks_the_gate_hint(
        self, monkeypatch, ledger_tool_selection
    ):
        monkeypatch.setenv('ALPACON_MCP_TRANSPORT', 'stdio')
        ledger_tool_selection(True)

        out = _unwrap_error(
            _refusal(
                status_code=HTTPStatus.METHOD_NOT_ALLOWED,
                code='command_acl_moved',
                gate='command_acl',
            ),
            default_message='failed',
        )

        assert out['status_code'] == HTTPStatus.METHOD_NOT_ALLOWED
        assert out['gate'] == 'command_acl'
        assert out['message'] == f'HTTP 405. {COMMAND_ACL_MOVED_STDIO_HINT}'

    def test_server_hint_replaces_the_local_gate_hint(self):
        out = _unwrap_error(
            _refusal(code='role_required', gate='role', missing='role', hint='Ask.'),
            default_message='failed',
        )

        assert out['message'] == 'HTTP 403. Ask.'
        assert REFUSAL_GATE_HINT['role'] not in out['message']

    def test_next_rides_the_result_as_sent(self):
        out = _unwrap_error(
            _refusal(code='held', gate='approval', next='/api/approvals/requests/1/'),
            default_message='failed',
        )

        assert out['next'] == '/api/approvals/requests/1/'

    def test_work_session_gate_result_carries_the_server_hint(self):
        out = _unwrap_error(
            _refusal(
                status_code=HTTPStatus.BAD_REQUEST,
                code='work_session_required',
                gate='work_session',
                hint='Open a session first.',
            ),
            default_message='failed',
        )

        assert out['code'] == 'work_session_required'
        assert (
            out['next_action']
            == work_session_gate_response('work_session_required')['next_action']
        )
        assert out['hint'] == 'Open a session first.'
        assert out['gate'] == 'work_session'

    def test_an_older_server_body_keeps_todays_result(self):
        out = _unwrap_error(
            _refusal(
                status_code=HTTPStatus.BAD_REQUEST, code='command_inline_credential'
            ),
            default_message='failed',
        )

        assert out == {
            'status': 'error',
            'status_code': HTTPStatus.BAD_REQUEST,
            'error_code': 'command_inline_credential',
            'message': f'HTTP 400. {INLINE_CREDENTIAL_HINT}',
        }

    def test_unknown_and_malformed_fields_are_ignored(self):
        out = _unwrap_error(
            _refusal(
                code='some_code',
                gate=3,
                missing=['scope:a', 7],
                hint='',
                next=None,
                reason='internal',
            ),
            default_message='failed',
        )

        assert out == {
            'status': 'error',
            'status_code': HTTPStatus.FORBIDDEN,
            'error_code': 'some_code',
            'message': 'HTTP 403',
        }

    def test_a_paused_session_refusal_tells_the_agent_to_stop_and_wait(self):
        session = '11111111-1111-4111-8111-111111111111'
        hint = (
            'This work session is paused. A person must resume or end it; '
            "wait for the session's status to change."
        )

        out = _unwrap_error(
            _refusal(
                code='session_paused',
                gate='work_session',
                missing='work_session',
                work_session_id=session,
                console_url=f'https://ws.example/work-sessions/{session}',
                next=f'/api/work-sessions/sessions/{session}/',
                hint=hint,
            ),
            default_message='failed',
        )

        assert out == {
            'status': 'error',
            'status_code': HTTPStatus.FORBIDDEN,
            'error_code': 'session_paused',
            'gate': 'work_session',
            'missing': 'work_session',
            'next': f'/api/work-sessions/sessions/{session}/',
            'hint': hint,
            'message': f'HTTP 403. {hint}',
            'work_session_id': session,
            'requires_human_approval': True,
            'next_action': (
                'The Work Session is paused. Stop: do not retry, resubmit, or open '
                'another Work Session to get around it. Only a person can resume or '
                'end it, in the Alpacon web console. Tell the user, then wait: '
                'check work_session_get and continue only once data.status is '
                'active again. If the session has ended '
                '(completed, revoked, expired, rejected or cancelled), stop polling '
                'and tell the user; that session cannot resume.'
            ),
        }

    def test_an_unknown_gate_rides_through_with_no_local_hint(self):
        out = _unwrap_error(
            _refusal(code='new_code', gate='some_future_gate'),
            default_message='failed',
        )

        assert out['gate'] == 'some_future_gate'
        assert out['message'] == 'HTTP 403'


@pytest.mark.parametrize(
    'fields',
    [
        None,
        [],
        {'non_field_errors': None},
        {'non_field_errors': 'not a list'},
        {'non_field_errors': [None, {}, {'message': 42}, {'message': ''}]},
    ],
)
def test_environment_refusal_without_server_message_keeps_local_guidance(fields):
    result = _unwrap_error(
        {
            'error': 'HTTP Error',
            'status_code': 400,
            'response': json.dumps(
                {'code': 'command_dangerous_env', 'field_errors': fields}
            ),
        },
        default_message='Command execution failed',
    )
    assert result['error_code'] == 'command_dangerous_env'
    assert 'inside the command' in result['message']


def test_environment_refusal_with_server_message_adds_no_second_hint():
    server = (
        'The command environment policy refuses `PATH`: these variables can '
        'change which program runs. Remove them, or set them inside the '
        'command (`env NAME=value cmd`).'
    )
    result = _unwrap_error(
        {
            'error': 'HTTP Error',
            'status_code': 400,
            'response': json.dumps(
                {
                    'code': 'command_dangerous_env',
                    'field_errors': {
                        'non_field_errors': [
                            {'code': 'command_dangerous_env', 'message': server}
                        ]
                    },
                }
            ),
        },
        default_message='Command execution failed',
    )
    assert result['message'] == f'Command execution failed: {server}'


@pytest.mark.parametrize('code', ['command_dangerous_env', 'command_invalid_env'])
def test_environment_refusal_without_names_keeps_local_guidance(code):
    # Older servers omit the names and send DRF's default message.
    result = _unwrap_error(
        {
            'error': 'HTTP Error',
            'status_code': 400,
            'response': json.dumps(
                {
                    'code': code,
                    'field_errors': {
                        'non_field_errors': [
                            {'code': code, 'message': 'Invalid input.'}
                        ]
                    },
                }
            ),
        },
        default_message='Command execution failed',
    )
    assert result['error_code'] == code
    assert 'refused_keys' not in result
    assert 'Invalid input.' not in result['message']
    assert 'inside the command' in result['message']


@pytest.mark.parametrize('code', ['command_invalid_env', 'command_dangerous_env'])
@pytest.mark.parametrize('names', [[], ['TEST_ONE', '_TEST2']])
def test_environment_refusal_returns_server_names(code, names):
    result = _unwrap_error(
        {
            'error': 'HTTP Error',
            'status_code': 400,
            'response': json.dumps({'code': code, 'refused_keys': names}),
        },
        default_message='Command execution failed',
    )
    assert result['refused_keys'] == names
    assert result['error_code'] == code


@pytest.mark.parametrize(
    ('status', 'code', 'names'),
    [
        (403, 'command_invalid_env', ['TEST']),
        (400, 'another_code', ['TEST']),
        (400, 'command_invalid_env', 'TEST'),
        (400, 'command_invalid_env', ['TEST=value']),
    ],
)
def test_unrelated_or_malformed_refusal_omits_names(status, code, names):
    result = _unwrap_error(
        {
            'error': 'HTTP Error',
            'status_code': status,
            'response': json.dumps({'code': code, 'refused_keys': names}),
        },
        default_message='Command execution failed',
    )
    assert 'refused_keys' not in result


def test_explicit_pending_action_preserves_category_defaults():
    category = 'WORK_SESSION_PENDING'
    result = pending_approval_response(
        'Wait', category=category, next_action='Read back.'
    )
    assert result['next_action'] == 'Read back.'
    assert (
        pending_approval_response('Wait', category=category)['next_action']
        == _NEXT_ACTION_BY_CATEGORY[category]
    )
    assert (
        pending_approval_response('Wait', category='UNKNOWN')['next_action']
        == _NEXT_ACTION_BY_CATEGORY['SUDO_APPROVAL_REQUIRED']
    )
