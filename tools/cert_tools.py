"""Certificate and PKI management tools for Alpacon MCP server."""

from typing import Annotated

from pydantic import Field

from utils.api_call import http_call_response
from utils.common import build_list_params, error_response, exclude_none
from utils.decorators import mcp_tool_handler
from utils.http_client import http_client
from utils.tool_annotations import ADDITIVE, DESTRUCTIVE, IDEMPOTENT_WRITE, READ_ONLY
from utils.types import ServerId, ToolResponse

_KEY_ALGORITHM_DESCRIPTION = 'Key algorithm: rsa or ecdsa.'
_KEY_SIZE_DESCRIPTION = '2048 or 4096 for RSA, 256 or 384 for ECDSA.'
_DOMAIN_LIST_DESCRIPTION = 'DNS names to put in the Subject Alternative Name.'
_IP_LIST_DESCRIPTION = 'IP addresses to put in the Subject Alternative Name.'
_REVOKE_REASON_DESCRIPTION = (
    'RFC 5280 reason code: 0=unspecified, 1=key compromise, 2=CA compromise, '
    '3=affiliation changed, 4=superseded, 5=cessation of operation, '
    '6=certificate hold, 9=privilege withdrawn, 10=AA compromise.'
)
_REQUESTED_REASON_DESCRIPTION = 'Free-text reason for the revocation request.'
_CA_HOST_MANAGE_DESCRIPTION = (
    'Manage access means an admin account, a user with the server:maintainer role '
    'on that server, or an owner or manager of a group containing it.'
)

_CERT_DECISION_CAUTION = (
    'Call this only when the user explicitly asks you to decide this specific request.'
)
_CERT_APPROVAL_CAUTION = (
    f'{_CERT_DECISION_CAUTION} Never approve a request you filed yourself.'
)

# ===============================
# CERTIFICATE AUTHORITY TOOLS
# ===============================


@mcp_tool_handler(
    description='List certificate authorities (CAs) configured in the workspace. Returns CA names, domains, validity periods, and key algorithm/size. CAs are used to sign and manage TLS/SSL certificates. Use this to discover available CAs before creating sign requests.',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'certificate CA authority TLS SSL PKI'},
)
async def list_certificate_authorities(
    workspace: str,
    region: str = '',
    page: int | None = None,
    page_size: int | None = None,
    **kwargs: str,
) -> ToolResponse:
    """List certificate authorities.

    Args:
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided
        page: Page number for pagination (optional)
        page_size: Number of items per page (optional)

    Returns:
        Certificate authorities list response
    """
    token = kwargs.get('token')

    params = build_list_params(page=page, page_size=page_size)

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint='/api/cert/authorities/',
        token=token,
        default_message='Failed to list certificate authorities',
        params=params,
    )


@mcp_tool_handler(
    description=(
        'Create a new certificate authority (CA) for signing certificates within '
        'the workspace. Requires a name, root domain, organization, and the '
        'server (agent) that hosts the CA. Optionally specify validity periods '
        '(root/default/max valid days) and whether to install automatically. '
        'Requires manage access to the server that hosts the CA and '
        f'alpacon-server 2.47.0 or later. {_CA_HOST_MANAGE_DESCRIPTION} '
        'Related: list_certificate_authorities (view existing CAs), '
        'create_sign_request (request certificate from CA).'
    ),
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'certificate CA authority create TLS SSL'},
)
async def create_certificate_authority(
    workspace: str,
    name: str,
    domain: str,
    organization: str,
    server_id: ServerId,
    root_valid_days: int | None = None,
    default_valid_days: int | None = None,
    max_valid_days: int | None = None,
    key_algorithm: Annotated[
        str | None, Field(description=_KEY_ALGORITHM_DESCRIPTION)
    ] = None,
    key_size: Annotated[int | None, Field(description=_KEY_SIZE_DESCRIPTION)] = None,
    install: bool | None = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Create a CA; domain must be unique and server_id is the agent that
    hosts it."""
    token = kwargs.get('token')

    ca_data: dict[str, object] = {
        'name': name,
        'domain': domain,
        'organization': organization,
        'agent': server_id,
        **exclude_none(
            root_valid_days=root_valid_days,
            default_valid_days=default_valid_days,
            max_valid_days=max_valid_days,
            key_algorithm=key_algorithm,
            key_size=key_size,
            install=install,
        ),
    }

    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint='/api/cert/authorities/',
        token=token,
        default_message='Failed to create certificate authority',
        data=ca_data,
    )


@mcp_tool_handler(
    description='Get detailed information about a specific certificate authority (CA) by ID. Returns CA configuration, validity period, key algorithm/size, and status. Use list_certificate_authorities to discover CA IDs.',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'certificate CA authority details get'},
)
async def get_certificate_authority(
    ca_id: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Get certificate authority details.

    Args:
        ca_id: Certificate authority ID
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        Certificate authority details response
    """
    token = kwargs.get('token')

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=f'/api/cert/authorities/{ca_id}/',
        token=token,
        default_message='Failed to get certificate authority details',
        ca_id=ca_id,
    )


@mcp_tool_handler(
    description=(
        'Update an existing certificate authority (CA) configuration. Allows '
        'partial updates. Only provided fields will be changed. Updatable fields '
        'are default_valid_days and max_valid_days. The CA name, domain, hosting '
        'server (agent), and key parameters are immutable after creation. Requires '
        'manage access to the server that hosts the CA and alpacon-server 2.47.0 '
        f'or later. {_CA_HOST_MANAGE_DESCRIPTION}'
    ),
    annotations=IDEMPOTENT_WRITE,
    meta={'anthropic/searchHint': 'certificate CA authority update patch'},
)
async def update_certificate_authority(
    ca_id: str,
    workspace: str,
    default_valid_days: int | None = None,
    max_valid_days: int | None = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Update a CA's supported validity settings; error when no field is given."""
    token = kwargs.get('token')

    patch_data: dict[str, object] = exclude_none(
        default_valid_days=default_valid_days,
        max_valid_days=max_valid_days,
    )

    if not patch_data:
        return error_response('No update data provided')

    return await http_call_response(
        http_client.patch,
        region=region,
        workspace=workspace,
        endpoint=f'/api/cert/authorities/{ca_id}/',
        token=token,
        default_message='Failed to update certificate authority',
        data=patch_data,
        ca_id=ca_id,
    )


@mcp_tool_handler(
    description=(
        'Delete a certificate authority (CA) that has never received a certificate '
        'sign request. A CA that has received one cannot be deleted: the server '
        'answers 400 with error_code cert_authority_cannot_be_deleted and keeps the '
        'CA, its sign requests, issued certificates, and revoke requests. Retiring '
        'such a CA means removing its whole host with unregister_server, which '
        'takes the host out of the workspace; do that only when the user asked to '
        'retire the host. A still-connected host needs auto=True, which also '
        'removes its Alpamon agent. Once the host is gone the CA leaves '
        'list_certificate_authorities and takes no new sign requests; requests '
        'already pending are not cancelled. The delete itself requires manage '
        'access to the server the CA runs on, the same access unregister_server '
        'needs; CA ownership alone does not grant it.'
    ),
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'certificate CA authority delete remove'},
)
async def delete_certificate_authority(
    ca_id: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Delete a certificate authority that has never received a sign request."""
    token = kwargs.get('token')

    return await http_call_response(
        http_client.delete,
        region=region,
        workspace=workspace,
        endpoint=f'/api/cert/authorities/{ca_id}/',
        token=token,
        default_message='Failed to delete certificate authority',
        ca_id=ca_id,
    )


# ===============================
# CERTIFICATE SIGN REQUEST TOOLS
# ===============================


@mcp_tool_handler(
    description='List certificate signing requests (CSRs) in the workspace. Returns CSR details, status, common names, and associated CAs. CSRs can be in requested, signing, signed, failed, canceled, or denied states. Use this to review pending certificate requests.',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'certificate CSR signing request'},
)
async def list_sign_requests(
    workspace: str,
    region: str = '',
    page: int | None = None,
    page_size: int | None = None,
    **kwargs: str,
) -> ToolResponse:
    """List certificate signing requests.

    Args:
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided
        page: Page number for pagination (optional)
        page_size: Number of items per page (optional)

    Returns:
        Certificate signing requests list response
    """
    token = kwargs.get('token')

    params = build_list_params(page=page, page_size=page_size)

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint='/api/cert/sign-requests/',
        token=token,
        default_message='Failed to list certificate signing requests',
        params=params,
    )


@mcp_tool_handler(
    description='Create a certificate signing request (CSR) to request a new certificate. Provide at least one Subject Alternative Name via domain_list or ip_list; at least one entry across the two is required. The certificate authority is selected automatically by matching the SAN against each CA root domain, and the common name is derived from the first SAN entry. The organization is inherited from the matched CA. Optionally specify the validity period. Related: list_certificate_authorities (view CAs), list_certificates (view issued certs).',
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'certificate CSR signing request create'},
)
async def create_sign_request(
    workspace: str,
    domain_list: Annotated[
        list[str] | None, Field(description=_DOMAIN_LIST_DESCRIPTION)
    ] = None,
    ip_list: Annotated[
        list[str] | None, Field(description=_IP_LIST_DESCRIPTION)
    ] = None,
    valid_days: int | None = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Create a CSR; at least one of domain_list or ip_list is required."""
    token = kwargs.get('token')

    domains = domain_list or []
    ips = ip_list or []
    if not domains and not ips:
        return error_response(
            'At least one entry in domain_list or ip_list is required'
        )

    csr_data: dict[str, object] = {
        'domain_list': domains,
        'ip_list': ips,
        **exclude_none(valid_days=valid_days),
    }

    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint='/api/cert/sign-requests/',
        token=token,
        default_message='Failed to create certificate signing request',
        data=csr_data,
    )


@mcp_tool_handler(
    description='Get detailed information about a specific certificate signing request (CSR) by ID. Returns CSR status, common name, SANs, associated CA, and processing details.',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'certificate CSR signing request details get'},
)
async def get_sign_request(
    csr_id: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Get certificate signing request details.

    Args:
        csr_id: Certificate signing request ID
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        Certificate signing request details response
    """
    token = kwargs.get('token')

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=f'/api/cert/sign-requests/{csr_id}/',
        token=token,
        default_message='Failed to get certificate signing request details',
        csr_id=csr_id,
    )


@mcp_tool_handler(
    description=(
        'Cancel a certificate signing request (CSR). Only requested (pending) '
        'CSRs can be canceled; the CSR transitions to the canceled state. CSRs '
        'already being processed or completed cannot be canceled. Requires the '
        'original requester or manage access to the server that hosts the CA. '
        f'{_CA_HOST_MANAGE_DESCRIPTION}'
    ),
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'certificate CSR signing request delete remove'},
)
async def delete_sign_request(
    csr_id: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Cancel a certificate signing request."""
    token = kwargs.get('token')

    return await http_call_response(
        http_client.delete,
        region=region,
        workspace=workspace,
        endpoint=f'/api/cert/sign-requests/{csr_id}/',
        token=token,
        default_message='Failed to cancel certificate signing request',
        csr_id=csr_id,
    )


@mcp_tool_handler(
    description=f'Approve a pending certificate signing request (CSR). The CA will then issue the certificate. Use list_sign_requests to find pending CSRs. Requires manage access to the server that hosts the CA. {_CA_HOST_MANAGE_DESCRIPTION} {_CERT_APPROVAL_CAUTION}',
    annotations=ADDITIVE,
    meta={'anthropic/searchHint': 'certificate CSR signing request approve'},
)
async def approve_sign_request(
    csr_id: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Approve a certificate signing request."""
    token = kwargs.get('token')

    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint=f'/api/cert/sign-requests/{csr_id}/approve/',
        token=token,
        default_message='Failed to approve certificate signing request',
        data={},
        csr_id=csr_id,
    )


@mcp_tool_handler(
    description=f'Deny a certificate signing request (CSR) still awaiting a decision. The API refuses any other CSR with cert_request_in_progress, including one already being processed. The requester will be notified of the decision. Requires manage access to the server that hosts the CA. {_CA_HOST_MANAGE_DESCRIPTION} {_CERT_DECISION_CAUTION}',
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'certificate CSR signing request deny reject'},
)
async def deny_sign_request(
    csr_id: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Deny a certificate signing request."""
    token = kwargs.get('token')

    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint=f'/api/cert/sign-requests/{csr_id}/deny/',
        token=token,
        default_message='Failed to deny certificate signing request',
        data={},
        csr_id=csr_id,
    )


# IDEMPOTENT_WRITE: retrying converges to the same end state, but each call
# re-dispatches a live sign-request command to the CA (not a no-op replay).
@mcp_tool_handler(
    description=f'Retry a certificate signing request (CSR) that is stuck in the signing (processing) state. This re-sends the request to the CA. Only CSRs in the signing state can be retried. Requires manage access to the server that hosts the CA. {_CA_HOST_MANAGE_DESCRIPTION}',
    annotations=IDEMPOTENT_WRITE,
    meta={'anthropic/searchHint': 'certificate CSR signing request retry'},
)
async def retry_sign_request(
    csr_id: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Retry a certificate signing request stuck in the signing state."""
    token = kwargs.get('token')

    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint=f'/api/cert/sign-requests/{csr_id}/retry/',
        token=token,
        default_message='Failed to retry certificate signing request',
        data={},
        csr_id=csr_id,
    )


# ===============================
# CERTIFICATE TOOLS
# ===============================


@mcp_tool_handler(
    description='List issued certificates in the workspace. Returns certificate details, common names, expiry dates, and revocation status. Filterable by certificate authority ID. This is a read-only endpoint (certificates are issued through sign requests).',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'certificate issued TLS SSL list'},
)
async def list_certificates(
    workspace: str,
    authority_id: str | None = None,
    region: str = '',
    page: int | None = None,
    page_size: int | None = None,
    **kwargs: str,
) -> ToolResponse:
    """List issued certificates.

    Args:
        workspace: Workspace name. Required parameter
        authority_id: Filter by certificate authority ID (optional)
        region: Region (ap1, us1). Auto-detected if not provided
        page: Page number for pagination (optional)
        page_size: Number of items per page (optional)

    Returns:
        Certificates list response
    """
    token = kwargs.get('token')

    params = build_list_params(
        page=page,
        page_size=page_size,
        csr__authority__id=authority_id,
    )

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint='/api/cert/certificates/',
        token=token,
        default_message='Failed to list certificates',
        params=params,
    )


@mcp_tool_handler(
    description='Get detailed information about a specific issued certificate by ID. Returns certificate content, common name, SANs, expiry date, and revocation status.',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'certificate issued details get TLS SSL'},
)
async def get_certificate(
    certificate_id: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Get certificate details.

    Args:
        certificate_id: Certificate ID
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        Certificate details response
    """
    token = kwargs.get('token')

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=f'/api/cert/certificates/{certificate_id}/',
        token=token,
        default_message='Failed to get certificate details',
        certificate_id=certificate_id,
    )


@mcp_tool_handler(
    description=(
        'Create a certificate revocation request to invalidate an issued '
        'certificate. The certificate requester or a caller with manage access '
        'to the server that hosts the CA may file it. It is auto-approved only '
        'when the caller has that manage access and is either an admin account or '
        "holds an approver role binding over the CA host's live groups; an API "
        'token also needs revoke_request:approve. Otherwise it waits for approval. '
        f'{_CA_HOST_MANAGE_DESCRIPTION}'
    ),
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'certificate revoke invalidate'},
)
async def revoke_certificate(
    certificate_id: str,
    workspace: str,
    reason: Annotated[int | None, Field(description=_REVOKE_REASON_DESCRIPTION)] = None,
    requested_reason: Annotated[
        str | None, Field(description=_REQUESTED_REASON_DESCRIPTION)
    ] = None,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Create a revocation request under the CA host access and approver rules."""
    token = kwargs.get('token')

    data: dict[str, object] = {
        'certificate': certificate_id,
        **exclude_none(reason=reason, requested_reason=requested_reason),
    }

    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint='/api/cert/revoke-requests/',
        token=token,
        default_message='Failed to revoke certificate',
        data=data,
        certificate_id=certificate_id,
    )


# ===============================
# REVOKE REQUEST TOOLS
# ===============================


@mcp_tool_handler(
    description='List certificate revocation requests in the workspace. Returns revocation requests with their status (requested, revoking, revoked, failed, denied, canceled). Use this to review pending revocation requests.',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'certificate revoke request list'},
)
async def list_revoke_requests(
    workspace: str,
    region: str = '',
    page: int | None = None,
    page_size: int | None = None,
    **kwargs: str,
) -> ToolResponse:
    """List certificate revocation requests.

    Args:
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided
        page: Page number for pagination (optional)
        page_size: Number of items per page (optional)

    Returns:
        Revocation requests list response
    """
    token = kwargs.get('token')

    params = build_list_params(page=page, page_size=page_size)

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint='/api/cert/revoke-requests/',
        token=token,
        default_message='Failed to list certificate revocation requests',
        params=params,
    )


@mcp_tool_handler(
    description='Get detailed information about a specific certificate revocation request by ID. Returns the revocation reason, status, and associated certificate.',
    annotations=READ_ONLY,
    meta={'anthropic/searchHint': 'certificate revoke request details get'},
)
async def get_revoke_request(
    revoke_id: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Get certificate revocation request details.

    Args:
        revoke_id: Revocation request ID
        workspace: Workspace name. Required parameter
        region: Region (ap1, us1). Auto-detected if not provided

    Returns:
        Revocation request details response
    """
    token = kwargs.get('token')

    return await http_call_response(
        http_client.get,
        region=region,
        workspace=workspace,
        endpoint=f'/api/cert/revoke-requests/{revoke_id}/',
        token=token,
        default_message='Failed to get certificate revocation request details',
        revoke_id=revoke_id,
    )


@mcp_tool_handler(
    description=f'Approve a pending certificate revocation request. The certificate will be revoked and added to the CRL (Certificate Revocation List) after approval. Requires manage access to the server that hosts the CA. {_CA_HOST_MANAGE_DESCRIPTION} {_CERT_APPROVAL_CAUTION}',
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'certificate revoke request approve'},
)
async def approve_revoke_request(
    revoke_id: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Approve a certificate revocation request."""
    token = kwargs.get('token')

    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint=f'/api/cert/revoke-requests/{revoke_id}/approve/',
        token=token,
        default_message='Failed to approve certificate revocation request',
        data={},
        revoke_id=revoke_id,
    )


@mcp_tool_handler(
    description=f'Deny a pending certificate revocation request. The certificate will remain valid. Requires manage access to the server that hosts the CA. {_CA_HOST_MANAGE_DESCRIPTION} {_CERT_DECISION_CAUTION}',
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'certificate revoke request deny reject'},
)
async def deny_revoke_request(
    revoke_id: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Deny a certificate revocation request."""
    token = kwargs.get('token')

    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint=f'/api/cert/revoke-requests/{revoke_id}/deny/',
        token=token,
        default_message='Failed to deny certificate revocation request',
        data={},
        revoke_id=revoke_id,
    )


# IDEMPOTENT_WRITE: retrying converges to the same end state, but each call
# re-dispatches a live revoke-certificate command to the CA (not a no-op replay).
@mcp_tool_handler(
    description=f'Retry a certificate revocation request that is stuck in the revoking state. This re-sends the request to the CA. Only requests in the revoking state can be retried. Requires manage access to the server that hosts the CA. {_CA_HOST_MANAGE_DESCRIPTION}',
    annotations=IDEMPOTENT_WRITE,
    meta={'anthropic/searchHint': 'certificate revoke request retry'},
)
async def retry_revoke_request(
    revoke_id: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Retry a certificate revocation request stuck in the revoking state."""
    token = kwargs.get('token')

    return await http_call_response(
        http_client.post,
        region=region,
        workspace=workspace,
        endpoint=f'/api/cert/revoke-requests/{revoke_id}/retry/',
        token=token,
        default_message='Failed to retry certificate revocation request',
        data={},
        revoke_id=revoke_id,
    )


@mcp_tool_handler(
    description=f'Cancel a pending certificate revocation request. Use this to withdraw a revocation request before it is approved; the request transitions to the canceled state and the certificate remains valid. Only requested (pending) revocation requests can be canceled. Requires the original requester or manage access to the server that hosts the CA. {_CA_HOST_MANAGE_DESCRIPTION}',
    annotations=DESTRUCTIVE,
    meta={'anthropic/searchHint': 'certificate revoke request cancel withdraw'},
)
async def cancel_revoke_request(
    revoke_id: str,
    workspace: str,
    region: str = '',
    **kwargs: str,
) -> ToolResponse:
    """Cancel a pending certificate revocation request."""
    token = kwargs.get('token')

    return await http_call_response(
        http_client.delete,
        region=region,
        workspace=workspace,
        endpoint=f'/api/cert/revoke-requests/{revoke_id}/',
        token=token,
        default_message='Failed to cancel certificate revocation request',
        revoke_id=revoke_id,
    )
