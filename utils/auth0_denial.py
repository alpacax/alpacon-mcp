"""Sign-in guidance shared by device authorization and the OAuth callback."""

_SIGNED_OUT = 'signed_out'
_OTHER_DEVICES_SIGNED_OUT = (
    'You signed out other devices. Sign in again to approve this one.'
)


def auth0_denial_message(description: object) -> str | None:
    """Return guidance for a known denial, or None to keep Auth0's description."""
    if description == _SIGNED_OUT:
        return (
            "You've been signed out. Sign in again in your browser, then sign in to "
            'Alpacon again from your MCP client.'
        )
    if description == _OTHER_DEVICES_SIGNED_OUT:
        return (
            'You signed out other devices. Sign in again in your browser, then sign in '
            'to Alpacon again from your MCP client.'
        )
    if description == 'Sign in with your original sign-in method.':
        return (
            'This email is already used by another Alpacon account. Sign in again '
            'from your MCP client the way you first signed up, such as with Google '
            'or a password.'
        )
    if description == (
        'Please verify your email address. We could not send the verification email '
        'just now, so please try again shortly.'
    ):
        return (
            "We couldn't send the verification email. Sign in again from your MCP "
            'client shortly.'
        )
    if isinstance(description, str) and description.startswith(
        'Please verify your email address.'
    ):
        return (
            "Your email address isn't verified yet. Verify it, then sign in to "
            'Alpacon again from your MCP client.'
        )
    return None
