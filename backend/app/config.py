"""Validate deployment settings; local defaults cannot leak into production."""
import os
from urllib.parse import urlparse

def production():
    return os.getenv('SENTINEL_ENV', 'development') == 'production'

def secure_cookies():
    return os.getenv('COOKIE_SECURE', 'true' if production() else 'false').lower() == 'true'

def require_verification():
    return os.getenv('REQUIRE_EMAIL_VERIFICATION', 'true' if production() else 'false').lower() == 'true'

def origin_allowed(origin, request_origin):
    """Accept the request's own origin or the configured public URL.

    A TLS-terminating host forwards plain HTTP, so the app can see http://host
    while the browser correctly sends Origin: https://host.
    """
    if not origin:
        return True
    return origin in {request_origin.rstrip('/'), os.getenv('SENTINEL_PUBLIC_URL', '').rstrip('/')}

def guest_demo_enabled():
    return os.getenv('SENTINEL_GUEST_DEMO', 'false').lower() == 'true'

def validate_configuration():
    if os.getenv('SENTINEL_ENV', 'development') not in ('development', 'production'):
        raise RuntimeError('SENTINEL_ENV must be development or production')
    if os.getenv('SENTINEL_SIGNUP_ROLE', 'analyst').strip().lower() not in ('analyst', 'viewer'):
        raise RuntimeError('SENTINEL_SIGNUP_ROLE must be analyst or viewer')
    for name in ('COOKIE_SECURE', 'REQUIRE_EMAIL_VERIFICATION', 'SENTINEL_GUEST_DEMO'):
        if os.getenv(name, '').lower() not in ('', 'true', 'false'):
            raise RuntimeError(name + ' must be true or false')
    if production():
        if not secure_cookies():
            raise RuntimeError('Production requires Secure cookies and HTTPS')
        key = os.getenv('SENTINEL_JWT_KEY', '')
        try:
            valid = len(bytes.fromhex(key)) >= 32
        except ValueError:
            valid = False
        if not valid:
            raise RuntimeError('Production requires SENTINEL_JWT_KEY with at least 32 random bytes')
        if urlparse(os.getenv('SENTINEL_PUBLIC_URL', '')).scheme != 'https':
            raise RuntimeError('Production requires an HTTPS SENTINEL_PUBLIC_URL')
