"""
Domain exceptions for the authentication service.
Keeping these separate allows services to raise domain errors
without importing FastAPI, preserving clean-architecture boundaries.
Routers translate these to appropriate HTTP responses.
"""

class AuthError(Exception):
    """Base class for auth domain errors."""
    pass

class DuplicateEmailError(AuthError):
    """Raised when a registration email already exists. NOT raised publicly —
    the router returns the same success response to prevent enumeration."""
    pass

class InvalidTokenError(AuthError):
    """Raised when a verification token is invalid, expired, or already used."""
    pass

class EmailDispatchError(AuthError):
    """Raised when the email service fails to dispatch a message."""
    pass

class InvalidCredentialsError(AuthError):
    """
    Raised when login credentials are invalid for ANY reason:
    - email does not exist
    - password is incorrect
    - account is not yet verified

    IMPORTANT: The router must map ALL three cases to the exact same generic
    HTTP 401 response to prevent credential/account-state enumeration.
    Do not add per-reason detail to API responses.
    """
    pass

class AccountNotVerifiedError(AuthError):
    """
    Raised when a verified account is required but the account is unverified.

    The router maps this to the SAME generic 401 as InvalidCredentialsError.
    Kept as a distinct class so internal tooling can distinguish the failure
    mode in logs without leaking it to clients.
    """
    pass

class InvalidRefreshTokenError(AuthError):
    """
    Raised when a refresh token is invalid, expired, missing, or cannot be 
    matched to an active user.
    The router maps this to a generic 401.
    """
    pass

class RevokedRefreshTokenError(InvalidRefreshTokenError):
    """
    Raised when a reused/revoked refresh token is presented.
    The router maps this to the same generic 401 as InvalidRefreshTokenError.
    """
    pass
