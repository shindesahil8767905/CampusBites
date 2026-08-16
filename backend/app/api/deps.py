"""
FastAPI dependency functions.

get_current_user  — extracts and validates the access token from the HttpOnly
                    cookie, then queries the database for the live User record.
                    The JWT identifies the user; the database is authoritative.

require_authentication — wraps get_current_user and enforces a non-None user.

require_csrf      — validates the double-submit CSRF pattern including HMAC
                    signature verification and Origin/Referer checking.

get_db is re-exported from app.db.session for convenience.
"""
from typing import Optional
from fastapi import Request, Depends, HTTPException, status
import jwt
import uuid
from urllib.parse import urlparse

from app.core.config import settings
from app.core.security import verify_csrf_token

from sqlalchemy.ext.asyncio import AsyncSession
from app.db.session import get_db
from app.models.user import User
from app.repositories.user_repo import UserRepository


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

async def get_token_from_cookie(request: Request) -> Optional[str]:
    """Read the access token from the HttpOnly cookie."""
    return request.cookies.get("access_token")


# ---------------------------------------------------------------------------
# Primary authentication dependency
# ---------------------------------------------------------------------------

async def get_current_user(
    request: Request,
    token: Optional[str] = Depends(get_token_from_cookie),
    db: AsyncSession = Depends(get_db),
) -> User:
    """
    Retrieve and validate the currently authenticated user.

    Flow
    ----
    1. Read access_token from the HttpOnly cookie.
    2. Decode and validate the JWT (signature, expiry, algorithm).
    3. Verify token type == "access".
    4. Parse sub as a UUID to reject malformed tokens.
    5. Query the database for the User record — the DB is the source of truth
       for existence, role, and verification status.  We never trust role or
       other authorisation data from the JWT payload alone.
    6. Reject requests where the user no longer exists.

    All failure modes return the same generic 401 to avoid leaking information
    about whether the account exists or has been deleted.

    Returns
    -------
    The live User ORM object — callers may inspect .role, .is_verified, etc.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if not token:
        raise credentials_exception

    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET,
            algorithms=[settings.JWT_ALGORITHM],
        )
        user_id_str: str = payload.get("sub")
        token_type: str = payload.get("type")

        # Both sub and type must be present and correct.
        if user_id_str is None or token_type != "access":
            raise credentials_exception

        # Parse UUID to ensure the sub claim is structurally valid.
        user_id = uuid.UUID(user_id_str)

    except (jwt.PyJWTError, ValueError):
        # Covers: ExpiredSignatureError, InvalidSignatureError, DecodeError,
        # and malformed UUID — all map to the same generic 401.
        raise credentials_exception

    # Query the database — do not rely on JWT claims for authorisation.
    user = await UserRepository.get_by_id(db, user_id)
    if user is None:
        # User was deleted after the token was issued.
        raise credentials_exception

    return user


# ---------------------------------------------------------------------------
# Convenience wrappers
# ---------------------------------------------------------------------------

async def require_authentication(
    current_user: User = Depends(get_current_user),
) -> User:
    """
    Dependency that enforces authentication.

    Unlike get_current_user (which already raises on failure), this wrapper
    exists as a semantic marker so route signatures clearly communicate that
    authentication is required, and to allow future per-role sub-dependencies
    to be built on top of it.
    """
    return current_user


async def require_verified_user(
    current_user: User = Depends(get_current_user),
) -> User:
    """
    Dependency that enforces authentication AND a verified account.

    Used for protected operations that must not be accessible to accounts
    that have not completed email verification.

    Returns the User ORM object.  Raises HTTP 403 if unverified.
    """
    if not current_user.is_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account verification required.",
        )
    return current_user


def require_role(required_role: str):
    """
    Dependency factory for role-based authorization.
    
    Verifies that the current user has the exact required role in the database.
    Does NOT rely on JWT role claims, which could be stale or tampered with.
    
    Raises 403 Forbidden if the user's role does not match.
    """
    async def role_checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role.value != required_role:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions.",
            )
        return current_user
    return role_checker


async def require_csrf(request: Request):
    """
    CSRF verification dependency for state-changing requests.

    Validates:
    1. Origin/Referer must match FRONTEND_URL (defense in depth).
    2. csrf_token cookie must be present.
    3. X-CSRF-Token header must be present.
    4. Cookie value must equal header value (double-submit check).
    5. HMAC signature on the cookie value must be valid.

    Do not weaken or skip any of these checks in production.
    """
    # 1. Defense-in-depth: Origin/Referer validation
    origin = request.headers.get("origin")
    referer = request.headers.get("referer")

    # Require Origin or Referer to match FRONTEND_URL
    frontend_domain = urlparse(settings.FRONTEND_URL).netloc
    valid_origin = False

    if origin:
        if urlparse(origin).netloc == frontend_domain:
            valid_origin = True
    elif referer:
        if urlparse(referer).netloc == frontend_domain:
            valid_origin = True

    if not valid_origin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid Origin or Referer",
        )

    # 2. Double-submit cookie verification
    csrf_cookie = request.cookies.get("csrf_token")
    csrf_header = request.headers.get("x-csrf-token")

    if not csrf_cookie or not csrf_header:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token missing",
        )

    if csrf_cookie != csrf_header:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token mismatch",
        )

    if not verify_csrf_token(csrf_cookie):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid CSRF token signature",
        )
