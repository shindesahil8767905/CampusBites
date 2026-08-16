"""
Auth router — /api/v1/auth

Thin layer: validate input → call service → translate domain exceptions to HTTP.
No business logic lives here.

COOKIE ARCHITECTURE
-------------------
Three cookies are set on successful login:

  access_token  (HttpOnly, Path=/api/)
      Short-lived JWT.  Never exposed to JavaScript.
      Path scoped to the API so it is not sent on non-API requests.

  refresh_token  (HttpOnly, Path=/api/v1/auth/)
      Long-lived opaque token.  Never exposed to JavaScript.
      Path scoped to the auth sub-tree so it is only sent to refresh/logout
      endpoints, not to every authenticated API call.

  csrf_token  (NOT HttpOnly, Path=/)
      Signed HMAC token.  Readable by JavaScript so it can be forwarded as
      the X-CSRF-Token request header.  Validated server-side against the
      HttpOnly cookie using the double-submit pattern.

All Secure / SameSite / Domain attributes are driven by settings so no
cross-site assumptions are hardcoded here.  See docs/architecture.md.
"""
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, require_csrf, get_current_user
from app.core.config import settings
from app.core.exceptions import (
    EmailDispatchError,
    InvalidCredentialsError,
    AccountNotVerifiedError,
    InvalidTokenError,
    InvalidRefreshTokenError,
    RevokedRefreshTokenError,
)
from app.schemas.auth import EmailVerifyRequest, LoginRequest, ForgotPasswordRequest, ResetPasswordRequest
from app.schemas.user import UserCreate, UserResponse
from app.services.auth_service import AuthService
from app.models.user import User

router = APIRouter()

# ---------------------------------------------------------------------------
# Development-only in-memory rate limiting.
# WARNING: This does NOT work correctly across multiple processes or pods.
# For production, replace with a Redis-backed solution (e.g. slowapi + Redis).
# ---------------------------------------------------------------------------
import time as _time

_rate_limits: dict[str, list[float]] = {}
_WINDOW_SECONDS = 60
_MAX_REQUESTS = 5


def reset_rate_limits() -> None:
    """Clear all rate-limit buckets. Call this in tests to prevent cross-test bleed."""
    _rate_limits.clear()


def _rate_limit_check(request: Request, endpoint: str) -> None:
    """Sliding-window rate limit keyed by real client IP + endpoint."""
    client_ip = request.client.host if request.client else "unknown"
    key = f"{client_ip}:{endpoint}"
    now = _time.monotonic()

    window = _rate_limits.setdefault(key, [])
    _rate_limits[key] = [t for t in window if now - t < _WINDOW_SECONDS]

    if len(_rate_limits[key]) >= _MAX_REQUESTS:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests. Please try again later.",
        )

    _rate_limits[key].append(now)


# ---------------------------------------------------------------------------
# Cookie helpers
# ---------------------------------------------------------------------------

def _set_auth_cookies(response: Response, access_token: str, raw_refresh_token: str, signed_csrf: str) -> None:
    """
    Attach all three authentication cookies to *response*.

    Cookie attributes are environment-driven via settings:
    - SECURE_COOKIES: whether to set the Secure flag (must be True in production)
    - SAME_SITE:      SameSite attribute ("lax", "strict", or "none")
    - COOKIE_DOMAIN:  optional Domain attribute; omit for localhost / path-only scope

    Cookie names are deliberately unprefixed for now.  The __Host- prefix
    requires Secure + Path=/ + no Domain, which is incompatible with the
    intentional path separation used here (access_token at /api/, refresh_token
    at /api/v1/auth/).  Cookie naming will be revisited once the production
    domain architecture (same-site custom domain or Next.js API proxy) is
    finalised.

    Access token expiry follows ACCESS_TOKEN_EXPIRE_MINUTES.
    Refresh token expiry follows REFRESH_TOKEN_EXPIRE_DAYS.
    CSRF token shares the refresh token lifetime (rotated on each login).
    """
    access_max_age = settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    refresh_max_age = settings.REFRESH_TOKEN_EXPIRE_DAYS * 86_400

    common = dict(
        secure=settings.SECURE_COOKIES,
        samesite=settings.SAME_SITE,
        domain=settings.COOKIE_DOMAIN,  # None → browser omits Domain attribute
    )

    # Access token: HttpOnly, scoped to /api/ so it travels only with API calls.
    response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        max_age=access_max_age,
        path="/api/",
        **common,
    )

    # Refresh token: HttpOnly, scoped tightly to the auth sub-tree.
    # This path MUST match the prefix of the future refresh endpoint
    # (POST /api/v1/auth/refresh) so the browser sends the cookie automatically.
    response.set_cookie(
        key="refresh_token",
        value=raw_refresh_token,
        httponly=True,
        max_age=refresh_max_age,
        path="/api/v1/auth/",
        **common,
    )

    # CSRF token: NOT HttpOnly — JavaScript must read it and forward it as
    # X-CSRF-Token on every state-changing request.
    # The value is an HMAC-signed token validated server-side.
    response.set_cookie(
        key="csrf_token",
        value=signed_csrf,
        httponly=False,
        max_age=refresh_max_age,
        path="/",
        **common,
    )


def _clear_auth_cookies(response: Response) -> None:
    """
    Clear all three authentication cookies by setting Max-Age=0.
    Retains the exact same attributes (path, domain, secure, samesite) 
    used when setting them to ensure reliable deletion across all browsers.
    """
    common = dict(
        secure=settings.SECURE_COOKIES,
        samesite=settings.SAME_SITE,
        domain=settings.COOKIE_DOMAIN,
    )

    response.set_cookie(
        key="access_token",
        value="",
        httponly=True,
        max_age=0,
        path="/api/",
        **common,
    )

    response.set_cookie(
        key="refresh_token",
        value="",
        httponly=True,
        max_age=0,
        path="/api/v1/auth/",
        **common,
    )

    response.set_cookie(
        key="csrf_token",
        value="",
        httponly=False,
        max_age=0,
        path="/",
        **common,
    )



# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@router.get("/me", response_model=UserResponse)
async def get_current_user_info(
    current_user: User = Depends(get_current_user),
):
    """
    Get the currently authenticated user.
    Uses the get_current_user dependency which validates the access token
    and fetches the live user from the database.
    """
    # The current_user object is already the live User ORM object from PostgreSQL.
    # The response_model=UserResponse ensures sensitive fields are stripped.
    return current_user

@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(
    request: Request,
    user_in: UserCreate,
    db: AsyncSession = Depends(get_db),
):
    """
    Register a new student account.

    Always returns a generic success message regardless of whether the email
    already exists, to prevent account enumeration.
    """
    _rate_limit_check(request, "register")

    try:
        await AuthService.register_student(db, user_in)
        await db.commit()
    except EmailDispatchError:
        await db.rollback()
        # Surface a 503 so the client knows to retry, but do not reveal
        # whether the email address is registered or not.
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service temporarily unavailable. Please try again.",
        )
    except Exception:
        await db.rollback()
        raise

    return {
        "message": (
            "If the email address is valid and not already registered, "
            "a verification link has been sent."
        )
    }


@router.post("/verify-email", status_code=status.HTTP_200_OK)
async def verify_email(
    request: Request,
    payload: EmailVerifyRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Verify an email address using the token delivered via email.
    """
    _rate_limit_check(request, "verify-email")

    try:
        await AuthService.verify_email(db, payload.token)
        await db.commit()
    except InvalidTokenError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired token.",
        )
    except Exception:
        await db.rollback()
        raise

    return {"message": "Email successfully verified."}


@router.post("/login", status_code=status.HTTP_200_OK)
async def login(
    request: Request,
    login_in: LoginRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Authenticate a user and create an authenticated session.

    On success:
    - Sets access_token HttpOnly cookie (Path=/api/)
    - Sets refresh_token HttpOnly cookie (Path=/api/v1/auth/)
    - Sets csrf_token non-HttpOnly cookie (Path=/) — readable by JavaScript
    - Returns safe user object (no tokens, no hashes)

    On failure: always returns HTTP 401 with a generic message regardless of
    whether the email exists, the password is wrong, or the account is
    unverified.  This prevents credential/account-state enumeration.

    Rate-limited to _MAX_REQUESTS per _WINDOW_SECONDS per client IP.

    PRODUCTION NOTE: The in-memory rate limiter does not work across multiple
    processes or pods.  Replace with a Redis-backed solution before scaling
    beyond a single-process deployment.
    """
    _rate_limit_check(request, "login")

    # Generic 401 for ALL credential failure modes.
    # Do not distinguish between bad email, bad password, or unverified account.
    _auth_failure = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid credentials.",
    )

    try:
        user_agent = request.headers.get("user-agent", "")
        user, access_token, raw_refresh_token, signed_csrf = await AuthService.login(
            db,
            login_in,
            device_info=user_agent or None,
        )
    except (InvalidCredentialsError, AccountNotVerifiedError):
        # Both map to the SAME generic 401 — the client cannot distinguish them.
        await db.rollback()
        raise _auth_failure
    except Exception:
        await db.rollback()
        raise

    # Commit the refresh session before touching cookies or building a response.
    # If commit fails, no tokens have been exposed yet.
    try:
        await db.commit()
    except Exception:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An unexpected error occurred. Please try again.",
        )

    # Build response — tokens travel ONLY via HttpOnly cookies, never in the body.
    from fastapi.responses import JSONResponse
    response = JSONResponse(
        status_code=status.HTTP_200_OK,
        content={
            "user": {
                "id": str(user.id),
                "email": user.email,
                "phone": user.phone,
                "role": user.role.value,
                "is_verified": user.is_verified,
            }
        },
    )
    _set_auth_cookies(response, access_token, raw_refresh_token, signed_csrf)
    return response

@router.post("/refresh", status_code=status.HTTP_200_OK, dependencies=[Depends(require_csrf)])
async def refresh(
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """
    Refresh the authentication session.

    - Requires the existing HttpOnly refresh_token cookie.
    - Requires CSRF validation (X-CSRF-Token header + csrf_token cookie + Origin/Referer).
    - Revokes the old session and issues new tokens if successful.

    On failure, returns a generic 401.
    """
    _rate_limit_check(request, "refresh")

    refresh_token = request.cookies.get("refresh_token")
    if not refresh_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing refresh token.",
        )

    _auth_failure = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing refresh token.",
    )

    try:
        user_agent = request.headers.get("user-agent", "")
        user, access_token, raw_refresh_token, signed_csrf = await AuthService.refresh(
            db,
            refresh_token,
            device_info=user_agent or None,
        )
    except (InvalidRefreshTokenError, RevokedRefreshTokenError):
        await db.rollback()
        raise _auth_failure
    except Exception:
        await db.rollback()
        raise

    # Commit the transaction to persist the rotation
    try:
        await db.commit()
    except Exception:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An unexpected error occurred. Please try again.",
        )

    from fastapi.responses import JSONResponse
    response = JSONResponse(
        status_code=status.HTTP_200_OK,
        content={"message": "Token refreshed."},
    )
    
    _set_auth_cookies(response, access_token, raw_refresh_token, signed_csrf)
    return response

@router.post("/logout", status_code=status.HTTP_200_OK, dependencies=[Depends(require_csrf)])
async def logout(
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """
    Logout the current user.
    
    - Requires CSRF protection.
    - Idempotent: revokes the refresh session corresponding to the refresh_token cookie (if any).
    - Always clears access_token, refresh_token, and csrf_token cookies.
    - Always returns a generic 200 OK.
    """
    _rate_limit_check(request, "logout")

    refresh_token = request.cookies.get("refresh_token")
    if refresh_token:
        try:
            await AuthService.logout(db, refresh_token)
            await db.commit()
        except Exception:
            await db.rollback()
            # We swallow the error to ensure logout is safe and idempotent.
            # Logging could be added here.

    from fastapi.responses import JSONResponse
    response = JSONResponse(
        status_code=status.HTTP_200_OK,
        content={"message": "Successfully logged out."},
    )
    _clear_auth_cookies(response)
    return response

@router.post("/forgot-password", status_code=status.HTTP_200_OK, dependencies=[Depends(require_csrf)])
async def forgot_password(
    request: Request,
    payload: ForgotPasswordRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Request a password reset email.
    Always returns a generic success message.
    """
    _rate_limit_check(request, "forgot-password")

    try:
        await AuthService.forgot_password(db, payload.email)
        await db.commit()
    except EmailDispatchError as e:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to send password reset email.",
        )
    except Exception as e:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An unexpected error occurred. Please try again.",
        )

    return {"message": "If an account exists, password reset instructions have been sent."}

@router.post("/reset-password", status_code=status.HTTP_200_OK, dependencies=[Depends(require_csrf)])
async def reset_password(
    request: Request,
    payload: ResetPasswordRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Reset password using a token.
    Revokes all refresh sessions.
    """
    _rate_limit_check(request, "reset-password")

    try:
        await AuthService.reset_password(db, payload.token, payload.new_password)
        await db.commit()
    except InvalidTokenError as e:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )
    except Exception:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An unexpected error occurred. Please try again.",
        )

    return {"message": "Password successfully reset."}

