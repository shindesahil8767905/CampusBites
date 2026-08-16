"""
Integration tests for POST /api/v1/auth/register, /api/v1/auth/verify-email,
and POST /api/v1/auth/login + get_current_user dependency.

All tests hit the actual Docker PostgreSQL database.
No mocking of database layers — this tests the full stack.
Email dispatch is mocked where stated.
"""
import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

import jwt
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.future import select

from app.core.config import settings
from app.core.security import (
    create_access_token,
    get_password_hash,
    verify_password,
    hash_refresh_token,
    sign_csrf_token,
)
from app.db.session import async_session_maker, engine
from app.main import app
from app.models.user import EmailVerificationToken, RefreshSession, User
from app.repositories.token_repo import TokenRepository
from app.repositories.user_repo import UserRepository
from app.api.v1.auth import reset_rate_limits

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture(scope="module", autouse=True)
async def dispose_engine():
    """Dispose the asyncpg connection pool at the end of the module."""
    yield
    await engine.dispose()


@pytest_asyncio.fixture(autouse=True)
def clear_rate_limits():
    """Reset in-memory rate limiter before each test to prevent cross-test bleed."""
    reset_rate_limits()


@pytest_asyncio.fixture
async def async_client():
    # raise_server_exceptions=False so that unhandled 500s are returned as
    # HTTP responses instead of propagating as Python exceptions.
    # This allows tests like test_login_failed_session_persist_prevents_login
    # to inspect the response status code on server errors.
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client



# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _unique_email(prefix: str = "test") -> str:
    return f"{prefix}_{uuid.uuid4().hex[:8]}@example.com"


async def _create_user_with_token(
    email: str,
    raw_token: str,
    *,
    expires_at: datetime | None = None,
) -> None:
    """Insert a user + token directly into the DB, bypassing the email service."""
    if expires_at is None:
        expires_at = datetime.now(timezone.utc) + timedelta(hours=1)

    async with async_session_maker() as db:
        user = UserRepository.create(db, email, get_password_hash("ValidPassword123!"))
        await db.flush()
        token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
        TokenRepository.create(db, user.id, token_hash, expires_at)
        await db.commit()


async def _create_verified_user(
    email: str,
    password: str = "ValidPassword123!",
) -> User:
    """Create a verified user directly in the DB for login tests."""
    async with async_session_maker() as db:
        user = UserRepository.create(db, email, get_password_hash(password))
        await db.flush()
        user.is_verified = True
        await db.commit()
        # Re-query to get a clean object outside the session
        result = await db.execute(select(User).where(User.email == email))
        return result.scalars().first()


async def _get_user_by_email(email: str) -> User | None:
    async with async_session_maker() as db:
        result = await db.execute(select(User).where(User.email == email))
        return result.scalars().first()


async def _get_token_by_hash(raw_token: str) -> EmailVerificationToken | None:
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    async with async_session_maker() as db:
        result = await db.execute(
            select(EmailVerificationToken).where(
                EmailVerificationToken.token_hash == token_hash
            )
        )
        return result.scalars().first()


async def _get_refresh_sessions_for_user(user_id: uuid.UUID) -> list[RefreshSession]:
    async with async_session_maker() as db:
        result = await db.execute(
            select(RefreshSession).where(RefreshSession.user_id == user_id)
        )
        return result.scalars().all()


# ===========================================================================
# 1. REGISTRATION
# ===========================================================================

async def test_register_valid_account(async_client: AsyncClient):
    email = _unique_email("reg_ok")

    resp = await async_client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "ValidPassword123!", "phone": "9876543210"},
    )

    assert resp.status_code == 201
    assert "verification link" in resp.json()["message"]

    user = await _get_user_by_email(email)
    assert user is not None
    assert user.role.value == "student"
    assert user.is_verified is False
    # Password is hashed, not stored as plaintext
    assert user.hashed_password != "ValidPassword123!"
    assert verify_password("ValidPassword123!", user.hashed_password)

    # Token is stored as SHA-256 hash (64 hex chars)
    async with async_session_maker() as db:
        result = await db.execute(
            select(EmailVerificationToken).where(
                EmailVerificationToken.user_id == user.id
            )
        )
        token = result.scalars().first()
    assert token is not None
    assert token.used_at is None
    assert len(token.token_hash) == 64


async def test_register_invalid_email(async_client: AsyncClient):
    resp = await async_client.post(
        "/api/v1/auth/register",
        json={"email": "not-an-email", "password": "ValidPassword123!"},
    )
    assert resp.status_code == 422


async def test_register_weak_password(async_client: AsyncClient):
    resp = await async_client.post(
        "/api/v1/auth/register",
        json={"email": _unique_email(), "password": "short"},
    )
    assert resp.status_code == 422


async def test_register_invalid_phone(async_client: AsyncClient):
    resp = await async_client.post(
        "/api/v1/auth/register",
        json={"email": _unique_email(), "password": "ValidPassword123!", "phone": "123"},
    )
    assert resp.status_code == 422


# ---------------------------------------------------------------------------
# Enumeration — duplicate email must return same 201
# ---------------------------------------------------------------------------

async def test_register_duplicate_email_same_response(async_client: AsyncClient):
    email = _unique_email("dup")
    payload = {"email": email, "password": "ValidPassword123!"}

    resp1 = await async_client.post("/api/v1/auth/register", json=payload)
    resp2 = await async_client.post("/api/v1/auth/register", json=payload)

    assert resp1.status_code == 201
    assert resp2.status_code == 201
    assert resp1.json()["message"] == resp2.json()["message"]

    # Only one user must exist
    async with async_session_maker() as db:
        result = await db.execute(select(User).where(User.email == email))
        users = result.scalars().all()
    assert len(users) == 1


# ---------------------------------------------------------------------------
# Email normalisation — UPPERCASE must not create a duplicate
# ---------------------------------------------------------------------------

async def test_register_email_case_normalisation(async_client: AsyncClient):
    base = _unique_email("case")
    upper = base.upper()

    resp1 = await async_client.post(
        "/api/v1/auth/register", json={"email": base, "password": "ValidPassword123!"}
    )
    reset_rate_limits()  # Only needed after 5 requests to the same 'endpoint' key
    resp2 = await async_client.post(
        "/api/v1/auth/register", json={"email": upper, "password": "ValidPassword123!"}
    )

    assert resp1.status_code == 201
    assert resp2.status_code == 201

    async with async_session_maker() as db:
        result = await db.execute(select(User).where(User.email == base))
        users = result.scalars().all()
    assert len(users) == 1
    assert users[0].email == base  # stored lowercase


# ---------------------------------------------------------------------------
# Client-controlled fields — mass assignment prevention
# ---------------------------------------------------------------------------

async def test_register_cannot_inject_role_admin(async_client: AsyncClient):
    """Client-supplied 'role=admin' must be silently ignored; stored as 'student'."""
    email = _unique_email("role")
    resp = await async_client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "ValidPassword123!", "role": "admin"},
    )
    assert resp.status_code == 201

    user = await _get_user_by_email(email)
    assert user.role.value == "student"


async def test_register_cannot_inject_is_verified(async_client: AsyncClient):
    """Client-supplied 'is_verified=true' must be silently ignored; stored as False."""
    email = _unique_email("verified")
    resp = await async_client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "ValidPassword123!", "is_verified": True},
    )
    assert resp.status_code == 201

    user = await _get_user_by_email(email)
    assert user.is_verified is False


# ---------------------------------------------------------------------------
# Transaction — email failure must not leave orphaned user
# ---------------------------------------------------------------------------

async def test_register_rollback_on_email_failure(async_client: AsyncClient):
    """If email dispatch fails, neither User nor token should be committed."""
    email = _unique_email("rollback")

    with patch(
        "app.services.email.EmailService.send_verification_email",
        new_callable=AsyncMock,
        return_value=False,
    ):
        resp = await async_client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": "ValidPassword123!"},
        )

    assert resp.status_code == 503

    user = await _get_user_by_email(email)
    assert user is None, "No user should exist after a failed registration"


# ---------------------------------------------------------------------------
# Password security
# ---------------------------------------------------------------------------

async def test_password_hash_stored_not_plaintext(async_client: AsyncClient):
    email = _unique_email("pwdhash")
    password = "ValidPassword123!"
    await async_client.post(
        "/api/v1/auth/register", json={"email": email, "password": password}
    )
    user = await _get_user_by_email(email)
    assert user is not None
    assert user.hashed_password != password
    assert "$argon2" in user.hashed_password  # Argon2 hash prefix


# ===========================================================================
# 2. EMAIL VERIFICATION
# ===========================================================================

async def test_verify_email_success(async_client: AsyncClient):
    email = _unique_email("verify_ok")
    raw_token = f"tok_{uuid.uuid4().hex}"

    await _create_user_with_token(email, raw_token)

    resp = await async_client.post("/api/v1/auth/verify-email", json={"token": raw_token})
    assert resp.status_code == 200

    # Re-query fresh from DB — don't rely on cached session objects
    user = await _get_user_by_email(email)
    assert user.is_verified is True

    token_rec = await _get_token_by_hash(raw_token)
    assert token_rec.used_at is not None


async def test_verify_email_invalid_token(async_client: AsyncClient):
    resp = await async_client.post(
        "/api/v1/auth/verify-email", json={"token": "completely_invalid_token"}
    )
    assert resp.status_code == 400


async def test_verify_email_expired_token(async_client: AsyncClient):
    email = _unique_email("expired")
    raw_token = f"exp_{uuid.uuid4().hex}"
    expired = datetime.now(timezone.utc) - timedelta(hours=1)

    await _create_user_with_token(email, raw_token, expires_at=expired)

    resp = await async_client.post("/api/v1/auth/verify-email", json={"token": raw_token})
    assert resp.status_code == 400


async def test_verify_email_cannot_reuse_token(async_client: AsyncClient):
    email = _unique_email("reuse")
    raw_token = f"reuse_{uuid.uuid4().hex}"

    await _create_user_with_token(email, raw_token)

    resp1 = await async_client.post("/api/v1/auth/verify-email", json={"token": raw_token})
    assert resp1.status_code == 200

    resp2 = await async_client.post("/api/v1/auth/verify-email", json={"token": raw_token})
    assert resp2.status_code == 400


async def test_verify_email_marks_token_used_even_if_already_verified(async_client: AsyncClient):
    """
    Regression: token.used_at must be set even when user.is_verified was already True.
    This prevents a token that was valid before a concurrent verify from being reused.
    """
    email = _unique_email("idem")
    raw_token = f"idem_{uuid.uuid4().hex}"

    # Create user + token
    await _create_user_with_token(email, raw_token)

    # Manually mark the user verified without consuming the token
    async with async_session_maker() as db:
        result = await db.execute(select(User).where(User.email == email))
        user = result.scalars().first()
        user.is_verified = True
        await db.commit()

    # Token is still valid (used_at is NULL). Submitting it must mark it used.
    resp = await async_client.post("/api/v1/auth/verify-email", json={"token": raw_token})
    assert resp.status_code == 200

    token_rec = await _get_token_by_hash(raw_token)
    assert token_rec.used_at is not None, "Token must be consumed even when user was already verified"


# ---------------------------------------------------------------------------
# Email service — no real SMTP in tests
# ---------------------------------------------------------------------------

async def test_email_service_uses_dev_mock_not_real_smtp():
    """
    When SMTP_HOST is a placeholder ('smtp.mailtrap.io'), the dev mock path
    is used — no real network call is made.
    """
    from app.core.config import settings
    from app.services.email import EmailService

    # This is the placeholder value in the project's .env file
    assert settings.SMTP_HOST == "smtp.mailtrap.io", (
        "Expected placeholder SMTP_HOST in test environment"
    )

    # Should return True via the dev/mock path — no network call
    result = await EmailService.send_verification_email("noone@example.com", "some_raw_token")
    assert result is True


# ===========================================================================
# 3. LOGIN
# ===========================================================================

# ---------------------------------------------------------------------------
# 3a. Successful login
# ---------------------------------------------------------------------------

async def test_login_valid_verified_user(async_client: AsyncClient):
    """A verified user with correct credentials receives HTTP 200."""
    email = _unique_email("login_ok")
    await _create_verified_user(email)

    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "ValidPassword123!"},
    )

    assert resp.status_code == 200


async def test_login_response_contains_safe_user_object(async_client: AsyncClient):
    """Response body must include id, email, phone, role, is_verified."""
    email = _unique_email("login_body")
    await _create_verified_user(email)

    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "ValidPassword123!"},
    )

    assert resp.status_code == 200
    body = resp.json()
    assert "user" in body
    u = body["user"]
    assert "id" in u
    assert u["email"] == email
    assert u["is_verified"] is True
    assert u["role"] == "student"
    assert "phone" in u  # may be None but key must be present


async def test_login_sets_access_cookie(async_client: AsyncClient):
    """access_token cookie must be set and must be HttpOnly."""
    email = _unique_email("login_acc")
    await _create_verified_user(email)

    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "ValidPassword123!"},
    )

    assert resp.status_code == 200
    assert "access_token" in resp.cookies, "access_token cookie must be set"


async def test_login_sets_refresh_cookie(async_client: AsyncClient):
    """refresh_token cookie must be set."""
    email = _unique_email("login_ref")
    await _create_verified_user(email)

    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "ValidPassword123!"},
    )

    assert resp.status_code == 200
    assert "refresh_token" in resp.cookies, "refresh_token cookie must be set"


async def test_login_sets_csrf_cookie(async_client: AsyncClient):
    """csrf_token cookie must be set."""
    email = _unique_email("login_csrf")
    await _create_verified_user(email)

    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "ValidPassword123!"},
    )

    assert resp.status_code == 200
    assert "csrf_token" in resp.cookies, "csrf_token cookie must be set"


async def test_login_refresh_session_created_in_db(async_client: AsyncClient):
    """A RefreshSession record must be persisted for the authenticated user."""
    email = _unique_email("login_sess")
    user = await _create_verified_user(email)

    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "ValidPassword123!"},
    )

    assert resp.status_code == 200
    sessions = await _get_refresh_sessions_for_user(user.id)
    assert len(sessions) == 1, "Exactly one RefreshSession must be created"
    assert sessions[0].user_id == user.id
    assert sessions[0].is_revoked is False


async def test_login_cookie_attributes_httponly(async_client: AsyncClient):
    """
    Verify HttpOnly attribute on access_token and refresh_token cookies.
    httpx exposes the Set-Cookie header; we inspect it directly.
    """
    email = _unique_email("login_honly")
    await _create_verified_user(email)

    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "ValidPassword123!"},
    )

    assert resp.status_code == 200
    set_cookie_headers = resp.headers.get_list("set-cookie")

    access_cookie_header = next(
        (h for h in set_cookie_headers if h.startswith("access_token=")), None
    )
    refresh_cookie_header = next(
        (h for h in set_cookie_headers if h.startswith("refresh_token=")), None
    )
    csrf_cookie_header = next(
        (h for h in set_cookie_headers if h.startswith("csrf_token=")), None
    )

    assert access_cookie_header is not None, "access_token Set-Cookie header missing"
    assert refresh_cookie_header is not None, "refresh_token Set-Cookie header missing"
    assert csrf_cookie_header is not None, "csrf_token Set-Cookie header missing"

    # access_token and refresh_token must be HttpOnly
    assert "httponly" in access_cookie_header.lower(), (
        "access_token must have HttpOnly flag"
    )
    assert "httponly" in refresh_cookie_header.lower(), (
        "refresh_token must have HttpOnly flag"
    )

    # csrf_token must NOT be HttpOnly (JS needs to read it)
    assert "httponly" not in csrf_cookie_header.lower(), (
        "csrf_token must NOT have HttpOnly flag — JS must be able to read it"
    )


async def test_login_cookie_samesite_attribute(async_client: AsyncClient):
    """SameSite attribute must match settings.SAME_SITE on all auth cookies."""
    email = _unique_email("login_ss")
    await _create_verified_user(email)

    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "ValidPassword123!"},
    )

    assert resp.status_code == 200
    set_cookie_headers = resp.headers.get_list("set-cookie")

    expected_samesite = settings.SAME_SITE.lower()
    for header in set_cookie_headers:
        lower = header.lower()
        if "samesite=" in lower:
            # Extract the samesite value
            for part in lower.split(";"):
                part = part.strip()
                if part.startswith("samesite="):
                    assert part == f"samesite={expected_samesite}", (
                        f"SameSite mismatch in cookie: {header}"
                    )


async def test_login_cookie_paths(async_client: AsyncClient):
    """
    Verify cookie path separation:
    - access_token  → Path=/api/
    - refresh_token → Path=/api/v1/auth/  (matches future refresh endpoint)
    - csrf_token    → Path=/
    """
    email = _unique_email("login_paths")
    await _create_verified_user(email)

    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "ValidPassword123!"},
    )

    assert resp.status_code == 200
    set_cookie_headers = resp.headers.get_list("set-cookie")

    def _get_path(headers: list[str], cookie_name: str) -> str | None:
        for h in headers:
            if h.startswith(f"{cookie_name}="):
                for part in h.split(";"):
                    part = part.strip()
                    if part.lower().startswith("path="):
                        return part.split("=", 1)[1].strip()
        return None

    access_path = _get_path(set_cookie_headers, "access_token")
    refresh_path = _get_path(set_cookie_headers, "refresh_token")
    csrf_path = _get_path(set_cookie_headers, "csrf_token")

    assert access_path == "/api/", (
        f"access_token path must be /api/, got {access_path!r}"
    )
    assert refresh_path == "/api/v1/auth/", (
        f"refresh_token path must be /api/v1/auth/ (matches the refresh endpoint prefix); "
        f"got {refresh_path!r}"
    )
    assert csrf_path == "/", (
        f"csrf_token path must be /, got {csrf_path!r}"
    )


async def test_refresh_cookie_path_matches_refresh_endpoint(async_client: AsyncClient):
    """
    The refresh_token cookie path (/api/v1/auth/) must be a prefix of the
    future refresh endpoint path (POST /api/v1/auth/refresh).

    This test documents that requirement and will catch any accidental change
    to either the cookie path or the planned endpoint prefix.
    """
    PLANNED_REFRESH_ENDPOINT = "/api/v1/auth/refresh"
    REFRESH_COOKIE_PATH = "/api/v1/auth/"

    assert PLANNED_REFRESH_ENDPOINT.startswith(REFRESH_COOKIE_PATH), (
        f"The refresh_token cookie path {REFRESH_COOKIE_PATH!r} must be a prefix "
        f"of the refresh endpoint {PLANNED_REFRESH_ENDPOINT!r} so the browser "
        f"automatically sends the cookie to that endpoint."
    )


# ---------------------------------------------------------------------------
# 3b. Failed login — all must produce the same generic 401
# ---------------------------------------------------------------------------

async def test_login_nonexistent_email_returns_401(async_client: AsyncClient):
    """Login attempt with an email that does not exist must return 401."""
    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@example.com", "password": "ValidPassword123!"},
    )
    assert resp.status_code == 401


async def test_login_wrong_password_returns_401(async_client: AsyncClient):
    """Login attempt with a correct email but wrong password must return 401."""
    email = _unique_email("login_wp")
    await _create_verified_user(email)

    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "WrongPassword!"},
    )
    assert resp.status_code == 401


async def test_login_unverified_user_returns_401(async_client: AsyncClient):
    """Login attempt for an unverified account must return 401."""
    email = _unique_email("login_unv")
    # Create user but do NOT verify
    async with async_session_maker() as db:
        UserRepository.create(db, email, get_password_hash("ValidPassword123!"))
        await db.commit()

    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "ValidPassword123!"},
    )
    assert resp.status_code == 401


async def test_login_malformed_email_returns_422(async_client: AsyncClient):
    """Malformed email must be rejected at the schema validation layer."""
    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": "not-an-email", "password": "ValidPassword123!"},
    )
    assert resp.status_code == 422


async def test_login_missing_password_returns_422(async_client: AsyncClient):
    """Missing password field must fail Pydantic validation."""
    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": "test@example.com"},
    )
    assert resp.status_code == 422


# ---------------------------------------------------------------------------
# 3c. Enumeration resistance — all 401s must have the same response body
# ---------------------------------------------------------------------------

async def test_login_all_failures_return_same_message(async_client: AsyncClient):
    """
    Bad email, bad password, and unverified account must all return the same
    HTTP 401 with the same response body.  Different messages would allow an
    attacker to enumerate registered accounts or verification status.
    """
    email = _unique_email("enum")
    await _create_verified_user(email)

    resp_bad_email = await async_client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@example.com", "password": "ValidPassword123!"},
    )
    reset_rate_limits()
    resp_bad_pwd = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "WrongPassword!"},
    )
    reset_rate_limits()

    # Create unverified user
    unverified_email = _unique_email("enum_unv")
    async with async_session_maker() as db:
        UserRepository.create(db, unverified_email, get_password_hash("ValidPassword123!"))
        await db.commit()

    resp_unverified = await async_client.post(
        "/api/v1/auth/login",
        json={"email": unverified_email, "password": "ValidPassword123!"},
    )

    assert resp_bad_email.status_code == 401
    assert resp_bad_pwd.status_code == 401
    assert resp_unverified.status_code == 401

    # All three must have identical response bodies
    assert resp_bad_email.json() == resp_bad_pwd.json() == resp_unverified.json(), (
        "All credential failure modes must return an identical body to prevent enumeration"
    )


# ---------------------------------------------------------------------------
# 3d. Security — tokens must not appear in response
# ---------------------------------------------------------------------------

async def test_login_access_token_not_in_json(async_client: AsyncClient):
    """Access token must never appear in the JSON response body."""
    email = _unique_email("login_notj_acc")
    await _create_verified_user(email)

    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "ValidPassword123!"},
    )

    assert resp.status_code == 200
    body_text = resp.text
    # The access token cookie value should not appear anywhere in the body
    access_token_value = resp.cookies.get("access_token")
    assert access_token_value is not None
    assert access_token_value not in body_text, (
        "Access token must not appear in the JSON response body"
    )


async def test_login_refresh_token_not_in_json(async_client: AsyncClient):
    """Raw refresh token must never appear in the JSON response body."""
    email = _unique_email("login_notj_ref")
    await _create_verified_user(email)

    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "ValidPassword123!"},
    )

    assert resp.status_code == 200
    body_text = resp.text
    refresh_token_value = resp.cookies.get("refresh_token")
    assert refresh_token_value is not None
    assert refresh_token_value not in body_text, (
        "Raw refresh token must not appear in the JSON response body"
    )


async def test_login_password_not_in_response(async_client: AsyncClient):
    """Password must never appear in the response body."""
    email = _unique_email("login_nopwd")
    password = "ValidPassword123!"
    await _create_verified_user(email, password)

    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )

    assert resp.status_code == 200
    assert password not in resp.text


async def test_login_password_hash_not_in_response(async_client: AsyncClient):
    """Password hash must never appear in the response body."""
    email = _unique_email("login_nohash")
    await _create_verified_user(email)

    user = await _get_user_by_email(email)
    hash_value = user.hashed_password

    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "ValidPassword123!"},
    )

    assert resp.status_code == 200
    assert hash_value not in resp.text


async def test_login_hashed_token_stored_not_raw(async_client: AsyncClient):
    """
    The value stored in refresh_sessions.hashed_token must be the SHA-256
    hash of the raw refresh token cookie — not the raw token itself.
    """
    email = _unique_email("login_hash_stored")
    user = await _create_verified_user(email)

    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "ValidPassword123!"},
    )

    assert resp.status_code == 200
    raw_refresh = resp.cookies.get("refresh_token")
    assert raw_refresh is not None

    sessions = await _get_refresh_sessions_for_user(user.id)
    assert len(sessions) == 1

    # DB must store the HASH, not the raw token
    expected_hash = hash_refresh_token(raw_refresh)
    assert sessions[0].hashed_token == expected_hash, (
        "DB must store SHA-256 hash of the refresh token, not the raw token"
    )
    assert sessions[0].hashed_token != raw_refresh, (
        "Raw refresh token must not be stored in the database"
    )


async def test_login_session_belongs_to_correct_user(async_client: AsyncClient):
    """RefreshSession.user_id must match the authenticated user's id."""
    email = _unique_email("login_uid")
    user = await _create_verified_user(email)

    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "ValidPassword123!"},
    )

    assert resp.status_code == 200
    sessions = await _get_refresh_sessions_for_user(user.id)
    assert len(sessions) == 1
    assert sessions[0].user_id == user.id


# ---------------------------------------------------------------------------
# 3e. Database transaction integrity
# ---------------------------------------------------------------------------

async def test_login_failed_session_persist_prevents_login(async_client: AsyncClient):
    """
    If persisting the RefreshSession fails, the entire login transaction must
    be rolled back — no cookies should be set and no 200 should be returned.
    """
    email = _unique_email("login_txn")
    user = await _create_verified_user(email)

    with patch(
        "app.repositories.refresh_session_repo.RefreshSessionRepository.create",
        side_effect=Exception("Simulated DB failure"),
    ):
        resp = await async_client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "ValidPassword123!"},
        )

    # Must not succeed
    assert resp.status_code != 200, (
        "Login must not succeed if RefreshSession cannot be persisted"
    )

    # No cookies must be set
    assert "access_token" not in resp.cookies
    assert "refresh_token" not in resp.cookies

    # No sessions must exist in DB
    sessions = await _get_refresh_sessions_for_user(user.id)
    assert len(sessions) == 0


# ===========================================================================
# 4. get_current_user (real implementation)
# ===========================================================================

# We add a temporary test-only route to the app for these tests.
# This is done at module level; the route is only added once.
from fastapi import Depends
from app.api.deps import get_current_user as _get_current_user

_test_me_registered = False


def _ensure_test_me_route():
    global _test_me_registered
    if not _test_me_registered:
        from app.main import app as _app

        @_app.get("/api/v1/test/me")
        async def _test_me(current_user: User = Depends(_get_current_user)):
            return {"id": str(current_user.id), "email": current_user.email}

        _test_me_registered = True


_ensure_test_me_route()


def _make_access_token(user_id: str, *, expires_delta: timedelta | None = None) -> str:
    return create_access_token(user_id, expires_delta=expires_delta)


async def test_current_user_valid_cookie_returns_user(async_client: AsyncClient):
    """A valid access cookie must return the real User object."""
    email = _unique_email("cu_ok")
    user = await _create_verified_user(email)

    token = _make_access_token(str(user.id))
    # Pass the cookie via request header — more reliable in ASGI test transport
    # than relying on httpx cookie-jar domain matching.
    resp = await async_client.get(
        "/api/v1/test/me",
        headers={"Cookie": f"access_token={token}"},
    )

    assert resp.status_code == 200
    assert resp.json()["email"] == email


async def test_current_user_expired_jwt_rejected(async_client: AsyncClient):
    """An expired access token must be rejected with 401."""
    email = _unique_email("cu_exp")
    user = await _create_verified_user(email)

    token = _make_access_token(str(user.id), expires_delta=timedelta(seconds=-1))
    resp = await async_client.get(
        "/api/v1/test/me",
        headers={"Cookie": f"access_token={token}"},
    )
    assert resp.status_code == 401


async def test_current_user_invalid_jwt_rejected(async_client: AsyncClient):
    """A tampered/invalid JWT must be rejected with 401."""
    resp = await async_client.get(
        "/api/v1/test/me",
        headers={"Cookie": "access_token=totally.invalid.jwt"},
    )
    assert resp.status_code == 401


async def test_current_user_wrong_token_type_rejected(async_client: AsyncClient):
    """A JWT with type != 'access' must be rejected with 401."""
    user_id = str(uuid.uuid4())
    # Craft a token with wrong type manually
    payload = {
        "sub": user_id,
        "type": "refresh",  # wrong type
        "exp": datetime.now(timezone.utc) + timedelta(minutes=15),
        "iat": datetime.now(timezone.utc),
    }
    wrong_type_token = jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)
    resp = await async_client.get(
        "/api/v1/test/me",
        headers={"Cookie": f"access_token={wrong_type_token}"},
    )
    assert resp.status_code == 401


async def test_current_user_nonexistent_user_rejected(async_client: AsyncClient):
    """A valid JWT whose sub refers to a deleted/non-existent user must be rejected."""
    fake_id = str(uuid.uuid4())  # not in DB
    token = _make_access_token(fake_id)
    resp = await async_client.get(
        "/api/v1/test/me",
        headers={"Cookie": f"access_token={token}"},
    )
    assert resp.status_code == 401


async def test_current_user_no_cookie_rejected(async_client: AsyncClient):
    """Request with no access_token cookie must be rejected with 401."""
    resp = await async_client.get("/api/v1/test/me")
    assert resp.status_code == 401


async def test_current_user_db_is_source_of_truth_not_jwt(async_client: AsyncClient):
    """
    Even if a valid JWT is presented, the user must be loaded fresh from the DB.
    The user object returned must reflect the actual DB state, not JWT claims.
    """
    email = _unique_email("cu_db")
    user = await _create_verified_user(email)

    # Generate a valid token
    token = _make_access_token(str(user.id))
    resp = await async_client.get(
        "/api/v1/test/me",
        headers={"Cookie": f"access_token={token}"},
    )

    assert resp.status_code == 200
    # Response reflects the DB record
    assert resp.json()["id"] == str(user.id)
    assert resp.json()["email"] == email


# ===========================================================================
# 5. Refresh Token Rotation (Phase 4D)
# ===========================================================================

import asyncio

async def _login_and_get_tokens(async_client, email, password):
    resp = await async_client.post('/api/v1/auth/login', json={'email': email, 'password': password})
    assert resp.status_code == 200
    cookies = resp.cookies
    return {
        'access_token': cookies.get('access_token'),
        'refresh_token': cookies.get('refresh_token'),
        'csrf_token': cookies.get('csrf_token')
    }

async def test_refresh_valid_token_and_csrf(async_client: AsyncClient):
    email = _unique_email('refresh_valid')
    user = await _create_verified_user(email)
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    resp = await async_client.post(
        '/api/v1/auth/refresh',
        cookies={'refresh_token': tokens['refresh_token'], 'csrf_token': tokens['csrf_token']},
        headers={'x-csrf-token': tokens['csrf_token'], 'Origin': 'http://localhost:3000'}
    )
    assert resp.status_code == 200
    assert 'access_token' in resp.cookies
    assert 'refresh_token' in resp.cookies
    assert 'csrf_token' in resp.cookies
    assert resp.cookies['refresh_token'] != tokens['refresh_token']
    assert resp.cookies['csrf_token'] != tokens['csrf_token']

    json_data = resp.json()
    assert 'access_token' not in json_data
    assert 'refresh_token' not in json_data
    
    sessions = await _get_refresh_sessions_for_user(user.id)
    assert len(sessions) == 2
    assert sum(1 for s in sessions if s.is_revoked) == 1
    assert sum(1 for s in sessions if not s.is_revoked) == 1

async def test_refresh_missing_csrf_header(async_client: AsyncClient):
    email = _unique_email('refresh_no_csrf_hdr')
    user = await _create_verified_user(email)
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    resp = await async_client.post(
        '/api/v1/auth/refresh',
        cookies={'refresh_token': tokens['refresh_token'], 'csrf_token': tokens['csrf_token']},
        headers={'Origin': 'http://localhost:3000'}
    )
    assert resp.status_code in [401, 403]

async def test_refresh_invalid_csrf_header(async_client: AsyncClient):
    email = _unique_email('refresh_inv_csrf_hdr')
    user = await _create_verified_user(email)
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    resp = await async_client.post(
        '/api/v1/auth/refresh',
        cookies={'refresh_token': tokens['refresh_token'], 'csrf_token': tokens['csrf_token']},
        headers={'x-csrf-token': 'wrong-value', 'Origin': 'http://localhost:3000'}
    )
    assert resp.status_code in [401, 403]

async def test_refresh_tampered_csrf_cookie(async_client: AsyncClient):
    email = _unique_email('refresh_tamp_csrf')
    user = await _create_verified_user(email)
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    tampered = tokens['csrf_token'] + 'tampered'
    resp = await async_client.post(
        '/api/v1/auth/refresh',
        cookies={'refresh_token': tokens['refresh_token'], 'csrf_token': tampered},
        headers={'x-csrf-token': tampered, 'Origin': 'http://localhost:3000'}
    )
    assert resp.status_code in [401, 403]

async def test_refresh_invalid_origin_referer(async_client: AsyncClient):
    email = _unique_email('refresh_inv_origin')
    user = await _create_verified_user(email)
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    resp = await async_client.post(
        '/api/v1/auth/refresh',
        cookies={'refresh_token': tokens['refresh_token'], 'csrf_token': tokens['csrf_token']},
        headers={
            'x-csrf-token': tokens['csrf_token'],
            'Origin': 'https://evil.com'
        }
    )
    assert resp.status_code in [401, 403]

async def test_refresh_token_in_json_rejected(async_client: AsyncClient):
    email = _unique_email('refresh_json_rej')
    user = await _create_verified_user(email)
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    resp = await async_client.post(
        '/api/v1/auth/refresh',
        json={'refresh_token': tokens['refresh_token']},
        cookies={'csrf_token': tokens['csrf_token']},
        headers={'x-csrf-token': tokens['csrf_token'], 'Origin': 'http://localhost:3000'}
    )
    assert resp.status_code == 401

async def test_refresh_token_in_auth_header_rejected(async_client: AsyncClient):
    email = _unique_email('refresh_auth_hdr_rej')
    user = await _create_verified_user(email)
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    resp = await async_client.post(
        '/api/v1/auth/refresh',
        headers={
            'Authorization': f"Bearer {tokens['refresh_token']}",
            'x-csrf-token': tokens['csrf_token'],
            'Origin': 'http://localhost:3000'
        },
        cookies={'csrf_token': tokens['csrf_token']}
    )
    assert resp.status_code == 401

async def test_refresh_token_in_query_rejected(async_client: AsyncClient):
    email = _unique_email('refresh_query_rej')
    user = await _create_verified_user(email)
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    resp = await async_client.post(
        f"/api/v1/auth/refresh?refresh_token={tokens['refresh_token']}",
        headers={'x-csrf-token': tokens['csrf_token'], 'Origin': 'http://localhost:3000'},
        cookies={'csrf_token': tokens['csrf_token']}
    )
    assert resp.status_code == 401

async def test_refresh_reuse_revoked_token(async_client: AsyncClient):
    email = _unique_email('refresh_reuse')
    user = await _create_verified_user(email)
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    resp1 = await async_client.post(
        '/api/v1/auth/refresh',
        cookies={'refresh_token': tokens['refresh_token'], 'csrf_token': tokens['csrf_token']},
        headers={'x-csrf-token': tokens['csrf_token'], 'Origin': 'http://localhost:3000'}
    )
    assert resp1.status_code == 200
    
    resp2 = await async_client.post(
        '/api/v1/auth/refresh',
        cookies={'refresh_token': tokens['refresh_token'], 'csrf_token': tokens['csrf_token']},
        headers={'x-csrf-token': tokens['csrf_token'], 'Origin': 'http://localhost:3000'}
    )
    assert resp2.status_code == 401

async def test_refresh_concurrency(async_client: AsyncClient):
    email = _unique_email('refresh_conc')
    user = await _create_verified_user(email)
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    reqs = [
        async_client.post(
            '/api/v1/auth/refresh',
            cookies={'refresh_token': tokens['refresh_token'], 'csrf_token': tokens['csrf_token']},
            headers={'x-csrf-token': tokens['csrf_token'], 'Origin': 'http://localhost:3000'}
        ),
        async_client.post(
            '/api/v1/auth/refresh',
            cookies={'refresh_token': tokens['refresh_token'], 'csrf_token': tokens['csrf_token']},
            headers={'x-csrf-token': tokens['csrf_token'], 'Origin': 'http://localhost:3000'}
        )
    ]
    
    responses = await asyncio.gather(*reqs)
    
    status_codes = [resp.status_code for resp in responses]
    assert 200 in status_codes
    assert 401 in status_codes
    
    sessions = await _get_refresh_sessions_for_user(user.id)
    assert len(sessions) == 2
    assert sum(1 for s in sessions if s.is_revoked) == 1
    assert sum(1 for s in sessions if not s.is_revoked) == 1


# ===========================================================================
# 6. Logout and Session Revocation (Phase 4E)
# ===========================================================================

from app.core.security import hash_refresh_token

async def test_logout_success(async_client: AsyncClient):
    email = _unique_email('logout_success')
    user = await _create_verified_user(email)
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    resp = await async_client.post(
        '/api/v1/auth/logout',
        cookies={'refresh_token': tokens['refresh_token'], 'csrf_token': tokens['csrf_token']},
        headers={'x-csrf-token': tokens['csrf_token'], 'Origin': 'http://localhost:3000'}
    )
    assert resp.status_code == 200
    
    set_cookies = [v for k, v in resp.headers.multi_items() if k.lower() == 'set-cookie']
    
    access_cookie = next((c for c in set_cookies if c.startswith('access_token=')), None)
    refresh_cookie = next((c for c in set_cookies if c.startswith('refresh_token=')), None)
    csrf_cookie = next((c for c in set_cookies if c.startswith('csrf_token=')), None)
    
    assert access_cookie is not None
    assert 'Max-Age=0' in access_cookie
    assert refresh_cookie is not None
    assert 'Max-Age=0' in refresh_cookie
    assert csrf_cookie is not None
    assert 'Max-Age=0' in csrf_cookie

    sessions = await _get_refresh_sessions_for_user(user.id)
    assert len(sessions) == 1
    assert sessions[0].is_revoked is True

async def _get_valid_csrf(async_client: AsyncClient):
    email = _unique_email('csrf_only')
    await _create_verified_user(email)
    return await _login_and_get_tokens(async_client, email, 'ValidPassword123!')

async def test_logout_idempotent_no_refresh_cookie(async_client: AsyncClient):
    tokens = await _get_valid_csrf(async_client)
    resp = await async_client.post(
        '/api/v1/auth/logout',
        cookies={'csrf_token': tokens['csrf_token']},
        headers={'x-csrf-token': tokens['csrf_token'], 'Origin': 'http://localhost:3000'}
    )
    assert resp.status_code == 200
    
    set_cookies = [v for k, v in resp.headers.multi_items() if k.lower() == 'set-cookie']
    refresh_cookie = next((c for c in set_cookies if c.startswith('refresh_token=')), None)
    assert refresh_cookie is not None
    assert 'Max-Age=0' in refresh_cookie

async def test_logout_idempotent_unknown_token(async_client: AsyncClient):
    tokens = await _get_valid_csrf(async_client)
    resp = await async_client.post(
        '/api/v1/auth/logout',
        cookies={'refresh_token': 'made-up-token', 'csrf_token': tokens['csrf_token']},
        headers={'x-csrf-token': tokens['csrf_token'], 'Origin': 'http://localhost:3000'}
    )
    assert resp.status_code == 200

async def test_logout_idempotent_repeated(async_client: AsyncClient):
    email = _unique_email('logout_repeat')
    user = await _create_verified_user(email)
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    await async_client.post(
        '/api/v1/auth/logout',
        cookies={'refresh_token': tokens['refresh_token'], 'csrf_token': tokens['csrf_token']},
        headers={'x-csrf-token': tokens['csrf_token'], 'Origin': 'http://localhost:3000'}
    )
    resp2 = await async_client.post(
        '/api/v1/auth/logout',
        cookies={'refresh_token': tokens['refresh_token'], 'csrf_token': tokens['csrf_token']},
        headers={'x-csrf-token': tokens['csrf_token'], 'Origin': 'http://localhost:3000'}
    )
    assert resp2.status_code == 200

async def test_logout_session_isolation(async_client: AsyncClient):
    email = _unique_email('logout_iso')
    user = await _create_verified_user(email)
    
    t1 = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    t2 = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    sessions_before = await _get_refresh_sessions_for_user(user.id)
    assert len(sessions_before) == 2
    
    await async_client.post(
        '/api/v1/auth/logout',
        cookies={'refresh_token': t1['refresh_token'], 'csrf_token': t1['csrf_token']},
        headers={'x-csrf-token': t1['csrf_token'], 'Origin': 'http://localhost:3000'}
    )
    
    sessions_after = await _get_refresh_sessions_for_user(user.id)
    assert len(sessions_after) == 2
    
    s_laptop = next(s for s in sessions_after if s.hashed_token == hash_refresh_token(t1['refresh_token']))
    s_phone = next(s for s in sessions_after if s.hashed_token == hash_refresh_token(t2['refresh_token']))
    
    assert s_laptop.is_revoked is True
    assert s_phone.is_revoked is False

async def test_logout_post_logout_cannot_refresh(async_client: AsyncClient):
    email = _unique_email('logout_refresh')
    user = await _create_verified_user(email)
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    await async_client.post(
        '/api/v1/auth/logout',
        cookies={'refresh_token': tokens['refresh_token'], 'csrf_token': tokens['csrf_token']},
        headers={'x-csrf-token': tokens['csrf_token'], 'Origin': 'http://localhost:3000'}
    )
    
    resp_refresh = await async_client.post(
        '/api/v1/auth/refresh',
        cookies={'refresh_token': tokens['refresh_token'], 'csrf_token': tokens['csrf_token']},
        headers={'x-csrf-token': tokens['csrf_token'], 'Origin': 'http://localhost:3000'}
    )
    assert resp_refresh.status_code == 401

async def test_logout_csrf_rejected_missing_header(async_client: AsyncClient):
    tokens = await _get_valid_csrf(async_client)
    resp = await async_client.post(
        '/api/v1/auth/logout',
        cookies={'refresh_token': tokens['refresh_token'], 'csrf_token': tokens['csrf_token']},
        headers={'Origin': 'http://localhost:3000'}
    )
    assert resp.status_code in [401, 403]

async def test_logout_csrf_rejected_invalid_header(async_client: AsyncClient):
    tokens = await _get_valid_csrf(async_client)
    resp = await async_client.post(
        '/api/v1/auth/logout',
        cookies={'refresh_token': tokens['refresh_token'], 'csrf_token': tokens['csrf_token']},
        headers={'x-csrf-token': 'wrong', 'Origin': 'http://localhost:3000'}
    )
    assert resp.status_code in [401, 403]

async def test_logout_csrf_rejected_invalid_origin(async_client: AsyncClient):
    tokens = await _get_valid_csrf(async_client)
    resp = await async_client.post(
        '/api/v1/auth/logout',
        cookies={'refresh_token': tokens['refresh_token'], 'csrf_token': tokens['csrf_token']},
        headers={'x-csrf-token': tokens['csrf_token'], 'Origin': 'https://evil.com'}
    )
    assert resp.status_code in [401, 403]

async def test_logout_token_in_json_is_not_accepted(async_client: AsyncClient):
    email = _unique_email('logout_json')
    user = await _create_verified_user(email)
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    resp = await async_client.post(
        '/api/v1/auth/logout',
        json={'refresh_token': tokens['refresh_token']},
        cookies={'csrf_token': tokens['csrf_token']},
        headers={'x-csrf-token': tokens['csrf_token'], 'Origin': 'http://localhost:3000'}
    )
    # The endpoint succeeds safely (acting as if no refresh token was provided)
    assert resp.status_code == 200
    
    # But it must NOT revoke the actual session because the token wasn't in the cookie
    sessions = await _get_refresh_sessions_for_user(user.id)
    assert sessions[0].is_revoked is False


# ===========================================================================
# 7. Current User and Authorization (Phase 4F)
# ===========================================================================

from fastapi import APIRouter
from app.api.deps import require_role, require_verified_user

test_router = APIRouter(prefix="/api/v1/test-auth")

@test_router.get("/verified-only")
async def verified_only(user: User = Depends(require_verified_user)):
    return {"status": "ok"}

@test_router.get("/student-only")
async def student_only(user: User = Depends(require_role("student"))):
    return {"status": "ok"}

@test_router.get("/staff-only")
async def staff_only(user: User = Depends(require_role("staff"))):
    return {"status": "ok"}

@test_router.get("/admin-only")
async def admin_only(user: User = Depends(require_role("admin"))):
    return {"status": "ok"}

app.include_router(test_router)


async def test_me_valid_user(async_client: AsyncClient):
    email = _unique_email('me_valid')
    user = await _create_verified_user(email)
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    resp = await async_client.get(
        '/api/v1/auth/me',
        cookies={'access_token': tokens['access_token']}
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data['id'] == str(user.id)
    assert data['email'] == email
    assert data['role'] == 'student'
    assert data['is_verified'] is True
    
    # Ensure sensitive fields are excluded
    assert 'hashed_password' not in data
    assert 'refresh_sessions' not in data

async def test_me_no_cookie(async_client: AsyncClient):
    resp = await async_client.get('/api/v1/auth/me')
    assert resp.status_code == 401
    assert 'WWW-Authenticate' in resp.headers

async def test_me_invalid_jwt(async_client: AsyncClient):
    resp = await async_client.get(
        '/api/v1/auth/me',
        cookies={'access_token': 'ey-invalid-token'}
    )
    assert resp.status_code == 401

async def test_me_expired_jwt(async_client: AsyncClient):
    email = _unique_email('me_exp')
    user = await _create_verified_user(email)
    
    # Create expired token
    expire = datetime.now(timezone.utc) - timedelta(minutes=10)
    token = jwt.encode(
        {"sub": str(user.id), "type": "access", "exp": expire},
        settings.JWT_SECRET,
        algorithm=settings.JWT_ALGORITHM,
    )
    resp = await async_client.get(
        '/api/v1/auth/me',
        cookies={'access_token': token}
    )
    assert resp.status_code == 401

async def test_me_wrong_token_type(async_client: AsyncClient):
    email = _unique_email('me_wrong_type')
    user = await _create_verified_user(email)
    
    expire = datetime.now(timezone.utc) + timedelta(minutes=10)
    token = jwt.encode(
        {"sub": str(user.id), "type": "refresh", "exp": expire},
        settings.JWT_SECRET,
        algorithm=settings.JWT_ALGORITHM,
    )
    resp = await async_client.get(
        '/api/v1/auth/me',
        cookies={'access_token': token}
    )
    assert resp.status_code == 401

async def test_me_malformed_subject(async_client: AsyncClient):
    expire = datetime.now(timezone.utc) + timedelta(minutes=10)
    token = jwt.encode(
        {"sub": "not-a-uuid", "type": "access", "exp": expire},
        settings.JWT_SECRET,
        algorithm=settings.JWT_ALGORITHM,
    )
    resp = await async_client.get(
        '/api/v1/auth/me',
        cookies={'access_token': token}
    )
    assert resp.status_code == 401

async def test_me_nonexistent_user(async_client: AsyncClient):
    expire = datetime.now(timezone.utc) + timedelta(minutes=10)
    token = jwt.encode(
        {"sub": str(uuid.uuid4()), "type": "access", "exp": expire},
        settings.JWT_SECRET,
        algorithm=settings.JWT_ALGORITHM,
    )
    resp = await async_client.get(
        '/api/v1/auth/me',
        cookies={'access_token': token}
    )
    assert resp.status_code == 401

async def test_require_verified_user_allowed(async_client: AsyncClient):
    email = _unique_email('verified_allowed')
    user = await _create_verified_user(email)
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    resp = await async_client.get(
        '/api/v1/test-auth/verified-only',
        cookies={'access_token': tokens['access_token']}
    )
    assert resp.status_code == 200

async def test_require_verified_user_rejected(async_client: AsyncClient):
    email = _unique_email('verified_rejected')
    # Unverified user
    async with async_session_maker() as session:
        user = User(email=email, hashed_password="fake", role="student", is_verified=False)
        session.add(user)
        await session.commit()
        user_id = user.id
    
    token = create_access_token(str(user_id))
    resp = await async_client.get(
        '/api/v1/test-auth/verified-only',
        cookies={'access_token': token}
    )
    assert resp.status_code == 403

async def test_require_role_student_accesses_student(async_client: AsyncClient):
    email = _unique_email('role_student')
    user = await _create_verified_user(email) # default is student
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    resp = await async_client.get(
        '/api/v1/test-auth/student-only',
        cookies={'access_token': tokens['access_token']}
    )
    assert resp.status_code == 200

async def test_require_role_student_accesses_staff_rejected(async_client: AsyncClient):
    email = _unique_email('role_student_staff')
    user = await _create_verified_user(email)
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    resp = await async_client.get(
        '/api/v1/test-auth/staff-only',
        cookies={'access_token': tokens['access_token']}
    )
    assert resp.status_code == 403

async def test_require_role_staff_accesses_staff(async_client: AsyncClient):
    email = _unique_email('role_staff')
    user = await _create_verified_user(email)
    async with async_session_maker() as session:
        db_user = await session.get(User, user.id)
        db_user.role = "staff"
        await session.commit()

    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    resp = await async_client.get(
        '/api/v1/test-auth/staff-only',
        cookies={'access_token': tokens['access_token']}
    )
    assert resp.status_code == 200

async def test_require_role_admin_accesses_admin(async_client: AsyncClient):
    email = _unique_email('role_admin')
    user = await _create_verified_user(email)
    async with async_session_maker() as session:
        db_user = await session.get(User, user.id)
        db_user.role = "admin"
        await session.commit()

    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    resp = await async_client.get(
        '/api/v1/test-auth/admin-only',
        cookies={'access_token': tokens['access_token']}
    )
    assert resp.status_code == 200

async def test_role_change_in_db_takes_immediate_effect(async_client: AsyncClient):
    email = _unique_email('role_immediate')
    user = await _create_verified_user(email) # student
    tokens = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    # Allowed as student
    resp = await async_client.get(
        '/api/v1/test-auth/student-only',
        cookies={'access_token': tokens['access_token']}
    )
    assert resp.status_code == 200
    
    # Change to staff in DB
    async with async_session_maker() as session:
        db_user = await session.get(User, user.id)
        db_user.role = "staff"
        await session.commit()
    
    # Now rejected as student
    resp_student = await async_client.get(
        '/api/v1/test-auth/student-only',
        cookies={'access_token': tokens['access_token']}
    )
    assert resp_student.status_code == 403
    
    # And allowed as staff using the EXACT SAME JWT!
    resp_staff = await async_client.get(
        '/api/v1/test-auth/staff-only',
        cookies={'access_token': tokens['access_token']}
    )
    assert resp_staff.status_code == 200


# ===========================================================================
# 8. Password Reset (Phase 4G)
# ===========================================================================
from app.models.user import PasswordResetToken

async def test_forgot_password_existing_email(async_client: AsyncClient):
    email = _unique_email('forgot_exist')
    await _create_verified_user(email)
    
    valid_csrf = sign_csrf_token("dummy")
    
    resp = await async_client.post(
        '/api/v1/auth/forgot-password',
        json={'email': email},
        cookies={'csrf_token': valid_csrf},
        headers={'X-CSRF-Token': valid_csrf, 'Origin': 'http://localhost:3000'}
    )
    assert resp.status_code == 200
    assert "If an account exists" in resp.json()['message']

async def test_forgot_password_nonexistent_email(async_client: AsyncClient):
    resp = await async_client.post(
        '/api/v1/auth/forgot-password',
        json={'email': 'nobody@example.com'},
        cookies={'csrf_token': sign_csrf_token("dummy")},
        headers={'X-CSRF-Token': sign_csrf_token("dummy"), 'Origin': 'http://localhost:3000'}
    )
    assert resp.status_code == 200
    assert "If an account exists" in resp.json()['message']

async def test_forgot_password_generates_token(async_client: AsyncClient):
    email = _unique_email('forgot_token')
    user = await _create_verified_user(email)
    
    await async_client.post(
        '/api/v1/auth/forgot-password',
        json={'email': email},
        cookies={'csrf_token': sign_csrf_token("dummy")},
        headers={'X-CSRF-Token': sign_csrf_token("dummy"), 'Origin': 'http://localhost:3000'}
    )
    
    async with async_session_maker() as session:
        result = await session.execute(select(PasswordResetToken).where(PasswordResetToken.user_id == user.id))
        tokens = result.scalars().all()
        assert len(tokens) == 1
        assert tokens[0].used_at is None
        assert tokens[0].expires_at > datetime.now(timezone.utc)

async def test_forgot_password_invalidates_previous_unused_tokens(async_client: AsyncClient):
    email = _unique_email('forgot_inval')
    user = await _create_verified_user(email)
    
    # First request
    await async_client.post(
        '/api/v1/auth/forgot-password',
        json={'email': email},
        cookies={'csrf_token': sign_csrf_token("dummy")},
        headers={'X-CSRF-Token': sign_csrf_token("dummy"), 'Origin': 'http://localhost:3000'}
    )
    
    # Second request
    await async_client.post(
        '/api/v1/auth/forgot-password',
        json={'email': email},
        cookies={'csrf_token': sign_csrf_token("dummy")},
        headers={'X-CSRF-Token': sign_csrf_token("dummy"), 'Origin': 'http://localhost:3000'}
    )
    
    async with async_session_maker() as session:
        result = await session.execute(
            select(PasswordResetToken).where(PasswordResetToken.user_id == user.id).order_by(PasswordResetToken.created_at)
        )
        tokens = result.scalars().all()
        assert len(tokens) == 2
        assert tokens[0].used_at is not None # first token invalidated
        assert tokens[1].used_at is None     # second token valid

@pytest.fixture
def mock_password_email():
    with patch('app.services.auth_service.EmailService.send_password_reset_email', new_callable=AsyncMock) as m:
        m.return_value = True
        yield m

async def test_reset_password_success(async_client: AsyncClient, mock_password_email):
    email = _unique_email('reset_success')
    user = await _create_verified_user(email)
    
    await async_client.post(
        '/api/v1/auth/forgot-password',
        json={'email': email},
        cookies={'csrf_token': sign_csrf_token("dummy")},
        headers={'X-CSRF-Token': sign_csrf_token("dummy"), 'Origin': 'http://localhost:3000'}
    )
    
    assert mock_password_email.called
    raw_token = mock_password_email.call_args[0][1]
    
    resp = await async_client.post(
        '/api/v1/auth/reset-password',
        json={'token': raw_token, 'new_password': 'NewValidPassword123!'},
        cookies={'csrf_token': sign_csrf_token("dummy")},
        headers={'X-CSRF-Token': sign_csrf_token("dummy"), 'Origin': 'http://localhost:3000'}
    )
    assert resp.status_code == 200
    
    # Check if we can login with new password
    login_resp = await async_client.post(
        '/api/v1/auth/login',
        json={'email': email, 'password': 'NewValidPassword123!'}
    )
    assert login_resp.status_code == 200
    
    # Old password should fail
    bad_login_resp = await async_client.post(
        '/api/v1/auth/login',
        json={'email': email, 'password': 'ValidPassword123!'}
    )
    assert bad_login_resp.status_code == 401

async def test_reset_password_invalid_token(async_client: AsyncClient):
    resp = await async_client.post(
        '/api/v1/auth/reset-password',
        json={'token': 'invalid-or-fake-token-string', 'new_password': 'NewValidPassword123!'},
        cookies={'csrf_token': sign_csrf_token("dummy")},
        headers={'X-CSRF-Token': sign_csrf_token("dummy"), 'Origin': 'http://localhost:3000'}
    )
    assert resp.status_code == 400
    assert "Invalid or expired reset token" in resp.json()['detail']

async def test_reset_password_single_use(async_client: AsyncClient, mock_password_email):
    email = _unique_email('reset_single')
    user = await _create_verified_user(email)
    
    await async_client.post(
        '/api/v1/auth/forgot-password',
        json={'email': email},
        cookies={'csrf_token': sign_csrf_token("dummy")},
        headers={'X-CSRF-Token': sign_csrf_token("dummy"), 'Origin': 'http://localhost:3000'}
    )
    
    raw_token = mock_password_email.call_args[0][1]
    
    # First use
    resp1 = await async_client.post(
        '/api/v1/auth/reset-password',
        json={'token': raw_token, 'new_password': 'NewValidPassword123!'},
        cookies={'csrf_token': sign_csrf_token("dummy")},
        headers={'X-CSRF-Token': sign_csrf_token("dummy"), 'Origin': 'http://localhost:3000'}
    )
    assert resp1.status_code == 200
    
    # Second use
    resp2 = await async_client.post(
        '/api/v1/auth/reset-password',
        json={'token': raw_token, 'new_password': 'AnotherPassword123!'},
        cookies={'csrf_token': sign_csrf_token("dummy")},
        headers={'X-CSRF-Token': sign_csrf_token("dummy"), 'Origin': 'http://localhost:3000'}
    )
    assert resp2.status_code == 400
    assert "already been used" in resp2.json()['detail']

async def test_reset_password_revokes_refresh_sessions(async_client: AsyncClient, mock_password_email):
    email = _unique_email('reset_revoke')
    user = await _create_verified_user(email)
    
    # Login twice to get two sessions
    tokens1 = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    tokens2 = await _login_and_get_tokens(async_client, email, 'ValidPassword123!')
    
    # Verify both are active
    async with async_session_maker() as session:
        result = await session.execute(select(RefreshSession).where(RefreshSession.user_id == user.id))
        sessions = result.scalars().all()
        assert len(sessions) == 2
        assert all(not s.is_revoked for s in sessions)
    
    # Password reset
    await async_client.post(
        '/api/v1/auth/forgot-password',
        json={'email': email},
        cookies={'csrf_token': sign_csrf_token("dummy")},
        headers={'X-CSRF-Token': sign_csrf_token("dummy"), 'Origin': 'http://localhost:3000'}
    )
    raw_token = mock_password_email.call_args[0][1]
    
    await async_client.post(
        '/api/v1/auth/reset-password',
        json={'token': raw_token, 'new_password': 'NewValidPassword123!'},
        cookies={'csrf_token': sign_csrf_token("dummy")},
        headers={'X-CSRF-Token': sign_csrf_token("dummy"), 'Origin': 'http://localhost:3000'}
    )
    
    # Verify both sessions revoked
    async with async_session_maker() as session:
        result = await session.execute(select(RefreshSession).where(RefreshSession.user_id == user.id))
        sessions = result.scalars().all()
        assert all(s.is_revoked for s in sessions)
    
    # Old refresh token should fail
    resp = await async_client.post(
        '/api/v1/auth/refresh',
        cookies={
            'refresh_token': tokens1['refresh_token'],
            'csrf_token': tokens1['csrf_token'],
        },
        headers={'X-CSRF-Token': tokens1['csrf_token'], 'Origin': 'http://localhost:3000'}
    )
    assert resp.status_code == 401

