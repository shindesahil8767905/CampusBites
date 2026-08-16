"""
Authentication service.

Business logic only. No FastAPI imports.
Domain errors are raised as exceptions from app.core.exceptions.
The API layer (router) translates these to HTTP responses.

SECURITY NOTES
--------------
- Passwords, password hashes, access tokens, refresh tokens, and CSRF tokens
  are never logged at any level in this module.
- All three login failure modes (bad email, bad password, unverified) raise
  the *same* InvalidCredentialsError so the router can emit an identical 401
  without leaking which condition triggered the failure.
- The raw refresh token is returned to the caller (router) which places it
  in an HttpOnly cookie.  Only its SHA-256 hash is persisted.
"""
import logging
from sqlalchemy.ext.asyncio import AsyncSession
from datetime import datetime, timedelta, timezone
import secrets
import hashlib
from typing import Optional, Tuple

from app.schemas.user import UserCreate
from app.schemas.auth import LoginRequest
from app.repositories.user_repo import UserRepository
from app.repositories.token_repo import TokenRepository
from app.repositories.refresh_session_repo import RefreshSessionRepository
from app.repositories.password_reset_token_repo import PasswordResetTokenRepository
from app.models.user import User
from app.services.email import EmailService
from app.core.security import (
    get_password_hash,
    verify_password,
    create_access_token,
    create_refresh_token,
    hash_refresh_token,
    generate_csrf_token,
    sign_csrf_token,
)
from app.core.config import settings
from app.core.exceptions import (
    InvalidTokenError,
    EmailDispatchError,
    InvalidCredentialsError,
    AccountNotVerifiedError,
    InvalidRefreshTokenError,
    RevokedRefreshTokenError,
)

logger = logging.getLogger(__name__)


class AuthService:

    @staticmethod
    async def register_student(db: AsyncSession, user_in: UserCreate) -> None:
        """
        Register a new student.

        - Checks for duplicate email.
        - Hashes password with Argon2.
        - Creates User and EmailVerificationToken atomically (via flush; commit is caller's responsibility).
        - Dispatches verification email.
        - Raises EmailDispatchError if email cannot be dispatched (caller must rollback).

        NOTE: Duplicate email is silently swallowed here to prevent enumeration.
        The caller returns the same generic 201 response either way.
        """
        existing_user = await UserRepository.get_by_email(db, user_in.email)

        if existing_user:
            # Do NOT reveal that the email exists.
            # Return silently — caller will emit the same success response.
            return

        hashed_password = get_password_hash(user_in.password)

        user = UserRepository.create(db, user_in.email, hashed_password, user_in.phone)

        # Flush to obtain user.id without committing the transaction.
        await db.flush()

        # Generate a cryptographically secure token.
        # ONLY the SHA-256 hash is stored in the database.
        # The raw token is passed directly to the email service and then discarded.
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        expires_at = datetime.now(timezone.utc) + timedelta(
            hours=settings.EMAIL_VERIFY_TOKEN_EXPIRE_HOURS
        )

        TokenRepository.create(db, user.id, token_hash, expires_at)

        # Email dispatch happens before commit.
        # If this fails, the caller must rollback (no user or token will be committed).
        email_sent = await EmailService.send_verification_email(user.email, raw_token)

        if not email_sent:
            raise EmailDispatchError("Failed to dispatch verification email")

    @staticmethod
    async def verify_email(db: AsyncSession, token: str) -> None:
        """
        Verify a user's email address with the supplied raw token.

        - Hashes the incoming token and looks up the record by hash.
        - Validates: exists, not expired, not already used.
        - Atomically sets user.is_verified = True and token.used_at = now().

        Raises InvalidTokenError for all failure modes (generic to prevent enumeration).
        Commit is the caller's responsibility.
        """
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()

        token_record = await TokenRepository.get_by_hash(db, token_hash)

        if not token_record:
            raise InvalidTokenError()

        if token_record.used_at is not None:
            raise InvalidTokenError()

        if token_record.expires_at < datetime.now(timezone.utc):
            raise InvalidTokenError()

        # Load the associated user via the async relationship accessor.
        user = await token_record.awaitable_attrs.user

        # Mark token used and user verified in the same transaction.
        # Even if user is already verified (e.g. concurrent request), we
        # still mark the token used to prevent it from being reused.
        user.is_verified = True
        TokenRepository.mark_used(db, token_record)

    @staticmethod
    async def login(
        db: AsyncSession,
        login_in: LoginRequest,
        device_info: Optional[str] = None,
    ) -> Tuple[User, str, str, str]:
        """
        Authenticate a user and create an authenticated session.

        Parameters
        ----------
        db          : active async database session
        login_in    : validated and normalised login credentials
        device_info : optional, truncated User-Agent string for audit purposes
                      NOT used as an authentication factor

        Returns
        -------
        Tuple of (user, access_token, raw_refresh_token, signed_csrf_token)

        The caller (router) is responsible for:
        - Setting HttpOnly cookies for access_token and raw_refresh_token
        - Setting the non-HttpOnly CSRF cookie (signed_csrf_token)
        - Committing the database transaction

        Raises
        ------
        InvalidCredentialsError
            For ALL failure modes: unknown email, wrong password, or unverified
            account.  The router MUST map all three to the same generic 401.
        AccountNotVerifiedError
            Sub-case of credential failure for unverified accounts.  The router
            still maps this to the same generic 401 — raised as a distinct type
            only for internal observability (e.g. metrics), never exposed to the
            client.

        SECURITY INVARIANTS
        -------------------
        - Passwords and hashes are never logged.
        - Access tokens, refresh tokens, and CSRF tokens are never logged.
        - The raw refresh token is never written to the database; only its
          SHA-256 hash is stored in refresh_sessions.hashed_token.
        - The returned raw_refresh_token must travel only via HttpOnly cookie.
        """
        # 1. Normalisation already applied by Pydantic schema validator.
        email = login_in.email

        # 2. Look up user — generic error if not found (no enumeration).
        user = await UserRepository.get_by_email(db, email)
        if user is None:
            # Log at debug only — no email address in the message to avoid
            # sensitive data appearing in log aggregators.
            logger.debug("Login attempt for unknown email address.")
            raise InvalidCredentialsError()

        # 3. Verify password — generic error on mismatch.
        # NEVER log the plain password or hashed_password.
        if not verify_password(login_in.password, user.hashed_password):
            logger.debug("Login attempt with incorrect password for user id=%s.", user.id)
            raise InvalidCredentialsError()

        # 4. Require a verified account.
        if not user.is_verified:
            logger.debug(
                "Login attempt for unverified account id=%s. "
                "Router will return the same generic 401.",
                user.id,
            )
            raise AccountNotVerifiedError()

        # 5. Create short-lived access token.
        # Claims: sub (user UUID string), type=access, iat, exp.
        # Role and other authorisation data are NOT placed in the JWT;
        # get_current_user always queries the database for them.
        access_token = create_access_token(str(user.id))

        # 6. Create cryptographically secure refresh token.
        # The RAW token goes to the client (cookie); only the HASH is stored.
        raw_refresh_token = create_refresh_token()
        hashed = hash_refresh_token(raw_refresh_token)

        refresh_expires_at = datetime.now(timezone.utc) + timedelta(
            days=settings.REFRESH_TOKEN_EXPIRE_DAYS
        )

        # Sanitise device_info: keep only a short snippet, never store the full
        # User-Agent verbatim to limit PII in the audit log.
        safe_device_info: Optional[str] = None
        if device_info:
            safe_device_info = device_info[:200]  # hard cap

        # 7. Persist refresh session (flush only — caller commits).
        # If the flush fails, an exception propagates before the caller can
        # return a successful response, preventing half-created sessions.
        RefreshSessionRepository.create(
            db,
            user_id=user.id,
            hashed_token=hashed,
            expires_at=refresh_expires_at,
            device_info=safe_device_info,
        )
        await db.flush()

        # 8. Generate CSRF token (HMAC-signed for double-submit verification).
        # The signed token goes into the non-HttpOnly CSRF cookie.
        # It is NEVER logged.
        csrf_raw = generate_csrf_token()
        signed_csrf = sign_csrf_token(csrf_raw)

        # Return values to the router.
        # IMPORTANT: the router must NOT include access_token or raw_refresh_token
        # in the JSON response body — they must only travel via HttpOnly cookies.
        return user, access_token, raw_refresh_token, signed_csrf

    @staticmethod
    async def refresh(
        db: AsyncSession,
        raw_refresh_token: str,
        device_info: Optional[str] = None,
    ) -> Tuple[User, str, str, str]:
        """
        Rotate the refresh token, reissue access and CSRF tokens.

        - Hash the provided raw refresh token.
        - Load RefreshSession using pessimistic row-level lock (SELECT FOR UPDATE).
        - Verify session validity and user state.
        - Revoke old session.
        - Create new RefreshSession.
        - Generate new tokens.

        Raises InvalidRefreshTokenError on generic validation failure.
        Raises RevokedRefreshTokenError on reuse (router maps to the same 401).
        """
        hashed = hash_refresh_token(raw_refresh_token)

        # 1. Pessimistic row-level lock to prevent concurrent double-refresh
        session = await RefreshSessionRepository.get_by_hashed_token_for_update(db, hashed)

        if session is None:
            logger.debug("Refresh attempt with unknown token.")
            raise InvalidRefreshTokenError()

        if session.is_revoked:
            logger.warning("Revoked token reuse detected for session id=%s", session.id)
            # MVP Strategy: Reject the request, do not revoke unrelated sessions.
            raise RevokedRefreshTokenError()

        if session.expires_at < datetime.now(timezone.utc):
            logger.debug("Refresh attempt with expired session id=%s", session.id)
            raise InvalidRefreshTokenError()

        # 2. Verify associated User
        user = await session.awaitable_attrs.user
        if user is None:
            logger.debug("Refresh attempt for deleted user from session id=%s", session.id)
            raise InvalidRefreshTokenError()

        if not user.is_verified:
            logger.debug("Refresh attempt for unverified user id=%s", user.id)
            # Must remain verified to refresh tokens
            raise InvalidRefreshTokenError()

        # 3. Revoke the old session
        RefreshSessionRepository.revoke(db, session)

        # 4. Generate new tokens
        new_access_token = create_access_token(str(user.id))
        new_raw_refresh_token = create_refresh_token()
        new_hashed_refresh_token = hash_refresh_token(new_raw_refresh_token)
        
        new_refresh_expires_at = datetime.now(timezone.utc) + timedelta(
            days=settings.REFRESH_TOKEN_EXPIRE_DAYS
        )

        safe_device_info = device_info[:200] if device_info else None

        # 5. Persist the new refresh session
        RefreshSessionRepository.create(
            db,
            user_id=user.id,
            hashed_token=new_hashed_refresh_token,
            expires_at=new_refresh_expires_at,
            device_info=safe_device_info,
        )

        # 6. Flush to catch DB constraints within this transaction
        await db.flush()

        # 7. Generate new CSRF token
        new_csrf_raw = generate_csrf_token()
        new_signed_csrf = sign_csrf_token(new_csrf_raw)

        return user, new_access_token, new_raw_refresh_token, new_signed_csrf

    @staticmethod
    async def logout(
        db: AsyncSession,
        raw_refresh_token: str,
    ) -> None:
        """
        Revoke the provided refresh token.
        Safe and idempotent: does not fail if token is unknown or already revoked.
        """
        hashed = hash_refresh_token(raw_refresh_token)

        # We can use for_update to avoid concurrency races, though less critical for logout
        session = await RefreshSessionRepository.get_by_hashed_token_for_update(db, hashed)
        
        if session and not session.is_revoked:
            RefreshSessionRepository.revoke(db, session)
            await db.flush()
            logger.info("Successfully revoked refresh session id=%s", session.id)
        else:
            logger.debug("Logout called for unknown or already revoked token.")

    @staticmethod
    async def forgot_password(db: AsyncSession, email: str) -> None:
        """
        Request a password reset email.
        Always returns silently even if the email does not exist to prevent enumeration.
        """
        user = await UserRepository.get_by_email(db, email)
        if not user:
            logger.debug("Password reset requested for unknown email.")
            return

        # Invalidate previous unused tokens for this user
        await PasswordResetTokenRepository.invalidate_unused_for_user(db, user.id)

        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
        expires_at = datetime.now(timezone.utc) + timedelta(hours=1)

        PasswordResetTokenRepository.create(
            db, user_id=user.id, token_hash=token_hash, expires_at=expires_at
        )
        
        await db.flush()

        success = await EmailService.send_password_reset_email(user.email, raw_token)
        if not success:
            raise EmailDispatchError("Failed to send password reset email")

    @staticmethod
    async def reset_password(
        db: AsyncSession,
        raw_token: str,
        new_password: str
    ) -> None:
        """
        Reset user password.
        Rejects invalid, expired, or used tokens.
        On success, revokes all existing refresh sessions for the user.
        """
        token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
        
        token_record = await PasswordResetTokenRepository.get_by_hash_for_update(db, token_hash)
        if not token_record:
            raise InvalidTokenError("Invalid or expired reset token.")
            
        if token_record.used_at:
            raise InvalidTokenError("Reset token has already been used.")
            
        if token_record.expires_at < datetime.now(timezone.utc):
            raise InvalidTokenError("Reset token has expired.")

        user = await UserRepository.get_by_id_for_update(db, token_record.user_id)
        if not user:
            raise InvalidTokenError("User associated with this token no longer exists.")

        user.hashed_password = get_password_hash(new_password)
        PasswordResetTokenRepository.mark_used(db, token_record)
        await RefreshSessionRepository.revoke_all_for_user(db, user.id)
        
        await db.flush()

