"""
Email service abstraction.

SMTP implementation details are isolated here.
The auth service receives a bool result and raises EmailDispatchError on failure.

Local/test behaviour
--------------------
When SMTP_USER is empty (the default for dev/test), no real email is sent.
A log line at INFO level records that a mock dispatch occurred.
The raw token and verification URL are NEVER logged.

Production behaviour
--------------------
Set SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS in the environment.
Real SMTP delivery via aiosmtplib (to be wired when aiosmtplib is installed).
"""
import logging
import urllib.parse

from app.core.config import settings

logger = logging.getLogger(__name__)


class EmailService:

    @staticmethod
    async def send_verification_email(recipient: str, raw_token: str) -> bool:
        """
        Dispatch a verification email.

        Returns True on success, False on failure.
        Never logs the raw token or the full verification URL.
        """
        # Build the URL here so the token is contained within this method only.
        verification_url = (
            f"{settings.FRONTEND_URL}/verify-email"
            f"?token={urllib.parse.quote(raw_token, safe='')}"
        )

        # Treat placeholder credentials as dev/test mode.
        # Real delivery requires both a non-placeholder SMTP_HOST and SMTP_USER.
        _placeholder_hosts = {"smtp.mailtrap.io", "localhost", ""}
        is_dev_or_test = settings.SMTP_HOST in _placeholder_hosts or not settings.SMTP_USER

        if is_dev_or_test:
            # Safe dev/test stub: only the recipient address is logged, never the token.
            logger.info(
                "[DEV] Mock verification email dispatched to %s — no real SMTP.",
                recipient,
            )
            return True

        # ---------------------------------------------------------------
        # Production path — real SMTP delivery.
        # Requires: pip install aiosmtplib
        # ---------------------------------------------------------------
        try:
            import aiosmtplib
            from email.message import EmailMessage

            msg = EmailMessage()
            msg["From"] = settings.SMTP_USER
            msg["To"] = recipient
            msg["Subject"] = "Verify your CampusBites account"
            msg.set_content(
                f"Click the link below to verify your email address:\n\n"
                f"{verification_url}\n\n"
                f"This link expires in {settings.EMAIL_VERIFY_TOKEN_EXPIRE_HOURS} hours."
            )

            await aiosmtplib.send(
                msg,
                hostname=settings.SMTP_HOST,
                port=settings.SMTP_PORT,
                username=settings.SMTP_USER,
                password=settings.SMTP_PASS,
                start_tls=True,
            )
            return True

        except Exception:
            # Log the failure without the token or URL.
            logger.error("Failed to dispatch verification email to %s.", recipient)
            return False

    @staticmethod
    async def send_password_reset_email(recipient: str, raw_token: str) -> bool:
        """
        Dispatch a password reset email.

        Returns True on success, False on failure.
        Never logs the raw token or the full reset URL.
        """
        reset_url = (
            f"{settings.FRONTEND_URL}/reset-password"
            f"?token={urllib.parse.quote(raw_token, safe='')}"
        )

        _placeholder_hosts = {"smtp.mailtrap.io", "localhost", ""}
        is_dev_or_test = settings.SMTP_HOST in _placeholder_hosts or not settings.SMTP_USER

        if is_dev_or_test:
            logger.info(
                "[DEV] Mock password reset email dispatched to %s — no real SMTP.",
                recipient,
            )
            return True

        try:
            import aiosmtplib
            from email.message import EmailMessage

            msg = EmailMessage()
            msg["From"] = settings.SMTP_USER
            msg["To"] = recipient
            msg["Subject"] = "Reset your CampusBites password"
            msg.set_content(
                f"Click the link below to reset your password:\n\n"
                f"{reset_url}\n\n"
                f"If you did not request a password reset, you can safely ignore this email.\n"
                f"This link expires in 1 hour."
            )

            await aiosmtplib.send(
                msg,
                hostname=settings.SMTP_HOST,
                port=settings.SMTP_PORT,
                username=settings.SMTP_USER,
                password=settings.SMTP_PASS,
                start_tls=True,
            )
            return True

        except Exception:
            logger.error("Failed to dispatch password reset email to %s.", recipient)
            return False
