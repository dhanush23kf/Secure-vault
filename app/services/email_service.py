"""Email delivery service supporting SMTP in production and safe console/test sink locally."""

from __future__ import annotations

import logging
import smtplib
import threading
import time
from email.message import EmailMessage
from typing import Any

from flask import current_app

logger = logging.getLogger(__name__)
_OUTBOX_LOCK = threading.Lock()
_TEST_OUTBOX: list[dict[str, Any]] = []


class EmailDeliveryError(RuntimeError):
    """Raised when email delivery fails or SMTP is unconfigured in production."""


class EmailService:
    """Sends transactional security emails (OTPs, password resets, security notices)."""

    @staticmethod
    def clear_test_outbox() -> None:
        with _OUTBOX_LOCK:
            _TEST_OUTBOX.clear()

    @staticmethod
    def get_test_outbox() -> list[dict[str, Any]]:
        with _OUTBOX_LOCK:
            return list(_TEST_OUTBOX)

    @staticmethod
    def send_email(
        *,
        to_email: str,
        subject: str,
        body_text: str,
        otp_code: str | None = None,
        purpose: str | None = None,
    ) -> None:
        """Send an email via configured SMTP, or route to test/dev sink."""
        smtp_host = current_app.config.get("SMTP_HOST", "")
        mail_from = current_app.config.get("MAIL_FROM", "no-reply@trustvault.local")
        is_testing = bool(current_app.config.get("TESTING"))
        app_env = current_app.config.get("APP_ENV", "development")

        if is_testing:
            with _OUTBOX_LOCK:
                _TEST_OUTBOX.append(
                    {
                        "to": to_email,
                        "subject": subject,
                        "body": body_text,
                        "otp": otp_code,
                        "purpose": purpose,
                    }
                )
            return

        if not smtp_host:
            if app_env == "production":
                raise EmailDeliveryError("SMTP_HOST must be configured in production for email delivery.")
            # Local development fallback: log securely to server console without returning OTP to HTTP client
            logger.info(
                "[DEV EMAIL OUTBOX] To=%s | Subject=%s | Purpose=%s | OTP=%s",
                to_email,
                subject,
                purpose or "notice",
                otp_code or "N/A",
            )
            return

        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = mail_from
        msg["To"] = to_email
        msg.set_content(body_text)

        smtp_port = int(current_app.config.get("SMTP_PORT", 587))
        smtp_user = current_app.config.get("SMTP_USER", "")
        smtp_password = current_app.config.get("SMTP_PASSWORD", "")
        use_tls = bool(current_app.config.get("SMTP_USE_TLS", True))

        last_exc: Exception | None = None
        for attempt in range(2):
            try:
                with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
                    if use_tls:
                        server.starttls()
                    if smtp_user and smtp_password:
                        server.login(smtp_user, smtp_password)
                    server.send_message(msg)
                return
            except (smtplib.SMTPServerDisconnected, TimeoutError, OSError) as exc:
                last_exc = exc
                if attempt == 0:
                    time.sleep(0.4)
                    continue
                break
            except Exception as exc:
                last_exc = exc
                break

        logger.error("SMTP delivery failed for %s: %s", to_email, last_exc)
        raise EmailDeliveryError("Unable to deliver verification email.") from last_exc

    @staticmethod
    def send_otp_email(*, to_email: str, name: str, otp_code: str, purpose: str) -> None:
        """Send a 6-digit verification or password-reset OTP email."""
        expiry_minutes = max(1, int(current_app.config.get("OTP_EXPIRY_SECONDS", 300)) // 60)
        if purpose == "password_reset":
            subject = "TrustVault Password Recovery Code"
            intro = "Use the 6-digit security code below to reset your TrustVault password."
        elif purpose == "admin_recovery":
            subject = "TrustVault Administrator Recovery Code"
            intro = "Use the 6-digit security code below to verify administrator account recovery."
        else:
            subject = "Verify your TrustVault email address"
            intro = "Use the 6-digit verification code below to activate your TrustVault account."

        body = (
            f"Hello {name},\n\n"
            f"{intro}\n\n"
            f"Verification code: {otp_code}\n\n"
            f"This code expires in {expiry_minutes} minutes. Never share this code with anyone.\n"
            f"If you did not request this, you can safely ignore this email.\n"
        )
        EmailService.send_email(
            to_email=to_email,
            subject=subject,
            body_text=body,
            otp_code=otp_code,
            purpose=purpose,
        )

    @staticmethod
    def send_security_notice(*, to_email: str, name: str, subject: str, message: str) -> None:
        """Send an account security notification email."""
        body = f"Hello {name},\n\n{message}\n\nIf you did not perform this action, contact support immediately.\n"
        EmailService.send_email(
            to_email=to_email,
            subject=subject,
            body_text=body,
            purpose="security_notice",
        )
