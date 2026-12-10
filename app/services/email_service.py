"""Email delivery service supporting SMTP in production and safe console/test sink locally."""

from __future__ import annotations

import logging
import smtplib
import threading
import time
from email.message import EmailMessage
from typing import Any

import httpx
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
    def _send_via_https_api(
        *,
        to_email: str,
        subject: str,
        body_text: str,
        mail_from: str,
    ) -> bool:
        """Send via HTTPS (port 443) for cloud hosts like Render Free Tier that block SMTP ports."""
        brevo_key = (current_app.config.get("BREVO_API_KEY") or "").strip()
        resend_key = (current_app.config.get("RESEND_API_KEY") or "").strip()
        webhook_url = (current_app.config.get("EMAIL_WEBHOOK_URL") or "").strip()
        webhook_secret = (current_app.config.get("EMAIL_WEBHOOK_SECRET") or "").strip()

        if brevo_key:
            try:
                resp = httpx.post(
                    "https://api.brevo.com/v3/smtp/email",
                    headers={"api-key": brevo_key, "Content-Type": "application/json", "Accept": "application/json"},
                    json={
                        "sender": {"name": "TrustVault", "email": mail_from},
                        "to": [{"email": to_email}],
                        "subject": subject,
                        "textContent": body_text,
                    },
                    timeout=15.0,
                    trust_env=False,
                )
                if 200 <= resp.status_code < 300:
                    return True
                logger.error("Brevo API delivery failed (%s): %s", resp.status_code, resp.text[:300])
            except Exception as exc:
                logger.error("Brevo API request failed for %s: %s", to_email, exc)
            raise EmailDeliveryError("Unable to deliver verification email via Brevo API.")

        if resend_key:
            try:
                resp = httpx.post(
                    "https://api.resend.com/emails",
                    headers={"Authorization": f"Bearer {resend_key}", "Content-Type": "application/json"},
                    json={"from": mail_from, "to": [to_email], "subject": subject, "text": body_text},
                    timeout=15.0,
                    trust_env=False,
                )
                if 200 <= resp.status_code < 300:
                    return True
                logger.error("Resend API delivery failed (%s): %s", resp.status_code, resp.text[:300])
            except Exception as exc:
                logger.error("Resend API request failed for %s: %s", to_email, exc)
            raise EmailDeliveryError("Unable to deliver verification email via Resend API.")

        if webhook_url:
            try:
                payload: dict[str, Any] = {"to": to_email, "subject": subject, "body": body_text}
                if webhook_secret:
                    payload["secret"] = webhook_secret
                resp = httpx.post(
                    webhook_url,
                    json=payload,
                    follow_redirects=True,
                    timeout=15.0,
                    trust_env=False,
                )
                if 200 <= resp.status_code < 300:
                    body_lower = (resp.text or "").strip().lower()
                    if body_lower in {"unauthorized", "forbidden", "invalid secret", "error"} or body_lower.startswith("error:"):
                        logger.error("Email webhook rejected request (%s): %s", resp.status_code, resp.text[:300])
                    else:
                        return True
                else:
                    logger.error("Email webhook delivery failed (%s): %s", resp.status_code, resp.text[:300])
            except Exception as exc:
                logger.error("Email webhook request failed for %s: %s", to_email, exc)
            raise EmailDeliveryError("Unable to deliver verification email via email webhook.")

        return False

    @staticmethod
    def send_email(
        *,
        to_email: str,
        subject: str,
        body_text: str,
        otp_code: str | None = None,
        purpose: str | None = None,
    ) -> None:
        """Send an email via HTTPS API (if configured), SMTP, or safe dev/test sink."""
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

        if EmailService._send_via_https_api(
            to_email=to_email,
            subject=subject,
            body_text=body_text,
            mail_from=mail_from,
        ):
            return

        if not smtp_host:
            if app_env == "production":
                raise EmailDeliveryError(
                    "Email delivery is not configured for production (set BREVO_API_KEY, RESEND_API_KEY, EMAIL_WEBHOOK_URL, or SMTP_HOST)."
                )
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
                if smtp_port == 465:
                    with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=10) as server:
                        if smtp_user and smtp_password:
                            server.login(smtp_user, smtp_password)
                        server.send_message(msg)
                else:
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
