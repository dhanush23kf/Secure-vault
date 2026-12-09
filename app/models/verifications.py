"""Email OTP verification and organisational password recovery request models."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any


def generate_six_digit_otp() -> str:
    """Generate a cryptographically random 6-digit numeric OTP."""
    return f"{secrets.randbelow(1000000):06d}"


def hash_otp(otp: str, secret_key: str, *, purpose: str, user_id: str) -> str:
    """Hash a 6-digit OTP using HMAC-SHA256 bound to purpose and user_id."""
    msg = f"{purpose}:{user_id}:{otp.strip()}".encode("utf-8")
    return hmac.new(secret_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def mask_email(email: str) -> str:
    """Mask an email address for UI display (e.g. a***e@example.com)."""
    if not email or "@" not in email:
        return "***"
    local, domain = email.split("@", 1)
    if len(local) <= 2:
        masked_local = local[0] + "*" * max(1, len(local) - 1)
    else:
        masked_local = local[0] + "*" * (len(local) - 2) + local[-1]
    return f"{masked_local}@{domain}"


def new_email_verification_doc(
    *,
    user_id: str,
    normalized_email: str,
    purpose: str,
    otp_hash: str,
    expiry_seconds: int = 300,
) -> dict[str, Any]:
    """Create a MongoDB OTP verification record (never stores plaintext OTP)."""
    now = datetime.now(timezone.utc)
    return {
        "_id": str(uuid.uuid4()),
        "user_id": user_id,
        "normalized_email": normalized_email,
        "purpose": purpose,  # "email_verification" | "password_reset" | "admin_recovery"
        "otp_hash": otp_hash,
        "expires_at": now + timedelta(seconds=expiry_seconds),
        "attempts": 0,
        "last_sent_at": now,
        "verified_at": None,
        "invalidated_at": None,
        "created_at": now,
    }


def new_org_password_request_doc(
    *,
    organisation_id: str,
    user_id: str,
    username: str,
    email: str,
    reason: str = "",
) -> dict[str, Any]:
    """Create a password assistance request for an organisational user."""
    now = datetime.now(timezone.utc)
    return {
        "_id": str(uuid.uuid4()),
        "organisation_id": organisation_id,
        "user_id": user_id,
        "username": username,
        "email": email,
        "reason": reason.strip()[:300],
        "status": "pending",
        "created_at": now,
        "resolved_at": None,
        "resolved_by": None,
    }
