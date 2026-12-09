"""Email OTP generation, HMAC hashing, atomic verification, and cooldown limits."""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any

from flask import current_app
from pymongo import ReturnDocument

from app.extensions import db_manager, get_db
from app.models.verifications import (
    generate_six_digit_otp,
    hash_otp,
    new_email_verification_doc,
)
from app.security.rate_limit import (
    check_rate_limit,
    clear_rate_limit,
    record_failed_attempt,
    reset_rate_limit_window,
)
from app.services.email_service import EmailService

_MOCK_OTP_LOCK = threading.Lock()


class OtpError(ValueError):
    """Raised when OTP issuance or verification fails."""

    def __init__(self, message: str, status_code: int = 400, retry_after: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retry_after = retry_after


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class OtpService:
    """Manages 6-digit email OTP verification with hashed storage and atomic single-use consumption."""

    @staticmethod
    def issue_otp(
        *,
        user: dict[str, Any],
        purpose: str,
        enforce_cooldown: bool = True,
    ) -> dict[str, Any]:
        """Invalidate prior OTPs, enforce atomic cooldown, generate hashed 6-digit OTP, and send email."""
        db = get_db()
        user_id = str(user["_id"])
        norm_email = user["normalized_email"]
        now = datetime.now(timezone.utc)

        cooldown_seconds = int(current_app.config.get("OTP_RESEND_COOLDOWN_SECONDS", 60))
        expiry_seconds = int(current_app.config.get("OTP_EXPIRY_SECONDS", 300))

        # Rate-limit total OTP requests per email (max 10 per 15 mins)
        allowed, retry_after = check_rate_limit(
            f"otp:req:{purpose}:{norm_email}",
            max_attempts=10,
            window_seconds=900,
            increment=True,
        )
        if not allowed:
            raise OtpError(
                "Too many verification code requests. Please wait before trying again.",
                status_code=429,
                retry_after=retry_after,
            )

        cooldown_key = f"otp:cooldown:{purpose}:{norm_email}"
        if enforce_cooldown:
            cd_allowed, cd_retry = check_rate_limit(
                cooldown_key,
                max_attempts=1,
                window_seconds=cooldown_seconds,
                increment=True,
            )
            if not cd_allowed:
                raise OtpError(
                    f"Please wait {cd_retry} seconds before requesting a new code.",
                    status_code=429,
                    retry_after=cd_retry,
                )
        else:
            reset_rate_limit_window(cooldown_key, window_seconds=cooldown_seconds)

        # Invalidate any unverified prior OTPs for this user and purpose
        db.email_verifications.update_many(
            {
                "user_id": user_id,
                "purpose": purpose,
                "verified_at": None,
                "invalidated_at": None,
            },
            {"$set": {"invalidated_at": now}},
        )

        otp_code = generate_six_digit_otp()
        otp_digest = hash_otp(
            otp_code,
            current_app.config["SECRET_KEY"],
            purpose=purpose,
            user_id=user_id,
        )
        verif_doc = new_email_verification_doc(
            user_id=user_id,
            normalized_email=norm_email,
            purpose=purpose,
            otp_hash=otp_digest,
            expiry_seconds=expiry_seconds,
        )
        db.email_verifications.insert_one(verif_doc)

        try:
            EmailService.send_otp_email(
                to_email=user["email"],
                name=user["name"],
                otp_code=otp_code,
                purpose=purpose,
            )
        except Exception:
            # Clean up undelivered pending OTP and release cooldown so retry is not blocked
            db.email_verifications.delete_one({"_id": verif_doc["_id"]})
            clear_rate_limit(cooldown_key)
            raise
        return verif_doc

    @staticmethod
    def _verify_otp_atomic(
        *,
        user: dict[str, Any],
        purpose: str,
        otp_code: str,
    ) -> dict[str, Any]:
        clean_otp = (otp_code or "").strip()
        if len(clean_otp) != 6 or not clean_otp.isdigit():
            raise OtpError("Enter the 6-digit numeric verification code.", status_code=400)

        db = get_db()
        user_id = str(user["_id"])
        norm_email = user["normalized_email"]
        max_attempts = int(current_app.config.get("OTP_MAX_ATTEMPTS", 5))

        allowed, retry_after = check_rate_limit(
            f"otp:verify:{purpose}:{norm_email}",
            max_attempts=15,
            window_seconds=900,
            increment=False,
        )
        if not allowed:
            raise OtpError(
                "Too many failed verification attempts. Please wait before trying again.",
                status_code=429,
                retry_after=retry_after,
            )

        now = datetime.now(timezone.utc)
        expected_hash = hash_otp(
            clean_otp,
            current_app.config["SECRET_KEY"],
            purpose=purpose,
            user_id=user_id,
        )

        # Single atomic consume: only ONE concurrent request can ever match & set verified_at
        consumed = db.email_verifications.find_one_and_update(
            {
                "user_id": user_id,
                "purpose": purpose,
                "otp_hash": expected_hash,
                "verified_at": None,
                "invalidated_at": None,
                "expires_at": {"$gt": now},
                "attempts": {"$lt": max_attempts},
            },
            {"$set": {"verified_at": now}},
            sort=[("created_at", -1)],
            return_document=ReturnDocument.AFTER,
        )

        if consumed is not None:
            db.email_verifications.update_many(
                {
                    "user_id": user_id,
                    "purpose": purpose,
                    "_id": {"$ne": consumed["_id"]},
                    "invalidated_at": None,
                },
                {"$set": {"invalidated_at": now}},
            )
            return consumed

        # Atomic consume returned None -> inspect active record to return precise safe failure
        record = db.email_verifications.find_one(
            {
                "user_id": user_id,
                "purpose": purpose,
                "verified_at": None,
                "invalidated_at": None,
            },
            sort=[("created_at", -1)],
        )
        if record is None:
            raise OtpError("Invalid or expired verification code. Please request a new code.", status_code=400)

        expires_at = _as_utc(record.get("expires_at"))
        if expires_at is None or expires_at <= now:
            db.email_verifications.update_one(
                {"_id": record["_id"], "verified_at": None},
                {"$set": {"invalidated_at": now}},
            )
            raise OtpError("Verification code has expired. Please request a new code.", status_code=400)

        # Wrong OTP -> atomically increment attempts
        updated = db.email_verifications.find_one_and_update(
            {
                "_id": record["_id"],
                "verified_at": None,
                "invalidated_at": None,
                "attempts": {"$lt": max_attempts},
            },
            {"$inc": {"attempts": 1}},
            return_document=ReturnDocument.AFTER,
        )
        record_failed_attempt(
            f"otp:verify:{purpose}:{norm_email}",
            max_attempts=15,
            window_seconds=900,
        )
        if updated is None or int(updated.get("attempts", max_attempts)) >= max_attempts:
            db.email_verifications.update_one(
                {"_id": record["_id"], "verified_at": None},
                {"$set": {"invalidated_at": now}},
            )
            raise OtpError(
                "Maximum verification attempts exceeded. Please request a new code.",
                status_code=429,
            )

        remaining = max(0, max_attempts - int(updated["attempts"]))
        raise OtpError(
            f"Invalid verification code. {remaining} attempt(s) remaining.",
            status_code=400,
        )

    @staticmethod
    def verify_otp(
        *,
        user: dict[str, Any],
        purpose: str,
        otp_code: str,
    ) -> dict[str, Any]:
        """Atomically validate and consume a 6-digit OTP."""
        if db_manager.is_mock:
            with _MOCK_OTP_LOCK:
                return OtpService._verify_otp_atomic(user=user, purpose=purpose, otp_code=otp_code)
        return OtpService._verify_otp_atomic(user=user, purpose=purpose, otp_code=otp_code)
