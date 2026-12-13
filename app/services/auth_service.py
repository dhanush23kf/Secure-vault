"""Authentication, OTP verification, password recovery, and user lookup services."""

from __future__ import annotations

import hashlib
import hmac
import re
from datetime import datetime, timezone
from typing import Any

from email_validator import EmailNotValidError, validate_email
from flask import current_app
from pymongo.errors import DuplicateKeyError

from app.extensions import get_db
from app.models.users import (
    is_admin_role,
    is_super_admin,
    new_user_doc,
    normalize_email,
    normalize_username,
    serialize_user,
)
from app.models.verifications import mask_email, new_org_password_request_doc
from app.security.passwords import (
    hash_password,
    needs_rehash,
    validate_password_strength,
    verify_password,
)
from app.security.rate_limit import (
    check_rate_limit,
    clear_rate_limit,
    record_failed_attempt,
)
from app.services.audit_service import AuditService
from app.services.email_service import EmailService
from app.services.otp_service import OtpError, OtpService
from app.services.session_service import SessionService


class ValidationError(ValueError):
    """Raised when input validation fails."""


class DuplicateOrgError(ValidationError):
    """Raised when attempting to register an already-existing Company ID."""


class AuthenticationError(Exception):
    """Raised on failed authentication (generic user-facing message)."""


class EmailNotVerifiedError(AuthenticationError):
    """Raised when a pending personal user attempts login before OTP verification."""

    def __init__(self, email: str, masked: str) -> None:
        super().__init__("Please verify your email address before signing in.")
        self.email = email
        self.masked_email = masked


class RateLimitError(Exception):
    """Raised when login rate limit is exceeded."""

    def __init__(self, message: str, retry_after: int) -> None:
        super().__init__(message)
        self.retry_after = retry_after


_DUMMY_HASH = hash_password("TrustVault!Dummy99#Timing")


class AuthService:
    """Handles personal registration + OTP, admin login, org login, and recovery."""

    @staticmethod
    def register_user(
        *,
        name: str,
        email: str,
        password: str,
        confirm_password: str,
    ) -> dict[str, Any]:
        """Register a pending personal user account and send a 6-digit verification OTP."""
        clean_name = (name or "").strip()
        if len(clean_name) < 2 or len(clean_name) > 100:
            raise ValidationError("Full name must be between 2 and 100 characters.")

        raw_email = (email or "").strip()
        try:
            email_info = validate_email(raw_email, check_deliverability=False)
            canonical_email = email_info.normalized
        except EmailNotValidError as exc:
            raise ValidationError(f"Invalid email address: {exc}") from exc

        if password != confirm_password:
            raise ValidationError("Password and confirmation password do not match.")

        pw_errors = validate_password_strength(password)
        if pw_errors:
            raise ValidationError(" ".join(pw_errors))

        db = get_db()
        norm_email = normalize_email(canonical_email)
        existing = db.users.find_one({"normalized_email": norm_email})
        if existing is not None:
            if existing.get("status") == "pending_verification" and not existing.get("email_verified", False):
                # Allow completing unverified pending registration cleanly via fresh OTP
                OtpService.issue_otp(user=existing, purpose="email_verification", enforce_cooldown=True)
                res = serialize_user(existing)
                res["masked_email"] = mask_email(canonical_email)
                return res
            # Generic message avoids enumerating whether an email is already registered
            raise ValidationError("Unable to complete registration with the provided details.")

        password_hash = hash_password(password)
        # Never accept role or status from user input; force standard personal user pending OTP
        user_doc = new_user_doc(
            name=clean_name,
            email=canonical_email,
            password_hash=password_hash,
            role="user",
            account_type="individual_user",
            status="pending_verification",
            email_verified=False,
            must_change_password=False,
        )

        def _insert_user(session: Any | None) -> dict[str, Any]:
            try:
                db.users.insert_one(user_doc, session=session)
            except DuplicateKeyError as exc:
                raise ValidationError("Unable to complete registration with the provided details.") from exc
            return user_doc

        def _audit_payload(created: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": created,
                "action": "register",
                "outcome": "success",
                "target_user_id": str(created["_id"]),
                "metadata": {"role": "user", "account_type": "individual_user", "status": "pending_verification"},
            }

        def _rollback(created: dict[str, Any]) -> None:
            db.users.delete_one({"_id": created["_id"]})

        created_user = AuditService.execute_audited_operation(
            business_fn=_insert_user,
            audit_builder=_audit_payload,
            rollback_fn=_rollback,
        )

        OtpService.issue_otp(user=created_user, purpose="email_verification", enforce_cooldown=False)

        payload = serialize_user(created_user)
        payload["masked_email"] = mask_email(canonical_email)
        return payload

    @staticmethod
    def register_admin_with_organisation(
        *,
        organisation_name: str,
        organisation_code: str,
        name: str,
        username: str,
        email: str,
        password: str,
        confirm_password: str,
    ) -> dict[str, Any]:
        """Create a brand-new isolated Organisation and its initial organisation_admin + send OTP.

        Security boundary:
        - Can only create a NEW organisation (duplicate Company ID is rejected with 409).
        - Forces role='organisation_admin' scoped strictly to the new organisation (never super_admin).
        - Requires 6-digit Email OTP verification before account activation.
        """
        from app.models.organisations import new_organisation_doc, normalize_org_code

        clean_org_name = (organisation_name or "").strip()
        clean_org_code = normalize_org_code(organisation_code)
        if len(clean_org_name) < 2 or len(clean_org_name) > 120:
            raise ValidationError("Company name must be between 2 and 120 characters.")
        if len(clean_org_code) < 2 or len(clean_org_code) > 32:
            raise ValidationError("Company ID must be between 2 and 32 alphanumeric characters.")

        clean_name = (name or "").strip()
        if len(clean_name) < 2 or len(clean_name) > 100:
            raise ValidationError("Admin full name must be between 2 and 100 characters.")

        clean_username = (username or "").strip()
        if not re.match(r"^[A-Za-z0-9_.-]{3,40}$", clean_username):
            raise ValidationError("Username must be 3-40 characters (letters, numbers, _, ., -).")
        norm_username = normalize_username(clean_username)

        try:
            email_info = validate_email((email or "").strip(), check_deliverability=False)
            canonical_email = email_info.normalized
        except EmailNotValidError as exc:
            raise ValidationError(f"Invalid email address: {exc}") from exc

        if password != confirm_password:
            raise ValidationError("Password and confirmation password do not match.")
        pw_errors = validate_password_strength(password)
        if pw_errors:
            raise ValidationError(" ".join(pw_errors))

        db = get_db()
        norm_email = normalize_email(canonical_email)
        existing_org = db.organisations.find_one({"organisation_code": clean_org_code})
        if existing_org is not None:
            existing_pending_admin = db.users.find_one(
                {
                    "organisation_id": str(existing_org["_id"]),
                    "normalized_email": norm_email,
                    "role": "organisation_admin",
                    "status": "pending_verification",
                    "email_verified": False,
                }
            )
            if existing_pending_admin is not None:
                OtpService.issue_otp(user=existing_pending_admin, purpose="email_verification", enforce_cooldown=True)
                payload = serialize_user(existing_pending_admin, organisation_name=existing_org["organisation_name"])
                payload["masked_email"] = mask_email(canonical_email)
                return payload
            raise DuplicateOrgError("This Company ID is already registered. Ask your company admin for an account.")
        if db.users.find_one({"normalized_email": norm_email}, {"_id": 1}) is not None:
            raise ValidationError("Unable to complete registration with the provided email.")
        if db.users.find_one({"normalized_username": norm_username}, {"_id": 1}) is not None:
            raise ValidationError("This username is already taken.")

        org_doc = new_organisation_doc(
            organisation_name=clean_org_name,
            organisation_code=clean_org_code,
        )
        admin_doc = new_user_doc(
            name=clean_name,
            email=canonical_email,
            password_hash=hash_password(password),
            role="organisation_admin",
            account_type="organisation_admin",
            username=clean_username,
            organisation_id=str(org_doc["_id"]),
            status="pending_verification",
            email_verified=False,
            must_change_password=False,
        )

        def _provision(session: Any | None) -> dict[str, Any]:
            db.organisations.insert_one(org_doc, session=session)
            db.users.insert_one(admin_doc, session=session)
            return admin_doc

        def _audit(created: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": created,
                "action": "admin_org_registered",
                "outcome": "success",
                "target_user_id": str(created["_id"]),
                "metadata": {
                    "role": "organisation_admin",
                    "organisation_id": str(org_doc["_id"]),
                    "organisation_code": clean_org_code,
                },
            }

        def _rollback(created: dict[str, Any]) -> None:
            db.users.delete_one({"_id": created["_id"]})
            db.organisations.delete_one({"_id": org_doc["_id"]})

        created_admin = AuditService.execute_audited_operation(
            business_fn=_provision,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        OtpService.issue_otp(user=created_admin, purpose="email_verification", enforce_cooldown=False)
        payload = serialize_user(created_admin, organisation_name=clean_org_name)
        payload["masked_email"] = mask_email(canonical_email)
        return payload

    @staticmethod
    def resend_registration_otp(*, email: str) -> str:
        """Resend verification OTP for a pending personal account respecting cooldown."""
        norm_email = normalize_email(email or "")
        db = get_db()
        user = db.users.find_one({"normalized_email": norm_email}) if norm_email else None
        if user is None or user.get("email_verified", False) or user.get("status") != "pending_verification":
            # Avoid confirming account status publicly
            return mask_email(email or "")
        OtpService.issue_otp(user=user, purpose="email_verification", enforce_cooldown=True)
        return mask_email(user["email"])

    @staticmethod
    def verify_registration_otp(
        *,
        email: str,
        otp_code: str,
        ip_address: str = "unknown",
        issue_session: bool = True,
    ) -> tuple[dict[str, Any], str | None, dict[str, Any] | None]:
        """Verify 6-digit OTP, activate account, and optionally issue an authenticated session."""
        norm_email = normalize_email(email or "")
        if not norm_email:
            raise OtpError("Email address is required.", status_code=400)

        db = get_db()
        user = db.users.find_one({"normalized_email": norm_email})
        if user is None or user.get("status") != "pending_verification":
            raise OtpError("Invalid or expired verification request.", status_code=400)

        OtpService.verify_otp(user=user, purpose="email_verification", otp_code=otp_code)

        now = datetime.now(timezone.utc)

        def _activate(session: Any | None) -> dict[str, Any]:
            db.users.update_one(
                {"_id": user["_id"]},
                {"$set": {"email_verified": True, "status": "active", "updated_at": now}},
                session=session,
            )
            updated = db.users.find_one({"_id": user["_id"]}, session=session)
            assert updated is not None
            return updated

        def _audit(activated: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": activated,
                "action": "email_verified",
                "outcome": "success",
                "target_user_id": str(activated["_id"]),
                "metadata": {"ip_address": ip_address},
            }

        def _rollback(_: dict[str, Any]) -> None:
            db.users.update_one(
                {"_id": user["_id"]},
                {"$set": {"email_verified": False, "status": "pending_verification"}},
            )

        activated_user = AuditService.execute_audited_operation(
            business_fn=_activate,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )

        if not issue_session:
            return activated_user, None, None

        raw_token, session_doc = SessionService.create_session(
            user_id=str(activated_user["_id"]),
            remember_me=False,
            organisation_id=activated_user.get("organisation_id"),
            account_type=activated_user.get("account_type"),
        )
        return activated_user, raw_token, session_doc

    @staticmethod
    def _check_and_enforce_rate_limit(keys: list[str], *, norm_ident: str, ip_address: str) -> tuple[int, int]:
        max_attempts = int(current_app.config["LOGIN_RATE_LIMIT_MAX_ATTEMPTS"])
        window_seconds = int(current_app.config["LOGIN_RATE_LIMIT_WINDOW_SECONDS"])
        for rl_key in keys:
            allowed, retry_after = check_rate_limit(
                rl_key,
                max_attempts=max_attempts,
                window_seconds=window_seconds,
                increment=False,
            )
            if not allowed:
                AuditService.record_event(
                    actor=None,
                    action="login_failed",
                    outcome="denied",
                    fallback_email=norm_ident or None,
                    metadata={"reason": "rate_limited", "ip_address": ip_address},
                )
                raise RateLimitError(
                    "Too many failed login attempts. Please wait before trying again.",
                    retry_after=retry_after,
                )
        return max_attempts, window_seconds

    @staticmethod
    def login_user(
        *,
        email: str | None = None,
        username: str | None = None,
        password: str,
        ip_address: str,
        portal: str = "personal",  # "personal" | "organisation" | "admin" | "unified"
        remember_me: bool = False,
        previous_session_id: str | None = None,
    ) -> tuple[dict[str, Any], str, dict[str, Any]]:
        """Authenticate personal, organisational, or administrator credentials."""
        ident = (username if portal == "organisation" else (email or username)) or ""
        norm_ident = ident.strip().lower()
        ip_key = f"login:ip:{ip_address or 'unknown'}"
        ident_key = f"login:{portal}:{norm_ident or 'empty'}"

        max_attempts, window_seconds = AuthService._check_and_enforce_rate_limit(
            [ip_key, ident_key],
            norm_ident=norm_ident,
            ip_address=ip_address,
        )

        db = get_db()
        user: dict[str, Any] | None = None
        if norm_ident:
            if portal in {"admin", "organisation", "unified"}:
                user = db.users.find_one(
                    {"$or": [{"normalized_email": norm_ident}, {"normalized_username": norm_ident}]}
                )
            else:
                user = db.users.find_one({"normalized_email": norm_ident})

        if user is None:
            verify_password(_DUMMY_HASH, password or "wrong")
            record_failed_attempt(ip_key, max_attempts=max_attempts, window_seconds=window_seconds)
            record_failed_attempt(ident_key, max_attempts=max_attempts, window_seconds=window_seconds)
            AuditService.record_event(
                actor=None,
                action="login_failed",
                outcome="failure",
                fallback_email=norm_ident or None,
                metadata={"reason": "invalid_credentials", "portal": portal, "ip_address": ip_address},
            )
            raise AuthenticationError("Invalid credentials.")

        # Check password before portal/account status checks to prevent account enumeration
        if not verify_password(user.get("password_hash", ""), password or ""):
            record_failed_attempt(ip_key, max_attempts=max_attempts, window_seconds=window_seconds)
            record_failed_attempt(ident_key, max_attempts=max_attempts, window_seconds=window_seconds)
            AuditService.record_event(
                actor=user,
                action="login_failed",
                outcome="failure",
                target_user_id=str(user["_id"]),
                metadata={"reason": "invalid_credentials", "portal": portal, "ip_address": ip_address},
            )
            raise AuthenticationError("Invalid credentials.")

        # Portal & role enforcement
        if portal == "unified":
            pass
        elif portal == "admin":
            if not is_admin_role(user):
                record_failed_attempt(ip_key, max_attempts=max_attempts, window_seconds=window_seconds)
                AuditService.record_event(
                    actor=user,
                    action="login_failed",
                    outcome="denied",
                    target_user_id=str(user["_id"]),
                    metadata={"reason": "non_admin_portal_attempt", "portal": portal, "ip_address": ip_address},
                )
                raise AuthenticationError("Invalid administrator credentials.")
        elif portal == "organisation":
            if user.get("account_type") not in {"organisation_user", "organisation_admin"}:
                raise AuthenticationError("Invalid organisation credentials.")
        else:
            if user.get("account_type") not in {"individual_user", None} and user.get("role") != "user":
                # Keep personal portal scoped to personal accounts (and admin/user tests if email matches)
                if user.get("account_type") == "organisation_user":
                    raise AuthenticationError("Use the Organisation Account tab to sign in with your username.")

        # Pending email verification check (only after password succeeds to prevent enumeration!)
        if user.get("status") == "pending_verification" or not bool(user.get("email_verified", True)):
            AuditService.record_event(
                actor=user,
                action="login_failed",
                outcome="denied",
                target_user_id=str(user["_id"]),
                metadata={"reason": "email_not_verified", "ip_address": ip_address},
            )
            raise EmailNotVerifiedError(user["email"], mask_email(user["email"]))

        if user.get("status") != "active":
            AuditService.record_event(
                actor=user,
                action="login_failed",
                outcome="denied",
                target_user_id=str(user["_id"]),
                metadata={"reason": f"account_{user.get('status')}", "ip_address": ip_address},
            )
            raise AuthenticationError("Account is inactive or suspended. Contact your administrator.")

        org_id = user.get("organisation_id")
        if org_id:
            org = db.organisations.find_one({"_id": org_id})
            if org is None or org.get("status") != "active":
                raise AuthenticationError("Organisation is inactive or suspended.")

        if needs_rehash(user["password_hash"]):
            db.users.update_one(
                {"_id": user["_id"]},
                {"$set": {"password_hash": hash_password(password), "updated_at": datetime.now(timezone.utc)}},
            )

        clear_rate_limit(ident_key)
        clear_rate_limit(ip_key)

        raw_token, session_doc = SessionService.rotate_session(
            user_id=str(user["_id"]),
            previous_session_id=previous_session_id,
            remember_me=remember_me,
            organisation_id=org_id,
            account_type=user.get("account_type"),
        )

        try:
            AuditService.record_event(
                actor=user,
                action="login_success",
                outcome="success",
                target_user_id=str(user["_id"]),
                metadata={
                    "ip_address": ip_address,
                    "session_id": str(session_doc["_id"]),
                    "portal": portal,
                    "organisation_id": org_id,
                    "remember_me": remember_me,
                },
            )
        except Exception:
            SessionService.revoke_session_by_id(str(session_doc["_id"]))
            raise

        return user, raw_token, session_doc

    @staticmethod
    def change_required_password(
        *,
        user: dict[str, Any],
        current_password: str,
        new_password: str,
        confirm_password: str,
        current_session_id: str | None = None,
    ) -> tuple[dict[str, Any], str, dict[str, Any]]:
        """Complete mandatory temporary-password rotation on first login."""
        if not verify_password(user.get("password_hash", ""), current_password or ""):
            raise ValidationError("Current temporary password is incorrect.")
        if new_password != confirm_password:
            raise ValidationError("New password and confirmation do not match.")
        if new_password == current_password:
            raise ValidationError("New password must differ from your temporary password.")

        pw_errors = validate_password_strength(new_password)
        if pw_errors:
            raise ValidationError(" ".join(pw_errors))

        db = get_db()
        user_id = str(user["_id"])
        now = datetime.now(timezone.utc)
        prev_hash = user["password_hash"]
        prev_flag = bool(user.get("must_change_password", False))

        def _update(session: Any | None) -> dict[str, Any]:
            db.users.update_one(
                {"_id": user_id},
                {
                    "$set": {
                        "password_hash": hash_password(new_password),
                        "must_change_password": False,
                        "updated_at": now,
                    }
                },
                session=session,
            )
            updated = db.users.find_one({"_id": user_id}, session=session)
            assert updated is not None
            return updated

        def _audit(updated: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": updated,
                "action": "password_changed",
                "outcome": "success",
                "target_user_id": user_id,
                "metadata": {"organisation_id": updated.get("organisation_id"), "reason": "mandatory_first_login"},
            }

        def _rollback(_: dict[str, Any]) -> None:
            db.users.update_one(
                {"_id": user_id},
                {"$set": {"password_hash": prev_hash, "must_change_password": prev_flag}},
            )

        updated_user = AuditService.execute_audited_operation(
            business_fn=_update,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        raw_token, new_session = SessionService.rotate_session(
            user_id=user_id,
            previous_session_id=current_session_id,
            organisation_id=updated_user.get("organisation_id"),
            account_type=updated_user.get("account_type"),
            revoke_all_user_sessions=True,
        )
        return updated_user, raw_token, new_session

    @staticmethod
    def request_personal_password_reset(*, email: str) -> str:
        """Send a 6-digit password recovery OTP with automatic backend role detection.

        Supports personal users, organisation users, team leaders, and organisation_admin
        accounts without revealing account existence or role to the caller.
        Platform super_admin accounts remain blocked from web password reset.
        """
        norm_email = normalize_email(email or "")
        if not norm_email:
            raise ValidationError("Please enter a valid email address.")
        db = get_db()
        user = db.users.find_one({"normalized_email": norm_email})
        if (
            user is not None
            and user.get("status") == "active"
            and bool(user.get("email_verified", True))
            and not is_super_admin(user)
        ):
            otp_purpose = "admin_recovery" if user.get("role") == "organisation_admin" else "password_reset"
            OtpService.issue_otp(user=user, purpose=otp_purpose, enforce_cooldown=True)
            AuditService.record_event(
                actor=user,
                action="password_reset_requested",
                outcome="success",
                target_user_id=str(user["_id"]),
                metadata={
                    "organisation_id": user.get("organisation_id"),
                    "detected_role": user.get("role"),
                },
            )
        return mask_email(norm_email)

    @staticmethod
    def confirm_personal_password_reset(
        *,
        email: str,
        otp_code: str,
        new_password: str,
        confirm_password: str,
    ) -> None:
        """Verify recovery OTP (auto-detecting account role), update password, and revoke sessions."""
        if new_password != confirm_password:
            raise ValidationError("New password and confirmation do not match.")
        pw_errors = validate_password_strength(new_password)
        if pw_errors:
            raise ValidationError(" ".join(pw_errors))

        norm_email = normalize_email(email or "")
        db = get_db()
        user = db.users.find_one({"normalized_email": norm_email})
        if (
            user is None
            or user.get("status") != "active"
            or not bool(user.get("email_verified", True))
            or is_super_admin(user)
        ):
            raise OtpError("Invalid or expired password recovery code.", status_code=400)

        otp_purpose = "admin_recovery" if user.get("role") == "organisation_admin" else "password_reset"
        OtpService.verify_otp(user=user, purpose=otp_purpose, otp_code=otp_code)

        user_id = str(user["_id"])
        now = datetime.now(timezone.utc)
        prev_hash = user["password_hash"]

        def _update(session: Any | None) -> dict[str, Any]:
            db.users.update_one(
                {"_id": user_id},
                {"$set": {"password_hash": hash_password(new_password), "must_change_password": False, "updated_at": now}},
                session=session,
            )
            return user

        def _audit(_: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": user,
                "action": "password_reset_completed",
                "outcome": "success",
                "target_user_id": user_id,
                "metadata": {"organisation_id": user.get("organisation_id")},
            }

        def _rollback(_: dict[str, Any]) -> None:
            db.users.update_one({"_id": user_id}, {"$set": {"password_hash": prev_hash}})

        AuditService.execute_audited_operation(
            business_fn=_update,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        SessionService.revoke_all_for_user(user_id)
        username_note = f"\nYour username is: {user['username']}\n" if user.get("username") else ""
        EmailService.send_security_notice(
            to_email=user["email"],
            name=user["name"],
            subject="Your TrustVault password was changed",
            message=f"Your TrustVault password has been successfully reset and all previous sessions were signed out.{username_note}",
        )

    @staticmethod
    def request_org_password_assistance(*, username: str, reason: str = "") -> None:
        """Log a password assistance request for the user's organisation administrator."""
        norm_user = normalize_username(username)
        if not norm_user:
            raise ValidationError("Please enter your organisation username.")
        db = get_db()
        user = db.users.find_one({"normalized_username": norm_user, "status": {"$ne": "deleted"}})
        if user is not None and user.get("organisation_id") and not is_admin_role(user):
            req_doc = new_org_password_request_doc(
                organisation_id=str(user["organisation_id"]),
                user_id=str(user["_id"]),
                username=user.get("username", norm_user),
                email=user["email"],
                reason=reason,
            )
            db.org_password_requests.insert_one(req_doc)
            AuditService.record_event(
                actor=user,
                action="org_password_assistance_requested",
                outcome="success",
                target_user_id=str(user["_id"]),
                metadata={"organisation_id": user["organisation_id"]},
            )

    @staticmethod
    def request_admin_password_reset(*, email: str) -> str:
        """Send a 6-digit recovery OTP strictly to a verified organisation_admin email.

        Super administrators cannot be reset via the web interface.
        """
        norm_email = normalize_email(email or "")
        if not norm_email:
            raise ValidationError("Please enter your administrator email address.")
        db = get_db()
        admin = db.users.find_one({"normalized_email": norm_email})
        if (
            admin is not None
            and admin.get("role") == "organisation_admin"
            and admin.get("status") == "active"
            and bool(admin.get("email_verified", True))
        ):
            OtpService.issue_otp(user=admin, purpose="admin_recovery", enforce_cooldown=True)
            AuditService.record_event(
                actor=admin,
                action="admin_recovery_requested",
                outcome="success",
                target_user_id=str(admin["_id"]),
                metadata={"organisation_id": admin.get("organisation_id")},
            )
        return mask_email(norm_email)

    @staticmethod
    def recover_admin_account(
        *,
        email: str,
        otp_code: str,
        new_password: str,
        confirm_password: str,
    ) -> None:
        """Verify organisation_admin recovery OTP, reset password, and revoke active sessions.

        Super administrators are permanently blocked from web password reset.
        """
        if new_password != confirm_password:
            raise ValidationError("New password and confirmation do not match.")
        pw_errors = validate_password_strength(new_password)
        if pw_errors:
            raise ValidationError(" ".join(pw_errors))

        norm_email = normalize_email(email or "")
        db = get_db()
        admin = db.users.find_one({"normalized_email": norm_email})
        if (
            admin is None
            or is_super_admin(admin)
            or admin.get("role") != "organisation_admin"
            or admin.get("status") != "active"
            or not bool(admin.get("email_verified", True))
        ):
            raise OtpError("Invalid or expired administrator recovery code.", status_code=400)

        OtpService.verify_otp(user=admin, purpose="admin_recovery", otp_code=otp_code)

        admin_id = str(admin["_id"])
        now = datetime.now(timezone.utc)
        prev_hash = admin["password_hash"]

        def _update(session: Any | None) -> dict[str, Any]:
            db.users.update_one(
                {"_id": admin_id},
                {"$set": {"password_hash": hash_password(new_password), "updated_at": now}},
                session=session,
            )
            return admin

        def _audit(_: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": admin,
                "action": "admin_password_recovered",
                "outcome": "success",
                "target_user_id": admin_id,
                "metadata": {"organisation_id": admin.get("organisation_id")},
            }

        def _rollback(_: dict[str, Any]) -> None:
            db.users.update_one({"_id": admin_id}, {"$set": {"password_hash": prev_hash}})

        AuditService.execute_audited_operation(
            business_fn=_update,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        SessionService.revoke_all_for_user(admin_id)
        EmailService.send_security_notice(
            to_email=admin["email"],
            name=admin["name"],
            subject="Your TrustVault administrator password was changed",
            message="Your administrator password was reset via email verification and all previous sessions were signed out.",
        )

    @staticmethod
    def activate_invited_account(
        *,
        token: str,
        new_password: str,
        confirm_password: str,
    ) -> dict[str, Any]:
        """Consume a single-use hashed activation token, set password, and activate account."""
        raw_token = (token or "").strip()
        if not raw_token:
            raise ValidationError("Activation token is missing.")
        if new_password != confirm_password:
            raise ValidationError("Password and confirmation do not match.")
        pw_errors = validate_password_strength(new_password)
        if pw_errors:
            raise ValidationError(" ".join(pw_errors))

        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        db = get_db()
        now = datetime.now(timezone.utc)

        activation_doc = db.account_activations.find_one_and_update(
            {
                "token_hash": token_hash,
                "used_at": None,
                "expires_at": {"$gt": now},
            },
            {"$set": {"used_at": now}},
        )
        if activation_doc is None:
            raise ValidationError("Activation link is invalid, expired, or has already been used.")

        user_id = str(activation_doc["user_id"])
        user = db.users.find_one({"_id": user_id})
        if user is None or user.get("status") != "active":
            raise ValidationError("Account is unavailable or suspended.")

        prev_hash = user["password_hash"]
        prev_must_change = bool(user.get("must_change_password", True))

        def _update(session: Any | None) -> dict[str, Any]:
            db.users.update_one(
                {"_id": user_id},
                {
                    "$set": {
                        "password_hash": hash_password(new_password),
                        "email_verified": True,
                        "must_change_password": False,
                        "updated_at": now,
                    }
                },
                session=session,
            )
            return user

        def _audit(_: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": user,
                "action": "account_activated",
                "outcome": "success",
                "target_user_id": user_id,
                "metadata": {
                    "organisation_id": user.get("organisation_id"),
                    "role": user.get("role"),
                },
            }

        def _rollback(_: dict[str, Any]) -> None:
            db.users.update_one(
                {"_id": user_id},
                {
                    "$set": {
                        "password_hash": prev_hash,
                        "must_change_password": prev_must_change,
                    }
                },
            )
            db.account_activations.update_one(
                {"_id": activation_doc["_id"]},
                {"$set": {"used_at": None}},
            )

        AuditService.execute_audited_operation(
            business_fn=_update,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        SessionService.revoke_all_for_user(user_id)
        return serialize_user(user)

    @staticmethod
    def logout_user(*, user: dict[str, Any], session_doc: dict[str, Any]) -> None:
        """Revoke the current server-side session and record logout."""
        SessionService.revoke_session_by_id(str(session_doc["_id"]))
        AuditService.record_event(
            actor=user,
            action="logout",
            outcome="success",
            target_user_id=str(user["_id"]),
            metadata={
                "session_id": str(session_doc["_id"]),
                "organisation_id": user.get("organisation_id"),
            },
        )

    @staticmethod
    def update_profile(*, user: dict[str, Any], name: str) -> dict[str, Any]:
        """Update display name for the authenticated user (role, org, and email cannot be escalated)."""
        clean_name = (name or "").strip()
        if len(clean_name) < 2 or len(clean_name) > 100:
            raise ValidationError("Full name must be between 2 and 100 characters.")

        db = get_db()
        user_id = str(user["_id"])
        previous_name = user.get("name")
        now = datetime.now(timezone.utc)

        def _update(session: Any | None) -> dict[str, Any]:
            db.users.update_one(
                {"_id": user_id},
                {"$set": {"name": clean_name, "updated_at": now}},
                session=session,
            )
            updated = db.users.find_one({"_id": user_id}, session=session)
            assert updated is not None
            return updated

        def _audit(updated: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": updated,
                "action": "profile_update",
                "outcome": "success",
                "target_user_id": user_id,
                "metadata": {"updated_fields": ["name"], "organisation_id": updated.get("organisation_id")},
            }

        def _rollback(_: dict[str, Any]) -> None:
            db.users.update_one({"_id": user_id}, {"$set": {"name": previous_name}})

        updated_user = AuditService.execute_audited_operation(
            business_fn=_update,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        return serialize_user(updated_user)

    @staticmethod
    def search_users(
        *,
        query: str,
        exclude_user: dict[str, Any],
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        """Search active colleagues strictly within the same organisation.

        Personal accounts never receive email autocomplete suggestions to prevent user enumeration.
        """
        org_id = exclude_user.get("organisation_id")
        if not org_id:
            return []

        q = (query or "").strip()
        if len(q) < 2:
            return []

        escaped = re.escape(q)
        db = get_db()
        exclude_id = str(exclude_user["_id"])

        base_filter: dict[str, Any] = {
            "_id": {"$ne": exclude_id},
            "organisation_id": org_id,
            "status": "active",
            "email_verified": True,
            "$or": [
                {"normalized_email": {"$regex": escaped, "$options": "i"}},
                {"name": {"$regex": escaped, "$options": "i"}},
                {"normalized_username": {"$regex": escaped, "$options": "i"}},
            ],
        }

        cursor = (
            db.users.find(base_filter, {"_id": 1, "name": 1, "email": 1, "username": 1})
            .sort("email", 1)
            .limit(limit)
        )
        return [
            {
                "id": str(u["_id"]),
                "name": u["name"],
                "email": u["email"],
                "username": u.get("username"),
            }
            for u in cursor
        ]

    @staticmethod
    def list_org_colleagues(*, current_user: dict[str, Any]) -> dict[str, Any]:
        """List active colleagues in the user's own team and organisation (empty for personal accounts)."""
        org_id = current_user.get("organisation_id")
        if not org_id:
            return {"team_name": None, "team_members": [], "org_members": []}

        db = get_db()
        user_id = str(current_user["_id"])
        my_team_id = current_user.get("team_id")

        teams_by_id = {
            str(t["_id"]): t["team_name"]
            for t in db.teams.find({"organisation_id": org_id}, {"_id": 1, "team_name": 1})
        }
        my_team_name = teams_by_id.get(str(my_team_id)) if my_team_id else None

        colleagues = list(
            db.users.find(
                {
                    "_id": {"$ne": user_id},
                    "organisation_id": org_id,
                    "status": "active",
                    "email_verified": True,
                },
                {"_id": 1, "name": 1, "email": 1, "username": 1, "team_id": 1, "role": 1},
            )
            .sort("name", 1)
            .limit(100)
        )

        team_members: list[dict[str, Any]] = []
        org_members: list[dict[str, Any]] = []
        for u in colleagues:
            t_id = u.get("team_id")
            item = {
                "id": str(u["_id"]),
                "name": u["name"],
                "email": u["email"],
                "username": u.get("username"),
                "team_id": str(t_id) if t_id else None,
                "team_name": teams_by_id.get(str(t_id)) if t_id else None,
                "role": u.get("role"),
            }
            if my_team_id and str(t_id) == str(my_team_id):
                team_members.append(item)
            else:
                org_members.append(item)

        return {
            "team_name": my_team_name,
            "team_members": team_members,
            "org_members": org_members,
        }
