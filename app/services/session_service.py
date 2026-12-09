"""Server-side opaque session lifecycle management backed by MongoDB."""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timezone
from typing import Any

from flask import current_app

from app.extensions import get_db
from app.models.sessions import new_session_doc


def hash_session_token(raw_token: str) -> str:
    """Compute SHA-256 hex digest of an opaque session token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class SessionService:
    """Manages opaque server-side sessions stored as hashes in MongoDB."""

    @staticmethod
    def create_session(
        user_id: str,
        *,
        remember_me: bool = False,
        organisation_id: str | None = None,
        account_type: str | None = None,
        session: Any | None = None,
    ) -> tuple[str, dict[str, Any]]:
        """Create a new server-side session and return (raw_token, session_doc)."""
        db = get_db()
        raw_token = secrets.token_urlsafe(48)
        token_hash = hash_session_token(raw_token)
        if remember_me:
            max_age = int(current_app.config.get("REMEMBER_ME_MAX_AGE", 2592000))
        else:
            max_age = int(current_app.config["SESSION_MAX_AGE"])

        doc = new_session_doc(
            user_id=user_id,
            token_hash=token_hash,
            max_age_seconds=max_age,
            remember_me=remember_me,
            organisation_id=organisation_id,
            account_type=account_type,
        )
        db.sessions.insert_one(doc, session=session)
        return raw_token, doc

    @staticmethod
    def rotate_session(
        user_id: str,
        previous_session_id: str | None = None,
        *,
        remember_me: bool = False,
        organisation_id: str | None = None,
        account_type: str | None = None,
        revoke_all_user_sessions: bool = False,
    ) -> tuple[str, dict[str, Any]]:
        """Issue a fresh session and invalidate previous session(s) to prevent session fixation."""
        db = get_db()
        now = datetime.now(timezone.utc)
        if revoke_all_user_sessions:
            db.sessions.update_many(
                {"user_id": user_id, "revoked_at": None},
                {"$set": {"revoked_at": now}},
            )
        elif previous_session_id:
            db.sessions.update_one(
                {"_id": previous_session_id, "revoked_at": None},
                {"$set": {"revoked_at": now}},
            )
        return SessionService.create_session(
            user_id,
            remember_me=remember_me,
            organisation_id=organisation_id,
            account_type=account_type,
        )

    @staticmethod
    def validate_session_token(raw_token: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
        """Validate raw session token against MongoDB and return (user, session_doc) or None."""
        if not raw_token or len(raw_token) < 20:
            return None

        db = get_db()
        token_hash = hash_session_token(raw_token)
        session_doc = db.sessions.find_one({"token_hash": token_hash})
        if session_doc is None or session_doc.get("revoked_at") is not None:
            return None

        now = datetime.now(timezone.utc)
        expires_at = _as_utc(session_doc.get("expires_at"))
        if expires_at is None or expires_at <= now:
            return None

        user = db.users.find_one({"_id": session_doc["user_id"]})
        if user is None or user.get("status") != "active":
            return None

        # Unverified personal users must never hold an active authenticated session
        if not bool(user.get("email_verified", True)):
            return None

        # Verify organisation is still active for organisational accounts
        org_id = user.get("organisation_id")
        if org_id:
            org = db.organisations.find_one({"_id": org_id}, {"status": 1})
            if org is None or org.get("status") != "active":
                return None

        last_activity = _as_utc(session_doc.get("last_activity_at"))
        if last_activity is None or (now - last_activity).total_seconds() >= 60:
            db.sessions.update_one(
                {"_id": session_doc["_id"]},
                {"$set": {"last_activity_at": now}},
            )

        return user, session_doc

    @staticmethod
    def revoke_session_by_id(session_id: str) -> bool:
        """Immediately revoke a session in MongoDB."""
        db = get_db()
        now = datetime.now(timezone.utc)
        res = db.sessions.update_one(
            {"_id": session_id, "revoked_at": None},
            {"$set": {"revoked_at": now}},
        )
        return res.modified_count == 1

    @staticmethod
    def revoke_all_for_user(user_id: str) -> int:
        """Revoke every active session for a user."""
        db = get_db()
        now = datetime.now(timezone.utc)
        res = db.sessions.update_many(
            {"user_id": user_id, "revoked_at": None},
            {"$set": {"revoked_at": now}},
        )
        return int(res.modified_count)
