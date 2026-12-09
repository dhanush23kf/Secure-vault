"""MongoDB-backed atomic rate limiting for authentication and abuse prevention."""

from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone

from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from app.extensions import db_manager, get_db

_MOCK_RL_LOCK = threading.Lock()


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _check_rate_limit_impl(
    key: str,
    *,
    max_attempts: int,
    window_seconds: int,
    increment: bool,
) -> tuple[bool, int]:
    db = get_db()
    now = datetime.now(timezone.utc)

    if not increment:
        record = db.rate_limits.find_one({"key": key, "expires_at": {"$gt": now}})
        if record is not None and int(record.get("count", 0)) >= max_attempts:
            expires_at = _ensure_utc(record["expires_at"]) or now
            retry_after = max(1, int((expires_at - now).total_seconds()))
            return False, retry_after
        return True, 0

    new_expiry = now + timedelta(seconds=window_seconds)

    # 1. Atomically increment an active window
    updated = db.rate_limits.find_one_and_update(
        {"key": key, "expires_at": {"$gt": now}},
        {"$inc": {"count": 1}},
        return_document=ReturnDocument.AFTER,
    )

    # 2. If missing or expired, atomically reset an expired record
    if updated is None:
        updated = db.rate_limits.find_one_and_update(
            {"key": key, "expires_at": {"$lte": now}},
            {"$set": {"count": 1, "expires_at": new_expiry, "created_at": now}},
            return_document=ReturnDocument.AFTER,
        )

    # 3. If record does not exist at all, insert; on concurrent insert race, increment atomically
    if updated is None:
        doc = {
            "key": key,
            "count": 1,
            "expires_at": new_expiry,
            "created_at": now,
        }
        try:
            db.rate_limits.insert_one(doc)
            updated = doc
        except DuplicateKeyError:
            updated = db.rate_limits.find_one_and_update(
                {"key": key, "expires_at": {"$gt": now}},
                {"$inc": {"count": 1}},
                return_document=ReturnDocument.AFTER,
            )

    if updated and int(updated.get("count", 0)) > max_attempts:
        expires_at = _ensure_utc(updated.get("expires_at")) or new_expiry
        retry_after = max(1, int((expires_at - now).total_seconds()))
        return False, retry_after

    return True, 0


def check_rate_limit(
    key: str,
    *,
    max_attempts: int,
    window_seconds: int,
    increment: bool = False,
) -> tuple[bool, int]:
    """Check (and optionally increment) an atomic persistent rate-limit counter in MongoDB."""
    if db_manager.is_mock:
        with _MOCK_RL_LOCK:
            return _check_rate_limit_impl(
                key,
                max_attempts=max_attempts,
                window_seconds=window_seconds,
                increment=increment,
            )
    return _check_rate_limit_impl(
        key,
        max_attempts=max_attempts,
        window_seconds=window_seconds,
        increment=increment,
    )


def reset_rate_limit_window(key: str, *, window_seconds: int) -> None:
    """Explicitly set a fresh rate-limit cooldown window starting now (count=1)."""
    db = get_db()
    now = datetime.now(timezone.utc)
    new_expiry = now + timedelta(seconds=window_seconds)
    db.rate_limits.update_one(
        {"key": key},
        {"$set": {"count": 1, "expires_at": new_expiry, "created_at": now}},
        upsert=True,
    )


def record_failed_attempt(key: str, *, max_attempts: int, window_seconds: int) -> tuple[bool, int]:
    """Increment rate-limit counter for a failed authentication attempt."""
    return check_rate_limit(
        key,
        max_attempts=max_attempts,
        window_seconds=window_seconds,
        increment=True,
    )


def clear_rate_limit(key: str) -> None:
    """Clear a rate-limit bucket after a successful authentication."""
    db = get_db()
    db.rate_limits.delete_one({"key": key})
