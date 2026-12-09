"""Server-side opaque session model."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any


def new_session_doc(
    *,
    user_id: str,
    token_hash: str,
    max_age_seconds: int,
    remember_me: bool = False,
    organisation_id: str | None = None,
    account_type: str | None = None,
) -> dict[str, Any]:
    """Create a MongoDB session record storing only the token hash."""
    now = datetime.now(timezone.utc)
    return {
        "_id": str(uuid.uuid4()),
        "user_id": user_id,
        "token_hash": token_hash,
        "remember_me": bool(remember_me),
        "organisation_id": organisation_id,
        "account_type": account_type,
        "created_at": now,
        "expires_at": now + timedelta(seconds=max_age_seconds),
        "revoked_at": None,
        "last_activity_at": now,
    }
