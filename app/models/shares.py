"""Document sharing relationship model."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

VALID_PERMISSIONS = ("view", "download")


def new_share_doc(
    *,
    document_id: str,
    owner_id: str,
    recipient_id: str,
    permission: str,
) -> dict[str, Any]:
    """Create a new share document."""
    if permission not in VALID_PERMISSIONS:
        raise ValueError(f"Unsupported permission: {permission}")
    now = datetime.now(timezone.utc)
    return {
        "_id": str(uuid.uuid4()),
        "document_id": document_id,
        "owner_id": owner_id,
        "recipient_id": recipient_id,
        "permission": permission,
        "created_at": now,
        "updated_at": now,
        "revoked_at": None,
    }


def serialize_share(
    share: dict[str, Any],
    *,
    recipient: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Serialize a sharing relationship for owner inspection."""
    created_at = share.get("created_at")
    updated_at = share.get("updated_at")
    revoked_at = share.get("revoked_at")
    result: dict[str, Any] = {
        "id": str(share["_id"]),
        "document_id": share["document_id"],
        "owner_id": share["owner_id"],
        "recipient_id": share["recipient_id"],
        "permission": share["permission"],
        "created_at": created_at.isoformat() if isinstance(created_at, datetime) else created_at,
        "updated_at": updated_at.isoformat() if isinstance(updated_at, datetime) else updated_at,
        "revoked_at": revoked_at.isoformat() if isinstance(revoked_at, datetime) else revoked_at,
        "active": revoked_at is None,
    }
    if recipient is not None:
        result["recipient"] = {
            "id": str(recipient["_id"]),
            "name": recipient["name"],
            "email": recipient["email"],
        }
    return result
