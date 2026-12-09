"""Document metadata model (GridFS file IDs stay strictly internal)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any


def new_document_record(
    *,
    owner_id: str,
    filename: str,
    sanitized_filename: str,
    content_type: str,
    extension: str,
    size: int,
    gridfs_file_id: Any,
    sha256_digest: str,
    organisation_id: str | None = None,
) -> dict[str, Any]:
    """Create a metadata record for an uploaded document."""
    now = datetime.now(timezone.utc)
    return {
        "_id": str(uuid.uuid4()),
        "owner_id": owner_id,
        "organisation_id": organisation_id,
        "filename": filename,
        "sanitized_filename": sanitized_filename,
        "content_type": content_type,
        "extension": extension,
        "size": int(size),
        "gridfs_file_id": gridfs_file_id,
        "sha256_digest": sha256_digest,
        "created_at": now,
        "deleted_at": None,
        "status": "active",
    }


def serialize_document(
    doc: dict[str, Any],
    *,
    owner_info: dict[str, Any] | None = None,
    permission: str | None = None,
    share_info: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Serialize document metadata without exposing internal GridFS identifiers."""
    created_at = doc.get("created_at")
    payload: dict[str, Any] = {
        "id": str(doc["_id"]),
        "filename": doc["filename"],
        "sanitized_filename": doc.get("sanitized_filename", doc["filename"]),
        "content_type": doc["content_type"],
        "extension": doc.get("extension", ""),
        "size": doc["size"],
        "created_at": created_at.isoformat() if isinstance(created_at, datetime) else created_at,
        "status": doc.get("status", "active"),
        "owner_id": doc["owner_id"],
        "organisation_id": doc.get("organisation_id"),
    }
    if owner_info is not None:
        payload["owner"] = {
            "id": str(owner_info["_id"]),
            "name": owner_info["name"],
            "email": owner_info["email"],
        }
    if permission is not None:
        payload["permission"] = permission
    if share_info is not None:
        shared_at = share_info.get("updated_at") or share_info.get("created_at")
        payload["shared_at"] = (
            shared_at.isoformat() if isinstance(shared_at, datetime) else shared_at
        )
    return payload
