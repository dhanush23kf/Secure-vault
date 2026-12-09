"""Tamper-evident audit event model and canonical HMAC-SHA256 hashing."""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from datetime import datetime, timezone
from typing import Any

GENESIS_HASH = "0" * 64
AUDIT_HEAD_ID = "trustvault_audit_head"


def format_timestamp_utc(dt: datetime) -> str:
    """Serialize datetime to deterministic canonical ISO-8601 UTC string."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    # Use microsecond precision consistently so round-tripping through MongoDB matches exactly
    dt = dt.replace(microsecond=(dt.microsecond // 1000) * 1000)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def canonical_audit_payload(event: dict[str, Any]) -> bytes:
    """Build deterministic canonical JSON bytes for HMAC-SHA256 computation."""
    ts = event["timestamp"]
    ts_str = format_timestamp_utc(ts) if isinstance(ts, datetime) else str(ts)
    payload = {
        "event_id": event["event_id"],
        "actor_id": event.get("actor_id"),
        "actor_snapshot": event.get("actor_snapshot"),
        "action": event["action"],
        "document_id": event.get("document_id"),
        "target_user_id": event.get("target_user_id"),
        "timestamp": ts_str,
        "request_id": event.get("request_id"),
        "outcome": event["outcome"],
        "metadata": event.get("metadata") or {},
        "sequence": int(event["sequence"]),
        "previous_hash": event["previous_hash"],
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def compute_event_hash(event: dict[str, Any], hmac_key: str | bytes) -> str:
    """Compute HMAC-SHA256 hex digest over the canonical audit event fields."""
    key_bytes = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else hmac_key
    return hmac.new(key_bytes, canonical_audit_payload(event), hashlib.sha256).hexdigest()


def build_audit_event(
    *,
    actor_id: str | None,
    actor_snapshot: dict[str, Any] | None,
    action: str,
    document_id: str | None,
    target_user_id: str | None,
    request_id: str | None,
    outcome: str,
    metadata: dict[str, Any] | None,
    sequence: int,
    previous_hash: str,
    hmac_key: str,
    timestamp: datetime | None = None,
) -> dict[str, Any]:
    """Construct a complete, hashed audit event document."""
    now = timestamp or datetime.now(timezone.utc)
    # Truncate to millisecond precision to align with MongoDB BSON Date storage
    now = now.astimezone(timezone.utc).replace(microsecond=(now.microsecond // 1000) * 1000)

    event: dict[str, Any] = {
        "_id": str(uuid.uuid4()),
        "event_id": str(uuid.uuid4()),
        "actor_id": actor_id,
        "actor_snapshot": actor_snapshot,
        "action": action,
        "document_id": document_id,
        "target_user_id": target_user_id,
        "timestamp": now,
        "request_id": request_id or str(uuid.uuid4()),
        "outcome": outcome,
        "metadata": metadata or {},
        "sequence": int(sequence),
        "previous_hash": previous_hash,
    }
    event["event_hash"] = compute_event_hash(event, hmac_key)
    return event


def serialize_audit_event(event: dict[str, Any]) -> dict[str, Any]:
    """Serialize an audit event for API responses."""
    ts = event.get("timestamp")
    return {
        "event_id": event["event_id"],
        "actor_id": event.get("actor_id"),
        "actor_snapshot": event.get("actor_snapshot"),
        "action": event["action"],
        "document_id": event.get("document_id"),
        "target_user_id": event.get("target_user_id"),
        "timestamp": format_timestamp_utc(ts) if isinstance(ts, datetime) else ts,
        "request_id": event.get("request_id"),
        "outcome": event["outcome"],
        "metadata": event.get("metadata") or {},
        "sequence": event["sequence"],
        "previous_hash": event["previous_hash"],
        "event_hash": event["event_hash"],
    }
