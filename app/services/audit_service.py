"""Tamper-evident HMAC-SHA256 hash-chained audit logging and verification service."""

from __future__ import annotations

import hmac
import logging
import random
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable

from flask import current_app, g, has_request_context
from pymongo.errors import DuplicateKeyError, PyMongoError

from app.extensions import db_manager, get_audit_client, get_audit_db
from app.models.audit import (
    AUDIT_HEAD_ID,
    GENESIS_HASH,
    build_audit_event,
    compute_event_hash,
    serialize_audit_event,
)

logger = logging.getLogger(__name__)
_MOCK_AUDIT_LOCK = threading.Lock()


class AuditWriteError(RuntimeError):
    """Raised when an audit event cannot be durably written (fail-closed)."""


def _actor_snapshot(actor: dict[str, Any] | None, fallback_email: str | None = None) -> dict[str, Any] | None:
    if actor is not None:
        return {
            "id": str(actor["_id"]),
            "name": actor.get("name"),
            "email": actor.get("email"),
            "role": actor.get("role"),
        }
    if fallback_email:
        return {"email": fallback_email}
    return None


def _current_request_id(suffix: str | None = None) -> str:
    base = getattr(g, "request_id", None) if has_request_context() else None
    if not base:
        base = str(uuid.uuid4())
    return f"{base}:{suffix}" if suffix else base


class AuditService:
    """Central service for append-only hash-chained audit events."""

    @staticmethod
    def _hmac_key() -> str:
        return current_app.config["AUDIT_HMAC_KEY"]

    @staticmethod
    def write_event_in_session(
        *,
        audit_session: Any | None,
        actor: dict[str, Any] | None,
        action: str,
        outcome: str = "success",
        document_id: str | None = None,
        target_user_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        request_id: str | None = None,
        fallback_email: str | None = None,
    ) -> dict[str, Any]:
        """Append a single hash-chained audit event, optionally inside an active MongoDB session."""
        audit_db = get_audit_db()
        hmac_key = AuditService._hmac_key()
        actor_id = str(actor["_id"]) if actor is not None else None
        snapshot = _actor_snapshot(actor, fallback_email=fallback_email)
        req_id = request_id or _current_request_id()

        def _append_once() -> dict[str, Any]:
            head = audit_db.audit_heads.find_one({"_id": AUDIT_HEAD_ID}, session=audit_session)
            if head is None:
                now = datetime.now(timezone.utc)
                try:
                    audit_db.audit_heads.insert_one(
                        {
                            "_id": AUDIT_HEAD_ID,
                            "sequence": 0,
                            "latest_hash": GENESIS_HASH,
                            "updated_at": now,
                        },
                        session=audit_session,
                    )
                except DuplicateKeyError:
                    pass
                head = audit_db.audit_heads.find_one({"_id": AUDIT_HEAD_ID}, session=audit_session)
                if head is None:
                    raise AuditWriteError("Unable to initialize audit head record.")

            cur_seq = int(head["sequence"])
            prev_hash = str(head["latest_hash"])
            next_seq = cur_seq + 1

            event = build_audit_event(
                actor_id=actor_id,
                actor_snapshot=snapshot,
                action=action,
                document_id=document_id,
                target_user_id=target_user_id,
                request_id=req_id,
                outcome=outcome,
                metadata=metadata,
                sequence=next_seq,
                previous_hash=prev_hash,
                hmac_key=hmac_key,
            )

            # Update head first with optimistic concurrency predicate
            res = audit_db.audit_heads.update_one(
                {
                    "_id": AUDIT_HEAD_ID,
                    "sequence": cur_seq,
                    "latest_hash": prev_hash,
                },
                {
                    "$set": {
                        "sequence": next_seq,
                        "latest_hash": event["event_hash"],
                        "updated_at": event["timestamp"],
                    }
                },
                session=audit_session,
            )
            if res.matched_count != 1:
                raise AuditWriteError("Concurrent audit head modification detected.")

            audit_db.audit_events.insert_one(event, session=audit_session)
            return event

        try:
            if audit_session is None and db_manager.is_mock:
                with _MOCK_AUDIT_LOCK:
                    return _append_once()
            return _append_once()
        except AuditWriteError:
            raise
        except PyMongoError as exc:
            logger.error("Audit persistence failure during '%s': %s", action, exc)
            raise AuditWriteError(f"Audit persistence failure: {exc}") from exc
        except Exception as exc:
            logger.error("Unexpected audit failure during '%s': %s", action, exc)
            raise AuditWriteError(f"Unexpected audit failure: {exc}") from exc

    @staticmethod
    def _is_retryable_concurrency_error(exc: Exception) -> bool:
        return isinstance(exc, AuditWriteError) and "Concurrent audit head modification detected" in str(exc)

    @staticmethod
    def record_event(
        *,
        actor: dict[str, Any] | None,
        action: str,
        outcome: str = "success",
        document_id: str | None = None,
        target_user_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        request_id: str | None = None,
        fallback_email: str | None = None,
    ) -> dict[str, Any]:
        """Record a standalone audit event in its own transaction when supported."""
        audit_client = get_audit_client()
        max_attempts = 5
        for attempt in range(max_attempts):
            try:
                if db_manager.supports_transactions:
                    def _tx(session: Any) -> dict[str, Any]:
                        return AuditService.write_event_in_session(
                            audit_session=session,
                            actor=actor,
                            action=action,
                            outcome=outcome,
                            document_id=document_id,
                            target_user_id=target_user_id,
                            metadata=metadata,
                            request_id=request_id,
                            fallback_email=fallback_email,
                        )

                    with audit_client.start_session() as session:
                        return session.with_transaction(_tx)

                return AuditService.write_event_in_session(
                    audit_session=None,
                    actor=actor,
                    action=action,
                    outcome=outcome,
                    document_id=document_id,
                    target_user_id=target_user_id,
                    metadata=metadata,
                    request_id=request_id,
                    fallback_email=fallback_email,
                )
            except Exception as exc:
                if attempt < max_attempts - 1 and AuditService._is_retryable_concurrency_error(exc):
                    time.sleep(0.02 + random.uniform(0.0, 0.04))
                    continue
                raise

    @staticmethod
    def record_denied_access(
        *,
        actor: dict[str, Any] | None,
        action: str,
        document_id: str | None,
        reason: str,
        request_id: str | None = None,
    ) -> None:
        """Record a denied-access security event without raising if logging fails on read-only deny paths."""
        try:
            AuditService.record_event(
                actor=actor,
                action="denied_access",
                outcome="denied",
                document_id=document_id,
                metadata={"attempted_action": action, "reason": reason},
                request_id=request_id,
            )
        except Exception as exc:
            logger.error("Failed to record denied_access audit event: %s", exc)

    @staticmethod
    def list_document_events(document_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """List audit events for a specific document ordered newest first."""
        audit_db = get_audit_db()
        cursor = (
            audit_db.audit_events.find({"document_id": document_id})
            .sort("sequence", -1)
            .limit(limit)
        )
        return [serialize_audit_event(e) for e in cursor]

    @staticmethod
    def list_user_activity(user_id: str, limit: int = 50) -> list[dict[str, Any]]:
        """List audit events where user is actor or target (for user activity feed)."""
        audit_db = get_audit_db()
        cursor = (
            audit_db.audit_events.find(
                {"$or": [{"actor_id": user_id}, {"target_user_id": user_id}]}
            )
            .sort("sequence", -1)
            .limit(limit)
        )
        return [serialize_audit_event(e) for e in cursor]

    @staticmethod
    def list_all_events(
        *,
        action: str | None = None,
        outcome: str | None = None,
        document_id: str | None = None,
        search: str | None = None,
        limit: int = 200,
        skip: int = 0,
    ) -> list[dict[str, Any]]:
        """List audit events for administrators with optional filters and pagination."""
        audit_db = get_audit_db()
        query: dict[str, Any] = {}
        if action:
            query["action"] = action
        if outcome:
            query["outcome"] = outcome
        if document_id:
            query["document_id"] = document_id
        if search:
            escaped = re.escape(search.strip())
            query["$or"] = [
                {"actor_snapshot.email": {"$regex": escaped, "$options": "i"}},
                {"actor_snapshot.name": {"$regex": escaped, "$options": "i"}},
                {"document_id": {"$regex": escaped, "$options": "i"}},
                {"action": {"$regex": escaped, "$options": "i"}},
            ]

        cursor = audit_db.audit_events.find(query).sort("sequence", -1).skip(max(0, skip)).limit(limit)
        return [serialize_audit_event(e) for e in cursor]

    @staticmethod
    def list_org_events(
        *,
        organisation_id: str,
        action: str | None = None,
        outcome: str | None = None,
        search: str | None = None,
        limit: int = 200,
        skip: int = 0,
    ) -> list[dict[str, Any]]:
        """List audit events strictly scoped to one organisation with pagination."""
        audit_db = get_audit_db()
        query: dict[str, Any] = {"metadata.organisation_id": organisation_id}
        if action:
            query["action"] = action
        if outcome:
            query["outcome"] = outcome
        if search:
            escaped = re.escape(search.strip())
            query["$or"] = [
                {"actor_snapshot.email": {"$regex": escaped, "$options": "i"}},
                {"actor_snapshot.name": {"$regex": escaped, "$options": "i"}},
                {"action": {"$regex": escaped, "$options": "i"}},
            ]
        cursor = audit_db.audit_events.find(query).sort("sequence", -1).skip(max(0, skip)).limit(limit)
        return [serialize_audit_event(e) for e in cursor]

    @staticmethod
    def verify_chain(hmac_key: str | None = None, audit_db: Any | None = None) -> dict[str, Any]:
        """Independently verify the full audit hash chain, sequence numbers, and audit head."""
        target_db = audit_db or get_audit_db()
        secret = hmac_key or AuditService._hmac_key()

        head = target_db.audit_heads.find_one({"_id": AUDIT_HEAD_ID})
        events = list(target_db.audit_events.find({}).sort("sequence", 1))

        errors: list[dict[str, Any]] = []
        if not events:
            if head is not None and (int(head.get("sequence", -1)) != 0 or head.get("latest_hash") != GENESIS_HASH):
                errors.append(
                    {
                        "type": "head_mismatch",
                        "message": "Audit events collection is empty, but audit_head is non-zero.",
                    }
                )
            return {
                "valid": len(errors) == 0,
                "total_events": 0,
                "head_sequence": int(head["sequence"]) if head else 0,
                "head_hash": head["latest_hash"] if head else GENESIS_HASH,
                "errors": errors,
            }

        expected_seq = 1
        expected_prev_hash = GENESIS_HASH
        last_hash = GENESIS_HASH

        for ev in events:
            seq = ev.get("sequence")
            if seq != expected_seq:
                errors.append(
                    {
                        "type": "sequence_gap",
                        "event_id": ev.get("event_id"),
                        "expected_sequence": expected_seq,
                        "actual_sequence": seq,
                        "message": f"Expected sequence {expected_seq}, got {seq}.",
                    }
                )
                if isinstance(seq, int) and seq > expected_seq:
                    expected_seq = seq

            if ev.get("previous_hash") != expected_prev_hash:
                errors.append(
                    {
                        "type": "broken_chain_link",
                        "event_id": ev.get("event_id"),
                        "sequence": seq,
                        "expected_previous_hash": expected_prev_hash,
                        "actual_previous_hash": ev.get("previous_hash"),
                        "message": f"Broken hash link at sequence {seq}.",
                    }
                )

            recomputed = compute_event_hash(ev, secret)
            stored_hash = str(ev.get("event_hash", ""))
            if not hmac.compare_digest(recomputed, stored_hash):
                errors.append(
                    {
                        "type": "tampered_event",
                        "event_id": ev.get("event_id"),
                        "sequence": seq,
                        "message": f"HMAC verification failed at sequence {seq}.",
                    }
                )

            expected_prev_hash = stored_hash
            last_hash = stored_hash
            expected_seq += 1

        if head is None:
            errors.append(
                {
                    "type": "missing_head",
                    "message": "Audit head record is missing while audit events exist.",
                }
            )
        else:
            last_seq = events[-1].get("sequence")
            if int(head.get("sequence", -1)) != last_seq or not hmac.compare_digest(
                str(head.get("latest_hash", "")), last_hash
            ):
                errors.append(
                    {
                        "type": "head_mismatch",
                        "head_sequence": head.get("sequence"),
                        "last_event_sequence": last_seq,
                        "message": "Audit head does not match the last event in the chain (possible truncation or head tampering).",
                    }
                )

        return {
            "valid": len(errors) == 0,
            "total_events": len(events),
            "head_sequence": int(head["sequence"]) if head else None,
            "head_hash": head["latest_hash"] if head else None,
            "errors": errors,
        }

    @staticmethod
    def execute_audited_operation(
        *,
        business_fn: Callable[[Any | None], Any],
        audit_builder: Callable[[Any], dict[str, Any]],
        rollback_fn: Callable[[Any], None] | None = None,
    ) -> Any:
        """Execute a business write + audit event atomically (fail-closed on audit error)."""
        from app.extensions import get_client

        client = get_client()
        audit_client = get_audit_client()
        max_attempts = 5

        for attempt in range(max_attempts):
            try:
                if db_manager.supports_transactions and client is audit_client:
                    def _combined_tx(session: Any) -> Any:
                        result = business_fn(session)
                        audit_kwargs = audit_builder(result)
                        AuditService.write_event_in_session(audit_session=session, **audit_kwargs)
                        return result

                    with client.start_session() as session:
                        return session.with_transaction(_combined_tx)

                if db_manager.supports_transactions and client is not audit_client:
                    with client.start_session() as biz_session:
                        with biz_session.start_transaction():
                            result = business_fn(biz_session)
                            audit_kwargs = audit_builder(result)

                            def _audit_tx(audit_session: Any) -> Any:
                                return AuditService.write_event_in_session(
                                    audit_session=audit_session, **audit_kwargs
                                )

                            with audit_client.start_session() as audit_session:
                                audit_session.with_transaction(_audit_tx)
                            return result

                # Non-transactional fallback (e.g. mongomock): fail-closed with compensating rollback
                result = business_fn(None)
                try:
                    audit_kwargs = audit_builder(result)
                    AuditService.write_event_in_session(audit_session=None, **audit_kwargs)
                    return result
                except Exception:
                    if rollback_fn is not None:
                        try:
                            rollback_fn(result)
                        except Exception as rb_exc:
                            logger.error("Compensating rollback failed after audit error: %s", rb_exc)
                    raise
            except Exception as exc:
                if attempt < max_attempts - 1 and AuditService._is_retryable_concurrency_error(exc):
                    time.sleep(0.02 + random.uniform(0.0, 0.04))
                    continue
                raise
