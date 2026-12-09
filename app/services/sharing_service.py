"""Document sharing, permission modification, and immediate revocation service."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pymongo.errors import DuplicateKeyError

from app.extensions import get_db
from app.models.shares import VALID_PERMISSIONS, new_share_doc, serialize_share
from app.models.users import normalize_email
from app.services.audit_service import AuditService
from app.services.document_service import DocumentAccessError
from app.services.permission_service import PermissionService


class SharingError(ValueError):
    """Raised on invalid sharing operations."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def _require_owner(user: dict[str, Any], document_id: str, action: str) -> dict[str, Any]:
    doc = PermissionService.get_active_document(document_id)
    if doc is None:
        AuditService.record_denied_access(
            actor=user,
            action=action,
            document_id=document_id,
            reason="Document not found or deleted.",
        )
        raise DocumentAccessError("Document not found.", status_code=404)

    if not PermissionService.can_manage_document(user=user, document=doc):
        perm = PermissionService.resolve_effective_permission(user=user, document=doc)
        AuditService.record_denied_access(
            actor=user,
            action=action,
            document_id=document_id,
            reason="Only the document owner can manage sharing.",
        )
        if perm in {"view", "download"}:
            raise DocumentAccessError(
                "Forbidden: only the document owner can manage sharing.",
                status_code=403,
            )
        raise DocumentAccessError("Document not found.", status_code=404)

    return doc


class SharingService:
    """Handles owner-controlled document sharing and immediate revocation."""

    @staticmethod
    def list_shares(*, user: dict[str, Any], document_id: str) -> list[dict[str, Any]]:
        """List active and historical shares for a document (owner only)."""
        _require_owner(user, document_id, "list_shares")
        db = get_db()
        shares = list(
            db.shares.find({"document_id": document_id}).sort("created_at", -1)
        )
        if not shares:
            return []

        recipient_ids = list({str(s["recipient_id"]) for s in shares})
        recipients_by_id = {
            str(u["_id"]): u
            for u in db.users.find(
                {"_id": {"$in": recipient_ids}},
                {"_id": 1, "name": 1, "email": 1},
            )
        }
        return [
            serialize_share(s, recipient=recipients_by_id.get(str(s["recipient_id"])))
            for s in shares
        ]

    @staticmethod
    def grant_share(
        *,
        user: dict[str, Any],
        document_id: str,
        recipient_id: str | None = None,
        recipient_email: str | None = None,
        permission: str,
    ) -> dict[str, Any]:
        """Grant view or download access to a registered recipient (owner only)."""
        doc = _require_owner(user, document_id, "share")

        if permission not in VALID_PERMISSIONS:
            raise SharingError("Permission must be 'view' or 'download'.", status_code=400)

        db = get_db()
        recipient = None
        if recipient_id:
            recipient = db.users.find_one({"_id": str(recipient_id), "status": "active"})
        elif recipient_email:
            recipient = db.users.find_one(
                {"normalized_email": normalize_email(recipient_email), "status": "active"}
            )

        if recipient is None or not bool(recipient.get("email_verified", True)):
            raise SharingError("Recipient user not found or inactive.", status_code=404)

        # Enforce organisation-level isolation on document sharing
        if doc.get("organisation_id") != recipient.get("organisation_id"):
            raise SharingError("Cannot share documents across organisation boundaries.", status_code=403)

        target_id = str(recipient["_id"])
        owner_id = str(user["_id"])
        if target_id == owner_id:
            raise SharingError("You cannot share a document with yourself.", status_code=400)

        existing = PermissionService.get_active_share(document_id, target_id)
        if existing is not None:
            raise SharingError(
                "An active share already exists for this recipient. Update or revoke it instead.",
                status_code=409,
            )

        share_doc = new_share_doc(
            document_id=str(doc["_id"]),
            owner_id=owner_id,
            recipient_id=target_id,
            permission=permission,
        )

        def _insert_share(session: Any | None) -> dict[str, Any]:
            try:
                db.shares.insert_one(share_doc, session=session)
            except DuplicateKeyError as exc:
                raise SharingError(
                    "An active share already exists for this recipient.", status_code=409
                ) from exc
            return share_doc

        def _audit(created: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": user,
                "action": "share",
                "outcome": "success",
                "document_id": str(doc["_id"]),
                "target_user_id": target_id,
                "metadata": {
                    "permission": permission,
                    "recipient_email": recipient["email"],
                    "share_id": str(created["_id"]),
                },
            }

        def _rollback(created: dict[str, Any]) -> None:
            db.shares.delete_one({"_id": created["_id"]})

        created = AuditService.execute_audited_operation(
            business_fn=_insert_share,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        return serialize_share(created, recipient=recipient)

    @staticmethod
    def update_share_permission(
        *,
        user: dict[str, Any],
        document_id: str,
        recipient_id: str,
        new_permission: str,
    ) -> dict[str, Any]:
        """Modify an active share's permission level (owner only)."""
        doc = _require_owner(user, document_id, "permission_change")

        if new_permission not in VALID_PERMISSIONS:
            raise SharingError("Permission must be 'view' or 'download'.", status_code=400)

        db = get_db()
        active_share = PermissionService.get_active_share(document_id, recipient_id)
        if active_share is None:
            raise SharingError("Active sharing relationship not found.", status_code=404)

        old_permission = active_share["permission"]
        now = datetime.now(timezone.utc)

        def _update(session: Any | None) -> dict[str, Any]:
            res = db.shares.update_one(
                {"_id": active_share["_id"], "revoked_at": None},
                {"$set": {"permission": new_permission, "updated_at": now}},
                session=session,
            )
            if res.matched_count != 1:
                raise SharingError("Active sharing relationship not found.", status_code=404)
            updated = db.shares.find_one({"_id": active_share["_id"]}, session=session)
            assert updated is not None
            return updated

        def _audit(updated: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": user,
                "action": "permission_change",
                "outcome": "success",
                "document_id": str(doc["_id"]),
                "target_user_id": recipient_id,
                "metadata": {
                    "old_permission": old_permission,
                    "new_permission": new_permission,
                    "share_id": str(updated["_id"]),
                },
            }

        def _rollback(_: dict[str, Any]) -> None:
            db.shares.update_one(
                {"_id": active_share["_id"]},
                {"$set": {"permission": old_permission, "updated_at": active_share["updated_at"]}},
            )

        updated_share = AuditService.execute_audited_operation(
            business_fn=_update,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        recipient = db.users.find_one({"_id": recipient_id}, {"_id": 1, "name": 1, "email": 1})
        return serialize_share(updated_share, recipient=recipient)

    @staticmethod
    def revoke_share(
        *,
        user: dict[str, Any],
        document_id: str,
        recipient_id: str,
    ) -> dict[str, Any]:
        """Immediately revoke an active sharing relationship (owner only)."""
        doc = _require_owner(user, document_id, "revoke")

        db = get_db()
        active_share = PermissionService.get_active_share(document_id, recipient_id)
        if active_share is None:
            raise SharingError("Active sharing relationship not found.", status_code=404)

        now = datetime.now(timezone.utc)

        def _revoke(session: Any | None) -> dict[str, Any]:
            res = db.shares.update_one(
                {"_id": active_share["_id"], "revoked_at": None},
                {"$set": {"revoked_at": now, "updated_at": now}},
                session=session,
            )
            if res.matched_count != 1:
                raise SharingError("Active sharing relationship not found.", status_code=404)
            updated = db.shares.find_one({"_id": active_share["_id"]}, session=session)
            assert updated is not None
            return updated

        def _audit(revoked: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": user,
                "action": "revoke",
                "outcome": "success",
                "document_id": str(doc["_id"]),
                "target_user_id": recipient_id,
                "metadata": {
                    "previous_permission": active_share["permission"],
                    "share_id": str(revoked["_id"]),
                },
            }

        def _rollback(_: dict[str, Any]) -> None:
            db.shares.update_one(
                {"_id": active_share["_id"]},
                {"$set": {"revoked_at": None, "updated_at": active_share["updated_at"]}},
            )

        revoked_share = AuditService.execute_audited_operation(
            business_fn=_revoke,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        recipient = db.users.find_one({"_id": recipient_id}, {"_id": 1, "name": 1, "email": 1})
        return serialize_share(revoked_share, recipient=recipient)
