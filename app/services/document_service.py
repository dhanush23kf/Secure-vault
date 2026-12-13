"""Document lifecycle service: upload, listing, safe viewing, streaming download, and deletion."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Iterator

from flask import current_app, g, has_request_context
from werkzeug.datastructures import FileStorage

from app.extensions import get_db
from app.models.documents import new_document_record, serialize_document
from app.services.audit_service import AuditService
from app.services.permission_service import PermissionService
from app.services.storage_service import (
    FileValidationError,
    StorageService,
    validate_file_content,
)

logger = logging.getLogger(__name__)


class DocumentAccessError(Exception):
    """Raised when a document does not exist or the user lacks permission."""

    def __init__(self, message: str, status_code: int = 404) -> None:
        super().__init__(message)
        self.status_code = status_code


class DocumentService:
    """Manages confidential documents stored in MongoDB metadata + GridFS."""

    @staticmethod
    def upload_document(
        *,
        owner: dict[str, Any],
        file_storage: FileStorage | None,
    ) -> dict[str, Any]:
        """Validate, store in GridFS, persist metadata, and atomically write upload audit event."""
        if file_storage is None or not file_storage.filename:
            raise FileValidationError("No file provided.")

        max_size = int(current_app.config["MAX_UPLOAD_SIZE"])
        raw_bytes = file_storage.stream.read(max_size + 1)
        if len(raw_bytes) > max_size:
            raise FileValidationError(
                f"File exceeds maximum allowed size of {max_size // (1024 * 1024)} MB."
            )

        sanitized, ext, canonical_mime, sha256_digest = validate_file_content(
            data=raw_bytes,
            raw_filename=file_storage.filename,
            declared_mime=file_storage.mimetype,
            max_size=max_size,
        )

        # Phase 1: Store binary payload in GridFS under an internal random name
        internal_gridfs_name = f"tv_{uuid.uuid4().hex}"
        gridfs_file_id = StorageService.store_bytes(
            data=raw_bytes,
            internal_name=internal_gridfs_name,
            content_type=canonical_mime,
        )

        owner_id = str(owner["_id"])
        doc_record = new_document_record(
            owner_id=owner_id,
            filename=sanitized,
            sanitized_filename=sanitized,
            content_type=canonical_mime,
            extension=ext,
            size=len(raw_bytes),
            gridfs_file_id=gridfs_file_id,
            sha256_digest=sha256_digest,
            organisation_id=owner.get("organisation_id"),
        )

        db = get_db()

        def _insert_doc(session: Any | None) -> dict[str, Any]:
            db.documents.insert_one(doc_record, session=session)
            return doc_record

        def _audit(created: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": owner,
                "action": "upload",
                "outcome": "success",
                "document_id": str(created["_id"]),
                "metadata": {
                    "filename": created["sanitized_filename"],
                    "extension": created["extension"],
                    "content_type": created["content_type"],
                    "size": created["size"],
                    "sha256": created["sha256_digest"],
                },
            }

        def _rollback(created: dict[str, Any]) -> None:
            db.documents.delete_one({"_id": created["_id"]})

        # Phase 2: Commit metadata + audit atomically; clean up GridFS on any failure
        try:
            created_doc = AuditService.execute_audited_operation(
                business_fn=_insert_doc,
                audit_builder=_audit,
                rollback_fn=_rollback,
            )
        except Exception:
            StorageService.delete_file(gridfs_file_id)
            raise

        return serialize_document(created_doc, permission="owner")

    @staticmethod
    def list_owned_documents(user: dict[str, Any]) -> list[dict[str, Any]]:
        """List active documents owned by the authenticated user."""
        db = get_db()
        user_id = str(user["_id"])
        docs = list(
            db.documents.find(
                {"owner_id": user_id, "status": "active", "deleted_at": None}
            ).sort("created_at", -1)
        )
        if not docs:
            return []

        doc_ids = [str(d["_id"]) for d in docs]
        active_shares = list(
            db.shares.find(
                {"document_id": {"$in": doc_ids}, "revoked_at": None},
                {"document_id": 1},
            )
        )
        counts: dict[str, int] = {}
        for sh in active_shares:
            did = str(sh["document_id"])
            counts[did] = counts.get(did, 0) + 1

        results = []
        for doc in docs:
            item = serialize_document(doc, permission="owner")
            item["active_share_count"] = counts.get(str(doc["_id"]), 0)
            results.append(item)
        return results

    @staticmethod
    def list_shared_with_user(user: dict[str, Any]) -> list[dict[str, Any]]:
        """List active documents explicitly shared with the authenticated user."""
        db = get_db()
        user_id = str(user["_id"])
        shares = list(
            db.shares.find({"recipient_id": user_id, "revoked_at": None}).sort(
                "updated_at", -1
            )
        )
        if not shares:
            return []

        doc_ids = [s["document_id"] for s in shares]
        docs_by_id = {
            str(d["_id"]): d
            for d in db.documents.find(
                {
                    "_id": {"$in": doc_ids},
                    "status": "active",
                    "deleted_at": None,
                }
            )
        }
        owner_ids = list({str(d["owner_id"]) for d in docs_by_id.values()})
        owners_by_id = {
            str(u["_id"]): u
            for u in db.users.find(
                {"_id": {"$in": owner_ids}},
                {"_id": 1, "name": 1, "email": 1},
            )
        }

        results: list[dict[str, Any]] = []
        for share in shares:
            doc = docs_by_id.get(str(share["document_id"]))
            if doc is None:
                continue
            owner_info = owners_by_id.get(str(doc["owner_id"]))
            results.append(
                serialize_document(
                    doc,
                    owner_info=owner_info,
                    permission=share["permission"],
                    share_info=share,
                )
            )
        return results

    @staticmethod
    def get_authorized_metadata(
        *, user: dict[str, Any], document_id: str
    ) -> dict[str, Any]:
        """Return document metadata only if user is owner or active recipient."""
        doc = PermissionService.get_active_document(document_id)
        perm = PermissionService.resolve_effective_permission(user=user, document=doc)
        if doc is None or perm is None:
            AuditService.record_denied_access(
                actor=user,
                action="metadata",
                document_id=document_id,
                reason="Document not found or access denied.",
            )
            raise DocumentAccessError("Document not found.", status_code=404)

        db = get_db()
        owner_info = db.users.find_one(
            {"_id": doc["owner_id"]}, {"_id": 1, "name": 1, "email": 1}
        )
        return serialize_document(doc, owner_info=owner_info, permission=perm)

    @staticmethod
    def get_safe_view(
        *, user: dict[str, Any], document_id: str
    ) -> dict[str, Any]:
        """Authorize view access, generate non-original safe preview, and log 'view' audit event."""
        doc = PermissionService.get_active_document(document_id)
        perm = PermissionService.resolve_effective_permission(user=user, document=doc)
        if doc is None or perm not in {"owner", "view", "download"}:
            AuditService.record_denied_access(
                actor=user,
                action="view",
                document_id=document_id,
                reason="View access denied or document unavailable.",
            )
            raise DocumentAccessError("Document not found.", status_code=404)

        preview = StorageService.generate_safe_preview_metadata(doc)
        AuditService.record_event(
            actor=user,
            action="view",
            outcome="success",
            document_id=str(doc["_id"]),
            metadata={
                "permission": perm,
                "preview_type": preview.get("preview_type"),
            },
        )

        db = get_db()
        owner_info = db.users.find_one(
            {"_id": doc["owner_id"]}, {"_id": 1, "name": 1, "email": 1}
        )
        return {
            "document": serialize_document(doc, owner_info=owner_info, permission=perm),
            "preview": preview,
        }

    @staticmethod
    def render_view_page(
        *, user: dict[str, Any], document_id: str, page_number: int
    ) -> bytes:
        """Authorize live and render a sanitized PNG page preview (never original file bytes)."""
        doc = PermissionService.get_active_document(document_id)
        perm = PermissionService.resolve_effective_permission(user=user, document=doc)
        if doc is None or perm not in {"owner", "view", "download"}:
            AuditService.record_denied_access(
                actor=user,
                action="view_page",
                document_id=document_id,
                reason="View page access denied or document unavailable.",
            )
            raise DocumentAccessError("Document not found.", status_code=404)

        try:
            return StorageService.render_safe_preview_page_png(doc, page_number)
        except ValueError as exc:
            raise DocumentAccessError(str(exc), status_code=404) from exc

    @staticmethod
    def prepare_download(
        *, user: dict[str, Any], document_id: str
    ) -> tuple[dict[str, Any], Iterator[bytes]]:
        """Authorize download permission, audit 'download', and return revocable chunk iterator."""
        doc = PermissionService.get_active_document(document_id)
        perm = PermissionService.resolve_effective_permission(user=user, document=doc)

        if doc is None or perm is None:
            AuditService.record_denied_access(
                actor=user,
                action="download",
                document_id=document_id,
                reason="Document not found or user has no active access.",
            )
            raise DocumentAccessError("Document not found.", status_code=404)

        if perm not in {"owner", "download"}:
            AuditService.record_denied_access(
                actor=user,
                action="download",
                document_id=document_id,
                reason="Download denied: recipient only holds view permission.",
            )
            raise DocumentAccessError(
                "Forbidden: download permission is required.", status_code=403
            )

        # Record download event before streaming begins (fail-closed if audit fails)
        AuditService.record_event(
            actor=user,
            action="download",
            outcome="success",
            document_id=str(doc["_id"]),
            metadata={
                "permission": perm,
                "filename": doc["sanitized_filename"],
                "size": doc["size"],
            },
        )

        chunk_size = int(current_app.config.get("STREAM_CHUNK_SIZE", 65536))
        user_id = str(user["_id"])
        user_snapshot = dict(user)
        req_id = getattr(g, "request_id", None) if has_request_context() else None
        gridfs_file_id = doc["gridfs_file_id"]

        def _guarded_stream() -> Iterator[bytes]:
            for chunk in StorageService.iter_chunks(gridfs_file_id, chunk_size=chunk_size):
                # G2: Re-check live permission on every chunk to halt mid-stream if revoked
                if not PermissionService.is_download_still_authorized(document_id, user_id):
                    AuditService.record_denied_access(
                        actor=user_snapshot,
                        action="download_stream_revoked",
                        document_id=document_id,
                        reason="Permission revoked or document deleted mid-stream.",
                        request_id=f"{req_id}:stream_revoked" if req_id else None,
                    )
                    logger.warning(
                        "Aborted active download stream for document %s user %s due to revocation.",
                        document_id,
                        user_id,
                    )
                    return
                yield chunk

        return doc, _guarded_stream()

    @staticmethod
    def rename_document(
        *,
        user: dict[str, Any],
        document_id: str,
        new_filename: str,
    ) -> dict[str, Any]:
        """Owner-only document rename preserving the original validated extension."""
        doc = PermissionService.get_active_document(document_id)
        if doc is None:
            AuditService.record_denied_access(
                actor=user,
                action="rename",
                document_id=document_id,
                reason="Document not found or already deleted.",
            )
            raise DocumentAccessError("Document not found.", status_code=404)

        if not PermissionService.can_manage_document(user=user, document=doc):
            perm = PermissionService.resolve_effective_permission(user=user, document=doc)
            AuditService.record_denied_access(
                actor=user,
                action="rename",
                document_id=document_id,
                reason="Only the document owner can rename a document.",
            )
            if perm in {"view", "download"}:
                raise DocumentAccessError(
                    "Forbidden: only the document owner can rename this document.",
                    status_code=403,
                )
            raise DocumentAccessError("Document not found.", status_code=404)

        raw = (new_filename or "").strip()
        if not raw:
            raise FileValidationError("Document name cannot be empty.")
        if any(ch in raw for ch in ("/", "\\", "\x00", "<", ">", '"')) or ".." in raw:
            raise FileValidationError("Document name contains invalid characters.")

        ext = str(doc.get("extension") or "").strip().lower().lstrip(".")
        if ext:
            suffix = f".{ext}"
            if raw.lower().endswith(suffix):
                base = raw[: -len(suffix)].strip()
            else:
                base = raw
            if not base:
                raise FileValidationError("Document name cannot be empty.")
            clean_filename = f"{base}{suffix}"
        else:
            clean_filename = raw

        if len(clean_filename) > 180:
            raise FileValidationError("Document name must be 180 characters or fewer.")

        from werkzeug.utils import secure_filename

        safe_download = secure_filename(clean_filename)
        if not safe_download:
            safe_download = f"document.{ext}" if ext else "document"
        elif ext and not safe_download.lower().endswith(f".{ext}"):
            safe_download = f"{safe_download}.{ext}"

        db = get_db()
        old_filename = doc["filename"]
        old_sanitized = doc.get("sanitized_filename", old_filename)

        def _update_name(session: Any | None) -> dict[str, Any]:
            res = db.documents.update_one(
                {"_id": document_id, "owner_id": str(user["_id"]), "deleted_at": None},
                {
                    "$set": {
                        "filename": clean_filename,
                        "sanitized_filename": safe_download,
                    }
                },
                session=session,
            )
            if res.matched_count != 1:
                raise DocumentAccessError("Document not found.", status_code=404)
            updated = db.documents.find_one({"_id": document_id}, session=session)
            return updated or {**doc, "filename": clean_filename, "sanitized_filename": safe_download}

        def _audit(updated_doc: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": user,
                "action": "rename",
                "outcome": "success",
                "document_id": str(updated_doc["_id"]),
                "metadata": {
                    "old_filename": old_filename,
                    "new_filename": clean_filename,
                },
            }

        def _rollback(_updated_doc: dict[str, Any]) -> None:
            db.documents.update_one(
                {"_id": document_id},
                {
                    "$set": {
                        "filename": old_filename,
                        "sanitized_filename": old_sanitized,
                    }
                },
            )

        updated_doc = AuditService.execute_audited_operation(
            business_fn=_update_name,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        return serialize_document(updated_doc)

    @staticmethod
    def delete_document(*, user: dict[str, Any], document_id: str) -> None:
        """Owner-only two-phase document deletion (soft-delete + share revocation + audit, then GridFS cleanup)."""
        doc = PermissionService.get_active_document(document_id)
        if doc is None:
            AuditService.record_denied_access(
                actor=user,
                action="delete",
                document_id=document_id,
                reason="Document not found or already deleted.",
            )
            raise DocumentAccessError("Document not found.", status_code=404)

        if not PermissionService.can_manage_document(user=user, document=doc):
            perm = PermissionService.resolve_effective_permission(user=user, document=doc)
            AuditService.record_denied_access(
                actor=user,
                action="delete",
                document_id=document_id,
                reason="Only the document owner can delete a document.",
            )
            if perm in {"view", "download"}:
                raise DocumentAccessError(
                    "Forbidden: only the document owner can delete this document.",
                    status_code=403,
                )
            raise DocumentAccessError("Document not found.", status_code=404)

        db = get_db()
        now = datetime.now(timezone.utc)
        gridfs_file_id = doc["gridfs_file_id"]

        def _soft_delete(session: Any | None) -> dict[str, Any]:
            res = db.documents.update_one(
                {"_id": document_id, "owner_id": str(user["_id"]), "deleted_at": None},
                {"$set": {"status": "deleted", "deleted_at": now}},
                session=session,
            )
            if res.matched_count != 1:
                raise DocumentAccessError("Document not found.", status_code=404)

            db.shares.update_many(
                {"document_id": document_id, "revoked_at": None},
                {"$set": {"revoked_at": now, "updated_at": now}},
                session=session,
            )
            return doc

        def _audit(deleted_doc: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": user,
                "action": "delete",
                "outcome": "success",
                "document_id": str(deleted_doc["_id"]),
                "metadata": {"filename": deleted_doc["sanitized_filename"]},
            }

        def _rollback(deleted_doc: dict[str, Any]) -> None:
            db.documents.update_one(
                {"_id": deleted_doc["_id"]},
                {"$set": {"status": "active", "deleted_at": None}},
            )

        # Phase 1: Atomic metadata deletion + share revocation + audit log
        AuditService.execute_audited_operation(
            business_fn=_soft_delete,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )

        # Phase 2: Delete binary GridFS payload after atomic commit
        StorageService.delete_file(gridfs_file_id)
