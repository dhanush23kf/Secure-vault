"""Centralized server-side document permission enforcement (G1, G2, G3, G4)."""

from __future__ import annotations

from typing import Any

from app.extensions import get_db
from app.models.users import is_super_admin


class PermissionService:
    """Single source of truth for document access and management decisions.

    Permission matrix (G3):
    - Document owner:       view = Allowed, download = Allowed, manage = Allowed
    - View recipient:       view = Allowed, download = Denied,  manage = Denied
    - Download recipient:   view = Allowed, download = Allowed, manage = Denied
    - Unauthorised user:    view = Denied,  download = Denied,  manage = Denied
    - Revoked recipient:    view = Denied,  download = Denied,  manage = Denied
    - Admin (non-owner):    view = Denied,  download = Denied   (G4: no auto content access)
    """

    @staticmethod
    def get_active_document(document_id: str | None) -> dict[str, Any] | None:
        """Fetch an active, non-deleted document metadata record by ID."""
        if not document_id or not isinstance(document_id, str):
            return None
        db = get_db()
        doc = db.documents.find_one(
            {
                "_id": document_id,
                "status": "active",
                "deleted_at": None,
            }
        )
        return doc

    @staticmethod
    def get_active_share(document_id: str, recipient_id: str) -> dict[str, Any] | None:
        """Fetch the active (unrevoked) sharing relationship from MongoDB."""
        db = get_db()
        return db.shares.find_one(
            {
                "document_id": document_id,
                "recipient_id": recipient_id,
                "revoked_at": None,
            }
        )

    @staticmethod
    def _is_organisation_active(organisation_id: str | None) -> bool:
        """Verify an organisational user's tenant exists and is currently active."""
        if not organisation_id:
            return True
        db = get_db()
        org = db.organisations.find_one(
            {"_id": organisation_id, "status": "active"},
            {"_id": 1},
        )
        return org is not None

    @staticmethod
    def resolve_effective_permission(
        *,
        user: dict[str, Any] | None,
        document: dict[str, Any] | None,
    ) -> str | None:
        """Return 'owner', 'download', 'view', or None based on live MongoDB state."""
        if user is None or document is None:
            return None
        if user.get("status") != "active" or not bool(user.get("email_verified", True)):
            return None
        if is_super_admin(user) and not user.get("organisation_id"):
            return None
        if document.get("status") != "active" or document.get("deleted_at") is not None:
            return None

        # Strict organisation-level data isolation and active tenant validation
        doc_org = document.get("organisation_id")
        user_org = user.get("organisation_id")
        if doc_org != user_org:
            return None
        if not PermissionService._is_organisation_active(user_org):
            return None

        user_id = str(user["_id"])
        if str(document.get("owner_id")) == user_id:
            return "owner"

        share = PermissionService.get_active_share(str(document["_id"]), user_id)
        if share is None:
            return None

        perm = share.get("permission")
        if perm in {"view", "download"}:
            return perm
        return None

    @staticmethod
    def can_view_document(*, user: dict[str, Any] | None, document: dict[str, Any] | None) -> bool:
        """Return True iff user is owner or active view/download recipient."""
        return PermissionService.resolve_effective_permission(user=user, document=document) in {
            "owner",
            "view",
            "download",
        }

    @staticmethod
    def can_download_document(*, user: dict[str, Any] | None, document: dict[str, Any] | None) -> bool:
        """Return True iff user is owner or active download recipient."""
        return PermissionService.resolve_effective_permission(user=user, document=document) in {
            "owner",
            "download",
        }

    @staticmethod
    def can_manage_document(*, user: dict[str, Any] | None, document: dict[str, Any] | None) -> bool:
        """Return True iff user is the document owner."""
        if user is None or document is None:
            return False
        if user.get("status") != "active" or not bool(user.get("email_verified", True)):
            return False
        if is_super_admin(user) and not user.get("organisation_id"):
            return False
        if document.get("status") != "active" or document.get("deleted_at") is not None:
            return False
        if document.get("organisation_id") != user.get("organisation_id"):
            return False
        if not PermissionService._is_organisation_active(user.get("organisation_id")):
            return False
        return str(document.get("owner_id")) == str(user["_id"])

    @staticmethod
    def is_download_still_authorized(document_id: str, user_id: str) -> bool:
        """Full live MongoDB re-check used mid-stream during large file downloads (G2)."""
        db = get_db()
        user = db.users.find_one(
            {"_id": user_id},
            {
                "_id": 1,
                "status": 1,
                "email_verified": 1,
                "organisation_id": 1,
                "role": 1,
            },
        )
        doc = PermissionService.get_active_document(document_id)
        return PermissionService.resolve_effective_permission(user=user, document=doc) in {
            "owner",
            "download",
        }
