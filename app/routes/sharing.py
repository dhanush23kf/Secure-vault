"""Document sharing and revocation routes (owner-only enforcement)."""

from __future__ import annotations

from flask import Blueprint, g, jsonify, request

from app.security.authentication import login_required
from app.security.csrf import csrf_protect
from app.services.document_service import DocumentAccessError
from app.services.sharing_service import SharingError, SharingService

sharing_bp = Blueprint("sharing_bp", __name__)


@sharing_bp.get("/api/documents/<document_id>/shares")
@login_required
def list_document_shares(document_id: str):
    try:
        shares = SharingService.list_shares(user=g.current_user, document_id=document_id)
    except DocumentAccessError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    return jsonify({"shares": shares})


@sharing_bp.post("/api/documents/<document_id>/shares")
@login_required
@csrf_protect
def create_document_share(document_id: str):
    data = request.get_json(silent=True) or request.form or {}
    recipient_id = data.get("recipient_id")
    recipient_email = data.get("recipient_email") or data.get("email")
    permission = (data.get("permission") or "").strip().lower()

    try:
        share = SharingService.grant_share(
            user=g.current_user,
            document_id=document_id,
            recipient_id=recipient_id,
            recipient_email=recipient_email,
            permission=permission,
        )
    except (DocumentAccessError, SharingError) as exc:
        return jsonify({"error": str(exc)}), exc.status_code

    return jsonify({"message": "Access granted.", "share": share}), 201


@sharing_bp.patch("/api/documents/<document_id>/shares/<recipient_id>")
@login_required
@csrf_protect
def update_document_share(document_id: str, recipient_id: str):
    data = request.get_json(silent=True) or request.form or {}
    permission = (data.get("permission") or "").strip().lower()

    try:
        share = SharingService.update_share_permission(
            user=g.current_user,
            document_id=document_id,
            recipient_id=recipient_id,
            new_permission=permission,
        )
    except (DocumentAccessError, SharingError) as exc:
        return jsonify({"error": str(exc)}), exc.status_code

    return jsonify({"message": "Permission updated.", "share": share})


@sharing_bp.delete("/api/documents/<document_id>/shares/<recipient_id>")
@login_required
@csrf_protect
def revoke_document_share(document_id: str, recipient_id: str):
    try:
        share = SharingService.revoke_share(
            user=g.current_user,
            document_id=document_id,
            recipient_id=recipient_id,
        )
    except (DocumentAccessError, SharingError) as exc:
        return jsonify({"error": str(exc)}), exc.status_code

    return jsonify({"message": "Access revoked immediately.", "share": share})
