"""Audit log viewing routes (document owner & user personal activity)."""

from __future__ import annotations

from flask import Blueprint, g, jsonify, render_template, request

from app.models.users import is_admin_role, is_super_admin, serialize_user
from app.security.authentication import login_required
from app.services.audit_service import AuditService
from app.services.permission_service import PermissionService

audit_bp = Blueprint("audit_bp", __name__)


@audit_bp.get("/audit")
@login_required
def audit_page():
    user = g.current_user
    if is_super_admin(user) and not user.get("organisation_id"):
        events = AuditService.list_all_events(limit=200)
        verification = AuditService.verify_chain()
    elif is_admin_role(user) and user.get("organisation_id"):
        events = AuditService.list_org_events(organisation_id=str(user["organisation_id"]), limit=150)
        verification = None
    else:
        events = AuditService.list_user_activity(str(user["_id"]), limit=100)
        verification = None

    return render_template(
        "audit.html",
        user=serialize_user(user),
        events=events,
        verification=verification,
    )


@audit_bp.get("/api/audit/activity")
@login_required
def my_audit_activity():
    limit = min(int(request.args.get("limit", 50)), 200)
    events = AuditService.list_user_activity(str(g.current_user["_id"]), limit=limit)
    return jsonify({"events": events})


@audit_bp.get("/api/documents/<document_id>/audit")
@login_required
def document_audit_events(document_id: str):
    user = g.current_user
    doc = PermissionService.get_active_document(document_id)
    if doc is None or not PermissionService.can_manage_document(user=user, document=doc):
        AuditService.record_denied_access(
            actor=user,
            action="document_audit",
            document_id=document_id,
            reason="Only the document owner can view document audit logs.",
        )
        return jsonify({"error": "Document not found."}), 404

    events = AuditService.list_document_events(document_id, limit=150)
    return jsonify({"document_id": document_id, "events": events})
