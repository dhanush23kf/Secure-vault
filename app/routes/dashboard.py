"""Dashboard, HTML views, document viewer page, and health check routes."""

from __future__ import annotations

from flask import Blueprint, g, jsonify, redirect, render_template, url_for

from app.extensions import get_client, get_db
from app.models.users import is_admin_role, serialize_user
from app.security.authentication import (
    is_platform_super_admin,
    login_required,
    no_super_admin_data_access,
)
from app.services.audit_service import AuditService
from app.services.document_service import DocumentService
from app.services.permission_service import PermissionService

dashboard_bp = Blueprint("dashboard_bp", __name__)


@dashboard_bp.get("/")
def landing_page():
    user = getattr(g, "current_user", None)
    if user is not None:
        if bool(user.get("must_change_password", False)):
            return redirect(url_for("auth_bp.force_password_change_page"))
        if is_admin_role(user):
            return redirect(url_for("admin_bp.admin_dashboard_page"))
        return redirect(url_for("dashboard_bp.dashboard_page"))
    return render_template("landing.html", initial_mode="select")


@dashboard_bp.get("/dashboard")
@login_required
def dashboard_page():
    user = g.current_user
    if is_platform_super_admin(user):
        return redirect(url_for("admin_bp.admin_dashboard_page"))
    user_id = str(user["_id"])
    owned_docs = DocumentService.list_owned_documents(user)
    shared_docs = DocumentService.list_shared_with_user(user)

    db = get_db()
    owned_ids = [d["id"] for d in owned_docs]
    shared_by_me_count = (
        db.shares.count_documents({"document_id": {"$in": owned_ids}, "revoked_at": None})
        if owned_ids
        else 0
    )
    recent_activity = AuditService.list_user_activity(user_id, limit=10)

    org_name = None
    team_name = None
    if user.get("organisation_id"):
        org = db.organisations.find_one({"_id": user["organisation_id"]}, {"organisation_name": 1})
        org_name = org["organisation_name"] if org else None
    if user.get("team_id"):
        team = db.teams.find_one({"_id": user["team_id"]}, {"team_name": 1})
        team_name = team["team_name"] if team else None

    stats = {
        "owned_count": len(owned_docs),
        "shared_with_me_count": len(shared_docs),
        "shared_by_me_count": shared_by_me_count,
    }
    return render_template(
        "dashboard.html",
        user=serialize_user(user, organisation_name=org_name, team_name=team_name),
        stats=stats,
        recent_uploads=owned_docs[:5],
        recent_activity=recent_activity,
    )


@dashboard_bp.get("/documents")
@no_super_admin_data_access
def my_documents_page():
    user = g.current_user
    owned_docs = DocumentService.list_owned_documents(user)
    return render_template(
        "my_documents.html",
        user=serialize_user(user),
        documents=owned_docs,
    )


@dashboard_bp.get("/shared")
@no_super_admin_data_access
def shared_documents_page():
    user = g.current_user
    shared_docs = DocumentService.list_shared_with_user(user)
    return render_template(
        "shared_documents.html",
        user=serialize_user(user),
        documents=shared_docs,
    )


@dashboard_bp.get("/documents/<document_id>/viewer")
@login_required
def document_viewer_page(document_id: str):
    user = g.current_user
    doc = PermissionService.get_active_document(document_id)
    perm = PermissionService.resolve_effective_permission(user=user, document=doc)
    if doc is None or perm is None:
        AuditService.record_denied_access(
            actor=user,
            action="viewer_page",
            document_id=document_id,
            reason="Unauthorized or nonexistent document viewer request.",
        )
        return render_template("errors/404.html"), 404

    db = get_db()
    owner_info = db.users.find_one(
        {"_id": doc["owner_id"]}, {"_id": 1, "name": 1, "email": 1}
    )
    return render_template(
        "document_viewer.html",
        user=serialize_user(user),
        document_id=str(doc["_id"]),
        filename=doc["sanitized_filename"],
        extension=doc["extension"],
        size=doc["size"],
        permission=perm,
        owner=owner_info,
    )


@dashboard_bp.get("/profile")
@login_required
def profile_page():
    return render_template("profile.html", user=serialize_user(g.current_user))


@dashboard_bp.get("/health")
def health_check():
    try:
        client = get_client()
        client.admin.command("ping")
        return jsonify({"status": "ok", "database": "connected"}), 200
    except Exception:
        return jsonify({"status": "error", "database": "unavailable"}), 503
