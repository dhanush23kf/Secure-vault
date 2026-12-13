"""Dashboard, HTML views, document viewer page, and health check routes."""

from __future__ import annotations

from typing import Any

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


def _resolve_user_org_context(user: dict[str, Any]) -> dict[str, Any]:
    """Resolve read-only company, team, and organisation admin display details."""
    db = get_db()
    org_name = None
    org_code = None
    team_name = None
    org_admin = None

    org_id = user.get("organisation_id")
    if org_id:
        org = db.organisations.find_one(
            {"_id": org_id},
            {"organisation_name": 1, "organisation_code": 1},
        )
        if org:
            org_name = org.get("organisation_name")
            org_code = org.get("organisation_code")

        admin_doc = db.users.find_one(
            {
                "organisation_id": org_id,
                "role": {"$in": ["organisation_admin", "admin"]},
                "status": {"$ne": "deleted"},
            },
            {"name": 1, "email": 1},
        )
        if admin_doc is None and user.get("created_by"):
            admin_doc = db.users.find_one(
                {"_id": user["created_by"], "status": {"$ne": "deleted"}},
                {"name": 1, "email": 1},
            )
        if admin_doc:
            org_admin = {
                "name": admin_doc.get("name", ""),
                "email": admin_doc.get("email", ""),
            }

    if user.get("team_id"):
        team = db.teams.find_one({"_id": user["team_id"]}, {"team_name": 1})
        team_name = team.get("team_name") if team else None

    teammates: list[dict[str, Any]] = []
    if org_id:
        member_query: dict[str, Any] = {
            "organisation_id": org_id,
            "status": {"$ne": "deleted"},
            "role": {"$nin": ["organisation_admin", "admin", "super_admin"]},
        }
        if user.get("team_id"):
            member_query["team_id"] = user["team_id"]

        docs = list(
            db.users.find(
                member_query,
                {"_id": 1, "name": 1, "email": 1, "username": 1},
            )
            .sort("name", 1)
            .limit(100)
        )
        current_uid = str(user["_id"])
        for doc in docs:
            raw_name = (doc.get("name") or doc.get("username") or doc.get("email") or "Member").strip()
            parts = raw_name.split()
            initials = (parts[0][0] + parts[1][0]).upper() if len(parts) > 1 else raw_name[:2].upper()
            teammates.append(
                {
                    "id": str(doc["_id"]),
                    "name": raw_name,
                    "email": doc.get("email", ""),
                    "initials": initials,
                    "is_self": str(doc["_id"]) == current_uid,
                }
            )

    return {
        "organisation_name": org_name,
        "organisation_code": org_code,
        "team_name": team_name,
        "org_admin": org_admin,
        "team_members": teammates,
    }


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

    shared_history: list[dict[str, Any]] = []
    if not user.get("organisation_id"):
        raw_shares = list(
            db.shares.find(
                {"$or": [{"owner_id": user_id}, {"recipient_id": user_id}]},
                {
                    "document_id": 1,
                    "owner_id": 1,
                    "recipient_id": 1,
                    "permission": 1,
                    "revoked_at": 1,
                    "created_at": 1,
                    "updated_at": 1,
                },
            )
            .sort("updated_at", -1)
            .limit(20)
        )
        doc_ids = list({str(s["document_id"]) for s in raw_shares if s.get("document_id")})
        party_ids = list(
            {
                str(uid)
                for s in raw_shares
                for uid in (s.get("owner_id"), s.get("recipient_id"))
                if uid
            }
        )
        doc_map = (
            {
                str(d["_id"]): d.get("filename", "Document")
                for d in db.documents.find({"_id": {"$in": doc_ids}}, {"filename": 1})
            }
            if doc_ids
            else {}
        )
        email_map = (
            {
                str(u["_id"]): u.get("email", "—")
                for u in db.users.find({"_id": {"$in": party_ids}}, {"email": 1})
            }
            if party_ids
            else {}
        )
        for sh in raw_shares:
            ts = sh.get("updated_at") or sh.get("created_at")
            if hasattr(ts, "strftime"):
                date_str = ts.strftime("%Y-%m-%d")
                time_str = ts.strftime("%H:%M UTC")
            else:
                ts_txt = str(ts or "")
                date_str = ts_txt[:10] if len(ts_txt) >= 10 else "—"
                time_str = ts_txt[11:16] + " UTC" if len(ts_txt) >= 16 else "—"
            shared_history.append(
                {
                    "from_email": email_map.get(str(sh.get("owner_id")), "—"),
                    "to_email": email_map.get(str(sh.get("recipient_id")), "—"),
                    "document_name": doc_map.get(str(sh.get("document_id")), "Deleted document"),
                    "date": date_str,
                    "time": time_str,
                    "active": sh.get("revoked_at") is None,
                }
            )

    ctx = _resolve_user_org_context(user)

    stats = {
        "owned_count": len(owned_docs),
        "shared_with_me_count": len(shared_docs),
        "shared_by_me_count": shared_by_me_count,
    }
    return render_template(
        "dashboard.html",
        user=serialize_user(
            user,
            organisation_name=ctx["organisation_name"],
            team_name=ctx["team_name"],
        ),
        org_admin=ctx["org_admin"],
        team_members=ctx["team_members"],
        stats=stats,
        shared_history=shared_history,
        recent_uploads=owned_docs[:5],
        recent_activity=recent_activity,
    )


@dashboard_bp.get("/documents")
@no_super_admin_data_access
def my_documents_page():
    user = g.current_user
    owned_docs = DocumentService.list_owned_documents(user)
    ctx = _resolve_user_org_context(user)
    return render_template(
        "my_documents.html",
        user=serialize_user(
            user,
            organisation_name=ctx["organisation_name"],
            team_name=ctx["team_name"],
        ),
        documents=owned_docs,
    )


@dashboard_bp.get("/shared")
@no_super_admin_data_access
def shared_documents_page():
    user = g.current_user
    shared_docs = DocumentService.list_shared_with_user(user)
    ctx = _resolve_user_org_context(user)
    return render_template(
        "shared_documents.html",
        user=serialize_user(
            user,
            organisation_name=ctx["organisation_name"],
            team_name=ctx["team_name"],
        ),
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
    user = g.current_user
    ctx = _resolve_user_org_context(user)
    return render_template(
        "profile.html",
        user=serialize_user(
            user,
            organisation_name=ctx["organisation_name"],
            team_name=ctx["team_name"],
        ),
        organisation_code=ctx["organisation_code"],
        org_admin=ctx["org_admin"],
    )


@dashboard_bp.get("/health")
def health_check():
    try:
        client = get_client()
        client.admin.command("ping")
        return jsonify({"status": "ok", "database": "connected"}), 200
    except Exception:
        return jsonify({"status": "error", "database": "unavailable"}), 503
