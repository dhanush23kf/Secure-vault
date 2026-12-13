"""Enterprise Administrator routes: organisation, teams, member provisioning, and audit."""

from __future__ import annotations

from flask import Blueprint, g, jsonify, render_template, request

from app.models.users import is_super_admin, serialize_user
from app.security.authentication import (
    admin_required,
    is_platform_super_admin,
    super_admin_required,
)
from app.security.csrf import csrf_protect
from app.services.audit_service import AuditService
from app.services.document_service import DocumentService
from app.services.org_service import OrgError, OrgService

admin_bp = Blueprint("admin_bp", __name__)


@admin_bp.get("/admin")
@admin_required
def admin_dashboard_page():
    user = g.current_user
    overview = OrgService.get_dashboard_overview(admin_user=user)
    is_super = is_super_admin(user)

    if is_super and not user.get("organisation_id"):
        from app.extensions import get_db

        db = get_db()
        orgs_map = {str(o["_id"]): o["organisation_name"] for o in db.organisations.find({}, {"_id": 1, "organisation_name": 1})}
        teams_map = {str(t["_id"]): t["team_name"] for t in db.teams.find({}, {"_id": 1, "team_name": 1})}
        members = [
            serialize_user(
                u,
                organisation_name=orgs_map.get(str(u.get("organisation_id"))) if u.get("organisation_id") else None,
                team_name=teams_map.get(str(u.get("team_id"))) if u.get("team_id") else None,
            )
            for u in db.users.find({"status": {"$ne": "deleted"}}).sort("created_at", -1).limit(300)
        ]
        teams = []
        for t in db.teams.find({}).sort("team_name", 1):
            from app.models.organisations import serialize_team

            t_cnt = db.users.count_documents({"team_id": str(t["_id"]), "status": {"$ne": "deleted"}})
            t_item = serialize_team(t, member_count=t_cnt)
            t_item["organisation_name"] = orgs_map.get(str(t.get("organisation_id")), "")
            teams.append(t_item)
        pw_requests = []
        events = AuditService.list_all_events(limit=100)
        verification = AuditService.verify_chain()
        orgs = overview.get("organisations_summary", [])
    else:
        org_id = str(user["organisation_id"])
        members = OrgService.list_org_members(admin_user=user, organisation_id=org_id)
        teams = OrgService.list_teams(admin_user=user, organisation_id=org_id)
        pw_requests = OrgService.list_org_password_requests(admin_user=user)
        events = AuditService.list_org_events(organisation_id=org_id, limit=100)
        verification = AuditService.verify_chain() if is_super else None
        orgs = OrgService.list_organisations() if is_super else []

    if is_super and not user.get("organisation_id"):
        owned_docs = []
        doc_stats = {"owned_count": 0, "shared_with_me_count": 0}
    else:
        owned_docs = DocumentService.list_owned_documents(user)
        doc_stats = {
            "owned_count": len(owned_docs),
            "shared_with_me_count": len(DocumentService.list_shared_with_user(user)),
        }

    org_info = overview.get("organisation")
    return render_template(
        "admin.html",
        user=serialize_user(
            user,
            organisation_name=org_info.get("organisation_name") if org_info else None,
        ),
        is_super_admin=is_super,
        overview=overview,
        doc_stats=doc_stats,
        recent_uploads=owned_docs,
        members=members,
        teams=teams,
        password_requests=pw_requests,
        events=events,
        verification=verification,
        organisations=orgs,
    )


@admin_bp.get("/api/admin/overview")
@admin_required
def admin_overview():
    try:
        overview = OrgService.get_dashboard_overview(admin_user=g.current_user)
    except OrgError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    return jsonify(overview)


@admin_bp.post("/api/admin/organisations")
@super_admin_required
@csrf_protect
def admin_create_organisation():
    if is_platform_super_admin(g.current_user):
        return jsonify({"error": "Super admin is read-only telemetry and cannot create organisations."}), 403
    data = request.get_json(silent=True) or {}
    try:
        org = OrgService.create_organisation(
            organisation_name=data.get("organisation_name", ""),
            organisation_code=data.get("organisation_code", ""),
            actor=g.current_user,
        )
    except OrgError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    return jsonify({"message": "Organisation created.", "organisation": org}), 201


@admin_bp.patch("/api/admin/organisation/<organisation_id>")
@admin_required
@csrf_protect
def admin_update_organisation(organisation_id: str):
    if is_platform_super_admin(g.current_user):
        return jsonify({"error": "Super admin is read-only telemetry and cannot modify organisations."}), 403
    data = request.get_json(silent=True) or {}
    try:
        org = OrgService.update_organisation(
            admin_user=g.current_user,
            organisation_id=organisation_id,
            organisation_name=data.get("organisation_name"),
            status=data.get("status"),
        )
    except OrgError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    return jsonify({"message": "Organisation updated.", "organisation": org})


@admin_bp.get("/api/admin/teams")
@admin_required
def admin_list_teams():
    try:
        teams = OrgService.list_teams(
            admin_user=g.current_user,
            organisation_id=request.args.get("organisation_id"),
        )
    except OrgError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    return jsonify({"teams": teams})


@admin_bp.post("/api/admin/teams")
@admin_required
@csrf_protect
def admin_create_team():
    if is_platform_super_admin(g.current_user):
        return jsonify({"error": "Super admin is read-only telemetry."}), 403
    data = request.get_json(silent=True) or {}
    try:
        team = OrgService.create_team(
            admin_user=g.current_user,
            team_name=data.get("team_name", ""),
            description=data.get("description", ""),
            organisation_id=data.get("organisation_id"),
        )
    except OrgError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    return jsonify({"message": "Team created.", "team": team}), 201


@admin_bp.delete("/api/admin/teams/<team_id>")
@admin_required
@csrf_protect
def admin_delete_team(team_id: str):
    if is_platform_super_admin(g.current_user):
        return jsonify({"error": "Super admin is read-only telemetry."}), 403
    try:
        OrgService.delete_team(admin_user=g.current_user, team_id=team_id)
    except OrgError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    return jsonify({"message": "Team deleted."})


@admin_bp.get("/api/admin/members")
@admin_required
def admin_list_members():
    try:
        members = OrgService.list_org_members(
            admin_user=g.current_user,
            organisation_id=request.args.get("organisation_id"),
            search=request.args.get("search"),
            team_id=request.args.get("team_id"),
            status=request.args.get("status"),
        )
    except OrgError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    return jsonify({"members": members})


@admin_bp.post("/api/admin/members/validate")
@admin_required
@csrf_protect
def admin_validate_member():
    if is_platform_super_admin(g.current_user):
        return jsonify({"error": "Super admin cannot create or display user credentials."}), 403
    data = request.get_json(silent=True) or {}
    try:
        OrgService.validate_org_member_input(
            admin_user=g.current_user,
            name=data.get("name", ""),
            username=data.get("username", ""),
            email=data.get("email", ""),
            team_id=data.get("team_id"),
            temporary_password=data.get("temporary_password"),
            role=data.get("role", "organisation_user"),
            organisation_id=data.get("organisation_id"),
        )
    except OrgError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    return jsonify({"valid": True}), 200


@admin_bp.post("/api/admin/members")
@admin_required
@csrf_protect
def admin_create_member():
    if is_platform_super_admin(g.current_user):
        return jsonify({"error": "Super admin cannot create or display user credentials."}), 403
    data = request.get_json(silent=True) or {}
    send_email = bool(data.get("send_email", True))
    try:
        member, temp_password = OrgService.create_org_member(
            admin_user=g.current_user,
            name=data.get("name", ""),
            username=data.get("username", ""),
            email=data.get("email", ""),
            team_id=data.get("team_id"),
            temporary_password=data.get("temporary_password"),
            role=data.get("role", "organisation_user"),
            organisation_id=data.get("organisation_id"),
            send_email=send_email,
        )
    except OrgError as exc:
        return jsonify({"error": str(exc)}), exc.status_code

    msg = (
        "Account created and credentials automatically mailed to the user."
        if send_email
        else "Account created without sending auto-mail."
    )
    return (
        jsonify(
            {
                "message": msg,
                "email_sent": send_email,
                "member": member,
                "temporary_credentials": {
                    "username": member["username"],
                    "temporary_password": temp_password,
                    "must_change_password": True,
                },
            }
        ),
        201,
    )


@admin_bp.patch("/api/admin/members/<user_id>")
@admin_required
@csrf_protect
def admin_update_member(user_id: str):
    if is_platform_super_admin(g.current_user):
        return jsonify({"error": "Super admin is read-only telemetry."}), 403
    data = request.get_json(silent=True) or {}
    try:
        member = OrgService.update_org_member(
            admin_user=g.current_user,
            target_user_id=user_id,
            name=data.get("name"),
            team_id=data.get("team_id"),
            role=data.get("role"),
        )
    except OrgError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    return jsonify({"message": "Member updated.", "member": member})


@admin_bp.patch("/api/admin/members/<user_id>/status")
@admin_required
@csrf_protect
def admin_update_member_status(user_id: str):
    data = request.get_json(silent=True) or {}
    try:
        member = OrgService.set_org_member_status(
            admin_user=g.current_user,
            target_user_id=user_id,
            new_status=(data.get("status") or "").strip().lower(),
        )
    except OrgError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    return jsonify({"message": f"Member status updated to {member['status']}.", "member": member})


@admin_bp.post("/api/admin/members/<user_id>/reset-password")
@admin_required
@csrf_protect
def admin_reset_member_password(user_id: str):
    if is_platform_super_admin(g.current_user):
        return jsonify({"error": "Super admin cannot reset or display user credentials."}), 403
    data = request.get_json(silent=True) or {}
    try:
        temp_pw = OrgService.reset_org_member_password(
            admin_user=g.current_user,
            target_user_id=user_id,
            new_temporary_password=data.get("temporary_password"),
        )
    except OrgError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    return jsonify(
        {
            "message": "Temporary password issued. Member must change it on next login.",
            "temporary_password": temp_pw,
        }
    )


@admin_bp.post("/api/admin/members/<user_id>/revoke-access")
@admin_required
@csrf_protect
def admin_revoke_member_access(user_id: str):
    if is_platform_super_admin(g.current_user):
        return jsonify({"error": "Super admin is read-only telemetry."}), 403
    try:
        count = OrgService.revoke_org_member_access(
            admin_user=g.current_user,
            target_user_id=user_id,
        )
    except OrgError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    return jsonify({"message": f"Revoked {count} active session(s).", "revoked_sessions": count})


@admin_bp.delete("/api/admin/members/<user_id>")
@admin_required
@csrf_protect
def admin_delete_member(user_id: str):
    if is_platform_super_admin(g.current_user):
        return jsonify({"error": "Super admin is read-only telemetry."}), 403
    try:
        OrgService.delete_org_member(admin_user=g.current_user, target_user_id=user_id)
    except OrgError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    return jsonify({"message": "Member account deleted."})


@admin_bp.get("/api/admin/audit")
@admin_required
def admin_list_audit():
    action = request.args.get("action") or None
    outcome = request.args.get("outcome") or None
    document_id = request.args.get("document_id") or None
    search = request.args.get("search") or None
    page = max(1, int(request.args.get("page", 1)))
    per_page = min(max(1, int(request.args.get("limit", request.args.get("per_page", 200)))), 500)
    skip = (page - 1) * per_page

    user = g.current_user
    if is_super_admin(user) and not user.get("organisation_id"):
        events = AuditService.list_all_events(
            action=action,
            outcome=outcome,
            document_id=document_id,
            search=search,
            limit=per_page,
            skip=skip,
        )
    else:
        events = AuditService.list_org_events(
            organisation_id=str(user["organisation_id"]),
            action=action,
            outcome=outcome,
            search=search,
            limit=per_page,
            skip=skip,
        )
    return jsonify({"events": events, "page": page, "per_page": per_page})


@admin_bp.get("/api/admin/audit/verify")
@super_admin_required
def admin_verify_audit():
    report = AuditService.verify_chain()
    status_code = 200 if report["valid"] else 409
    return jsonify(report), status_code


@admin_bp.get("/api/admin/users")
@admin_required
def admin_list_users():
    user = g.current_user
    if is_super_admin(user) and not user.get("organisation_id"):
        from app.extensions import get_db

        db = get_db()
        users = [serialize_user(u) for u in db.users.find({"status": {"$ne": "deleted"}}).sort("created_at", -1).limit(200)]
    else:
        users = OrgService.list_org_members(admin_user=user)
    return jsonify({"users": users})


@admin_bp.patch("/api/admin/users/<user_id>/status")
@admin_required
@csrf_protect
def admin_update_user_status(user_id: str):
    data = request.get_json(silent=True) or {}
    new_status = (data.get("status") or "").strip().lower()
    if new_status not in {"active", "inactive", "suspended"}:
        return jsonify({"error": "Status must be 'active', 'inactive', or 'suspended'."}), 400

    user = g.current_user
    if is_super_admin(user) and not user.get("organisation_id"):
        if user_id == str(user["_id"]):
            return jsonify({"error": "Administrators cannot suspend their own account."}), 400
        from datetime import datetime, timezone
        from app.extensions import get_db
        from app.services.session_service import SessionService

        db = get_db()
        target = db.users.find_one({"_id": user_id})
        if target is None:
            return jsonify({"error": "User not found."}), 404
        prev_status = target.get("status", "active")
        now = datetime.now(timezone.utc)

        def _update(session):
            db.users.update_one({"_id": user_id}, {"$set": {"status": new_status, "updated_at": now}}, session=session)
            return db.users.find_one({"_id": user_id}, session=session)

        def _audit(_):
            return {
                "actor": user,
                "action": "admin_action",
                "outcome": "success",
                "target_user_id": user_id,
                "metadata": {"operation": "user_status_update", "previous_status": prev_status, "new_status": new_status},
            }

        def _rollback(_):
            db.users.update_one({"_id": user_id}, {"$set": {"status": prev_status}})

        updated = AuditService.execute_audited_operation(
            business_fn=_update,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        if new_status in {"inactive", "suspended"}:
            SessionService.revoke_all_for_user(user_id)
        return jsonify({"message": f"User status set to {new_status}.", "user": serialize_user(updated)})

    try:
        member = OrgService.set_org_member_status(
            admin_user=user,
            target_user_id=user_id,
            new_status=new_status,
        )
    except OrgError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    return jsonify({"message": f"User status set to {new_status}.", "user": member})
