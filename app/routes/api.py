"""General JSON API routes for user lookup and profile management."""

from __future__ import annotations

from flask import Blueprint, g, jsonify, request

from app.models.users import serialize_user
from app.security.authentication import login_required, no_super_admin_data_access
from app.security.csrf import csrf_protect
from app.services.auth_service import AuthService, ValidationError

api_bp = Blueprint("api_bp", __name__)


@api_bp.get("/api/users/search")
@no_super_admin_data_access
def search_users():
    query = request.args.get("q", "")
    results = AuthService.search_users(
        query=query,
        exclude_user=g.current_user,
        limit=10,
    )
    return jsonify({"users": results})


@api_bp.get("/api/users/team-members")
@no_super_admin_data_access
def list_team_members():
    data = AuthService.list_org_colleagues(current_user=g.current_user)
    return jsonify(data)


@api_bp.get("/api/users/me")
@login_required
def get_my_profile():
    return jsonify({"user": serialize_user(g.current_user)})


@api_bp.patch("/api/users/me")
@login_required
@csrf_protect
def update_my_profile():
    data = request.get_json(silent=True) or request.form or {}
    # Strictly ignore any forged role, status, or email fields
    name = data.get("name", "")
    try:
        updated = AuthService.update_profile(user=g.current_user, name=name)
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"message": "Profile updated.", "user": updated})
