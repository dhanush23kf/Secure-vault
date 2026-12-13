"""User, organisational membership, and role serialization helpers."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

ADMIN_ROLES = {"admin", "super_admin", "organisation_admin"}
SUPER_ADMIN_ROLES = {"admin", "super_admin"}
ALL_ACCOUNT_TYPES = {
    "individual_user",
    "organisation_user",
    "team_leader",
    "organisation_admin",
    "super_admin",
}


def utc_now() -> datetime:
    """Return timezone-aware current UTC datetime."""
    return datetime.now(timezone.utc)


def normalize_email(email: str) -> str:
    """Normalize email address for case-insensitive uniqueness."""
    return (email or "").strip().lower()


def normalize_username(username: str | None) -> str | None:
    """Normalize username for case-insensitive uniqueness."""
    if not username or not username.strip():
        return None
    return username.strip().lower()


def is_admin_role(user: dict[str, Any] | None) -> bool:
    """Return True if user holds organisation_admin, super_admin, or legacy admin role."""
    if user is None:
        return False
    return user.get("role") in ADMIN_ROLES


def is_super_admin(user: dict[str, Any] | None) -> bool:
    """Return True if user holds platform-level super_admin (or legacy admin) role."""
    if user is None:
        return False
    return user.get("role") in SUPER_ADMIN_ROLES


def new_user_doc(
    *,
    name: str,
    email: str,
    password_hash: str,
    role: str = "user",
    status: str = "active",
    account_type: str | None = None,
    username: str | None = None,
    organisation_id: str | None = None,
    team_id: str | None = None,
    email_verified: bool = True,
    must_change_password: bool = False,
    created_by: str | None = None,
) -> dict[str, Any]:
    """Build a MongoDB user document supporting personal, org user, and admin accounts."""
    now = utc_now()
    clean_email = email.strip()
    clean_username = username.strip() if username and username.strip() else None

    resolved_account_type = account_type
    if resolved_account_type is None:
        if role == "super_admin" or role == "admin":
            resolved_account_type = "super_admin"
        elif role == "organisation_admin":
            resolved_account_type = "organisation_admin"
        elif role == "team_leader":
            resolved_account_type = "team_leader"
        elif role == "organisation_user":
            resolved_account_type = "organisation_user"
        else:
            resolved_account_type = "individual_user"

    doc: dict[str, Any] = {
        "_id": str(uuid.uuid4()),
        "name": name.strip(),
        "email": clean_email,
        "normalized_email": normalize_email(clean_email),
        "password_hash": password_hash,
        "role": role,
        "account_type": resolved_account_type,
        "organisation_id": organisation_id,
        "team_id": team_id,
        "status": status,
        "email_verified": bool(email_verified),
        "must_change_password": bool(must_change_password),
        "created_by": created_by,
        "created_at": now,
        "updated_at": now,
    }
    if clean_username is not None:
        doc["username"] = clean_username
        doc["normalized_username"] = normalize_username(clean_username)
    return doc


def serialize_user(
    user: dict[str, Any],
    *,
    organisation_name: str | None = None,
    team_name: str | None = None,
) -> dict[str, Any]:
    """Serialize a user document safely without exposing password_hash."""
    created_at = user.get("created_at")
    updated_at = user.get("updated_at")
    payload: dict[str, Any] = {
        "id": str(user["_id"]),
        "name": user["name"],
        "email": user["email"],
        "username": user.get("username"),
        "role": user["role"],
        "account_type": user.get("account_type", "individual_user"),
        "organisation_id": user.get("organisation_id"),
        "team_id": user.get("team_id"),
        "status": user.get("status", "active"),
        "email_verified": bool(user.get("email_verified", True)),
        "must_change_password": bool(user.get("must_change_password", False)),
        "created_at": created_at.isoformat() if isinstance(created_at, datetime) else created_at,
        "updated_at": updated_at.isoformat() if isinstance(updated_at, datetime) else updated_at,
    }
    if organisation_name is not None:
        payload["organisation_name"] = organisation_name
    if team_name is not None:
        payload["team_name"] = team_name
    return payload
