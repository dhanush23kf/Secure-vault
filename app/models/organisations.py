"""Organisation and team models for multi-tenant enterprise isolation."""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Any


def normalize_org_code(code: str) -> str:
    """Normalize organisation code to uppercase slug."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-", (code or "").strip()).strip("-")
    return cleaned.upper()


def normalize_team_name(name: str) -> str:
    """Normalize team name for per-organisation uniqueness."""
    return (name or "").strip().lower()


def new_organisation_doc(
    *,
    organisation_name: str,
    organisation_code: str,
    status: str = "active",
) -> dict[str, Any]:
    """Create a MongoDB organisation document."""
    now = datetime.now(timezone.utc)
    return {
        "_id": str(uuid.uuid4()),
        "organisation_name": organisation_name.strip(),
        "organisation_code": normalize_org_code(organisation_code),
        "status": status,
        "created_at": now,
        "updated_at": now,
    }


def serialize_organisation(org: dict[str, Any]) -> dict[str, Any]:
    """Serialize an organisation document."""
    created_at = org.get("created_at")
    updated_at = org.get("updated_at")
    return {
        "id": str(org["_id"]),
        "organisation_name": org["organisation_name"],
        "organisation_code": org["organisation_code"],
        "status": org.get("status", "active"),
        "created_at": created_at.isoformat() if isinstance(created_at, datetime) else created_at,
        "updated_at": updated_at.isoformat() if isinstance(updated_at, datetime) else updated_at,
    }


def new_team_doc(
    *,
    organisation_id: str,
    team_name: str,
    description: str = "",
) -> dict[str, Any]:
    """Create a MongoDB team document scoped to an organisation."""
    now = datetime.now(timezone.utc)
    clean_name = team_name.strip()
    return {
        "_id": str(uuid.uuid4()),
        "organisation_id": organisation_id,
        "team_name": clean_name,
        "normalized_team_name": normalize_team_name(clean_name),
        "description": description.strip(),
        "created_at": now,
        "updated_at": now,
    }


def serialize_team(team: dict[str, Any], *, member_count: int | None = None) -> dict[str, Any]:
    """Serialize a team document."""
    created_at = team.get("created_at")
    res: dict[str, Any] = {
        "id": str(team["_id"]),
        "organisation_id": team["organisation_id"],
        "team_name": team["team_name"],
        "description": team.get("description", ""),
        "created_at": created_at.isoformat() if isinstance(created_at, datetime) else created_at,
    }
    if member_count is not None:
        res["member_count"] = member_count
    return res
