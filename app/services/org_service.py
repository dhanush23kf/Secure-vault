"""Enterprise organisation, team, and member management service with strict tenant isolation."""

from __future__ import annotations

import hashlib
import re
import secrets
import string
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from email_validator import EmailNotValidError, validate_email
from flask import current_app, has_request_context, request
from pymongo.errors import DuplicateKeyError

from app.extensions import get_db
from app.models.organisations import (
    new_organisation_doc,
    new_team_doc,
    normalize_org_code,
    normalize_team_name,
    serialize_organisation,
    serialize_team,
)
from app.models.users import (
    is_super_admin,
    new_user_doc,
    normalize_email,
    normalize_username,
    serialize_user,
)
from app.security.passwords import hash_password, validate_password_strength
from app.services.audit_service import AuditService
from app.services.email_service import EmailDeliveryError, EmailService
from app.services.session_service import SessionService

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,40}$")


class OrgError(ValueError):
    """Raised on invalid organisation, team, or member operations."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def generate_temporary_password(length: int = 14) -> str:
    """Generate a high-entropy temporary password satisfying complexity rules."""
    upper = string.ascii_uppercase
    lower = string.ascii_lowercase
    digits = string.digits
    symbols = "!@#$%^&*-_"
    required = [
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(symbols),
    ]
    pool = upper + lower + digits + symbols
    rest = [secrets.choice(pool) for _ in range(max(6, length - 4))]
    combined = required + rest
    secrets.SystemRandom().shuffle(combined)
    return "".join(combined)


def _resolve_admin_scope_org_id(admin_user: dict[str, Any], requested_org_id: str | None = None) -> str:
    """Enforce strict organisation boundary: organisation_admin is locked to their own org."""
    admin_org_id = admin_user.get("organisation_id")
    if is_super_admin(admin_user):
        target = requested_org_id or admin_org_id
        if not target:
            raise OrgError("Organisation context is required.", status_code=400)
        return str(target)

    if not admin_org_id:
        raise OrgError("Administrator is not bound to an organisation.", status_code=403)
    if requested_org_id and str(requested_org_id) != str(admin_org_id):
        raise OrgError("Forbidden: cross-organisation access is prohibited.", status_code=403)
    return str(admin_org_id)


def _assert_member_in_org(admin_user: dict[str, Any], target_user_id: str) -> tuple[dict[str, Any], str]:
    """Fetch target user and verify strict same-organisation ownership."""
    db = get_db()
    target = db.users.find_one({"_id": target_user_id})
    if target is None or target.get("status") == "deleted":
        raise OrgError("Member not found.", status_code=404)

    admin_org_id = admin_user.get("organisation_id")
    if is_super_admin(admin_user):
        return target, str(target.get("organisation_id") or "")

    if not admin_org_id or str(target.get("organisation_id")) != str(admin_org_id):
        # Return 404 to prevent cross-organisation user enumeration
        raise OrgError("Member not found.", status_code=404)
    return target, str(admin_org_id)


class OrgService:
    """Manages organisations, teams, and organisation-scoped users."""

    @staticmethod
    def create_organisation(
        *,
        organisation_name: str,
        organisation_code: str,
        actor: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        clean_name = (organisation_name or "").strip()
        clean_code = normalize_org_code(organisation_code)
        if len(clean_name) < 2 or len(clean_name) > 120:
            raise OrgError("Organisation name must be between 2 and 120 characters.")
        if len(clean_code) < 2 or len(clean_code) > 32:
            raise OrgError("Organisation code must be between 2 and 32 alphanumeric characters.")

        db = get_db()
        if db.organisations.find_one({"organisation_code": clean_code}) is not None:
            raise OrgError("An organisation with this code already exists.", status_code=409)

        org_doc = new_organisation_doc(
            organisation_name=clean_name,
            organisation_code=clean_code,
        )

        def _insert(session: Any | None) -> dict[str, Any]:
            try:
                db.organisations.insert_one(org_doc, session=session)
            except DuplicateKeyError as exc:
                raise OrgError("Organisation code already exists.", status_code=409) from exc
            return org_doc

        def _audit(created: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": actor,
                "action": "organisation_created",
                "outcome": "success",
                "metadata": {
                    "organisation_id": str(created["_id"]),
                    "organisation_code": created["organisation_code"],
                },
            }

        def _rollback(created: dict[str, Any]) -> None:
            db.organisations.delete_one({"_id": created["_id"]})

        created = AuditService.execute_audited_operation(
            business_fn=_insert,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        return serialize_organisation(created)

    @staticmethod
    def get_organisation(organisation_id: str | None) -> dict[str, Any] | None:
        if not organisation_id:
            return None
        db = get_db()
        org = db.organisations.find_one({"_id": str(organisation_id)})
        return serialize_organisation(org) if org else None

    @staticmethod
    def list_organisations() -> list[dict[str, Any]]:
        db = get_db()
        return [
            serialize_organisation(o)
            for o in db.organisations.find({}).sort("created_at", -1)
        ]

    @staticmethod
    def update_organisation(
        *,
        admin_user: dict[str, Any],
        organisation_id: str,
        organisation_name: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        scoped_org_id = _resolve_admin_scope_org_id(admin_user, organisation_id)
        db = get_db()
        org = db.organisations.find_one({"_id": scoped_org_id})
        if org is None:
            raise OrgError("Organisation not found.", status_code=404)

        updates: dict[str, Any] = {"updated_at": datetime.now(timezone.utc)}
        if organisation_name is not None:
            clean = organisation_name.strip()
            if len(clean) < 2 or len(clean) > 120:
                raise OrgError("Organisation name must be between 2 and 120 characters.")
            updates["organisation_name"] = clean
        if status is not None:
            if not is_super_admin(admin_user):
                raise OrgError("Only super administrators can change organisation status.", status_code=403)
            if status not in {"active", "suspended"}:
                raise OrgError("Invalid organisation status.")
            updates["status"] = status

        def _update(session: Any | None) -> dict[str, Any]:
            db.organisations.update_one({"_id": scoped_org_id}, {"$set": updates}, session=session)
            updated = db.organisations.find_one({"_id": scoped_org_id}, session=session)
            assert updated is not None
            return updated

        def _audit(_: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": admin_user,
                "action": "organisation_updated",
                "outcome": "success",
                "metadata": {"organisation_id": scoped_org_id, "fields": list(updates.keys())},
            }

        def _rollback(_: dict[str, Any]) -> None:
            db.organisations.update_one(
                {"_id": scoped_org_id},
                {"$set": {"organisation_name": org["organisation_name"], "status": org["status"]}},
            )

        updated = AuditService.execute_audited_operation(
            business_fn=_update,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        return serialize_organisation(updated)

    @staticmethod
    def list_teams(*, admin_user: dict[str, Any], organisation_id: str | None = None) -> list[dict[str, Any]]:
        org_id = _resolve_admin_scope_org_id(admin_user, organisation_id)
        db = get_db()
        teams = list(db.teams.find({"organisation_id": org_id}).sort("team_name", 1))
        results: list[dict[str, Any]] = []
        for team in teams:
            count = db.users.count_documents(
                {"organisation_id": org_id, "team_id": str(team["_id"]), "status": {"$ne": "deleted"}}
            )
            results.append(serialize_team(team, member_count=count))
        return results

    @staticmethod
    def create_team(
        *,
        admin_user: dict[str, Any],
        team_name: str,
        description: str = "",
        organisation_id: str | None = None,
    ) -> dict[str, Any]:
        org_id = _resolve_admin_scope_org_id(admin_user, organisation_id)
        clean = (team_name or "").strip()
        if len(clean) < 2 or len(clean) > 80:
            raise OrgError("Team name must be between 2 and 80 characters.")

        db = get_db()
        if db.teams.find_one({"organisation_id": org_id, "normalized_team_name": normalize_team_name(clean)}) is not None:
            raise OrgError("A team with this name already exists in your organisation.", status_code=409)

        team_doc = new_team_doc(organisation_id=org_id, team_name=clean, description=description)

        def _insert(session: Any | None) -> dict[str, Any]:
            try:
                db.teams.insert_one(team_doc, session=session)
            except DuplicateKeyError as exc:
                raise OrgError("A team with this name already exists in your organisation.", status_code=409) from exc
            return team_doc

        def _audit(created: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": admin_user,
                "action": "team_created",
                "outcome": "success",
                "metadata": {
                    "organisation_id": org_id,
                    "team_id": str(created["_id"]),
                    "team_name": created["team_name"],
                },
            }

        def _rollback(created: dict[str, Any]) -> None:
            db.teams.delete_one({"_id": created["_id"]})

        created = AuditService.execute_audited_operation(
            business_fn=_insert,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        return serialize_team(created, member_count=0)

    @staticmethod
    def delete_team(*, admin_user: dict[str, Any], team_id: str) -> None:
        org_id = _resolve_admin_scope_org_id(admin_user)
        db = get_db()
        team = db.teams.find_one({"_id": team_id, "organisation_id": org_id})
        if team is None:
            raise OrgError("Team not found.", status_code=404)

        def _delete(session: Any | None) -> dict[str, Any]:
            db.users.update_many(
                {"organisation_id": org_id, "team_id": team_id},
                {"$set": {"team_id": None}},
                session=session,
            )
            db.teams.delete_one({"_id": team_id, "organisation_id": org_id}, session=session)
            return team

        def _audit(deleted: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": admin_user,
                "action": "team_deleted",
                "outcome": "success",
                "metadata": {
                    "organisation_id": org_id,
                    "team_id": str(deleted["_id"]),
                    "team_name": deleted["team_name"],
                },
            }

        def _rollback(deleted: dict[str, Any]) -> None:
            db.teams.insert_one(deleted)

        AuditService.execute_audited_operation(
            business_fn=_delete,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )

    @staticmethod
    @staticmethod
    def validate_org_member_input(
        *,
        admin_user: dict[str, Any],
        name: str,
        username: str,
        email: str,
        team_id: str | None = None,
        temporary_password: str | None = None,
        role: str = "organisation_user",
        organisation_id: str | None = None,
    ) -> dict[str, Any]:
        """Validate all inputs and uniqueness constraints for creating an org member."""
        org_id = _resolve_admin_scope_org_id(admin_user, organisation_id)
        db = get_db()
        org = db.organisations.find_one({"_id": org_id, "status": "active"})
        if org is None:
            raise OrgError("Active organisation not found.", status_code=404)

        clean_name = (name or "").strip()
        if len(clean_name) < 2 or len(clean_name) > 100:
            raise OrgError("Full name must be between 2 and 100 characters.")

        clean_username = (username or "").strip()
        if not USERNAME_PATTERN.match(clean_username):
            raise OrgError("Username must be 3-40 characters (letters, numbers, _, ., -).")
        norm_username = normalize_username(clean_username)

        try:
            email_info = validate_email((email or "").strip(), check_deliverability=False)
            canonical_email = email_info.normalized
        except EmailNotValidError as exc:
            raise OrgError(f"Invalid email address: {exc}") from exc
        norm_email = normalize_email(canonical_email)

        allowed_roles = {"organisation_user", "team_leader"}
        if is_super_admin(admin_user):
            allowed_roles.add("organisation_admin")
        if role not in allowed_roles:
            raise OrgError("Unsupported organisational role selected.", status_code=403)

        clean_team_id = team_id.strip() if team_id and team_id.strip() else None
        team_name: str | None = None
        if clean_team_id:
            team = db.teams.find_one({"_id": clean_team_id, "organisation_id": org_id})
            if team is None:
                raise OrgError("Selected team does not belong to your organisation.", status_code=400)
            team_name = team["team_name"]

        if db.users.find_one({"normalized_username": norm_username}, {"_id": 1}) is not None:
            raise OrgError("Username is already taken.", status_code=409)
        if db.users.find_one({"normalized_email": norm_email}, {"_id": 1}) is not None:
            raise OrgError("Email address is already registered.", status_code=409)

        plain_temp_pw = (temporary_password or "").strip()
        if not plain_temp_pw:
            plain_temp_pw = generate_temporary_password()
        else:
            pw_errors = validate_password_strength(plain_temp_pw)
            if pw_errors:
                raise OrgError(" ".join(pw_errors))

        return {
            "org_id": org_id,
            "org": org,
            "clean_name": clean_name,
            "clean_username": clean_username,
            "canonical_email": canonical_email,
            "clean_team_id": clean_team_id,
            "team_name": team_name,
            "plain_temp_pw": plain_temp_pw,
        }

    @staticmethod
    def create_org_member(
        *,
        admin_user: dict[str, Any],
        name: str,
        username: str,
        email: str,
        team_id: str | None = None,
        temporary_password: str | None = None,
        role: str = "organisation_user",
        organisation_id: str | None = None,
        send_email: bool = True,
    ) -> tuple[dict[str, Any], str]:
        """Create an organisational user bound strictly to the admin's organisation."""
        validated = OrgService.validate_org_member_input(
            admin_user=admin_user,
            name=name,
            username=username,
            email=email,
            team_id=team_id,
            temporary_password=temporary_password,
            role=role,
            organisation_id=organisation_id,
        )
        db = get_db()
        org_id = validated["org_id"]
        org = validated["org"]
        clean_name = validated["clean_name"]
        clean_username = validated["clean_username"]
        canonical_email = validated["canonical_email"]
        clean_team_id = validated["clean_team_id"]
        team_name = validated["team_name"]
        plain_temp_pw = validated["plain_temp_pw"]

        member_doc = new_user_doc(
            name=clean_name,
            email=canonical_email,
            password_hash=hash_password(plain_temp_pw),
            role=role,
            account_type=role,
            username=clean_username,
            organisation_id=org_id,
            team_id=clean_team_id,
            status="active",
            email_verified=True,
            must_change_password=True,
            created_by=str(admin_user["_id"]),
        )

        def _insert(session: Any | None) -> dict[str, Any]:
            try:
                db.users.insert_one(member_doc, session=session)
            except DuplicateKeyError as exc:
                raise OrgError("Username or email is already registered.", status_code=409) from exc
            return member_doc

        def _audit(created: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": admin_user,
                "action": "org_user_created",
                "outcome": "success",
                "target_user_id": str(created["_id"]),
                "metadata": {
                    "organisation_id": org_id,
                    "username": clean_username,
                    "role": role,
                    "team_id": clean_team_id,
                },
            }

        def _rollback(created: dict[str, Any]) -> None:
            db.users.delete_one({"_id": created["_id"]})

        created = AuditService.execute_audited_operation(
            business_fn=_insert,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )

        if send_email:
            # Issue short-lived, single-use hashed activation token and email recipient
            expiry_seconds = int(current_app.config.get("ACTIVATION_TOKEN_EXPIRY_SECONDS", 86400))
            expiry_hours = max(1, expiry_seconds // 3600)
            raw_activation_token = secrets.token_urlsafe(32)
            token_hash = hashlib.sha256(raw_activation_token.encode("utf-8")).hexdigest()
            now = datetime.now(timezone.utc)
            activation_id = str(uuid.uuid4())
            db.account_activations.insert_one(
                {
                    "_id": activation_id,
                    "user_id": str(created["_id"]),
                    "token_hash": token_hash,
                    "expires_at": now + timedelta(seconds=expiry_seconds),
                    "used_at": None,
                    "created_at": now,
                }
            )

            base_url = current_app.config.get("APP_BASE_URL", "").strip().rstrip("/")
            if not base_url and has_request_context():
                base_url = request.url_root.rstrip("/")
            if not base_url:
                base_url = "http://127.0.0.1:5000"
            activation_url = f"{base_url}/activate-account?token={raw_activation_token}"

            role_labels = {
                "team_leader": "Team Leader",
                "organisation_admin": "Organisation Admin",
                "organisation_user": "User",
            }
            role_label = role_labels.get(role, "User")

            login_url = f"{base_url}/login"
            try:
                EmailService.send_account_activation_email(
                    to_email=canonical_email,
                    name=clean_name,
                    username=clean_username,
                    temporary_password=plain_temp_pw,
                    role_label=role_label,
                    organisation_name=org["organisation_name"],
                    login_url=login_url,
                    activation_url=activation_url,
                    expiry_hours=expiry_hours,
                )
            except EmailDeliveryError as exc:
                db.account_activations.delete_one({"_id": activation_id})
                db.users.delete_one({"_id": created["_id"]})
                AuditService.record_event(
                    actor=admin_user,
                    action="org_user_creation_email_failed",
                    outcome="failure",
                    target_user_id=str(created["_id"]),
                    metadata={"organisation_id": org_id, "role": role},
                )
                raise OrgError(
                    "Unable to deliver activation email to the provided address. Account was not created.",
                    status_code=503,
                ) from exc

        return (
            serialize_user(
                created,
                organisation_name=org["organisation_name"],
                team_name=team_name,
            ),
            plain_temp_pw,
        )

    @staticmethod
    def list_org_members(
        *,
        admin_user: dict[str, Any],
        organisation_id: str | None = None,
        search: str | None = None,
        team_id: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        org_id = _resolve_admin_scope_org_id(admin_user, organisation_id)
        db = get_db()

        query: dict[str, Any] = {
            "organisation_id": org_id,
            "status": {"$ne": "deleted"},
        }
        if status and status in {"active", "inactive", "suspended"}:
            query["status"] = status
        if team_id:
            query["team_id"] = team_id
        if search and search.strip():
            esc = re.escape(search.strip())
            query["$or"] = [
                {"name": {"$regex": esc, "$options": "i"}},
                {"normalized_email": {"$regex": esc, "$options": "i"}},
                {"normalized_username": {"$regex": esc, "$options": "i"}},
            ]

        users = list(db.users.find(query).sort("created_at", -1).limit(300))
        teams_by_id = {
            str(t["_id"]): t["team_name"]
            for t in db.teams.find({"organisation_id": org_id}, {"_id": 1, "team_name": 1})
        }
        org = db.organisations.find_one({"_id": org_id}, {"organisation_name": 1})
        org_name = org["organisation_name"] if org else None

        return [
            serialize_user(
                u,
                organisation_name=org_name,
                team_name=teams_by_id.get(str(u.get("team_id"))) if u.get("team_id") else None,
            )
            for u in users
        ]

    @staticmethod
    def update_org_member(
        *,
        admin_user: dict[str, Any],
        target_user_id: str,
        name: str | None = None,
        team_id: str | None = None,
        role: str | None = None,
    ) -> dict[str, Any]:
        target, org_id = _assert_member_in_org(admin_user, target_user_id)
        db = get_db()
        updates: dict[str, Any] = {"updated_at": datetime.now(timezone.utc)}

        if name is not None:
            clean = name.strip()
            if len(clean) < 2 or len(clean) > 100:
                raise OrgError("Full name must be between 2 and 100 characters.")
            updates["name"] = clean

        if team_id is not None:
            clean_tid = team_id.strip() or None
            if clean_tid:
                team = db.teams.find_one({"_id": clean_tid, "organisation_id": org_id})
                if team is None:
                    raise OrgError("Team does not belong to this organisation.", status_code=400)
            updates["team_id"] = clean_tid

        if role is not None and role != target.get("role"):
            if not is_super_admin(admin_user):
                raise OrgError("Only super administrators can change member roles.", status_code=403)
            if role not in {"organisation_user", "organisation_admin"}:
                raise OrgError("Invalid organisational role.")
            updates["role"] = role
            updates["account_type"] = role

        def _update(session: Any | None) -> dict[str, Any]:
            db.users.update_one({"_id": target_user_id}, {"$set": updates}, session=session)
            updated = db.users.find_one({"_id": target_user_id}, session=session)
            assert updated is not None
            return updated

        def _audit(_: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": admin_user,
                "action": "org_user_updated",
                "outcome": "success",
                "target_user_id": target_user_id,
                "metadata": {"organisation_id": org_id, "fields": list(updates.keys())},
            }

        def _rollback(_: dict[str, Any]) -> None:
            db.users.update_one(
                {"_id": target_user_id},
                {"$set": {"name": target["name"], "team_id": target.get("team_id"), "role": target["role"]}},
            )

        updated = AuditService.execute_audited_operation(
            business_fn=_update,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        return serialize_user(updated)

    @staticmethod
    def set_org_member_status(
        *,
        admin_user: dict[str, Any],
        target_user_id: str,
        new_status: str,
    ) -> dict[str, Any]:
        if new_status not in {"active", "inactive", "suspended"}:
            raise OrgError("Status must be 'active', 'inactive', or 'suspended'.")
        if target_user_id == str(admin_user["_id"]):
            raise OrgError("Administrators cannot deactivate their own account.", status_code=400)

        target, org_id = _assert_member_in_org(admin_user, target_user_id)
        prev_status = target.get("status", "active")
        db = get_db()
        now = datetime.now(timezone.utc)

        def _update(session: Any | None) -> dict[str, Any]:
            db.users.update_one(
                {"_id": target_user_id},
                {"$set": {"status": new_status, "updated_at": now}},
                session=session,
            )
            updated = db.users.find_one({"_id": target_user_id}, session=session)
            assert updated is not None
            return updated

        def _audit(_: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": admin_user,
                "action": "org_user_status_changed",
                "outcome": "success",
                "target_user_id": target_user_id,
                "metadata": {
                    "organisation_id": org_id,
                    "previous_status": prev_status,
                    "new_status": new_status,
                },
            }

        def _rollback(_: dict[str, Any]) -> None:
            db.users.update_one({"_id": target_user_id}, {"$set": {"status": prev_status}})

        updated = AuditService.execute_audited_operation(
            business_fn=_update,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        if new_status in {"inactive", "suspended"}:
            SessionService.revoke_all_for_user(target_user_id)
        return serialize_user(updated)

    @staticmethod
    def reset_org_member_password(
        *,
        admin_user: dict[str, Any],
        target_user_id: str,
        new_temporary_password: str | None = None,
    ) -> str:
        target, org_id = _assert_member_in_org(admin_user, target_user_id)
        plain_pw = (new_temporary_password or "").strip() or generate_temporary_password()
        pw_errors = validate_password_strength(plain_pw)
        if pw_errors:
            raise OrgError(" ".join(pw_errors))

        db = get_db()
        now = datetime.now(timezone.utc)
        prev_hash = target["password_hash"]
        prev_flag = bool(target.get("must_change_password", False))

        def _update(session: Any | None) -> dict[str, Any]:
            db.users.update_one(
                {"_id": target_user_id},
                {
                    "$set": {
                        "password_hash": hash_password(plain_pw),
                        "must_change_password": True,
                        "updated_at": now,
                    }
                },
                session=session,
            )
            db.org_password_requests.update_many(
                {"user_id": target_user_id, "status": "pending"},
                {
                    "$set": {
                        "status": "resolved",
                        "resolved_at": now,
                        "resolved_by": str(admin_user["_id"]),
                    }
                },
                session=session,
            )
            return target

        def _audit(_: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": admin_user,
                "action": "org_user_password_reset",
                "outcome": "success",
                "target_user_id": target_user_id,
                "metadata": {"organisation_id": org_id},
            }

        def _rollback(_: dict[str, Any]) -> None:
            db.users.update_one(
                {"_id": target_user_id},
                {"$set": {"password_hash": prev_hash, "must_change_password": prev_flag}},
            )

        AuditService.execute_audited_operation(
            business_fn=_update,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        SessionService.revoke_all_for_user(target_user_id)
        return plain_pw

    @staticmethod
    def revoke_org_member_access(*, admin_user: dict[str, Any], target_user_id: str) -> int:
        target, org_id = _assert_member_in_org(admin_user, target_user_id)
        revoked_count = SessionService.revoke_all_for_user(target_user_id)
        AuditService.record_event(
            actor=admin_user,
            action="org_user_access_revoked",
            outcome="success",
            target_user_id=target_user_id,
            metadata={"organisation_id": org_id, "revoked_sessions": revoked_count},
        )
        return revoked_count

    @staticmethod
    def delete_org_member(*, admin_user: dict[str, Any], target_user_id: str) -> None:
        if target_user_id == str(admin_user["_id"]):
            raise OrgError("Administrators cannot delete their own account.", status_code=400)
        target, org_id = _assert_member_in_org(admin_user, target_user_id)
        db = get_db()
        now = datetime.now(timezone.utc)

        def _delete(session: Any | None) -> dict[str, Any]:
            # Soft-delete & anonymize unique username/email suffix so account cannot log in
            # while preserving referential audit integrity.
            db.users.update_one(
                {"_id": target_user_id},
                {
                    "$set": {
                        "status": "deleted",
                        "updated_at": now,
                    },
                    "$unset": {
                        "normalized_username": "",
                    },
                },
                session=session,
            )
            db.shares.update_many(
                {"$or": [{"recipient_id": target_user_id}, {"owner_id": target_user_id}], "revoked_at": None},
                {"$set": {"revoked_at": now, "updated_at": now}},
                session=session,
            )
            return target

        def _audit(_: dict[str, Any]) -> dict[str, Any]:
            return {
                "actor": admin_user,
                "action": "org_user_deleted",
                "outcome": "success",
                "target_user_id": target_user_id,
                "metadata": {"organisation_id": org_id, "username": target.get("username")},
            }

        def _rollback(_: dict[str, Any]) -> None:
            db.users.update_one(
                {"_id": target_user_id},
                {"$set": {"status": target.get("status", "active")}},
            )

        AuditService.execute_audited_operation(
            business_fn=_delete,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        SessionService.revoke_all_for_user(target_user_id)

    @staticmethod
    def list_org_password_requests(*, admin_user: dict[str, Any]) -> list[dict[str, Any]]:
        org_id = _resolve_admin_scope_org_id(admin_user)
        db = get_db()
        reqs = list(
            db.org_password_requests.find({"organisation_id": org_id, "status": "pending"})
            .sort("created_at", -1)
            .limit(50)
        )
        out = []
        for r in reqs:
            created = r.get("created_at")
            out.append(
                {
                    "id": str(r["_id"]),
                    "user_id": r["user_id"],
                    "username": r["username"],
                    "email": r["email"],
                    "reason": r.get("reason", ""),
                    "created_at": created.isoformat() if isinstance(created, datetime) else created,
                }
            )
        return out

    @staticmethod
    def get_dashboard_overview(*, admin_user: dict[str, Any]) -> dict[str, Any]:
        db = get_db()
        now = datetime.now(timezone.utc)
        if is_super_admin(admin_user) and not admin_user.get("organisation_id"):
            total_members = db.users.count_documents({"status": {"$ne": "deleted"}})
            active_members = db.users.count_documents({"status": "active"})
            inactive_members = db.users.count_documents(
                {"status": {"$in": ["inactive", "suspended", "pending_verification"]}}
            )
            personal_users_count = db.users.count_documents(
                {"organisation_id": None, "role": "user", "status": {"$ne": "deleted"}}
            )
            org_users_count = db.users.count_documents(
                {"organisation_id": {"$ne": None}, "status": {"$ne": "deleted"}}
            )
            super_admins_count = db.users.count_documents(
                {"role": {"$in": ["super_admin", "admin"]}, "status": {"$ne": "deleted"}}
            )
            total_teams = db.teams.count_documents({})
            total_organisations = db.organisations.count_documents({})
            total_documents = db.documents.count_documents({"status": "active", "deleted_at": None})
            deleted_documents = db.documents.count_documents({"status": "deleted"})
            active_shares = db.shares.count_documents({"revoked_at": None})
            active_sessions = db.sessions.count_documents(
                {"revoked_at": None, "expires_at": {"$gt": now}}
            )

            size_agg = list(
                db.documents.aggregate(
                    [
                        {"$match": {"status": "active", "deleted_at": None}},
                        {"$group": {"_id": None, "total_bytes": {"$sum": "$size"}}},
                    ]
                )
            )
            total_storage_bytes = int(size_agg[0]["total_bytes"]) if size_agg else 0

            orgs_raw = list(db.organisations.find({}).sort("created_at", -1))
            organisations_summary: list[dict[str, Any]] = []
            for o in orgs_raw:
                oid = str(o["_id"])
                item = serialize_organisation(o)
                item["members_count"] = db.users.count_documents(
                    {"organisation_id": oid, "status": {"$ne": "deleted"}}
                )
                item["teams_count"] = db.teams.count_documents({"organisation_id": oid})
                item["documents_count"] = db.documents.count_documents(
                    {"organisation_id": oid, "status": "active", "deleted_at": None}
                )
                organisations_summary.append(item)

            recent_accounts = [
                serialize_user(u)
                for u in db.users.find({"status": {"$ne": "deleted"}}).sort("created_at", -1).limit(8)
            ]
            org_info = None
            teams_breakdown = []
        else:
            org_id = _resolve_admin_scope_org_id(admin_user)
            base_q = {"organisation_id": org_id, "status": {"$ne": "deleted"}}
            total_members = db.users.count_documents(base_q)
            active_members = db.users.count_documents({"organisation_id": org_id, "status": "active"})
            inactive_members = db.users.count_documents(
                {"organisation_id": org_id, "status": {"$in": ["inactive", "suspended"]}}
            )
            personal_users_count = 0
            org_users_count = total_members
            super_admins_count = 0
            total_teams = db.teams.count_documents({"organisation_id": org_id})
            total_organisations = 1
            total_documents = db.documents.count_documents(
                {"organisation_id": org_id, "status": "active", "deleted_at": None}
            )
            deleted_documents = db.documents.count_documents(
                {"organisation_id": org_id, "status": "deleted"}
            )
            active_shares = 0
            active_sessions = 0
            total_storage_bytes = 0
            organisations_summary = []
            org_info = OrgService.get_organisation(org_id)
            teams_breakdown = OrgService.list_teams(admin_user=admin_user, organisation_id=org_id)
            recent_accounts = [
                serialize_user(u)
                for u in db.users.find(base_q).sort("created_at", -1).limit(6)
            ]

        return {
            "organisation": org_info,
            "total_organisations": total_organisations,
            "total_members": total_members,
            "active_members": active_members,
            "inactive_members": inactive_members,
            "personal_users_count": personal_users_count,
            "org_users_count": org_users_count,
            "super_admins_count": super_admins_count,
            "total_teams": total_teams,
            "total_documents": total_documents,
            "deleted_documents": deleted_documents,
            "total_storage_bytes": total_storage_bytes,
            "active_shares": active_shares,
            "active_sessions": active_sessions,
            "organisations_summary": organisations_summary,
            "recent_accounts": recent_accounts,
            "teams_breakdown": teams_breakdown,
        }
