"""Secure server-side administrator bootstrap script.

Public administrator registration is strictly disabled in the web application.
Supports provisioning a platform super_admin or an organisation_admin with a new organisation.
"""

from __future__ import annotations

import argparse
import getpass
import hmac
import os
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from dotenv import load_dotenv
from email_validator import EmailNotValidError, validate_email

load_dotenv(ROOT_DIR / ".env")

from app import create_app
from app.extensions import get_db
from app.models.organisations import new_organisation_doc, normalize_org_code
from app.models.users import new_user_doc, normalize_email, normalize_username
from app.security.passwords import hash_password, validate_password_strength
from app.services.audit_service import AuditService


def main() -> int:
    parser = argparse.ArgumentParser(description="Bootstrap a TrustVault administrator account.")
    parser.add_argument("--name", required=True, help="Administrator full name")
    parser.add_argument("--email", required=True, help="Administrator email address")
    parser.add_argument("--username", help="Optional administrator username")
    parser.add_argument(
        "--role",
        choices=["super_admin", "organisation_admin"],
        default="super_admin",
        help="Administrator role",
    )
    parser.add_argument("--org-name", help="Organisation name (for organisation_admin)")
    parser.add_argument("--org-code", help="Organisation code (for organisation_admin)")
    parser.add_argument("--password", help="Administrator password (omit to prompt securely)")
    parser.add_argument(
        "--bootstrap-secret",
        help="Bootstrap secret matching ADMIN_BOOTSTRAP_SECRET env var (omit to prompt)",
    )
    args = parser.parse_args()

    configured_secret = os.environ.get("ADMIN_BOOTSTRAP_SECRET", "").strip()
    if not configured_secret or configured_secret == "replace-with-strong-bootstrap-secret":
        print("ERROR: ADMIN_BOOTSTRAP_SECRET must be set to a strong secret in environment.", file=sys.stderr)
        return 1

    provided_secret = args.bootstrap_secret or getpass.getpass("Enter ADMIN_BOOTSTRAP_SECRET: ")
    if not hmac.compare_digest(configured_secret, provided_secret.strip()):
        print("ERROR: Invalid bootstrap secret.", file=sys.stderr)
        return 1

    try:
        email_info = validate_email(args.email.strip(), check_deliverability=False)
        canonical_email = email_info.normalized
    except EmailNotValidError as exc:
        print(f"ERROR: Invalid email: {exc}", file=sys.stderr)
        return 1

    password = args.password or getpass.getpass("Enter administrator password: ")
    pw_errors = validate_password_strength(password)
    if pw_errors:
        print("ERROR: Weak password: " + " ".join(pw_errors), file=sys.stderr)
        return 1

    app = create_app()
    with app.app_context():
        db = get_db()
        norm_email = normalize_email(canonical_email)
        if db.users.find_one({"normalized_email": norm_email}) is not None:
            print("ERROR: A user with this email already exists.", file=sys.stderr)
            return 1

        if args.username:
            norm_u = normalize_username(args.username)
            if db.users.find_one({"normalized_username": norm_u}) is not None:
                print("ERROR: This username is already taken.", file=sys.stderr)
                return 1

        org_id = None
        if args.role == "organisation_admin":
            if not args.org_name or not args.org_code:
                print("ERROR: --org-name and --org-code are required for organisation_admin.", file=sys.stderr)
                return 1
            norm_code = normalize_org_code(args.org_code)
            existing_org = db.organisations.find_one({"organisation_code": norm_code})
            if existing_org is not None:
                org_id = str(existing_org["_id"])
            else:
                org_doc = new_organisation_doc(organisation_name=args.org_name, organisation_code=norm_code)
                db.organisations.insert_one(org_doc)
                org_id = str(org_doc["_id"])

        admin_doc = new_user_doc(
            name=args.name.strip(),
            email=canonical_email,
            password_hash=hash_password(password),
            role=args.role,
            account_type=args.role,
            username=args.username,
            organisation_id=org_id,
            status="active",
            email_verified=True,
        )

        def _insert(session):
            db.users.insert_one(admin_doc, session=session)
            return admin_doc

        def _audit(created):
            return {
                "actor": created,
                "action": "admin_bootstrap",
                "outcome": "success",
                "target_user_id": str(created["_id"]),
                "metadata": {"role": args.role, "organisation_id": org_id},
            }

        def _rollback(created):
            db.users.delete_one({"_id": created["_id"]})

        AuditService.execute_audited_operation(
            business_fn=_insert,
            audit_builder=_audit,
            rollback_fn=_rollback,
        )
        print(f"Administrator account ({args.role}) created for {canonical_email} (id={admin_doc['_id']}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
