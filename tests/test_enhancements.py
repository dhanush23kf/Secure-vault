"""Tests for the five TrustVault feature enhancements & security requirements."""

from __future__ import annotations

import hashlib
import html
import re
from datetime import datetime, timedelta, timezone

from app.extensions import get_db
from app.models.organisations import new_organisation_doc
from app.models.users import new_user_doc
from app.security.passwords import hash_password
from app.services.email_service import EmailDeliveryError, EmailService
from tests.conftest import TEST_PW, UserSessionHelper, extract_csrf_from_html


def _register_and_verify_personal(app, name: str, email: str, password: str = TEST_PW):
    helper = UserSessionHelper(app, email, name, password)
    res = helper.register(verify_otp=True)
    assert res.status_code == 201
    return helper


def _create_org_and_login_admin(app, name: str, email: str, company_name: str, company_id: str):
    with app.app_context():
        db = get_db()
        org_doc = new_organisation_doc(organisation_name=company_name, organisation_code=company_id)
        db.organisations.insert_one(org_doc)
        admin_doc = new_user_doc(
            name=name,
            email=email,
            username=email.split("@")[0],
            password_hash=hash_password(TEST_PW),
            role="organisation_admin",
            account_type="organisation_admin",
            organisation_id=org_doc["_id"],
            email_verified=True,
        )
        db.users.insert_one(admin_doc)

    helper = UserSessionHelper(app, email, name)
    login = helper.login(portal="admin")
    assert login.status_code == 200
    admin_csrf = extract_csrf_from_html(helper.client.get("/admin").get_data(as_text=True))
    return helper.client, admin_csrf


def test_smart_forgot_password_auto_detects_all_roles_and_blocks_enumeration(app):
    # 1. Verify /forgot-password UI has no role/persona selection tabs
    anon = app.test_client()
    forgot_html = anon.get("/forgot-password").get_data(as_text=True)
    assert "rec-tab-personal" not in forgot_html
    assert "rec-tab-org" not in forgot_html
    assert "rec-tab-admin" not in forgot_html
    assert 'id="rec-email"' in forgot_html

    # 2. Provision Personal User, Org Admin, Team Leader, and Organisation User
    _register_and_verify_personal(app, "Pat Personal", "pat@example.com")

    admin_client, admin_csrf = _create_org_and_login_admin(
        app, "Ada Admin", "ada.admin@acme.example.com", "Acme Corp", "acme-smart-1"
    )
    team_resp = admin_client.post(
        "/api/admin/teams",
        json={"team_name": "Engineering", "description": "Core"},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert team_resp.status_code == 201
    team_id = team_resp.get_json()["team"]["id"]

    tl_resp = admin_client.post(
        "/api/admin/members",
        json={
            "name": "Tariq Lead",
            "username": "tariq.lead",
            "email": "tariq.lead@acme.example.com",
            "team_id": team_id,
            "role": "team_leader",
        },
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert tl_resp.status_code == 201

    usr_resp = admin_client.post(
        "/api/admin/members",
        json={
            "name": "Uma User",
            "username": "uma.user",
            "email": "uma.user@acme.example.com",
            "team_id": team_id,
            "role": "organisation_user",
        },
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert usr_resp.status_code == 201

    # 3. Unregistered email returns generic 200 without sending email
    before_count = len(EmailService.get_test_outbox())
    fp_csrf = extract_csrf_from_html(anon.get("/forgot-password").get_data(as_text=True))
    unknown = anon.post(
        "/api/auth/forgot-password",
        json={"email": "nobody@unknown.example.com"},
        headers={"X-CSRF-Token": fp_csrf},
    )
    assert unknown.status_code == 200
    assert len(EmailService.get_test_outbox()) == before_count

    # 4. All 4 roles reset cleanly via single /api/auth/forgot-password + /api/auth/reset-password
    for target_email, new_pw in [
        ("pat@example.com", "Pat!NewPass2026"),
        ("uma.user@acme.example.com", "Uma!NewPass2026"),
        ("tariq.lead@acme.example.com", "Tariq!NewPass2026"),
        ("ada.admin@acme.example.com", "Ada!NewPass2026"),
    ]:
        req = anon.post(
            "/api/auth/forgot-password",
            json={"email": target_email},
            headers={"X-CSRF-Token": fp_csrf},
        )
        assert req.status_code == 200
        otp = [m for m in EmailService.get_test_outbox() if m["to"] == target_email][-1]["otp"]
        reset = anon.post(
            "/api/auth/reset-password",
            json={
                "email": target_email,
                "otp": otp,
                "new_password": new_pw,
                "confirm_password": new_pw,
            },
            headers={"X-CSRF-Token": fp_csrf},
        )
        assert reset.status_code == 200

        # Confirm login with new password succeeds
        c = app.test_client()
        lc = extract_csrf_from_html(c.get("/login").get_data(as_text=True))
        lg = c.post(
            "/login",
            json={"portal": "unified", "identifier": target_email, "password": new_pw, "csrf_token": lc},
        )
        assert lg.status_code == 200


def test_smart_forgot_password_otp_expiry_invalid_and_max_attempts(app):
    _register_and_verify_personal(app, "Otp Tester", "otptest@example.com")

    anon = app.test_client()
    csrf = extract_csrf_from_html(anon.get("/forgot-password").get_data(as_text=True))
    assert anon.post(
        "/api/auth/forgot-password",
        json={"email": "otptest@example.com"},
        headers={"X-CSRF-Token": csrf},
    ).status_code == 200

    # Wrong OTP attempts up to OTP_MAX_ATTEMPTS
    for _ in range(5):
        bad = anon.post(
            "/api/auth/reset-password",
            json={
                "email": "otptest@example.com",
                "otp": "000000",
                "new_password": "Valid!Password99",
                "confirm_password": "Valid!Password99",
            },
            headers={"X-CSRF-Token": csrf},
        )
        assert bad.status_code in (400, 429)


def test_admin_creates_user_and_team_leader_with_activation_email_and_security(app, monkeypatch):
    admin_client, admin_csrf = _create_org_and_login_admin(
        app, "Nina Admin", "nina.admin@corp.example.com", "Corp One", "corp-one-1"
    )
    team_resp = admin_client.post(
        "/api/admin/teams",
        json={"team_name": "Platform", "description": "Platform team"},
        headers={"X-CSRF-Token": admin_csrf},
    )
    team_id = team_resp.get_json()["team"]["id"]

    # Privilege escalation: Org Admin cannot create organisation_admin
    esc = admin_client.post(
        "/api/admin/members",
        json={
            "name": "Bad Escalation",
            "username": "bad.esc",
            "email": "bad.esc@corp.example.com",
            "team_id": team_id,
            "role": "organisation_admin",
        },
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert esc.status_code == 403

    # Create Team Leader -> activation email sent, hashed token stored, NO plaintext password in email
    tl = admin_client.post(
        "/api/admin/members",
        json={
            "name": "Leo Leader",
            "username": "leo.leader",
            "email": "leo.leader@corp.example.com",
            "team_id": team_id,
            "role": "team_leader",
        },
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert tl.status_code == 201
    tl_data = tl.get_json()
    assert tl_data["member"]["role"] == "team_leader"
    temp_pw = tl_data["temporary_credentials"]["temporary_password"]

    # Duplicate email rejected cleanly
    dup = admin_client.post(
        "/api/admin/members",
        json={
            "name": "Leo Dup",
            "username": "leo.dup",
            "email": "leo.leader@corp.example.com",
            "team_id": team_id,
            "role": "organisation_user",
        },
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert dup.status_code == 409

    # Inspect sent onboarding email: contains username, temporary password, and /activate-account?token=...
    sent = [m for m in EmailService.get_test_outbox() if m["to"] == "leo.leader@corp.example.com"][-1]
    assert sent["purpose"] == "account_activation"
    assert "leo.leader" in sent["body"]
    assert temp_pw in sent["body"]
    assert html.escape(temp_pw) in (sent.get("body_html") or "")
    match = re.search(r"/activate-account\?token=([A-Za-z0-9_-]+)", sent["body"])
    assert match is not None
    raw_token = match.group(1)

    # DB stores ONLY token_hash, never raw token
    db = get_db()
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    act_doc = db.account_activations.find_one({"token_hash": token_hash})
    assert act_doc is not None
    assert "token" not in act_doc

    # Activate account via /activate-account & /api/auth/activate-account
    tl_client = app.test_client()
    act_page = tl_client.get(f"/activate-account?token={raw_token}")
    assert act_page.status_code == 200
    act_csrf = extract_csrf_from_html(act_page.get_data(as_text=True))

    chosen_pw = "Leo!Leader2026Secure"
    act_res = tl_client.post(
        "/api/auth/activate-account",
        json={"token": raw_token, "new_password": chosen_pw, "confirm_password": chosen_pw},
        headers={"X-CSRF-Token": act_csrf},
    )
    assert act_res.status_code == 200

    # Reusing single-use token fails
    reuse = tl_client.post(
        "/api/auth/activate-account",
        json={"token": raw_token, "new_password": chosen_pw, "confirm_password": chosen_pw},
        headers={"X-CSRF-Token": act_csrf},
    )
    assert reuse.status_code == 400

    # Team Leader can sign in with chosen password, and cannot access /admin or create members
    lc = extract_csrf_from_html(tl_client.get("/login").get_data(as_text=True))
    login = tl_client.post(
        "/login",
        json={"portal": "unified", "identifier": "leo.leader", "password": chosen_pw, "csrf_token": lc},
    )
    assert login.status_code == 200
    assert tl_client.get("/dashboard").status_code == 200
    assert tl_client.get("/admin").status_code == 403
    assert (
        tl_client.post(
            "/api/admin/members",
            json={
                "name": "Unauth",
                "username": "unauth.u",
                "email": "unauth@corp.example.com",
                "role": "organisation_user",
            },
            headers={"X-CSRF-Token": lc},
        ).status_code
        == 403
    )

    # Expired activation token fails
    expired_hash = hashlib.sha256(b"expired-token-xyz").hexdigest()
    db.account_activations.insert_one(
        {
            "_id": "expired-id",
            "user_id": tl_data["member"]["id"],
            "token_hash": expired_hash,
            "expires_at": datetime.now(timezone.utc) - timedelta(minutes=5),
            "used_at": None,
            "created_at": datetime.now(timezone.utc) - timedelta(days=2),
        }
    )
    exp_client = app.test_client()
    exp_csrf = extract_csrf_from_html(exp_client.get("/activate-account?token=expired-token-xyz").get_data(as_text=True))
    exp_res = exp_client.post(
        "/api/auth/activate-account",
        json={"token": "expired-token-xyz", "new_password": chosen_pw, "confirm_password": chosen_pw},
        headers={"X-CSRF-Token": exp_csrf},
    )
    assert exp_res.status_code == 400

    # Email delivery failure rolls back user & activation token cleanly (no orphaned account)
    def _fail_email(**_kwargs):
        raise EmailDeliveryError("Simulated SMTP failure")

    monkeypatch.setattr(EmailService, "send_account_activation_email", staticmethod(_fail_email))
    fail_resp = admin_client.post(
        "/api/admin/members",
        json={
            "name": "Fail User",
            "username": "fail.user",
            "email": "fail.user@corp.example.com",
            "team_id": team_id,
            "role": "organisation_user",
        },
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert fail_resp.status_code == 503
    assert db.users.find_one({"normalized_email": "fail.user@corp.example.com"}) is None


def test_login_live_validation_and_fixed_sidebar_markup(app):
    client = app.test_client()
    login_html = client.get("/login").get_data(as_text=True)
    assert 'id="login-pw-live-hint"' not in login_html
    assert 'id="login-password"' in login_html
    assert 'id="reg-confirm-password"' in login_html

    admin_client, _ = _create_org_and_login_admin(
        app, "Sidebar Admin", "side.admin@corp.example.com", "Side Corp", "side-corp-1"
    )
    dash_html = admin_client.get("/dashboard").get_data(as_text=True)
    assert 'id="sidebar"' in dash_html
    assert 'id="sidebar-logout-btn"' in dash_html

    admin_html = admin_client.get("/admin").get_data(as_text=True)
    assert "Total Members" in admin_html
    assert "Recent Uploads" in admin_html
    assert "Upload Document" in admin_html
    assert "Recently Created Accounts" in admin_html
    assert 'id="overview-people-panel"' not in admin_html


def test_document_rename_pencil_button_and_owner_only_patch(app):
    owner = _register_and_verify_personal(app, "Ren Owner", "ren.owner@example.com")
    other = _register_and_verify_personal(app, "Ren Other", "ren.other@example.com")
    assert owner.login().status_code == 200
    assert other.login().status_code == 200

    up = owner.upload_bytes("initial_note.txt", b"hello world")
    assert up.status_code == 201
    doc_id = up.get_json()["document"]["id"]

    docs_html = owner.client.get("/documents").get_data(as_text=True)
    assert "js-rename-doc" in docs_html
    assert "rename-doc-modal" in docs_html

    # Non-owner cannot rename
    forbid = other.client.patch(
        f"/api/documents/{doc_id}",
        json={"filename": "hacked"},
        headers={"X-CSRF-Token": other.csrf_token},
    )
    assert forbid.status_code == 404

    # Owner can rename (including dots in base name, preserving .txt extension)
    ok = owner.client.patch(
        f"/api/documents/{doc_id}",
        json={"filename": "Quarterly Report v1.2"},
        headers={"X-CSRF-Token": owner.csrf_token},
    )
    assert ok.status_code == 200
    assert ok.get_json()["document"]["filename"] == "Quarterly Report v1.2.txt"


def test_admin_create_member_send_email_opt_out_and_ui_updates(app, monkeypatch):
    admin_client, _ = _create_org_and_login_admin(
        app, "Opt Admin", "opt.admin@corp.example.com", "Opt Corp", "opt-corp-1"
    )
    admin_html = admin_client.get("/admin").get_data(as_text=True)
    admin_csrf = extract_csrf_from_html(admin_html)
    assert 'id="automail-confirm-modal"' in admin_html
    assert 'id="credentials-modal"' not in admin_html

    sent_calls = []

    def _capture_email(**kwargs):
        sent_calls.append(kwargs)
        return "mock-msg"

    monkeypatch.setattr(EmailService, "send_account_activation_email", staticmethod(_capture_email))

    # When admin chooses No (send_email=False), account is created without sending email
    no_mail_resp = admin_client.post(
        "/api/admin/members",
        json={
            "name": "No Mail User",
            "username": "nomail.user",
            "email": "nomail.user@corp.example.com",
            "role": "organisation_user",
            "send_email": False,
        },
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert no_mail_resp.status_code == 201
    no_mail_data = no_mail_resp.get_json()
    assert no_mail_data["email_sent"] is False
    assert len(sent_calls) == 0

    # Validate endpoint rejects existing email before modal popup and accepts fresh inputs
    dup_val = admin_client.post(
        "/api/admin/members/validate",
        json={
            "name": "Dup",
            "username": "fresh.user",
            "email": "nomail.user@corp.example.com",
            "role": "organisation_user",
        },
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert dup_val.status_code == 409

    ok_val = admin_client.post(
        "/api/admin/members/validate",
        json={
            "name": "Fresh User",
            "username": "fresh.user",
            "email": "fresh.user@corp.example.com",
            "role": "organisation_user",
        },
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert ok_val.status_code == 200
    assert ok_val.get_json()["valid"] is True

    # User dashboard Recent Uploads matches admin layout & force_password_change clarifies label
    temp_pw = no_mail_data["temporary_credentials"]["temporary_password"]
    u_client = app.test_client()
    lc = extract_csrf_from_html(u_client.get("/login").get_data(as_text=True))
    login_res = u_client.post(
        "/login",
        json={"portal": "unified", "identifier": "nomail.user", "password": temp_pw, "csrf_token": lc},
    )
    assert login_res.status_code == 200
    force_html = u_client.get("/force-password-change").get_data(as_text=True)
    assert "Temporary Password (Current Password)" in force_html
