"""Enterprise authentication, Email OTP, Organisation RBAC, Tenant Isolation, and Recovery tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.extensions import get_db
from app.models.organisations import new_organisation_doc, new_team_doc
from app.models.users import new_user_doc
from app.security.passwords import hash_password
from app.services.email_service import EmailService
from tests.conftest import (
    TEST_ADMIN_BOOTSTRAP,
    TEST_PW,
    UserSessionHelper,
    extract_csrf_from_html,
)


def test_1_to_4_personal_registration_otp_activation_and_unverified_block(app):
    # Case 2: New personal user registers -> pending_verification, OTP emailed (never plaintext in DB)
    pending = UserSessionHelper(app, "pending.user@example.com", "Pending User")
    reg_resp = pending.register(verify_otp=False)
    assert reg_resp.status_code == 201
    reg_data = reg_resp.get_json()
    assert reg_data["requires_verification"] is True
    assert reg_data["user"]["status"] == "pending_verification"
    assert reg_data["user"]["email_verified"] is False

    # Case 1: Unverified email cannot access protected pages or log in
    assert pending.client.get("/dashboard").status_code == 302
    assert pending.client.get("/api/documents").status_code == 401
    unverified_login = pending.login(portal="personal")
    assert unverified_login.status_code == 403
    assert unverified_login.get_json()["requires_verification"] is True

    # Verify OTP is stored hashed, not plaintext
    outbox = EmailService.get_test_outbox()
    otp_code = outbox[-1]["otp"]
    assert len(otp_code) == 6 and otp_code.isdigit()
    with app.app_context():
        verif = get_db().email_verifications.find_one({"user_id": pending.user_id})
        assert verif is not None
        assert verif["otp_hash"] != otp_code
        assert otp_code not in str(verif)

    # Case 3: OTP verification activates the account and returns user to login page
    csrf = extract_csrf_from_html(pending.client.get("/verify-email?email=" + pending.email).get_data(as_text=True))
    verify_resp = pending.client.post(
        "/api/auth/verify-otp",
        json={"email": pending.email, "otp": otp_code},
        headers={"X-CSRF-Token": csrf},
    )
    assert verify_resp.status_code == 200
    assert verify_resp.get_json()["user"]["status"] == "active"
    assert verify_resp.get_json()["requires_login"] is True
    assert "/login?mode=signin&registered=1" in verify_resp.get_json()["redirect_to"]
    assert pending.client.get("/dashboard").status_code == 302
    assert pending.login(portal="personal").status_code == 200
    assert pending.client.get("/dashboard").status_code == 200

    # OTP cannot be reused after successful verification (checked with fresh client/CSRF)
    reuse_client = app.test_client()
    reuse_csrf = extract_csrf_from_html(reuse_client.get("/verify-email?email=" + pending.email).get_data(as_text=True))
    reuse = reuse_client.post(
        "/api/auth/verify-otp",
        json={"email": pending.email, "otp": otp_code},
        headers={"X-CSRF-Token": reuse_csrf},
    )
    assert reuse.status_code == 400

    # Case 4: Existing verified email cannot create duplicate account & avoids leaking registration
    dup_client = app.test_client()
    dup_csrf = extract_csrf_from_html(dup_client.get("/register").get_data(as_text=True))
    dup = dup_client.post(
        "/register",
        json={
            "name": "Duplicate",
            "email": "PENDING.USER@example.com",
            "password": TEST_PW,
            "confirm_password": TEST_PW,
            "csrf_token": dup_csrf,
        },
    )
    assert dup.status_code == 400
    assert "already" not in dup.get_json()["error"].lower()


def test_13_expired_otp_invalid_attempts_and_resend_cooldown(app):
    user = UserSessionHelper(app, "otp.limits@example.com", "OTP Limits")
    assert user.register(verify_otp=False).status_code == 201
    csrf = extract_csrf_from_html(user.client.get("/verify-email?email=" + user.email).get_data(as_text=True))

    # Immediate resend blocked by 60s cooldown
    resend_early = user.client.post(
        "/api/auth/resend-otp",
        json={"email": user.email},
        headers={"X-CSRF-Token": csrf},
    )
    assert resend_early.status_code == 429

    # Wrong OTP rejected with remaining attempts
    bad = user.client.post(
        "/api/auth/verify-otp",
        json={"email": user.email, "otp": "000000"},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad.status_code == 400

    # Expired OTP rejected
    otp_code = EmailService.get_test_outbox()[-1]["otp"]
    with app.app_context():
        get_db().email_verifications.update_many(
            {"user_id": user.user_id},
            {"$set": {"expires_at": datetime.now(timezone.utc) - timedelta(seconds=10)}},
        )
    expired = user.client.post(
        "/api/auth/verify-otp",
        json={"email": user.email, "otp": otp_code},
        headers={"X-CSRF-Token": csrf},
    )
    assert expired.status_code == 400
    assert "expired" in expired.get_json()["error"].lower()


def test_5_to_11_org_admin_creates_org_users_temp_pw_and_tenant_isolation(app):
    # Create two isolated organisations (Org A & Org B) and their organisation_admins
    with app.app_context():
        db = get_db()
        org_a = new_organisation_doc(organisation_name="Alpha Corp", organisation_code="ALPHA")
        org_b = new_organisation_doc(organisation_name="Beta Corp", organisation_code="BETA")
        db.organisations.insert_many([org_a, org_b])

        admin_a_doc = new_user_doc(
            name="Admin Alpha",
            email="admin.a@alpha.example.com",
            username="admin.alpha",
            password_hash=hash_password(TEST_PW),
            role="organisation_admin",
            account_type="organisation_admin",
            organisation_id=org_a["_id"],
            email_verified=True,
        )
        admin_b_doc = new_user_doc(
            name="Admin Beta",
            email="admin.b@beta.example.com",
            username="admin.beta",
            password_hash=hash_password(TEST_PW),
            role="organisation_admin",
            account_type="organisation_admin",
            organisation_id=org_b["_id"],
            email_verified=True,
        )
        db.users.insert_many([admin_a_doc, admin_b_doc])

    # Case 5: Admin login works (including remember_me session)
    admin_a = UserSessionHelper(app, "admin.a@alpha.example.com", "Admin Alpha")
    assert admin_a.login(portal="admin", remember_me=True).status_code == 200
    assert admin_a.client.get("/admin").status_code == 200

    admin_b = UserSessionHelper(app, "admin.b@beta.example.com", "Admin Beta")
    assert admin_b.login(portal="admin").status_code == 200

    # Create Team in Org A
    team_resp = admin_a.client.post(
        "/api/admin/teams",
        json={"team_name": "Security Engineering", "description": "AppSec Team"},
        headers={"X-CSRF-Token": admin_a.csrf_token},
    )
    assert team_resp.status_code == 201
    team_a_id = team_resp.get_json()["team"]["id"]

    # Case 7: Admin A creates organisational user Bob in Org A
    create_u = admin_a.client.post(
        "/api/admin/members",
        json={
            "name": "Bob Alpha",
            "username": "bob.alpha",
            "email": "bob.a@alpha.example.com",
            "team_id": team_a_id,
            "role": "organisation_user",
        },
        headers={"X-CSRF-Token": admin_a.csrf_token},
    )
    assert create_u.status_code == 201
    bob_id = create_u.get_json()["member"]["id"]
    temp_pw = create_u.get_json()["temporary_credentials"]["temporary_password"]

    # Case 6: Non-admin user cannot log into admin portal or access /admin
    bob_client = app.test_client()
    bob_csrf = extract_csrf_from_html(bob_client.get("/login").get_data(as_text=True))
    assert (
        bob_client.post(
            "/login",
            json={"portal": "admin", "identifier": "bob.alpha", "password": temp_pw, "csrf_token": bob_csrf},
        ).status_code
        == 401
    )

    # Case 8 & 9: Organisational user logs in with username + temp password -> forced password change
    org_login = bob_client.post(
        "/login",
        json={"portal": "organisation", "username": "bob.alpha", "password": temp_pw, "csrf_token": bob_csrf},
    )
    assert org_login.status_code == 200
    assert org_login.get_json()["must_change_password"] is True
    assert org_login.get_json()["redirect_to"] == "/force-password-change"

    # Dashboard & API routes blocked until temporary password is changed
    assert bob_client.get("/dashboard").status_code == 302
    assert bob_client.get("/api/documents").status_code == 403
    assert bob_client.get("/admin").status_code == 302

    # Complete mandatory password change
    fc_csrf = extract_csrf_from_html(bob_client.get("/force-password-change").get_data(as_text=True))
    new_pw = "BobNewSecret!2026#"
    chg = bob_client.post(
        "/api/auth/change-required-password",
        json={"current_password": temp_pw, "new_password": new_pw, "confirm_password": new_pw},
        headers={"X-CSRF-Token": fc_csrf},
    )
    assert chg.status_code == 200
    assert bob_client.get("/dashboard").status_code == 200
    assert bob_client.get("/admin").status_code == 403

    # Refresh Bob CSRF and upload an Org A confidential document
    bob_csrf = extract_csrf_from_html(bob_client.get("/dashboard").get_data(as_text=True))
    import io

    doc_up = bob_client.post(
        "/api/documents/upload",
        data={"file": (io.BytesIO(b"Alpha Corp Secret Spec"), "alpha_spec.txt", "text/plain")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert doc_up.status_code == 201
    doc_a_id = doc_up.get_json()["document"]["id"]

    # Case 10: Organisation B Admin and Organisation B User CANNOT access Org A members, teams, or documents
    assert admin_b.client.get("/api/admin/members").get_json()["members"] == [
        m for m in admin_b.client.get("/api/admin/members").get_json()["members"] if m["id"] != bob_id
    ]
    assert (
        admin_b.client.patch(
            f"/api/admin/members/{bob_id}/status",
            json={"status": "inactive"},
            headers={"X-CSRF-Token": admin_b.csrf_token},
        ).status_code
        == 404
    )
    assert (
        admin_b.client.delete(
            f"/api/admin/teams/{team_a_id}",
            headers={"X-CSRF-Token": admin_b.csrf_token},
        ).status_code
        == 404
    )

    # Create Org B user Dave and verify Dave cannot access Org A doc or share cross-org
    dave_resp = admin_b.client.post(
        "/api/admin/members",
        json={
            "name": "Dave Beta",
            "username": "dave.beta",
            "email": "dave.b@beta.example.com",
            "temporary_password": TEST_PW,
        },
        headers={"X-CSRF-Token": admin_b.csrf_token},
    )
    assert dave_resp.status_code == 201
    dave_id = dave_resp.get_json()["member"]["id"]

    # Bob in Org A cannot discover or share with Dave in Org B
    assert bob_client.get("/api/users/search?q=dave").get_json()["users"] == []
    cross_share = bob_client.post(
        f"/api/documents/{doc_a_id}/shares",
        json={"recipient_id": dave_id, "permission": "view"},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert cross_share.status_code == 403

    # Case 11: Deactivating Bob immediately revokes Bob's session and blocks login
    deact = admin_a.client.patch(
        f"/api/admin/members/{bob_id}/status",
        json={"status": "inactive"},
        headers={"X-CSRF-Token": admin_a.csrf_token},
    )
    assert deact.status_code == 200
    assert bob_client.get("/api/auth/me").status_code == 401
    bob_csrf2 = extract_csrf_from_html(bob_client.get("/login").get_data(as_text=True))
    assert (
        bob_client.post(
            "/login",
            json={"portal": "organisation", "username": "bob.alpha", "password": new_pw, "csrf_token": bob_csrf2},
        ).status_code
        == 401
    )


def test_12_and_14_to_16_password_recovery_logout_and_responsive_pages(actors):
    alice = actors["alice"]
    admin = actors["admin"]

    # Case 12A: Personal password recovery via email OTP
    anon = alice.app.test_client()
    csrf = extract_csrf_from_html(anon.get("/forgot-password").get_data(as_text=True))
    req = anon.post(
        "/api/auth/forgot-password",
        json={"email": alice.email},
        headers={"X-CSRF-Token": csrf},
    )
    assert req.status_code == 200
    otp = EmailService.get_test_outbox()[-1]["otp"]

    new_alice_pw = "AliceRecovered!2026#"
    reset = anon.post(
        "/api/auth/reset-password",
        json={
            "email": alice.email,
            "otp": otp,
            "new_password": new_alice_pw,
            "confirm_password": new_alice_pw,
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert reset.status_code == 200
    # Alice's previous session was revoked upon password reset
    assert alice.client.get("/api/auth/me").status_code == 401

    # Alice logs in with new password, old password fails (Case 14)
    c2 = extract_csrf_from_html(anon.get("/login").get_data(as_text=True))
    assert (
        anon.post(
            "/login",
            json={"portal": "personal", "email": alice.email, "password": TEST_PW, "csrf_token": c2},
        ).status_code
        == 401
    )
    assert (
        anon.post(
            "/login",
            json={"portal": "personal", "email": alice.email, "password": new_alice_pw, "csrf_token": c2},
        ).status_code
        == 200
    )

    # Case 12B: Super Admin CANNOT be reset via web recovery, while Organisation Admin recovers via Email OTP
    adm_csrf = extract_csrf_from_html(anon.get("/admin/recover").get_data(as_text=True))
    non_admin_req = anon.post(
        "/api/auth/admin-forgot-password",
        json={"email": alice.email},
        headers={"X-CSRF-Token": adm_csrf},
    )
    assert non_admin_req.status_code == 200
    assert all(m["purpose"] != "admin_recovery" for m in EmailService.get_test_outbox())

    # Super Admin recovery must NOT issue an OTP or allow reset
    super_req = anon.post(
        "/api/auth/admin-forgot-password",
        json={"email": admin.email},
        headers={"X-CSRF-Token": adm_csrf},
    )
    assert super_req.status_code == 200
    assert all(m["purpose"] != "admin_recovery" for m in EmailService.get_test_outbox())

    # Provision an organisation_admin and verify Email OTP recovery works for org_admin
    with alice.app.app_context():
        db = get_db()
        org_rec = new_organisation_doc(organisation_name="RecOrg", organisation_code="RECORG")
        db.organisations.insert_one(org_rec)
        org_adm = new_user_doc(
            name="Org Admin Rec",
            email="org.admin.rec@example.com",
            username="org.admin.rec",
            password_hash=hash_password(TEST_PW),
            role="organisation_admin",
            account_type="organisation_admin",
            organisation_id=org_rec["_id"],
            email_verified=True,
        )
        db.users.insert_one(org_adm)

    adm_req = anon.post(
        "/api/auth/admin-forgot-password",
        json={"email": "org.admin.rec@example.com"},
        headers={"X-CSRF-Token": adm_csrf},
    )
    assert adm_req.status_code == 200
    adm_otp = EmailService.get_test_outbox()[-1]["otp"]

    good_adm_rec = anon.post(
        "/api/auth/admin-recover",
        json={
            "email": "org.admin.rec@example.com",
            "otp": adm_otp,
            "new_password": "AdminRecovered!2026#",
            "confirm_password": "AdminRecovered!2026#",
        },
        headers={"X-CSRF-Token": adm_csrf},
    )
    assert good_adm_rec.status_code == 200

    # Login as recovered org_admin -> goes to /admin, then logout
    org_adm_c = alice.app.test_client()
    login_c = extract_csrf_from_html(org_adm_c.get("/login").get_data(as_text=True))
    assert (
        org_adm_c.post(
            "/login",
            json={
                "portal": "admin",
                "identifier": "org.admin.rec@example.com",
                "password": "AdminRecovered!2026#",
                "csrf_token": login_c,
            },
        ).status_code
        == 200
    )

    # Case 15: Logout invalidates session
    c3 = extract_csrf_from_html(org_adm_c.get("/admin").get_data(as_text=True))
    assert org_adm_c.post("/logout", headers={"X-CSRF-Token": c3, "Accept": "application/json"}).status_code == 200
    assert org_adm_c.get("/api/auth/me").status_code == 401

    # Case 16: All authentication & dashboard pages render with responsive viewport meta
    fresh_anon = alice.app.test_client()
    for path in ("/", "/login", "/register", "/verify-email", "/forgot-password", "/admin/recover"):
        page = fresh_anon.get(path)
        assert page.status_code == 200
        assert 'name="viewport"' in page.get_data(as_text=True)


def test_saas_company_admin_onboarding_isolates_orgs_and_blocks_duplicate_company_id(app):
    client = app.test_client()
    csrf = extract_csrf_from_html(client.get("/login").get_data(as_text=True))

    # Create a brand-new Company + Admin account cleanly without .env secrets
    ok = client.post(
        "/api/auth/admin-register",
        json={
            "organisation_name": "Gamma Vault",
            "organisation_code": "GAMMA-01",
            "name": "Gamma Admin",
            "username": "gamma.admin",
            "email": "gamma.admin@example.com",
            "password": TEST_PW,
            "confirm_password": TEST_PW,
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert ok.status_code == 201
    otp = EmailService.get_test_outbox()[-1]["otp"]

    # Another user trying to register as admin for the EXISTING Company ID must be rejected (409)
    client2 = app.test_client()
    csrf2 = extract_csrf_from_html(client2.get("/login").get_data(as_text=True))
    hijack = client2.post(
        "/api/auth/admin-register",
        json={
            "organisation_name": "Gamma Vault Hijack",
            "organisation_code": "gamma-01",
            "name": "Rogue Admin",
            "username": "rogue.admin",
            "email": "rogue@example.com",
            "password": TEST_PW,
            "confirm_password": TEST_PW,
        },
        headers={"X-CSRF-Token": csrf2},
    )
    assert hijack.status_code == 409

    # Verify OTP -> activates organisation_admin and returns to login page to sign in
    v = client.post(
        "/api/auth/verify-otp",
        json={"email": "gamma.admin@example.com", "otp": otp},
        headers={"X-CSRF-Token": csrf},
    )
    assert v.status_code == 200
    assert v.get_json()["requires_login"] is True
    assert "/login?mode=signin&registered=1" in v.get_json()["redirect_to"]
    assert client.get("/admin").status_code == 302

    # Admin signs back in on the unified Sign In form and reaches /admin
    login_csrf = extract_csrf_from_html(client.get("/login?mode=signin").get_data(as_text=True))
    adm_login = client.post(
        "/login",
        json={
            "portal": "unified",
            "identifier": "gamma.admin",
            "password": TEST_PW,
            "csrf_token": login_csrf,
        },
    )
    assert adm_login.status_code == 200
    assert adm_login.get_json()["redirect_to"] == "/admin"
    assert client.get("/admin").status_code == 200

    # Tenant organisation_admin cannot access platform super_admin endpoints
    assert client.get("/api/admin/audit/verify").status_code == 403
    assert (
        client.post(
            "/api/admin/organisations",
            json={"organisation_name": "Another", "organisation_code": "OTH"},
            headers={"X-CSRF-Token": extract_csrf_from_html(client.get("/admin").get_data(as_text=True))},
        ).status_code
        == 403
    )

    # Visiting "/" while authenticated redirects straight to /admin
    root_redir = client.get("/")
    assert root_redir.status_code == 302
    assert "/admin" in root_redir.headers["Location"]


def test_team_members_endpoint_returns_only_same_org_colleagues_and_empty_for_personal(actors, app):
    # Personal user gets empty list (no personal user directory leak)
    alice = actors["alice"]
    personal_res = alice.client.get("/api/users/team-members")
    assert personal_res.status_code == 200
    assert personal_res.get_json() == {"team_name": None, "team_members": [], "org_members": []}

    # Create Org A with Development Team (Bob & Carol) and Org B (Dave)
    with app.app_context():
        db = get_db()
        org_a = new_organisation_doc(organisation_name="DevOrg", organisation_code="DEVORG")
        org_b = new_organisation_doc(organisation_name="OtherOrg", organisation_code="OTHERORG")
        db.organisations.insert_many([org_a, org_b])

        from app.models.organisations import new_team_doc

        dev_team = new_team_doc(organisation_id=org_a["_id"], team_name="Development Team")
        db.teams.insert_one(dev_team)

        bob_dev = new_user_doc(
            name="Bob Dev",
            email="bob.dev@devorg.com",
            username="bob.dev",
            password_hash=hash_password(TEST_PW),
            role="organisation_user",
            account_type="organisation_user",
            organisation_id=org_a["_id"],
            team_id=dev_team["_id"],
            email_verified=True,
        )
        carol_dev = new_user_doc(
            name="Carol Dev",
            email="carol.dev@devorg.com",
            username="carol.dev",
            password_hash=hash_password(TEST_PW),
            role="organisation_user",
            account_type="organisation_user",
            organisation_id=org_a["_id"],
            team_id=dev_team["_id"],
            email_verified=True,
        )
        dave_other = new_user_doc(
            name="Dave Other",
            email="dave@otherorg.com",
            username="dave.other",
            password_hash=hash_password(TEST_PW),
            role="organisation_user",
            account_type="organisation_user",
            organisation_id=org_b["_id"],
            email_verified=True,
        )
        db.users.insert_many([bob_dev, carol_dev, dave_other])

    bob_c = app.test_client()
    csrf = extract_csrf_from_html(bob_c.get("/login").get_data(as_text=True))
    assert (
        bob_c.post(
            "/login",
            json={"portal": "organisation", "username": "bob.dev", "password": TEST_PW, "csrf_token": csrf},
        ).status_code
        == 200
    )

    res = bob_c.get("/api/users/team-members")
    assert res.status_code == 200
    data = res.get_json()
    assert data["team_name"] == "Development Team"
    team_emails = [m["email"] for m in data["team_members"]]
    assert "carol.dev@devorg.com" in team_emails
    assert "bob.dev@devorg.com" not in team_emails
    assert "dave@otherorg.com" not in str(data)

    # Org user search works within same org only (never exposes Org B or personal users)
    org_search = bob_c.get("/api/users/search?q=carol")
    assert org_search.status_code == 200
    assert [u["email"] for u in org_search.get_json()["users"]] == ["carol.dev@devorg.com"]
    assert bob_c.get("/api/users/search?q=dave").get_json()["users"] == []
    assert bob_c.get("/api/users/search?q=alice").get_json()["users"] == []


def test_org_admin_can_send_and_receive_explicitly_shared_documents_only(app):
    with app.app_context():
        db = get_db()
        org = new_organisation_doc(organisation_name="ShareOrg", organisation_code="SHAREORG")
        db.organisations.insert_one(org)
        adm_doc = new_user_doc(
            name="Share Admin",
            email="adm@shareorg.com",
            username="adm.share",
            password_hash=hash_password(TEST_PW),
            role="organisation_admin",
            account_type="organisation_admin",
            organisation_id=org["_id"],
            email_verified=True,
        )
        mem_doc = new_user_doc(
            name="Share Member",
            email="mem@shareorg.com",
            username="mem.share",
            password_hash=hash_password(TEST_PW),
            role="organisation_user",
            account_type="organisation_user",
            organisation_id=org["_id"],
            email_verified=True,
        )
        db.users.insert_many([adm_doc, mem_doc])
        adm_id = adm_doc["_id"]
        mem_id = mem_doc["_id"]

    adm_c = app.test_client()
    adm_csrf = extract_csrf_from_html(adm_c.get("/login").get_data(as_text=True))
    assert (
        adm_c.post(
            "/login",
            json={"portal": "admin", "identifier": "adm.share", "password": TEST_PW, "csrf_token": adm_csrf},
        ).status_code
        == 200
    )
    adm_csrf = extract_csrf_from_html(adm_c.get("/documents").get_data(as_text=True))

    mem_c = app.test_client()
    mem_csrf = extract_csrf_from_html(mem_c.get("/login").get_data(as_text=True))
    assert (
        mem_c.post(
            "/login",
            json={"portal": "organisation", "username": "mem.share", "password": TEST_PW, "csrf_token": mem_csrf},
        ).status_code
        == 200
    )
    mem_csrf = extract_csrf_from_html(mem_c.get("/documents").get_data(as_text=True))

    import io

    # 1. Admin uploads & sends a document to Member
    up_adm = adm_c.post(
        "/api/documents/upload",
        data={"file": (io.BytesIO(b"From Admin"), "from_admin.txt", "text/plain")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": adm_csrf},
    )
    assert up_adm.status_code == 201
    adm_doc_id = up_adm.get_json()["document"]["id"]
    assert (
        adm_c.post(
            f"/api/documents/{adm_doc_id}/shares",
            json={"recipient_id": mem_id, "permission": "download"},
            headers={"X-CSRF-Token": adm_csrf},
        ).status_code
        == 201
    )
    assert mem_c.get(f"/api/documents/{adm_doc_id}/download").data == b"From Admin"

    # 2. Member uploads two docs: shares one with Admin, keeps the other private
    up_priv = mem_c.post(
        "/api/documents/upload",
        data={"file": (io.BytesIO(b"Private Member File"), "private.txt", "text/plain")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": mem_csrf},
    )
    priv_id = up_priv.get_json()["document"]["id"]
    assert adm_c.get(f"/api/documents/{priv_id}/view").status_code == 404  # G4 still enforced!

    up_shared = mem_c.post(
        "/api/documents/upload",
        data={"file": (io.BytesIO(b"Shared To Admin"), "for_admin.txt", "text/plain")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": mem_csrf},
    )
    shared_id = up_shared.get_json()["document"]["id"]
    assert (
        mem_c.post(
            f"/api/documents/{shared_id}/shares",
            json={"recipient_id": adm_id, "permission": "view"},
            headers={"X-CSRF-Token": mem_csrf},
        ).status_code
        == 201
    )
    assert adm_c.get(f"/api/documents/{shared_id}/view").status_code == 200
    assert adm_c.get(f"/api/documents/{shared_id}/download").status_code == 403


def test_org_user_sees_company_team_and_admin_details_on_profile_and_dashboard(app):
    with app.app_context():
        db = get_db()
        org = new_organisation_doc(organisation_name="Acme Vault", organisation_code="ACME-77")
        db.organisations.insert_one(org)
        team = new_team_doc(organisation_id=org["_id"], team_name="Security Ops")
        db.teams.insert_one(team)
        adm_doc = new_user_doc(
            name="Dhanush Admin",
            email="admin@acmevault.com",
            username="dhanush.acme",
            password_hash=hash_password(TEST_PW),
            role="organisation_admin",
            account_type="organisation_admin",
            organisation_id=org["_id"],
            email_verified=True,
        )
        mem_doc = new_user_doc(
            name="Bharath User",
            email="bharath@gmail.com",
            username="bharath.sec",
            password_hash=hash_password(TEST_PW),
            role="organisation_user",
            account_type="organisation_user",
            organisation_id=org["_id"],
            team_id=team["_id"],
            created_by=adm_doc["_id"],
            email_verified=True,
        )
        db.users.insert_many([adm_doc, mem_doc])

    mem_c = app.test_client()
    csrf = extract_csrf_from_html(mem_c.get("/login").get_data(as_text=True))
    assert (
        mem_c.post(
            "/login",
            json={"portal": "unified", "identifier": "bharath.sec", "password": TEST_PW, "csrf_token": csrf},
        ).status_code
        == 200
    )

    profile_html = mem_c.get("/profile").get_data(as_text=True)
    assert "Acme Vault" in profile_html
    assert "ACME-77" not in profile_html
    assert "Security Ops" in profile_html
    assert "Dhanush Admin" in profile_html
    assert "admin@acmevault.com" in profile_html

    dash_html = mem_c.get("/dashboard").get_data(as_text=True)
    assert "Bharath User" in dash_html
    assert "bharath@gmail.com" in dash_html
    assert "Dhanush Admin" not in dash_html
    assert "admin@acmevault.com" not in dash_html
