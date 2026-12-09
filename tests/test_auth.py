"""Authentication, session security, rate limiting, and CSRF tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.extensions import get_db
from app.services.session_service import hash_session_token
from tests.conftest import TEST_PW, UserSessionHelper, extract_csrf_from_html


def test_registration_forces_user_role_and_normalizes_email(app):
    client = app.test_client()
    reg_html = client.get("/register").get_data(as_text=True)
    csrf = extract_csrf_from_html(reg_html)

    # Attempt to inject role='admin' via registration payload
    resp = client.post(
        "/register",
        json={
            "name": "Eve Attacker",
            "email": "  Eve.Attacker@Example.COM ",
            "password": TEST_PW,
            "confirm_password": TEST_PW,
            "role": "admin",
            "csrf_token": csrf,
        },
    )
    assert resp.status_code == 201
    user = resp.get_json()["user"]
    assert user["role"] == "user"

    # Complete OTP verification so Eve is an active registered user
    from app.services.email_service import EmailService

    otp = EmailService.get_test_outbox()[-1]["otp"]
    v_csrf = extract_csrf_from_html(client.get(f"/verify-email?email={user['email']}").get_data(as_text=True))
    assert (
        client.post(
            "/api/auth/verify-otp",
            json={"email": user["email"], "otp": otp},
            headers={"X-CSRF-Token": v_csrf},
        ).status_code
        == 200
    )

    # Duplicate normalized email must be rejected
    client2 = app.test_client()
    reg_html2 = client2.get("/register").get_data(as_text=True)
    csrf2 = extract_csrf_from_html(reg_html2)
    dup = client2.post(
        "/register",
        json={
            "name": "Eve Two",
            "email": "eve.attacker@example.com",
            "password": TEST_PW,
            "confirm_password": TEST_PW,
            "csrf_token": csrf2,
        },
    )
    assert dup.status_code == 400

    # Stored password must be Argon2id, never plaintext
    with app.app_context():
        db = get_db()
        stored = db.users.find_one({"_id": user["id"]})
        assert stored is not None
        assert stored["password_hash"].startswith("$argon2id$")
        assert TEST_PW not in stored["password_hash"]


def test_registration_rejects_weak_and_mismatched_passwords(app):
    client = app.test_client()
    csrf = extract_csrf_from_html(client.get("/register").get_data(as_text=True))

    weak = client.post(
        "/register",
        json={
            "name": "Weak User",
            "email": "weak@example.com",
            "password": "short",
            "confirm_password": "short",
            "csrf_token": csrf,
        },
    )
    assert weak.status_code == 400

    mismatch = client.post(
        "/register",
        json={
            "name": "Mismatch User",
            "email": "mismatch@example.com",
            "password": TEST_PW,
            "confirm_password": TEST_PW + "diff",
            "csrf_token": csrf,
        },
    )
    assert mismatch.status_code == 400


def test_opaque_session_hash_expiration_rotation_and_logout(app):
    alice = UserSessionHelper(app, "alice_sess@example.com", "Alice Session")
    assert alice.register().status_code == 201
    login_resp = alice.login()
    assert login_resp.status_code == 200

    cookie_name = app.config["SESSION_COOKIE_NAME"]
    cookie = alice.client.get_cookie(cookie_name)
    assert cookie is not None
    raw_token_1 = cookie.value

    with app.app_context():
        db = get_db()
        sess = db.sessions.find_one({"user_id": alice.user_id, "revoked_at": None})
        assert sess is not None
        assert sess["token_hash"] == hash_session_token(raw_token_1)
        assert raw_token_1 not in str(sess)

    # Re-login rotates session and revokes previous session
    assert alice.login().status_code == 200
    raw_token_2 = alice.client.get_cookie(cookie_name).value
    assert raw_token_2 != raw_token_1

    with app.app_context():
        db = get_db()
        old_sess = db.sessions.find_one({"token_hash": hash_session_token(raw_token_1)})
        assert old_sess is not None
        assert old_sess["revoked_at"] is not None

    # Logout immediately revokes current session
    assert alice.logout().status_code == 200
    assert alice.client.get("/api/auth/me").status_code == 401

    # Expired session must be rejected
    assert alice.login().status_code == 200
    raw_token_3 = alice.client.get_cookie(cookie_name).value
    with app.app_context():
        db = get_db()
        db.sessions.update_one(
            {"token_hash": hash_session_token(raw_token_3)},
            {"$set": {"expires_at": datetime.now(timezone.utc) - timedelta(seconds=10)}},
        )
    assert alice.client.get("/api/auth/me").status_code == 401


def test_login_generic_errors_and_rate_limiting(app):
    alice = UserSessionHelper(app, "ratelimit@example.com", "Rate Limit")
    assert alice.register().status_code == 201

    client = app.test_client()
    csrf = extract_csrf_from_html(client.get("/login").get_data(as_text=True))

    # Generic message for wrong password vs unknown email
    bad_pw = client.post(
        "/login",
        json={"email": "ratelimit@example.com", "password": "WrongPassword!99", "csrf_token": csrf},
    )
    bad_email = client.post(
        "/login",
        json={"email": "nobody@example.com", "password": "WrongPassword!99", "csrf_token": csrf},
    )
    assert bad_pw.status_code == 401
    assert bad_email.status_code == 401
    assert bad_pw.get_json()["error"] == bad_email.get_json()["error"]

    # Exceed MAX_ATTEMPTS (5)
    for _ in range(4):
        client.post(
            "/login",
            json={"email": "ratelimit@example.com", "password": "WrongPassword!99", "csrf_token": csrf},
        )

    blocked = client.post(
        "/login",
        json={"email": "ratelimit@example.com", "password": TEST_PW, "csrf_token": csrf},
    )
    assert blocked.status_code == 429


def test_csrf_protection_enforced_across_state_changing_endpoints(actors):
    alice = actors["alice"]
    bob = actors["bob"]

    # Upload without CSRF token fails
    resp = alice.client.post("/api/documents/upload")
    assert resp.status_code == 403

    # Upload with Bob's CSRF token on Alice's session fails (cross-session CSRF)
    resp_cross = alice.client.post(
        "/api/documents/upload",
        headers={"X-CSRF-Token": bob.csrf_token},
    )
    assert resp_cross.status_code == 403

    # Profile update without CSRF fails
    assert alice.client.patch("/api/users/me", json={"name": "Hacked"}).status_code == 403

    # Logout without CSRF fails
    assert alice.client.post("/logout").status_code == 403
