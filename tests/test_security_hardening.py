"""Concurrency, atomic OTP consumption, rate-limiter atomicity, and Super Admin isolation tests."""

from __future__ import annotations

import logging
import threading

import pytest

from app.extensions import get_db
from app.security.rate_limit import check_rate_limit
from app.services.email_service import EmailDeliveryError, EmailService
from app.services.otp_service import OtpError, OtpService
from tests.conftest import UserSessionHelper, extract_csrf_from_html


def test_concurrent_otp_verification_allows_only_single_winner(app):
    """Under 10 simultaneous threads submitting the same valid OTP, strictly 1 succeeds."""
    user_helper = UserSessionHelper(app, "race.otp@example.com", "Race OTP")
    assert user_helper.register(verify_otp=False).status_code == 201
    otp = EmailService.get_test_outbox()[-1]["otp"]

    with app.app_context():
        user_doc = get_db().users.find_one({"_id": user_helper.user_id})
        assert user_doc is not None

    barrier = threading.Barrier(10)
    results: list[str] = []
    lock = threading.Lock()

    def _attempt() -> None:
        barrier.wait()
        with app.app_context():
            try:
                OtpService.verify_otp(user=user_doc, purpose="email_verification", otp_code=otp)
                with lock:
                    results.append("ok")
            except OtpError:
                with lock:
                    results.append("rejected")

    threads = [threading.Thread(target=_attempt) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert results.count("ok") == 1
    assert results.count("rejected") == 9


def test_concurrent_rate_limiter_atomicity(app):
    """10 concurrent increments with max_attempts=5 must allow strictly 5 and deny 5."""
    barrier = threading.Barrier(10)
    outcomes: list[bool] = []
    lock = threading.Lock()

    def _hit() -> None:
        barrier.wait()
        with app.app_context():
            allowed, _ = check_rate_limit(
                "concurrent:rl:test",
                max_attempts=5,
                window_seconds=300,
                increment=True,
            )
            with lock:
                outcomes.append(allowed)

    threads = [threading.Thread(target=_hit) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert outcomes.count(True) == 5
    assert outcomes.count(False) == 5


def test_super_admin_read_only_telemetry_no_sharing_no_credentials_no_reset(actors):
    admin = actors["admin"]
    alice = actors["alice"]
    bob = actors["bob"]

    # Super admin cannot access document/sharing pages or APIs
    assert admin.client.get("/documents").status_code == 403
    assert admin.client.get("/shared").status_code == 403
    assert admin.client.get("/api/documents?scope=owned").status_code == 403
    assert admin.client.post("/api/documents/upload", headers={"X-CSRF-Token": admin.csrf_token}).status_code == 403
    assert admin.client.get("/api/users/team-members").status_code == 403
    assert admin.client.get("/api/users/search?q=alice").status_code == 403

    # Super admin cannot create org members, reset passwords (show credentials), or mutate teams/orgs
    assert (
        admin.client.post(
            "/api/admin/members",
            json={"name": "X", "username": "xuser", "email": "x@example.com"},
            headers={"X-CSRF-Token": admin.csrf_token},
        ).status_code
        == 403
    )
    assert (
        admin.client.post(
            f"/api/admin/members/{bob.user_id}/reset-password",
            json={},
            headers={"X-CSRF-Token": admin.csrf_token},
        ).status_code
        == 403
    )
    assert (
        admin.client.post(
            "/api/admin/teams",
            json={"team_name": "ShouldFail"},
            headers={"X-CSRF-Token": admin.csrf_token},
        ).status_code
        == 403
    )
    assert (
        admin.client.post(
            "/api/admin/organisations",
            json={"organisation_name": "ShouldFail", "organisation_code": "FAIL"},
            headers={"X-CSRF-Token": admin.csrf_token},
        ).status_code
        == 403
    )

    # Super admin cannot be reset via web recovery
    anon = admin.app.test_client()
    csrf = extract_csrf_from_html(anon.get("/admin/recover").get_data(as_text=True))
    anon.post("/api/auth/admin-forgot-password", json={"email": admin.email}, headers={"X-CSRF-Token": csrf})
    assert all(m["purpose"] != "admin_recovery" for m in EmailService.get_test_outbox())

    # Super admin CAN read telemetry overview and audit verification
    ov = admin.client.get("/api/admin/overview")
    assert ov.status_code == 200
    assert ov.get_json()["total_members"] >= 3
    assert admin.client.get("/api/admin/audit/verify").status_code == 200

    # Super admin UI hides Create User & document sharing navigation
    admin_html = admin.client.get("/admin").get_data(as_text=True)
    assert "Create Organisational User" not in admin_html
    assert "My Documents" not in admin_html
    assert "Shared With Me" not in admin_html


def test_production_never_logs_plaintext_otp(app, caplog):
    app.config["TESTING"] = False
    app.config["APP_ENV"] = "production"
    app.config["SMTP_HOST"] = ""

    with app.app_context():
        with caplog.at_level(logging.INFO):
            with pytest.raises(EmailDeliveryError):
                EmailService.send_otp_email(
                    to_email="prod@example.com",
                    name="Prod User",
                    otp_code="987654",
                    purpose="email_verification",
                )
    assert "987654" not in caplog.text
    app.config["TESTING"] = True
    app.config["APP_ENV"] = "testing"


def test_malformed_json_and_missing_fields_return_clean_json_errors(actors):
    alice = actors["alice"]
    bad = alice.client.post(
        "/api/documents/upload",
        data="not-valid-multipart",
        content_type="application/json",
        headers={"X-CSRF-Token": alice.csrf_token},
    )
    assert bad.status_code in {400, 415}
    assert "Traceback" not in bad.get_data(as_text=True)


def test_otp_email_delivery_failure_cleans_up_pending_otp_and_cooldown(app, monkeypatch):
    from app.models.users import new_user_doc
    from app.security.passwords import hash_password
    from app.services.otp_service import OtpService

    with app.app_context():
        db = get_db()
        user = new_user_doc(
            name="Pending Cleanup",
            email="cleanup.otp@example.com",
            password_hash=hash_password("CleanOtp!2026#"),
            role="user",
            account_type="individual_user",
            status="pending_verification",
            email_verified=False,
        )
        db.users.insert_one(user)

        def _fail_smtp(**_kwargs):
            raise EmailDeliveryError("Simulated SMTP outage")

        monkeypatch.setattr(EmailService, "send_otp_email", staticmethod(_fail_smtp))

        with pytest.raises(EmailDeliveryError):
            OtpService.issue_otp(user=user, purpose="email_verification", enforce_cooldown=True)

        # No orphan pending OTP record left in MongoDB
        assert db.email_verifications.count_documents({"user_id": str(user["_id"])}) == 0

        # Cooldown was released so immediate retry succeeds once SMTP recovers
        monkeypatch.undo()
        OtpService.issue_otp(user=user, purpose="email_verification", enforce_cooldown=True)
        assert db.email_verifications.count_documents({"user_id": str(user["_id"]), "verified_at": None}) == 1


def test_streaming_recheck_enforces_email_verified_and_active_org_membership(app):
    from app.models.documents import new_document_record
    from app.models.organisations import new_organisation_doc
    from app.models.users import new_user_doc
    from app.security.passwords import hash_password
    from app.services.permission_service import PermissionService

    with app.app_context():
        db = get_db()
        org = new_organisation_doc(organisation_name="StreamOrg", organisation_code="STREAMORG")
        db.organisations.insert_one(org)

        user = new_user_doc(
            name="Stream Member",
            email="stream.member@example.com",
            username="stream.member",
            password_hash=hash_password("StreamMember!2026#"),
            role="organisation_user",
            account_type="organisation_user",
            organisation_id=org["_id"],
            status="active",
            email_verified=True,
        )
        db.users.insert_one(user)

        doc = new_document_record(
            owner_id=user["_id"],
            organisation_id=org["_id"],
            filename="contract.pdf",
            sanitized_filename="contract.pdf",
            content_type="application/pdf",
            extension="pdf",
            size=1024,
            gridfs_file_id="gridfs-dummy-1",
            sha256_digest="0" * 64,
        )
        db.documents.insert_one(doc)

        assert PermissionService.is_download_still_authorized(doc["_id"], user["_id"]) is True

        # 1. Unverified email revokes streaming immediately
        db.users.update_one({"_id": user["_id"]}, {"$set": {"email_verified": False}})
        assert PermissionService.is_download_still_authorized(doc["_id"], user["_id"]) is False
        db.users.update_one({"_id": user["_id"]}, {"$set": {"email_verified": True}})

        # 2. Moving user to another organisation revokes streaming immediately
        db.users.update_one({"_id": user["_id"]}, {"$set": {"organisation_id": "other-org"}})
        assert PermissionService.is_download_still_authorized(doc["_id"], user["_id"]) is False
        db.users.update_one({"_id": user["_id"]}, {"$set": {"organisation_id": org["_id"]}})

        # 3. Deactivating organisation revokes streaming immediately
        db.organisations.update_one({"_id": org["_id"]}, {"$set": {"status": "inactive"}})
        assert PermissionService.is_download_still_authorized(doc["_id"], user["_id"]) is False


def test_untrusted_host_returns_clean_400_not_500(app):
    app.config["TESTING"] = False
    try:
        client = app.test_client()
        resp = client.get("/health", headers={"Host": "evil-untrusted-host.example"})
        assert resp.status_code == 400
    finally:
        app.config["TESTING"] = True


def test_https_email_api_transports_work_without_smtp(app, monkeypatch):
    import httpx

    sent = []

    class DummyResp:
        def __init__(self, code: int):
            self.status_code = code
            self.text = "ok"

    def _fake_post(url, **kwargs):
        sent.append((url, kwargs))
        return DummyResp(201)

    monkeypatch.setattr(httpx, "post", _fake_post)
    app.config["TESTING"] = False
    app.config["APP_ENV"] = "production"
    app.config["BREVO_API_KEY"] = "xkeysib-test-key"
    try:
        with app.app_context():
            EmailService.send_otp_email(
                to_email="user@example.com",
                name="User",
                otp_code="654321",
                purpose="email_verification",
            )
        assert len(sent) == 1
        assert sent[0][0] == "https://api.brevo.com/v3/smtp/email"
        assert sent[0][1]["json"]["to"] == [{"email": "user@example.com"}]

        # Webhook rejecting secret with HTTP 200 "Unauthorized" must fail loudly
        app.config["BREVO_API_KEY"] = ""
        app.config["EMAIL_WEBHOOK_URL"] = "https://script.google.com/macros/s/dummy/exec"

        def _fake_unauth_post(url, **kwargs):
            r = DummyResp(200)
            r.text = "Unauthorized"
            return r

        monkeypatch.setattr(httpx, "post", _fake_unauth_post)
        with app.app_context():
            with pytest.raises(EmailDeliveryError):
                EmailService.send_otp_email(
                    to_email="user@example.com",
                    name="User",
                    otp_code="654321",
                    purpose="email_verification",
                )
    finally:
        app.config["TESTING"] = True
        app.config["APP_ENV"] = "testing"
        app.config["BREVO_API_KEY"] = ""
        app.config["EMAIL_WEBHOOK_URL"] = ""



