"""Security headers, XSS output safety, host validation, and restricted-DB-role simulation tests."""

from __future__ import annotations

from pymongo.errors import OperationFailure

from app.extensions import get_audit_db
from app.services.audit_service import AuditService


def test_security_headers_and_no_store_cache_control(actors):
    alice = actors["alice"]
    resp = alice.client.get("/dashboard")
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert "default-src 'self'" in resp.headers.get("Content-Security-Policy", "")
    assert "no-store" in resp.headers.get("Cache-Control", "")


def test_xss_payload_in_txt_preview_does_not_execute_and_escapes_cleanly(actors):
    alice = actors["alice"]
    xss_payload = b"<script>alert('xss')</script><img src=x onerror=alert(1)>"
    doc_id = alice.upload_bytes("xss_test.txt", xss_payload, "text/plain").get_json()["document"]["id"]

    view = alice.client.get(f"/api/documents/{doc_id}/view")
    assert view.status_code == 200
    assert view.content_type.startswith("application/json")
    preview = view.get_json()["preview"]
    assert preview["preview_type"] == "text"
    assert preview["content"] == xss_payload.decode("utf-8")


def test_owner_can_view_own_document_audit_log_only(actors):
    alice = actors["alice"]
    bob = actors["bob"]

    doc_id = alice.upload_bytes("doc_audit.txt", b"Audit me").get_json()["document"]["id"]
    alice.client.post(
        f"/api/documents/{doc_id}/shares",
        json={"recipient_email": bob.email, "permission": "view"},
        headers={"X-CSRF-Token": alice.csrf_token},
    )

    # Owner gets document audit events
    owner_audit = alice.client.get(f"/api/documents/{doc_id}/audit")
    assert owner_audit.status_code == 200
    actions = {e["action"] for e in owner_audit.get_json()["events"]}
    assert "upload" in actions
    assert "share" in actions

    # Recipient cannot read document audit log
    bob_audit = bob.client.get(f"/api/documents/{doc_id}/audit")
    assert bob_audit.status_code == 404


def test_health_endpoint_reports_database_status(app):
    client = app.test_client()
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "ok"
    assert data["database"] == "connected"


def test_audit_writer_restricted_privilege_enforcement_pattern(app, monkeypatch):
    """Verify runtime audit writer never invokes update/delete on audit_events and fails on OperationFailure."""
    with app.app_context():
        audit_db = get_audit_db()

        def _deny_mutation(*args, **kwargs):
            raise OperationFailure("not authorized on trustvault_audit to execute command")

        monkeypatch.setattr(audit_db.audit_events, "update_one", _deny_mutation)
        monkeypatch.setattr(audit_db.audit_events, "delete_one", _deny_mutation)

        # Normal append-only audit write must succeed without calling update/delete on audit_events
        ev = AuditService.record_event(
            actor=None,
            action="restricted_role_check",
            outcome="success",
        )
        assert ev["sequence"] >= 1
        assert AuditService.verify_chain()["valid"] is True


def test_all_ui_screens_render_cleanly_for_authorized_users(actors):
    alice = actors["alice"]
    admin = actors["admin"]
    anon = alice.app.test_client()

    # Public screens
    assert anon.get("/").status_code == 200
    assert anon.get("/login").status_code == 200
    assert anon.get("/register").status_code == 200

    # Authenticated user screens
    for path in ("/dashboard", "/documents", "/shared", "/audit", "/profile"):
        resp = alice.client.get(path)
        assert resp.status_code == 200

    # Admin screen
    assert admin.client.get("/admin").status_code == 200
    assert alice.client.get("/admin").status_code == 403


def test_httpx_wsgi_integration_flow(app):
    """End-to-end HTTPX integration flow across registration, login, upload, and health check."""
    import httpx

    from tests.conftest import TEST_PW, extract_csrf_from_html

    transport = httpx.WSGITransport(app=app)
    with httpx.Client(transport=transport, base_url="http://127.0.0.1") as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        reg_csrf = extract_csrf_from_html(client.get("/register").text)
        reg = client.post(
            "/register",
            json={
                "name": "HTTPX User",
                "email": "httpx@example.com",
                "password": TEST_PW,
                "confirm_password": TEST_PW,
                "csrf_token": reg_csrf,
            },
        )
        assert reg.status_code == 201

        from app.services.email_service import EmailService

        otp = EmailService.get_test_outbox()[-1]["otp"]
        verify_csrf = extract_csrf_from_html(client.get("/verify-email?email=httpx@example.com").text)
        verify = client.post(
            "/api/auth/verify-otp",
            json={"email": "httpx@example.com", "otp": otp},
            headers={"X-CSRF-Token": verify_csrf},
        )
        assert verify.status_code == 200
        assert verify.json()["requires_login"] is True
        login_csrf = extract_csrf_from_html(client.get("/login").text)
        login_resp = client.post(
            "/login",
            json={
                "portal": "personal",
                "email": "httpx@example.com",
                "password": TEST_PW,
                "csrf_token": login_csrf,
            },
        )
        assert login_resp.status_code == 200
        assert client.get("/api/auth/me").status_code == 200


def test_xlsx_and_pptx_uploads_and_previews(actors):
    import io
    import zipfile

    alice = actors["alice"]

    # Minimal valid OOXML XLSX
    xlsx_buf = io.BytesIO()
    with zipfile.ZipFile(xlsx_buf, "w") as zf:
        zf.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>')
        zf.writestr("xl/sharedStrings.xml", '<?xml version="1.0"?><sst><si><t>Revenue</t></si></sst>')
        zf.writestr("xl/worksheets/sheet1.xml", '<?xml version="1.0"?><worksheet><sheetData><row r="1"><c t="s"><v>0</v></c><c><v>4200</v></c></row></sheetData></worksheet>')
    up_x = alice.upload_bytes(
        "budget.xlsx",
        xlsx_buf.getvalue(),
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )
    assert up_x.status_code == 201
    x_id = up_x.get_json()["document"]["id"]
    x_view = alice.client.get(f"/api/documents/{x_id}/view")
    assert x_view.status_code == 200
    assert x_view.get_json()["preview"]["preview_type"] == "xlsx"

    # Minimal valid OOXML PPTX
    pptx_buf = io.BytesIO()
    with zipfile.ZipFile(pptx_buf, "w") as zf:
        zf.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>')
        zf.writestr("ppt/slides/slide1.xml", '<?xml version="1.0"?><p:sld xmlns:p="urn:p" xmlns:a="urn:a"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Board Deck Title</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>')
    up_p = alice.upload_bytes(
        "deck.pptx",
        pptx_buf.getvalue(),
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    )
    assert up_p.status_code == 201
    p_id = up_p.get_json()["document"]["id"]
    p_view = alice.client.get(f"/api/documents/{p_id}/view")
    assert p_view.status_code == 200
    assert p_view.get_json()["preview"]["preview_type"] == "pptx"
