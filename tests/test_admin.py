"""Administrator governance, audit verification, and content-isolation tests (G4)."""

from __future__ import annotations

from tests.conftest import TEST_PW


def test_admin_cannot_access_private_document_contents(actors):
    alice = actors["alice"]
    admin = actors["admin"]

    doc_id = alice.upload_bytes("alice_private.txt", b"Top secret personal notes").get_json()["document"]["id"]

    # Admin must NOT be able to view or download Alice's document
    assert admin.client.get(f"/api/documents/{doc_id}").status_code == 404
    assert admin.client.get(f"/api/documents/{doc_id}/view").status_code == 404
    assert admin.client.get(f"/api/documents/{doc_id}/download").status_code == 404
    assert admin.client.get(f"/documents/{doc_id}/viewer").status_code == 404


def test_admin_can_verify_audit_and_suspend_user(actors):
    admin = actors["admin"]
    charlie = actors["charlie"]

    # Admin verifies audit chain
    verify = admin.client.get("/api/admin/audit/verify")
    assert verify.status_code == 200
    assert verify.get_json()["valid"] is True

    # Admin inspects audit log
    audit_list = admin.client.get("/api/admin/audit")
    assert audit_list.status_code == 200
    assert len(audit_list.get_json()["events"]) > 0

    # Admin suspends Charlie -> Charlie's active session immediately becomes invalid
    suspend = admin.client.patch(
        f"/api/admin/users/{charlie.user_id}/status",
        json={"status": "suspended"},
        headers={"X-CSRF-Token": admin.csrf_token},
    )
    assert suspend.status_code == 200
    assert charlie.client.get("/api/auth/me").status_code == 401

    # Suspended user cannot log back in
    charlie_csrf = charlie.refresh_csrf("/login")
    relogin = charlie.client.post(
        "/login",
        json={"email": charlie.email, "password": TEST_PW, "csrf_token": charlie_csrf},
    )
    assert relogin.status_code == 401


def test_super_admin_sees_realtime_counts_but_cannot_open_documents(actors):
    alice = actors["alice"]
    admin = actors["admin"]

    up = alice.upload_bytes("telemetry.txt", b"Super secret bytes")
    assert up.status_code == 201
    doc_id = up.get_json()["document"]["id"]

    # Super Admin gets real-time aggregate counts via /api/admin/overview
    ov = admin.client.get("/api/admin/overview")
    assert ov.status_code == 200
    data = ov.get_json()
    assert data["total_documents"] >= 1
    assert data["total_members"] >= 4
    assert data["total_storage_bytes"] >= len(b"Super secret bytes")

    # Super Admin STILL cannot open or download Alice's private document
    assert admin.client.get(f"/api/documents/{doc_id}/view").status_code == 404
    assert admin.client.get(f"/api/documents/{doc_id}/download").status_code == 404
    assert admin.client.get(f"/documents/{doc_id}/viewer").status_code == 404
