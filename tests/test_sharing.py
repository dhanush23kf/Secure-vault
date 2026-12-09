"""Hard-gate G4 (Owner-only management) and sharing business rule tests."""

from __future__ import annotations

from app.extensions import get_db


def test_sharing_rules_search_self_share_and_document_isolation(actors):
    alice = actors["alice"]
    bob = actors["bob"]

    doc_a = alice.upload_bytes("doc_a.txt", b"Secret A").get_json()["document"]["id"]
    doc_b = alice.upload_bytes("doc_b.txt", b"Secret B").get_json()["document"]["id"]

    # Personal accounts must NOT receive email autocomplete suggestions (anti-enumeration)
    search = alice.client.get("/api/users/search?q=bob@")
    assert search.status_code == 200
    assert search.get_json()["users"] == []

    # Prevent self-sharing
    self_share = alice.client.post(
        f"/api/documents/{doc_a}/shares",
        json={"recipient_email": alice.email, "permission": "view"},
        headers={"X-CSRF-Token": alice.csrf_token},
    )
    assert self_share.status_code == 400

    # Invalid recipient rejected
    invalid_share = alice.client.post(
        f"/api/documents/{doc_a}/shares",
        json={"recipient_email": "nonexistent@example.com", "permission": "view"},
        headers={"X-CSRF-Token": alice.csrf_token},
    )
    assert invalid_share.status_code == 404

    # Share Doc A with Bob; Doc B must remain completely inaccessible to Bob
    assert (
        alice.client.post(
            f"/api/documents/{doc_a}/shares",
            json={"recipient_email": bob.email, "permission": "download"},
            headers={"X-CSRF-Token": alice.csrf_token},
        ).status_code
        == 201
    )
    assert bob.client.get(f"/api/documents/{doc_a}/view").status_code == 200
    assert bob.client.get(f"/api/documents/{doc_b}/view").status_code == 404
    assert bob.client.get(f"/api/documents/{doc_b}/download").status_code == 404


def test_g4_owner_only_management_and_no_privilege_escalation(actors):
    alice = actors["alice"]
    bob = actors["bob"]
    charlie = actors["charlie"]

    doc_a = alice.upload_bytes("owner_only.txt", b"Alice owns this").get_json()["document"]["id"]

    # Grant Bob download access so Bob knows doc_a exists, then test management blocks
    assert (
        alice.client.post(
            f"/api/documents/{doc_a}/shares",
            json={"recipient_email": bob.email, "permission": "download"},
            headers={"X-CSRF-Token": alice.csrf_token},
        ).status_code
        == 201
    )

    # Bob cannot share Doc A with Charlie
    assert (
        bob.client.post(
            f"/api/documents/{doc_a}/shares",
            json={"recipient_email": charlie.email, "permission": "view"},
            headers={"X-CSRF-Token": bob.csrf_token},
        ).status_code
        == 403
    )

    # Bob cannot change permissions on Doc A
    assert (
        bob.client.patch(
            f"/api/documents/{doc_a}/shares/{bob.user_id}",
            json={"permission": "view"},
            headers={"X-CSRF-Token": bob.csrf_token},
        ).status_code
        == 403
    )

    # Bob cannot revoke a share on Doc A
    assert (
        bob.client.delete(
            f"/api/documents/{doc_a}/shares/{bob.user_id}",
            headers={"X-CSRF-Token": bob.csrf_token},
        ).status_code
        == 403
    )

    # Bob cannot delete Doc A
    assert (
        bob.client.delete(
            f"/api/documents/{doc_a}",
            headers={"X-CSRF-Token": bob.csrf_token},
        ).status_code
        == 403
    )

    # Charlie (unshared) cannot share, modify, revoke, or delete Doc A
    assert (
        charlie.client.post(
            f"/api/documents/{doc_a}/shares",
            json={"recipient_email": charlie.email, "permission": "download"},
            headers={"X-CSRF-Token": charlie.csrf_token},
        ).status_code
        == 404
    )
    assert (
        charlie.client.delete(
            f"/api/documents/{doc_a}",
            headers={"X-CSRF-Token": charlie.csrf_token},
        ).status_code
        == 404
    )

    # Bob cannot promote himself to admin via profile PATCH
    patch_profile = bob.client.patch(
        "/api/users/me",
        json={"name": "Bob Updated", "role": "admin", "status": "active"},
        headers={"X-CSRF-Token": bob.csrf_token},
    )
    assert patch_profile.status_code == 200
    assert patch_profile.get_json()["user"]["role"] == "user"
    with bob.app.app_context():
        assert get_db().users.find_one({"_id": bob.user_id})["role"] == "user"

    # Charlie cannot access admin endpoints
    assert charlie.client.get("/admin").status_code == 403
    assert charlie.client.get("/api/admin/audit").status_code == 403
    assert charlie.client.get("/api/admin/audit/verify").status_code == 403
