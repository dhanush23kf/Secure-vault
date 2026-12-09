"""Hard-gate G5: Tamper-evident HMAC-SHA256 audit chain, concurrency, and fail-closed tests."""

from __future__ import annotations

import threading

from app.extensions import get_audit_db, get_db
from app.models.audit import AUDIT_HEAD_ID
from app.services.audit_service import AuditService, AuditWriteError


def test_g5_complete_audit_events_for_all_security_actions(actors):
    alice = actors["alice"]
    bob = actors["bob"]
    charlie = actors["charlie"]

    # Upload
    doc_id = alice.upload_bytes("audited.txt", b"Audited content").get_json()["document"]["id"]
    # Denied access (Charlie)
    assert charlie.client.get(f"/api/documents/{doc_id}/view").status_code == 404
    # Share (view)
    assert (
        alice.client.post(
            f"/api/documents/{doc_id}/shares",
            json={"recipient_email": bob.email, "permission": "view"},
            headers={"X-CSRF-Token": alice.csrf_token},
        ).status_code
        == 201
    )
    # View
    assert bob.client.get(f"/api/documents/{doc_id}/view").status_code == 200
    # Denied download (view-only)
    assert bob.client.get(f"/api/documents/{doc_id}/download").status_code == 403
    # Permission change (view -> download)
    assert (
        alice.client.patch(
            f"/api/documents/{doc_id}/shares/{bob.user_id}",
            json={"permission": "download"},
            headers={"X-CSRF-Token": alice.csrf_token},
        ).status_code
        == 200
    )
    # Download
    dl_ok = bob.client.get(f"/api/documents/{doc_id}/download")
    assert dl_ok.status_code == 200
    assert dl_ok.data == b"Audited content"
    # Revoke
    assert (
        alice.client.delete(
            f"/api/documents/{doc_id}/shares/{bob.user_id}",
            headers={"X-CSRF-Token": alice.csrf_token},
        ).status_code
        == 200
    )
    # Delete
    assert (
        alice.client.delete(
            f"/api/documents/{doc_id}",
            headers={"X-CSRF-Token": alice.csrf_token},
        ).status_code
        == 200
    )
    # Logout
    assert bob.logout().status_code == 200

    with alice.app.app_context():
        report = AuditService.verify_chain()
        assert report["valid"] is True
        assert report["errors"] == []

        audit_db = get_audit_db()
        actions = [e["action"] for e in audit_db.audit_events.find({}).sort("sequence", 1)]
        for expected in (
            "register",
            "login_success",
            "upload",
            "denied_access",
            "share",
            "view",
            "permission_change",
            "download",
            "revoke",
            "delete",
            "logout",
        ):
            assert expected in actions

        # Verify monotonic sequence numbers 1..N
        seqs = [e["sequence"] for e in audit_db.audit_events.find({}).sort("sequence", 1)]
        assert seqs == list(range(1, len(seqs) + 1))


def test_g5_tamper_detection_detects_modification_deletion_and_head_changes(actors):
    alice = actors["alice"]
    alice.upload_bytes("chain1.txt", b"One")
    alice.upload_bytes("chain2.txt", b"Two")

    with alice.app.app_context():
        audit_db = get_audit_db()
        assert AuditService.verify_chain()["valid"] is True

        # 1. Modify an event field -> detects tampered_event
        ev2 = audit_db.audit_events.find_one({"sequence": 2})
        assert ev2 is not None
        orig_action = ev2["action"]
        audit_db.audit_events.update_one({"_id": ev2["_id"]}, {"$set": {"action": "tampered_action"}})
        rep_mod = AuditService.verify_chain()
        assert rep_mod["valid"] is False
        assert any(err["type"] == "tampered_event" for err in rep_mod["errors"])
        audit_db.audit_events.update_one({"_id": ev2["_id"]}, {"$set": {"action": orig_action}})
        assert AuditService.verify_chain()["valid"] is True

        # 2. Delete a middle event -> detects sequence_gap and broken_chain_link
        ev3 = audit_db.audit_events.find_one({"sequence": 3})
        audit_db.audit_events.delete_one({"_id": ev3["_id"]})
        rep_del = AuditService.verify_chain()
        assert rep_del["valid"] is False
        err_types = {err["type"] for err in rep_del["errors"]}
        assert "sequence_gap" in err_types
        assert "broken_chain_link" in err_types

        # Restore event 3 and verify head tampering
        audit_db.audit_events.insert_one(ev3)
        assert AuditService.verify_chain()["valid"] is True

        head = audit_db.audit_heads.find_one({"_id": AUDIT_HEAD_ID})
        audit_db.audit_heads.update_one({"_id": AUDIT_HEAD_ID}, {"$set": {"sequence": 999}})
        rep_head = AuditService.verify_chain()
        assert rep_head["valid"] is False
        assert any(err["type"] == "head_mismatch" for err in rep_head["errors"])
        audit_db.audit_heads.update_one({"_id": AUDIT_HEAD_ID}, {"$set": {"sequence": head["sequence"]}})


def test_g5_concurrent_audit_writes_preserve_chain_integrity(app):
    errors: list[Exception] = []

    def _worker(idx: int) -> None:
        try:
            with app.app_context():
                AuditService.record_event(
                    actor=None,
                    action="concurrent_test",
                    outcome="success",
                    fallback_email=f"worker{idx}@example.com",
                    metadata={"worker": idx},
                )
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    with app.app_context():
        report = AuditService.verify_chain()
        assert report["valid"] is True
        assert report["total_events"] == 12


def test_g5_fail_closed_aborts_upload_and_share_when_audit_write_fails(actors, monkeypatch):
    alice = actors["alice"]
    bob = actors["bob"]

    # First upload a valid doc before simulating audit outage
    doc_id = alice.upload_bytes("before_outage.txt", b"Safe content").get_json()["document"]["id"]

    with alice.app.app_context():
        initial_doc_count = get_db().documents.count_documents({"status": "active"})
        initial_gridfs_count = get_db()["fs.files"].count_documents({})

    def _failing_audit(*args, **kwargs):
        raise AuditWriteError("Simulated audit DB write denial")

    monkeypatch.setattr(AuditService, "write_event_in_session", staticmethod(_failing_audit))

    # Upload must fail closed (503) and leave zero orphan documents or GridFS files
    up_fail = alice.upload_bytes("orphan_test.txt", b"Should not persist")
    assert up_fail.status_code == 503

    with alice.app.app_context():
        assert get_db().documents.count_documents({"status": "active"}) == initial_doc_count
        assert get_db()["fs.files"].count_documents({}) == initial_gridfs_count

    # Share must also fail closed and not persist share record
    share_fail = alice.client.post(
        f"/api/documents/{doc_id}/shares",
        json={"recipient_email": bob.email, "permission": "view"},
        headers={"X-CSRF-Token": alice.csrf_token},
    )
    assert share_fail.status_code == 503
    with alice.app.app_context():
        assert get_db().shares.count_documents({"document_id": doc_id, "revoked_at": None}) == 0
