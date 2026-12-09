"""Hard-gate G2: Immediate revocation and mid-stream download interruption tests."""

from __future__ import annotations

from app.services.document_service import DocumentService
from tests.conftest import make_sample_pdf_bytes


def test_g2_immediate_revocation_blocks_all_subsequent_requests(actors):
    alice = actors["alice"]
    bob = actors["bob"]

    pdf_bytes = make_sample_pdf_bytes("Confidential Contract 2026")
    doc_id = alice.upload_bytes("contract.pdf", pdf_bytes, "application/pdf").get_json()["document"]["id"]

    # 1. Alice grants Bob download permission
    assert (
        alice.client.post(
            f"/api/documents/{doc_id}/shares",
            json={"recipient_email": bob.email, "permission": "download"},
            headers={"X-CSRF-Token": alice.csrf_token},
        ).status_code
        == 201
    )

    # 2. Bob views and downloads successfully before revocation
    assert bob.client.get(f"/api/documents/{doc_id}/view").status_code == 200
    assert bob.client.get(f"/api/documents/{doc_id}/view/page/1").status_code == 200
    dl_before = bob.client.get(f"/api/documents/{doc_id}/download")
    assert dl_before.status_code == 200
    assert dl_before.data == pdf_bytes
    assert bob.client.get(f"/documents/{doc_id}/viewer").status_code == 200

    # 3. Alice immediately revokes Bob's access
    revoke_resp = alice.client.delete(
        f"/api/documents/{doc_id}/shares/{bob.user_id}",
        headers={"X-CSRF-Token": alice.csrf_token},
    )
    assert revoke_resp.status_code == 200

    # 4. Every previously working route and direct API call must now fail immediately
    assert bob.client.get(f"/api/documents/{doc_id}").status_code == 404
    assert bob.client.get(f"/api/documents/{doc_id}/view").status_code == 404
    assert bob.client.get(f"/api/documents/{doc_id}/view/page/1").status_code == 404
    assert bob.client.get(f"/api/documents/{doc_id}/download").status_code == 404
    assert bob.client.get(f"/documents/{doc_id}/viewer").status_code == 404

    shared_list = bob.client.get("/api/documents?scope=shared").get_json()["documents"]
    assert all(d["id"] != doc_id for d in shared_list)


def test_g2_mid_stream_revocation_halts_large_download(actors, monkeypatch):
    alice = actors["alice"]
    bob = actors["bob"]

    # Create a multi-chunk payload (chunk size in test config = 64 bytes)
    payload = b"CHUNK1-" * 50  # 350 bytes -> ~6 chunks
    doc_id = alice.upload_bytes("large.txt", payload, "text/plain").get_json()["document"]["id"]

    assert (
        alice.client.post(
            f"/api/documents/{doc_id}/shares",
            json={"recipient_email": bob.email, "permission": "download"},
            headers={"X-CSRF-Token": alice.csrf_token},
        ).status_code
        == 201
    )

    from app.services.permission_service import PermissionService

    call_count = {"n": 0}
    real_check = PermissionService.is_download_still_authorized

    def _revoke_after_first_chunk(d_id: str, u_id: str) -> bool:
        call_count["n"] += 1
        if call_count["n"] == 2:
            # Simulate Alice revoking Bob's permission while stream is in progress
            alice.client.delete(
                f"/api/documents/{doc_id}/shares/{bob.user_id}",
                headers={"X-CSRF-Token": alice.csrf_token},
            )
        return real_check(d_id, u_id)

    monkeypatch.setattr(PermissionService, "is_download_still_authorized", staticmethod(_revoke_after_first_chunk))

    dl = bob.client.get(f"/api/documents/{doc_id}/download")
    # Stream started with 200, yielded only chunk 1 (64 bytes), then aborted mid-stream!
    assert len(dl.data) < len(payload)
    assert len(dl.data) == 64
