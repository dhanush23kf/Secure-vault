"""Hard-gate G1 (No unauthorised access) and G3 (Permission enforcement) tests."""

from __future__ import annotations

from app.extensions import get_db
from tests.conftest import make_sample_pdf_bytes


def test_g1_unauthorised_users_blocked_from_all_document_routes(actors):
    alice = actors["alice"]
    bob = actors["bob"]
    charlie = actors["charlie"]

    pdf_bytes = make_sample_pdf_bytes("Top Secret Merger Plan")
    up = alice.upload_bytes("merger.pdf", pdf_bytes, "application/pdf")
    assert up.status_code == 201
    doc_id = up.get_json()["document"]["id"]

    with alice.app.app_context():
        gridfs_id = str(get_db().documents.find_one({"_id": doc_id})["gridfs_file_id"])

    # Unauthenticated client blocked
    anon = alice.app.test_client()
    assert anon.get(f"/api/documents/{doc_id}").status_code == 401
    assert anon.get(f"/api/documents/{doc_id}/view").status_code == 401
    assert anon.get(f"/api/documents/{doc_id}/download").status_code == 401

    # Bob (before sharing) and Charlie (unauthorised) must fail on every route & manipulated ID
    for intruder in (bob, charlie):
        for target_id in (doc_id, gridfs_id, "nonexistent-doc-id-12345"):
            assert intruder.client.get(f"/api/documents/{target_id}").status_code == 404
            assert intruder.client.get(f"/api/documents/{target_id}/view").status_code == 404
            assert intruder.client.get(f"/api/documents/{target_id}/view/page/1").status_code == 404
            assert intruder.client.get(f"/api/documents/{target_id}/download").status_code == 404
            assert intruder.client.get(f"/documents/{target_id}/viewer").status_code == 404
            assert intruder.client.get(f"/api/documents/{target_id}/audit").status_code == 404

        # Shared list must not include Alice's private doc
        shared_list = intruder.client.get("/api/documents?scope=shared").get_json()["documents"]
        assert all(d["id"] != doc_id for d in shared_list)


def test_g3_view_vs_download_permission_matrix(actors):
    alice = actors["alice"]
    bob = actors["bob"]

    pdf_bytes = make_sample_pdf_bytes("Board Resolution 2026")
    up = alice.upload_bytes("board.pdf", pdf_bytes, "application/pdf")
    assert up.status_code == 201
    doc_id = up.get_json()["document"]["id"]

    # 1. Alice grants Bob 'view' permission only
    share_resp = alice.client.post(
        f"/api/documents/{doc_id}/shares",
        json={"recipient_email": bob.email, "permission": "view"},
        headers={"X-CSRF-Token": alice.csrf_token},
    )
    assert share_resp.status_code == 201

    # 2. Bob can access safe preview (rendered PNG page, NOT original PDF bytes)
    view_resp = bob.client.get(f"/api/documents/{doc_id}/view")
    assert view_resp.status_code == 200
    preview = view_resp.get_json()["preview"]
    assert preview["preview_type"] == "pages"

    page_resp = bob.client.get(f"/api/documents/{doc_id}/view/page/1")
    assert page_resp.status_code == 200
    assert page_resp.content_type == "image/png"
    assert page_resp.data.startswith(b"\x89PNG")
    assert not page_resp.data.startswith(b"%PDF-")

    # 3. Bob manually calls download endpoint -> MUST be denied (403)
    dl_denied = bob.client.get(f"/api/documents/{doc_id}/download")
    assert dl_denied.status_code == 403

    # 4. Alice upgrades Bob to 'download'
    patch_resp = alice.client.patch(
        f"/api/documents/{doc_id}/shares/{bob.user_id}",
        json={"permission": "download"},
        headers={"X-CSRF-Token": alice.csrf_token},
    )
    assert patch_resp.status_code == 200

    # 5. Bob can now download the exact original PDF bytes
    dl_ok = bob.client.get(f"/api/documents/{doc_id}/download")
    assert dl_ok.status_code == 200
    assert dl_ok.data == pdf_bytes
    assert "no-store" in dl_ok.headers.get("Cache-Control", "")
    assert "attachment;" in dl_ok.headers.get("Content-Disposition", "")
