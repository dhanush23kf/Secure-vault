"""Document upload validation, GridFS isolation, and size/MIME/path security tests."""

from __future__ import annotations

import io

from app.extensions import get_db
from tests.conftest import make_sample_pdf_bytes, make_sample_png_bytes


def test_valid_uploads_and_gridfs_id_not_exposed(actors):
    alice = actors["alice"]

    txt_resp = alice.upload_bytes("notes.txt", b"Confidential quarterly report", "text/plain")
    assert txt_resp.status_code == 201
    txt_doc = txt_resp.get_json()["document"]
    assert txt_doc["filename"] == "notes.txt"
    assert "gridfs_file_id" not in txt_doc

    png_resp = alice.upload_bytes("diagram.png", make_sample_png_bytes(), "image/png")
    assert png_resp.status_code == 201

    pdf_resp = alice.upload_bytes("policy.pdf", make_sample_pdf_bytes(), "application/pdf")
    assert pdf_resp.status_code == 201

    # Verify GridFS ID is stored privately in MongoDB but never returned in list/metadata
    with alice.app.app_context():
        db = get_db()
        stored = db.documents.find_one({"_id": txt_doc["id"]})
        assert stored is not None
        assert stored["gridfs_file_id"] is not None
        assert stored["owner_id"] == alice.user_id

    meta = alice.client.get(f"/api/documents/{txt_doc['id']}")
    assert meta.status_code == 200
    assert "gridfs_file_id" not in meta.get_json()["document"]


def test_reject_unsupported_extension_mime_spoofing_and_path_traversal(actors):
    alice = actors["alice"]

    # Unsupported HTML/script extension
    html_resp = alice.upload_bytes("evil.html", b"<script>alert(1)</script>", "text/html")
    assert html_resp.status_code == 400

    # MIME spoofing: executable/HTML bytes masquerading as PDF
    spoof_pdf = alice.upload_bytes("fake.pdf", b"<html>not a pdf</html>", "application/pdf")
    assert spoof_pdf.status_code == 400

    # MIME spoofing: PNG extension with text/html declared MIME
    spoof_mime = alice.upload_bytes("image.png", make_sample_png_bytes(), "text/html")
    assert spoof_mime.status_code == 400

    # Path traversal filename gets safely sanitized to basename without traversal
    trav_resp = alice.upload_bytes("../../etc/passwd.txt", b"safe text", "text/plain")
    assert trav_resp.status_code == 201
    assert "/" not in trav_resp.get_json()["document"]["filename"]
    assert ".." not in trav_resp.get_json()["document"]["filename"]

    # Oversized upload (> 2 MB configured in tests)
    oversized = alice.upload_bytes("huge.txt", b"A" * (2 * 1024 * 1024 + 100), "text/plain")
    assert oversized.status_code in {400, 413}


def test_docx_upload_and_safe_preview_generation(actors):
    import docx

    alice = actors["alice"]
    bob = actors["bob"]

    buf = io.BytesIO()
    d = docx.Document()
    d.add_paragraph("Confidential TrustVault DOCX Memorandum")
    d.save(buf)
    docx_bytes = buf.getvalue()

    up = alice.upload_bytes(
        "memo.docx",
        docx_bytes,
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )
    assert up.status_code == 201
    doc_id = up.get_json()["document"]["id"]

    # Share as view-only with Bob
    assert (
        alice.client.post(
            f"/api/documents/{doc_id}/shares",
            json={"recipient_email": bob.email, "permission": "view"},
            headers={"X-CSRF-Token": alice.csrf_token},
        ).status_code
        == 201
    )

    view = bob.client.get(f"/api/documents/{doc_id}/view")
    assert view.status_code == 200
    preview = view.get_json()["preview"]
    assert preview["preview_type"] == "docx"
    assert "Confidential TrustVault DOCX Memorandum" in preview["paragraphs"]
    # View-only user still cannot download raw DOCX
    assert bob.client.get(f"/api/documents/{doc_id}/download").status_code == 403
