"""Protected document API routes: upload, list, metadata, safe view, streaming download, delete."""

from __future__ import annotations

from flask import Blueprint, Response, g, jsonify, request, stream_with_context

from app.security.authentication import login_required, no_super_admin_data_access
from app.security.csrf import csrf_protect
from app.services.document_service import DocumentAccessError, DocumentService
from app.services.storage_service import FileValidationError

document_bp = Blueprint("document_bp", __name__)


@document_bp.get("/api/documents")
@no_super_admin_data_access
def list_documents():
    scope = (request.args.get("scope") or "owned").strip().lower()
    if scope == "owned":
        docs = DocumentService.list_owned_documents(g.current_user)
        return jsonify({"scope": "owned", "documents": docs})
    if scope == "shared":
        docs = DocumentService.list_shared_with_user(g.current_user)
        return jsonify({"scope": "shared", "documents": docs})
    return jsonify({"error": "Invalid scope. Use 'owned' or 'shared'."}), 400


@document_bp.post("/api/documents/upload")
@no_super_admin_data_access
@csrf_protect
def upload_document():
    uploaded_file = request.files.get("file")
    try:
        doc = DocumentService.upload_document(
            owner=g.current_user,
            file_storage=uploaded_file,
        )
    except FileValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"message": "Document uploaded securely.", "document": doc}), 201


@document_bp.get("/api/documents/<document_id>")
@login_required
def get_document_metadata(document_id: str):
    try:
        doc = DocumentService.get_authorized_metadata(
            user=g.current_user,
            document_id=document_id,
        )
    except DocumentAccessError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    return jsonify({"document": doc})


@document_bp.get("/api/documents/<document_id>/view")
@login_required
def view_document(document_id: str):
    try:
        result = DocumentService.get_safe_view(
            user=g.current_user,
            document_id=document_id,
        )
    except DocumentAccessError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    except FileValidationError as exc:
        return jsonify({"error": str(exc)}), 422
    return jsonify(result)


@document_bp.get("/api/documents/<document_id>/view/page/<int:page_number>")
@login_required
def view_document_page(document_id: str, page_number: int):
    try:
        png_bytes = DocumentService.render_view_page(
            user=g.current_user,
            document_id=document_id,
            page_number=page_number,
        )
    except DocumentAccessError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    resp = Response(png_bytes, mimetype="image/png")
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private, max-age=0"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@document_bp.get("/api/documents/<document_id>/download")
@login_required
def download_document(document_id: str):
    try:
        doc, stream = DocumentService.prepare_download(
            user=g.current_user,
            document_id=document_id,
        )
    except DocumentAccessError as exc:
        return jsonify({"error": str(exc)}), exc.status_code

    filename = doc["sanitized_filename"]
    resp = Response(stream_with_context(stream), mimetype=doc["content_type"])
    resp.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private, max-age=0"
    return resp


@document_bp.patch("/api/documents/<document_id>")
@login_required
@csrf_protect
def rename_document(document_id: str):
    payload = request.get_json(silent=True) or {}
    new_filename = payload.get("filename", "")
    try:
        updated = DocumentService.rename_document(
            user=g.current_user,
            document_id=document_id,
            new_filename=new_filename,
        )
    except DocumentAccessError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    except FileValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"message": "Document renamed successfully.", "document": updated})


@document_bp.delete("/api/documents/<document_id>")
@login_required
@csrf_protect
def delete_document(document_id: str):
    try:
        DocumentService.delete_document(
            user=g.current_user,
            document_id=document_id,
        )
    except DocumentAccessError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    return jsonify({"message": "Document deleted securely."})
