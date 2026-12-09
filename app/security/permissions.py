"""Authorization decorators delegating to the centralized PermissionService."""

from __future__ import annotations

from functools import wraps
from typing import Any, Callable

from flask import g, jsonify, render_template, request

from app.security.authentication import login_required


def _wants_json() -> bool:
    if request.path.startswith("/api/") or request.is_json:
        return True
    accept = request.headers.get("Accept", "")
    return "application/json" in accept and "text/html" not in accept


def owner_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Require that the authenticated user owns the target document (or is authorized admin for management).

    Note: By default, only the document owner can manage sharing or delete.
    """

    @wraps(fn)
    @login_required
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        from app.services.audit_service import AuditService
        from app.services.permission_service import PermissionService

        document_id = kwargs.get("document_id")
        user = g.current_user
        doc = PermissionService.get_active_document(document_id)
        if doc is None:
            AuditService.record_denied_access(
                actor=user,
                action="owner_management",
                document_id=document_id,
                reason="Document not found or deleted.",
            )
            if _wants_json():
                return jsonify({"error": "Document not found."}), 404
            return render_template("errors/404.html"), 404

        if not PermissionService.can_manage_document(user=user, document=doc):
            AuditService.record_denied_access(
                actor=user,
                action="owner_management",
                document_id=document_id,
                reason="Only the document owner may perform this action.",
            )
            if _wants_json():
                return jsonify({"error": "Document not found."}), 404
            return render_template("errors/404.html"), 404

        g.target_document = doc
        return fn(*args, **kwargs)

    return wrapper
