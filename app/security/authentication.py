"""Request authentication middleware, session cookie helpers, and route decorators."""

from __future__ import annotations

from functools import wraps
from typing import Any, Callable

from flask import (
    Flask,
    Response,
    current_app,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from app.models.users import is_admin_role, is_super_admin
from app.services.session_service import SessionService

_PASSWORD_CHANGE_ALLOWED_PATHS = {
    "/force-password-change",
    "/api/auth/change-required-password",
    "/logout",
    "/api/auth/me",
    "/health",
}


def _wants_json() -> bool:
    if request.path.startswith("/api/") or request.is_json:
        return True
    accept = request.headers.get("Accept", "")
    return "application/json" in accept and "text/html" not in accept


def load_authenticated_user() -> None:
    """Validate opaque session cookie against MongoDB and populate flask.g."""
    g.current_user = None
    g.current_session = None

    cookie_name = current_app.config["SESSION_COOKIE_NAME"]
    raw_token = request.cookies.get(cookie_name)
    if not raw_token:
        return

    result = SessionService.validate_session_token(raw_token)
    if result is None:
        return

    user, session_doc = result
    g.current_user = user
    g.current_session = session_doc


def init_authentication(app: Flask) -> None:
    """Register session-loading before_request hook."""

    @app.before_request
    def _authenticate_request() -> None:
        load_authenticated_user()


def set_session_cookie(response: Response, raw_token: str, *, remember_me: bool = False) -> None:
    """Set the HttpOnly opaque session cookie on an HTTP response."""
    max_age = int(current_app.config.get("REMEMBER_ME_MAX_AGE", 2592000)) if remember_me else None

    response.set_cookie(
        current_app.config["SESSION_COOKIE_NAME"],
        raw_token,
        httponly=True,
        secure=bool(current_app.config.get("SESSION_COOKIE_SECURE")),
        samesite=current_app.config.get("SESSION_COOKIE_SAMESITE", "Lax"),
        max_age=max_age,
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    """Expire and clear the opaque session cookie."""
    response.delete_cookie(
        current_app.config["SESSION_COOKIE_NAME"],
        path="/",
        httponly=True,
        samesite=current_app.config.get("SESSION_COOKIE_SAMESITE", "Lax"),
    )


def login_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Require an active, verified, non-expired server-side session and enforce password rotation."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        user = getattr(g, "current_user", None)
        session = getattr(g, "current_session", None)
        if user is None or session is None:
            if _wants_json():
                return jsonify({"error": "Authentication required."}), 401
            return redirect(url_for("auth_bp.login_page"))

        if bool(user.get("must_change_password", False)) and request.path not in _PASSWORD_CHANGE_ALLOWED_PATHS:
            if _wants_json():
                return (
                    jsonify(
                        {
                            "error": "Mandatory password change required before accessing resources.",
                            "must_change_password": True,
                        }
                    ),
                    403,
                )
            return redirect(url_for("auth_bp.force_password_change_page"))

        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Require an authenticated user with server-verified administrator role."""

    @wraps(fn)
    @login_required
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        user = g.current_user
        if not is_admin_role(user):
            from app.services.audit_service import AuditService

            AuditService.record_denied_access(
                actor=user,
                action="admin_access",
                document_id=None,
                reason="Administrator role required.",
            )
            if _wants_json():
                return jsonify({"error": "Forbidden: administrator privileges required."}), 403
            return (
                render_template(
                    "errors/403.html",
                    error_message="Administrator privileges are required to access this area.",
                ),
                403,
            )
        return fn(*args, **kwargs)

    return wrapper


def is_platform_super_admin(user: dict[str, Any] | None) -> bool:
    """Return True if user is a platform-level read-only super admin (not bound to an org)."""
    return is_super_admin(user) and not bool((user or {}).get("organisation_id"))


def no_super_admin_data_access(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Block platform super_admin from document upload/sharing/viewing routes (read-only telemetry)."""

    @wraps(fn)
    @login_required
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if is_platform_super_admin(g.current_user):
            if _wants_json():
                return (
                    jsonify(
                        {
                            "error": "Forbidden: platform super admin has read-only telemetry access and cannot upload, view, or share documents."
                        }
                    ),
                    403,
                )
            return (
                render_template(
                    "errors/403.html",
                    error_message="Platform super admin has read-only telemetry access; document sharing is disabled.",
                ),
                403,
            )
        return fn(*args, **kwargs)

    return wrapper


def super_admin_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Require platform-level super_admin privileges."""

    @wraps(fn)
    @login_required
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        user = g.current_user
        if not is_super_admin(user):
            from app.services.audit_service import AuditService

            AuditService.record_denied_access(
                actor=user,
                action="super_admin_access",
                document_id=None,
                reason="Super administrator privileges required.",
            )
            if _wants_json():
                return jsonify({"error": "Forbidden: super administrator privileges required."}), 403
            return (
                render_template(
                    "errors/403.html",
                    error_message="Super administrator privileges are required.",
                ),
                403,
            )
        return fn(*args, **kwargs)

    return wrapper
