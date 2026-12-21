"""Session-bound CSRF token generation and verification."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from functools import wraps
from typing import Any, Callable
from urllib.parse import urlparse

from flask import Flask, Response, current_app, g, jsonify, render_template, request

PREAUTH_COOKIE_NAME = "tv_preauth"


def _compute_csrf_hmac(secret_key: str, binding_id: str) -> str:
    return hmac.new(
        secret_key.encode("utf-8"),
        f"tv-csrf-v1:{binding_id}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def get_or_create_csrf_binding() -> str:
    """Return the active session ID or pre-auth cookie token for CSRF binding."""
    session = getattr(g, "current_session", None)
    if session is not None:
        return f"session:{session['_id']}"

    preauth = getattr(g, "_preauth_csrf_id", None)
    if not preauth:
        preauth = request.cookies.get(PREAUTH_COOKIE_NAME)
    if not preauth:
        preauth = secrets.token_urlsafe(32)
        g._set_preauth_cookie = preauth
    g._preauth_csrf_id = preauth
    return f"preauth:{preauth}"


def generate_csrf_token() -> str:
    """Generate a deterministic HMAC CSRF token bound to the current session."""
    binding_id = get_or_create_csrf_binding()
    return _compute_csrf_hmac(current_app.config["SECRET_KEY"], binding_id)


def _extract_submitted_csrf_token() -> str:
    header_token = request.headers.get("X-CSRF-Token", "").strip()
    if header_token:
        return header_token

    form_token = request.form.get("csrf_token", "").strip()
    if form_token:
        return form_token

    if request.is_json:
        data = request.get_json(silent=True) or {}
        if isinstance(data, dict):
            return str(data.get("csrf_token") or data.get("_csrf_token") or "").strip()

    return ""


def _validate_origin_headers() -> bool:
    """Validate Origin/Referer when present to block cross-origin state changes."""
    origin = request.headers.get("Origin")
    referer = request.headers.get("Referer")
    target = origin or referer
    if not target:
        return True

    parsed = urlparse(target)
    if not parsed.netloc:
        return False

    origin_host = parsed.netloc.split(":")[0].lower()
    request_host = (request.host or "").split(":")[0].lower()
    trusted_hosts = set(current_app.config.get("TRUSTED_HOSTS") or [])
    if origin_host == request_host:
        return True
    return origin_host in trusted_hosts


def validate_csrf() -> bool:
    """Verify the submitted CSRF token against the active session or pre-auth binding."""
    if not _validate_origin_headers():
        return False

    submitted = _extract_submitted_csrf_token()
    if not submitted:
        return False

    session = getattr(g, "current_session", None)
    if session is not None:
        expected = _compute_csrf_hmac(
            current_app.config["SECRET_KEY"], f"session:{session['_id']}"
        )
        return hmac.compare_digest(submitted, expected)

    preauth = request.cookies.get(PREAUTH_COOKIE_NAME)
    if not preauth:
        return False
    expected = _compute_csrf_hmac(current_app.config["SECRET_KEY"], f"preauth:{preauth}")
    return hmac.compare_digest(submitted, expected)


def _csrf_failure_response() -> tuple[Response, int]:
    if request.path.startswith("/api/") or request.is_json or "application/json" in request.headers.get("Accept", ""):
        return jsonify({"error": "Security session expired. Please refresh the page and try again."}), 403
    return (
        render_template(
            "errors/403.html",
            error_message="Security validation failed (invalid or missing CSRF token). Please refresh and try again.",
        ),
        403,
    )


def csrf_protect(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Decorator enforcing session-bound CSRF validation on state-changing routes."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            if not validate_csrf():
                return _csrf_failure_response()
        return fn(*args, **kwargs)

    return wrapper


def init_csrf(app: Flask) -> None:
    """Register Jinja globals and pre-auth CSRF cookie persistence."""
    app.jinja_env.globals["csrf_token"] = generate_csrf_token

    @app.after_request
    def _persist_preauth_cookie(response: Response) -> Response:
        preauth_val = getattr(g, "_set_preauth_cookie", None)
        if preauth_val:
            response.set_cookie(
                PREAUTH_COOKIE_NAME,
                preauth_val,
                httponly=True,
                secure=bool(app.config.get("SESSION_COOKIE_SECURE")),
                samesite=app.config.get("SESSION_COOKIE_SAMESITE", "Lax"),
                max_age=86400,
                path="/",
            )
        return response
