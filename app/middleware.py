"""Request middleware for request IDs, host validation, caching, and security headers."""

from __future__ import annotations

import uuid
from typing import Any

from flask import Flask, Response, abort, g, request


def register_middleware(app: Flask) -> None:
    """Attach security and request-context middleware to the Flask app."""

    @app.before_request
    def _setup_request_context() -> None:
        g.request_id = str(uuid.uuid4())
        g.current_user = None
        g.current_session = None

        trusted_hosts: list[str] = app.config.get("TRUSTED_HOSTS") or []
        if trusted_hosts and not app.config.get("TESTING"):
            raw_host = (request.host or "").split(":")[0].strip().lower()
            if raw_host and raw_host not in trusted_hosts:
                abort(400, description="Untrusted host header.")

    @app.after_request
    def _apply_security_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), payment=()",
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; "
            "font-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self';",
        )
        if app.config.get("SESSION_COOKIE_SECURE"):
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )

        # Prevent caching of authenticated pages, API responses, and confidential documents
        if not request.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private, max-age=0"
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"

        response.headers["X-Request-Id"] = getattr(g, "request_id", "")
        return response
