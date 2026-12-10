"""TrustVault Flask application factory."""

from __future__ import annotations

import logging
from typing import Any

from flask import Flask, jsonify, render_template, request
from pymongo.errors import ConnectionFailure
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix

from app.config import get_config
from app.database import init_db
from app.middleware import register_middleware
from app.routes.admin import admin_bp
from app.routes.api import api_bp
from app.routes.audit import audit_bp
from app.routes.auth import auth_bp
from app.routes.dashboard import dashboard_bp
from app.routes.documents import document_bp
from app.routes.sharing import sharing_bp
from app.security.authentication import init_authentication
from app.security.csrf import init_csrf
from app.services.audit_service import AuditWriteError


def _wants_json() -> bool:
    if request.path.startswith("/api/") or request.is_json:
        return True
    accept = request.headers.get("Accept", "")
    return "application/json" in accept and "text/html" not in accept


def _configure_logging(app: Flask) -> None:
    level = logging.DEBUG if app.config.get("DEBUG") else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )


def _safe_error_render(template_name: str, msg: str, status_code: int):
    """Render error template, falling back cleanly if request host binding failed before routing."""
    try:
        return render_template(template_name, error_message=msg), status_code
    except Exception:
        return msg, status_code, {"Content-Type": "text/plain; charset=utf-8"}


def _register_error_handlers(app: Flask) -> None:
    @app.errorhandler(400)
    def handle_400(err: Any):
        msg = getattr(err, "description", "Bad request.")
        if _wants_json():
            return jsonify({"error": msg}), 400
        return _safe_error_render("errors/400.html", msg, 400)

    @app.errorhandler(403)
    def handle_403(err: Any):
        msg = getattr(err, "description", "Access denied.")
        if _wants_json():
            return jsonify({"error": msg}), 403
        return render_template("errors/403.html", error_message=msg), 403

    @app.errorhandler(404)
    def handle_404(_err: Any):
        if _wants_json():
            return jsonify({"error": "Resource not found."}), 404
        return render_template("errors/404.html"), 404

    @app.errorhandler(RequestEntityTooLarge)
    @app.errorhandler(413)
    def handle_413(_err: Any):
        max_mb = int(app.config.get("MAX_UPLOAD_SIZE", 26214400)) // (1024 * 1024)
        msg = f"Uploaded payload exceeds the maximum limit of {max_mb} MB."
        if _wants_json():
            return jsonify({"error": msg}), 413
        return render_template("errors/400.html", error_message=msg), 413

    @app.errorhandler(AuditWriteError)
    def handle_audit_error(err: AuditWriteError):
        app.logger.error("AuditWriteError: %s", err)
        msg = "Operation aborted: audit trail could not be recorded."
        if _wants_json():
            return jsonify({"error": msg}), 503
        return render_template("errors/500.html", error_message=msg), 503

    @app.errorhandler(ConnectionFailure)
    def handle_db_connection_error(err: ConnectionFailure):
        app.logger.warning("MongoDB connection unavailable: %s", err)
        msg = "Database connection is temporarily unavailable. Please check your internet connection and try again."
        if _wants_json():
            return jsonify({"error": msg}), 503
        return render_template("errors/500.html", error_message=msg), 503

    @app.errorhandler(500)
    def handle_500(_err: Any):
        msg = "An internal server error occurred."
        if _wants_json():
            return jsonify({"error": msg}), 500
        return _safe_error_render("errors/500.html", msg, 500)


def create_app(config: dict[str, Any] | None = None) -> Flask:
    """Create and configure a TrustVault Flask application instance."""
    app = Flask(__name__)

    cfg = get_config(config)
    cfg.validate()
    app.config.from_object(cfg)

    if app.config.get("APP_ENV") == "production":
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    _configure_logging(app)
    init_db(app)

    register_middleware(app)
    init_authentication(app)
    init_csrf(app)

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(document_bp)
    app.register_blueprint(sharing_bp)
    app.register_blueprint(audit_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(api_bp)

    _register_error_handlers(app)

    return app
