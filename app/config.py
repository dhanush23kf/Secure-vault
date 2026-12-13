"""Application configuration loaded strictly from environment variables."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: str | None, default: int) -> int:
    if value is None or not value.strip():
        return default
    return int(value.strip())


def _parse_hosts(value: str | None) -> list[str]:
    hosts: list[str] = []
    if value:
        hosts = [h.strip().lower() for h in value.split(",") if h.strip()]
    render_host = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").strip().lower()
    if render_host and render_host not in hosts:
        hosts.append(render_host)
    return hosts


class BaseConfig:
    """Base configuration shared across environments."""

    APP_ENV: str = os.environ.get("APP_ENV", "development").strip().lower()
    DEBUG: bool = _parse_bool(os.environ.get("FLASK_DEBUG"), False)
    TESTING: bool = False

    SECRET_KEY: str = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    AUDIT_HMAC_KEY: str = os.environ.get("AUDIT_HMAC_KEY") or secrets.token_hex(32)

    MONGODB_URI: str = os.environ.get(
        "MONGODB_URI", "mongodb://127.0.0.1:27017/?replicaSet=rs0"
    )
    MONGODB_DATABASE: str = os.environ.get("MONGODB_DATABASE", "trustvault")
    MONGODB_AUDIT_DATABASE: str = os.environ.get(
        "MONGODB_AUDIT_DATABASE", "trustvault_audit"
    )
    MONGODB_AUDIT_URI: str = os.environ.get("MONGODB_AUDIT_URI", "").strip()

    SESSION_MAX_AGE: int = _parse_int(os.environ.get("SESSION_MAX_AGE"), 28800)
    REMEMBER_ME_MAX_AGE: int = _parse_int(os.environ.get("REMEMBER_ME_MAX_AGE"), 2592000)
    SESSION_COOKIE_NAME: str = os.environ.get("SESSION_COOKIE_NAME", "tv_session")
    SESSION_COOKIE_SECURE: bool = _parse_bool(
        os.environ.get("SESSION_COOKIE_SECURE"), APP_ENV == "production"
    )
    SESSION_COOKIE_HTTPONLY: bool = True
    SESSION_COOKIE_SAMESITE: str = os.environ.get("SESSION_COOKIE_SAMESITE", "Lax")

    # Email & OTP Configuration
    OTP_EXPIRY_SECONDS: int = _parse_int(os.environ.get("OTP_EXPIRY_SECONDS"), 300)
    OTP_RESEND_COOLDOWN_SECONDS: int = _parse_int(
        os.environ.get("OTP_RESEND_COOLDOWN_SECONDS"), 60
    )
    OTP_MAX_ATTEMPTS: int = _parse_int(os.environ.get("OTP_MAX_ATTEMPTS"), 5)
    ACTIVATION_TOKEN_EXPIRY_SECONDS: int = _parse_int(
        os.environ.get("ACTIVATION_TOKEN_EXPIRY_SECONDS"), 86400
    )
    APP_BASE_URL: str = os.environ.get("APP_BASE_URL", "").strip().rstrip("/")
    SMTP_HOST: str = os.environ.get("SMTP_HOST", "").strip()
    SMTP_PORT: int = _parse_int(os.environ.get("SMTP_PORT"), 587)
    SMTP_USER: str = os.environ.get("SMTP_USER", "").strip()
    SMTP_PASSWORD: str = os.environ.get("SMTP_PASSWORD", "").strip()
    SMTP_USE_TLS: bool = _parse_bool(os.environ.get("SMTP_USE_TLS"), True)
    MAIL_FROM: str = os.environ.get("MAIL_FROM", "no-reply@trustvault.local").strip()
    BREVO_API_KEY: str = os.environ.get("BREVO_API_KEY", "").strip()
    RESEND_API_KEY: str = os.environ.get("RESEND_API_KEY", "").strip()
    EMAIL_WEBHOOK_URL: str = os.environ.get("EMAIL_WEBHOOK_URL", "").strip()
    EMAIL_WEBHOOK_SECRET: str = os.environ.get("EMAIL_WEBHOOK_SECRET", "").strip()

    MAX_UPLOAD_SIZE: int = _parse_int(os.environ.get("MAX_UPLOAD_SIZE"), 26214400)
    MAX_CONTENT_LENGTH: int = MAX_UPLOAD_SIZE + 1024 * 1024  # Buffer for multipart headers

    ADMIN_BOOTSTRAP_SECRET: str = os.environ.get("ADMIN_BOOTSTRAP_SECRET", "")
    TRUSTED_HOSTS: list[str] = _parse_hosts(
        os.environ.get("TRUSTED_HOSTS", "127.0.0.1,localhost")
    )

    LOGIN_RATE_LIMIT_MAX_ATTEMPTS: int = _parse_int(
        os.environ.get("LOGIN_RATE_LIMIT_MAX_ATTEMPTS"), 5
    )
    LOGIN_RATE_LIMIT_WINDOW_SECONDS: int = _parse_int(
        os.environ.get("LOGIN_RATE_LIMIT_WINDOW_SECONDS"), 300
    )

    # Stream chunk size for GridFS downloads with per-chunk permission re-verification
    STREAM_CHUNK_SIZE: int = _parse_int(os.environ.get("STREAM_CHUNK_SIZE"), 65536)

    @classmethod
    def validate(cls) -> None:
        """Validate critical security settings, especially in production."""
        if cls.APP_ENV == "production":
            insecure_placeholders = {
                "",
                "replace-with-64-hex-char-cryptographic-secret",
                "replace-with-64-hex-char-audit-hmac-secret",
                "change-me",
            }
            if not os.environ.get("SECRET_KEY") or cls.SECRET_KEY in insecure_placeholders:
                raise RuntimeError("SECRET_KEY must be explicitly set in production.")
            if (
                not os.environ.get("AUDIT_HMAC_KEY")
                or cls.AUDIT_HMAC_KEY in insecure_placeholders
            ):
                raise RuntimeError("AUDIT_HMAC_KEY must be explicitly set in production.")
            if not os.environ.get("MONGODB_URI"):
                raise RuntimeError("MONGODB_URI must be explicitly set in production.")
            if not cls.SESSION_COOKIE_SECURE:
                raise RuntimeError("SESSION_COOKIE_SECURE must be true in production.")


class DevelopmentConfig(BaseConfig):
    """Local development configuration."""

    APP_ENV = "development"


class TestingConfig(BaseConfig):
    """Pytest integration test configuration."""

    APP_ENV = "testing"
    TESTING = True
    SESSION_COOKIE_SECURE = False
    TRUSTED_HOSTS = ["localhost", "127.0.0.1", "testserver"]


class ProductionConfig(BaseConfig):
    """Production configuration."""

    APP_ENV = "production"
    DEBUG = False
    SESSION_COOKIE_SECURE = True


def get_config(overrides: dict | None = None) -> type[BaseConfig] | BaseConfig:
    """Select configuration class based on APP_ENV and apply optional overrides."""
    env = (overrides or {}).get("APP_ENV") or os.environ.get("APP_ENV", "development")
    env = str(env).strip().lower()

    mapping = {
        "development": DevelopmentConfig,
        "testing": TestingConfig,
        "production": ProductionConfig,
    }
    cfg_cls = mapping.get(env, DevelopmentConfig)

    class RuntimeConfig(cfg_cls):
        pass

    if overrides:
        for key, val in overrides.items():
            setattr(RuntimeConfig, key, val)
        if "MAX_UPLOAD_SIZE" in overrides and "MAX_CONTENT_LENGTH" not in overrides:
            RuntimeConfig.MAX_CONTENT_LENGTH = int(overrides["MAX_UPLOAD_SIZE"]) + 1024 * 1024

    return RuntimeConfig
