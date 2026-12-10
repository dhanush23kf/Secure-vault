"""Pytest fixtures for TrustVault integration and security testing."""

from __future__ import annotations

import io
import os
import re
from typing import Any

import pymupdf
import mongomock
import pytest
from PIL import Image
from pymongo import MongoClient
from pymongo.errors import PyMongoError

from app import create_app
from app.extensions import db_manager, get_db
from app.models.users import new_user_doc
from app.security.passwords import hash_password
from app.services.email_service import EmailService

TEST_SECRET_KEY = "test-secret-key-0123456789abcdef0123456789abcdef"
TEST_AUDIT_KEY = "test-audit-hmac-0123456789abcdef0123456789abcdef"
TEST_ADMIN_BOOTSTRAP = "test-admin-bootstrap-secret-2026"
TEST_PW = "TrustVault!Test2026"


def _try_real_mongo_client() -> MongoClient | None:
    uri = os.environ.get("TEST_MONGODB_URI")
    if not uri or os.environ.get("TRUSTVAULT_FORCE_MONGOMOCK") == "1":
        return None
    try:
        client = MongoClient(uri, serverSelectionTimeoutMS=1200, tz_aware=True)
        client.admin.command("ping")
        return client
    except PyMongoError:
        return None


@pytest.fixture()
def mongo_client():
    """Provide a clean MongoDB client (real replica-set if reachable, else mongomock)."""
    real_client = _try_real_mongo_client()
    if real_client is not None:
        real_client.drop_database("trustvault_test")
        real_client.drop_database("trustvault_audit_test")
        yield real_client
        real_client.drop_database("trustvault_test")
        real_client.drop_database("trustvault_audit_test")
        real_client.close()
        return

    mock_client = mongomock.MongoClient(tz_aware=True)
    yield mock_client


@pytest.fixture()
def app(mongo_client):
    """Create an isolated TrustVault Flask application per test."""
    db_manager.clear()
    EmailService.clear_test_outbox()
    application = create_app(
        {
            "APP_ENV": "testing",
            "TESTING": True,
            "SECRET_KEY": TEST_SECRET_KEY,
            "AUDIT_HMAC_KEY": TEST_AUDIT_KEY,
            "ADMIN_BOOTSTRAP_SECRET": TEST_ADMIN_BOOTSTRAP,
            "MONGODB_DATABASE": "trustvault_test",
            "MONGODB_AUDIT_DATABASE": "trustvault_audit_test",
            "TEST_MONGO_CLIENT": mongo_client,
            "SESSION_COOKIE_SECURE": False,
            "MAX_UPLOAD_SIZE": 2 * 1024 * 1024,  # 2 MB limit in tests for fast boundary checks
            "STREAM_CHUNK_SIZE": 64,
            "LOGIN_RATE_LIMIT_MAX_ATTEMPTS": 5,
            "LOGIN_RATE_LIMIT_WINDOW_SECONDS": 300,
        }
    )
    yield application
    EmailService.clear_test_outbox()
    db_manager.clear()


def extract_csrf_from_html(html: str) -> str:
    m = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]+)"', html)
    if not m:
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert m is not None, "CSRF token not found in HTML response."
    return m.group(1)


class UserSessionHelper:
    """Independent test client session for a single actor (Alice, Bob, Charlie, Admin)."""

    def __init__(self, app, email: str, name: str, password: str = TEST_PW):
        self.app = app
        self.client = app.test_client()
        self.email = email
        self.name = name
        self.password = password
        self.user_id: str | None = None
        self.csrf_token: str = ""

    def refresh_csrf(self, path: str = "/login") -> str:
        resp = self.client.get(path, follow_redirects=True)
        html = resp.get_data(as_text=True)
        self.csrf_token = extract_csrf_from_html(html)
        return self.csrf_token

    def register(self, verify_otp: bool = True) -> Any:
        csrf = self.refresh_csrf("/register")
        resp = self.client.post(
            "/register",
            json={
                "name": self.name,
                "email": self.email,
                "password": self.password,
                "confirm_password": self.password,
                "csrf_token": csrf,
            },
        )
        if resp.status_code == 201:
            self.user_id = resp.get_json()["user"]["id"]
            if verify_otp:
                outbox = EmailService.get_test_outbox()
                otp = next(
                    (
                        m["otp"]
                        for m in reversed(outbox)
                        if m["to"].lower() == self.email.lower() and m["purpose"] == "email_verification"
                    ),
                    None,
                )
                assert otp is not None, "Expected verification OTP in test email outbox."
                verify_resp = self.client.post(
                    "/api/auth/verify-otp",
                    json={"email": self.email, "otp": otp},
                    headers={"X-CSRF-Token": csrf},
                )
                assert verify_resp.status_code == 200
                assert verify_resp.get_json()["requires_login"] is True
                login_resp = self.login(portal="personal")
                assert login_resp.status_code == 200
        return resp

    def login(self, portal: str = "personal", remember_me: bool = False) -> Any:
        csrf = self.refresh_csrf("/login")
        payload = {
            "portal": portal,
            "email": self.email,
            "password": self.password,
            "remember_me": remember_me,
            "csrf_token": csrf,
        }
        resp = self.client.post("/login", json=payload)
        if resp.status_code == 200:
            self.user_id = resp.get_json()["user"]["id"]
            self.refresh_csrf("/admin" if portal == "admin" else "/dashboard")
        return resp

    def logout(self) -> Any:
        return self.client.post(
            "/logout",
            headers={"X-CSRF-Token": self.csrf_token, "Accept": "application/json"},
        )

    def upload_bytes(self, filename: str, content: bytes, content_type: str = "text/plain") -> Any:
        data = {"file": (io.BytesIO(content), filename, content_type)}
        return self.client.post(
            "/api/documents/upload",
            data=data,
            content_type="multipart/form-data",
            headers={"X-CSRF-Token": self.csrf_token},
        )


@pytest.fixture()
def actors(app):
    """Create independent authenticated sessions for Alice, Bob, Charlie, and Admin."""
    alice = UserSessionHelper(app, "alice@example.com", "Alice Mercer")
    bob = UserSessionHelper(app, "bob@example.com", "Bob Vance")
    charlie = UserSessionHelper(app, "charlie@example.com", "Charlie Day")
    admin = UserSessionHelper(app, "admin@example.com", "Vault Admin")

    assert alice.register().status_code == 201
    assert bob.register().status_code == 201
    assert charlie.register().status_code == 201

    # Bootstrap admin directly in DB (matching scripts/create_admin.py, never via /register)
    with app.app_context():
        db = get_db()
        admin_doc = new_user_doc(
            name=admin.name,
            email=admin.email,
            password_hash=hash_password(admin.password),
            role="admin",
            status="active",
        )
        db.users.insert_one(admin_doc)
        admin.user_id = admin_doc["_id"]

    assert alice.login().status_code == 200
    assert bob.login().status_code == 200
    assert charlie.login().status_code == 200
    assert admin.login(portal="admin").status_code == 200

    return {"alice": alice, "bob": bob, "charlie": charlie, "admin": admin}


def make_sample_png_bytes() -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", (40, 40), color=(15, 90, 180))
    img.save(buf, format="PNG")
    return buf.getvalue()


def make_sample_pdf_bytes(text: str = "TrustVault Confidential PDF") -> bytes:
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), text)
    pdf_bytes = doc.tobytes()
    doc.close()
    return pdf_bytes
