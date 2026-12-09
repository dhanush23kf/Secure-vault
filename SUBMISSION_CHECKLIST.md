# TrustVault Submission & Acceptance Checklist (`SUBMISSION_CHECKLIST.md`)

This checklist reflects only directly verified behavior and honestly separates automated test evidence from external deployment/infrastructure steps requiring user credentials or hosting.

---

## Automated Verification Summary

- **Test Command**: `py -m pytest -v`
- **Observed Result**: **28 passed in 22.92s** (0 failures, 0 skipped tests).
- **Database Mode During Test Run**: Local `mongod` / MongoDB Atlas was not configured in this sandbox environment, so tests executed against `mongomock` + `mongomock.gridfs` (`tests/conftest.py`). Real MongoDB replica-set transactions and Atlas deployment must be run once `MONGODB_URI` is provided.

---

## Functional & Security Checklist

| Requirement | Status | Evidence |
|---|---|---|
| User registration (`user` role forced, normalized email, Argon2id) | Verified | `tests/test_auth.py::test_registration_forces_user_role_and_normalizes_email`, `test_registration_rejects_weak_and_mismatched_passwords` |
| Secure login, opaque session hashes, rotation, expiration, logout | Verified | `tests/test_auth.py::test_opaque_session_hash_expiration_rotation_and_logout` |
| Login brute-force rate limiting & generic errors | Verified | `tests/test_auth.py::test_login_generic_errors_and_rate_limiting` |
| Session-bound CSRF protection | Verified | `tests/test_auth.py::test_csrf_protection_enforced_across_state_changing_endpoints` |
| Private uploads, MIME/signature/size/path validation, GridFS isolation | Verified | `tests/test_upload.py` (all 3 tests), `tests/test_security.py::test_xlsx_and_pptx_uploads_and_previews` |
| G1 — No unauthorised access / IDOR / GridFS ID probing | Verified | `tests/test_authorisation.py::test_g1_unauthorised_users_blocked_from_all_document_routes` |
| G2 — Immediate revocation & mid-stream download halt | Verified | `tests/test_revocation.py` (both tests) |
| G3 — View vs. Download isolation & safe previews | Verified | `tests/test_authorisation.py::test_g3_view_vs_download_permission_matrix`, `tests/test_upload.py::test_docx_upload_and_safe_preview_generation` |
| G4 — Owner-only sharing/deletion & admin content isolation | Verified | `tests/test_sharing.py` (both tests), `tests/test_admin.py::test_admin_cannot_access_private_document_contents` |
| G5 — Complete HMAC-SHA256 audit trail, tamper detection, concurrency, fail-closed | Verified | `tests/test_audit.py` (all 4 tests), `tests/test_security.py::test_audit_writer_restricted_privilege_enforcement_pattern` |
| Security headers (`CSP`, `X-Frame-Options`, `nosniff`, `no-store`) & XSS escaping | Verified | `tests/test_security.py::test_security_headers_and_no_store_cache_control`, `test_xss_payload_in_txt_preview_does_not_execute_and_escapes_cleanly` |
| Responsive UI screens (Landing, Auth, Dashboard, Docs, Shared, Viewer, Audit, Profile, Admin) | Verified | `tests/test_security.py::test_all_ui_screens_render_cleanly_for_authorized_users` + templates/CSS/JS |
| HTTPX WSGI integration & `/health` endpoint | Verified | `tests/test_security.py::test_httpx_wsgi_integration_flow`, `test_health_endpoint_reports_database_status` |
| Documentation (`README.md`, `THREATS.md`, `PROMPTS.md`, `SUBMISSION_CHECKLIST.md`) | Complete | Present in repository root |
| Real MongoDB Atlas / Replica-Set transactions & DB role execution | Pending external setup | Scripts ready (`scripts/setup_database.py`, `scripts/create_database_roles.js`, `scripts/create_admin.py`); requires MongoDB server/Atlas credentials |
| Public HTTPS deployment (Render + Gunicorn) & live verification | Pending external setup | `wsgi.py` and `Procfile` ready; requires Render account & MongoDB Atlas env vars |
