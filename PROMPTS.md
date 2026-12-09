# AI Development & Security Review Record (`PROMPTS.md`)

This document records actual design decisions, bugs discovered during development and testing, security checks applied, and test verifications executed while building TrustVault.

---

### Entry 1 — BSON Millisecond Precision vs. Audit HMAC-SHA256 Verification
- **Date**: 2026-12-09
- **Context / Task**: Designing canonical JSON serialization for `audit_events` HMAC-SHA256 hashing (`app/models/audit.py`).
- **Issue Identified**: Python `datetime.now(timezone.utc)` includes microsecond precision, whereas MongoDB BSON Date storage truncates timestamps to millisecond precision. Hashing raw microseconds in memory and then re-computing the HMAC after reading the document back from MongoDB would cause false-positive `tampered_event` failures.
- **Correction Applied**: Truncated `timestamp` to millisecond precision (`microsecond=(now.microsecond // 1000) * 1000`) before computing `event_hash` and formatted canonical UTC strings to millisecond ISO-8601 (`YYYY-MM-DDTHH:MM:SS.mmmZ`) in `app/models/audit.py`.
- **Verifying Test**: `tests/test_audit.py::test_g5_complete_audit_events_for_all_security_actions` and `tests/test_audit.py::test_g5_tamper_detection_detects_modification_deletion_and_head_changes`.
- **Takeaway**: Cryptographic signatures stored alongside database-typed timestamps must normalize precision to match database storage semantics before signing.

### Entry 2 — Strict CSP Without Inline Scripts vs. Interactive UI
- **Date**: 2026-12-09
- **Context / Task**: Configuring `Content-Security-Policy` in `app/middleware.py` alongside interactive upload, sharing, and safe document preview screens.
- **Issue Identified**: Using `onclick="..."` attributes or inline `<script>` blocks would require `'unsafe-inline'` in `script-src`, weakening XSS defense. Similarly, rendering extracted `.txt`/`.docx`/`.xlsx`/`.pptx` previews via `innerHTML` risks DOM XSS.
- **Correction Applied**: Set strict `script-src 'self'` in `app/middleware.py`, bound all DOM events in external scripts (`app/static/js/*.js`) via `data-*` attributes, and rendered all document preview text/tables strictly via `document.createElement` + `textContent` in `app/static/js/documents.js`.
- **Verifying Test**: `tests/test_security.py::test_security_headers_and_no_store_cache_control` and `tests/test_security.py::test_xss_payload_in_txt_preview_does_not_execute_and_escapes_cleanly`.
- **Takeaway**: Zero inline JS and `textContent`-only DOM construction eliminate whole classes of XSS without sacrificing interactivity.

### Entry 3 — PyMuPDF (`fitz` -> `pymupdf`) & `mongomock` GridFS Integration
- **Date**: 2026-12-09
- **Context / Task**: Running the initial 24-test Pytest suite against `app/database.py` and `app/services/storage_service.py`.
- **Issues Identified**:
  1. `gridfs.GridFS(db)` raised `TypeError: database must be an instance of Database, not <class 'mongomock.database.Database'>` when running in non-replica-set fallback test mode.
  2. `import fitz` raised a `FutureWarning` recommending `import pymupdf`.
- **Correction Applied**: Enabled `mongomock.gridfs.enable_gridfs_integration()` exclusively when `db_manager.is_mock` is true in `app/database.py`, and migrated `fitz` imports to `pymupdf` in `app/services/storage_service.py` and `tests/conftest.py`.
- **Verifying Test**: All 28 tests in `pytest -v` (`tests/test_upload.py`, `tests/test_authorisation.py`, `tests/test_revocation.py`, etc.).
- **Takeaway**: Keep test-mock compatibility isolated in the DB initializer without altering production `pymongo`/`gridfs` behavior.

### Entry 4 — Session Rotation CSRF Handling for Already-Authenticated Users
- **Date**: 2026-12-09
- **Context / Task**: Testing session rotation on re-login in `tests/test_auth.py::test_opaque_session_hash_expiration_rotation_and_logout`.
- **Issue Identified**: `GET /login` redirects (`302`) authenticated users to `/dashboard`, so the test helper fetching `/login` without `follow_redirects=True` received the redirect stub instead of the HTML containing `<meta name="csrf-token">`.
- **Correction Applied**: Updated `UserSessionHelper.refresh_csrf()` in `tests/conftest.py` to use `follow_redirects=True`, matching real browser behavior where the active session's CSRF token is used on re-login before rotation.
- **Verifying Test**: `tests/test_auth.py::test_opaque_session_hash_expiration_rotation_and_logout`.
- **Takeaway**: Session-bound CSRF tokens remain valid until the session rotates, and test clients must follow redirects when harvesting browser meta tokens.

### Entry 5 — Safe OOXML Fallback Parsing When Optional Packages Are Absent
- **Date**: 2026-12-09
- **Context / Task**: Checking `.xlsx` and `.pptx` safe preview generation in `app/services/storage_service.py` when `openpyxl`/`python-pptx` were not yet installed in the local Python environment.
- **Issue Identified**: Importing `openpyxl` or `pptx` unconditionally would raise `ModuleNotFoundError` in minimal environments.
- **Correction Applied**: Added read-only ZIP + XML fallback extractors (`_extract_xlsx_xml_preview`, `_extract_pptx_xml_preview`) guarded by `_safe_xml_fromstring()` which explicitly rejects `<!DOCTYPE` and `<!ENTITY` declarations to prevent XXE.
- **Verifying Test**: `tests/test_security.py::test_xlsx_and_pptx_uploads_and_previews`.
- **Takeaway**: Defensive XML parsing provides safe, zero-macro Office document previews even without heavy third-party libraries.
