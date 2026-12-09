# TrustVault Threat Model & Security Controls (`THREATS.md`)

Every security claim in this document is mapped directly to implemented code in `app/` and verified by automated tests in `tests/`.

---

## 1. Insecure Direct Object References (IDOR)
- **Attack**: Attacker guesses, increments, or substitutes a `document_id` or internal `gridfs_file_id` in URLs (`/documents/<id>/viewer`) or API calls (`/api/documents/<id>`, `/view`, `/download`, `/audit`).
- **Danger**: Unauthorised disclosure of confidential files or metadata.
- **Prevention**: Document IDs are random UUIDv4 strings (`app/models/documents.py`). Every document route invokes `DocumentService` / `PermissionService.resolve_effective_permission()` (`app/services/permission_service.py`) to verify ownership or an active, unrevoked share in MongoDB. Nonexistent and unauthorised IDs both return `404` to block enumeration, and `denied_access` is logged.
- **Verification**: `tests/test_authorisation.py::test_g1_unauthorised_users_blocked_from_all_document_routes`.
- **Remaining Limitations**: UUIDv4 guessing is computationally infeasible, though valid recipients who lose access know the ID existed previously (expected).

## 2. Broken Access Control
- **Attack**: Unauthenticated user or non-owner calls backend endpoints directly with curl/HTTPX, bypassing hidden UI buttons.
- **Danger**: Complete bypass of UI-only restrictions.
- **Prevention**: Every protected route uses `@login_required` or `@admin_required` (`app/security/authentication.py`), and document/share routes enforce `PermissionService` server-side (`app/routes/documents.py`, `app/routes/sharing.py`, `app/routes/dashboard.py`).
- **Verification**: `tests/test_authorisation.py`, `tests/test_sharing.py`, `tests/test_security.py::test_httpx_wsgi_integration_flow`.
- **Remaining Limitations**: Requires MongoDB availability; routes fail closed if DB is unavailable.

## 3. Privilege Escalation
- **Attack**: Normal user submits `"role": "admin"` during `POST /register` or `PATCH /api/users/me`, or calls `/admin` and `/api/admin/*`.
- **Danger**: Attacker gains administrative control or suspends other users.
- **Prevention**: `AuthService.register_user()` hardcodes `role="user"` (`app/services/auth_service.py`). `api_bp.update_my_profile()` only updates `name` (`app/routes/api.py`). Platform-level `super_admin` accounts can only be created via `scripts/create_admin.py` using `ADMIN_BOOTSTRAP_SECRET` (never via HTTP). Tenant onboarding (`POST /api/auth/admin-register`) intentionally allows creating only a brand-new isolated Organisation (`organisation_admin`) after Email OTP verification and rejects existing Company IDs (`409`), preventing cross-tenant takeover or `super_admin` escalation. All admin routes enforce `@admin_required` and strict tenant boundaries.
- **Verification**: `tests/test_auth.py::test_registration_forces_user_role_and_normalizes_email`, `tests/test_sharing.py::test_g4_owner_only_management_and_no_privilege_escalation`.
- **Remaining Limitations**: Compromise of the server host or `ADMIN_BOOTSTRAP_SECRET` allows running `create_admin.py`.

## 4. Permission Bypass (View vs. Download)
- **Attack**: A recipient granted `view` permission calls `GET /api/documents/<document_id>/download` directly or attempts to extract raw file bytes from `/view`.
- **Danger**: Unauthorized exfiltration of original files (e.g., original PDFs, Office binaries, or EXIF-bearing images).
- **Prevention**: `DocumentService.prepare_download()` enforces `perm in {"owner", "download"}` (`app/services/document_service.py`) and returns `403` for `view` recipients. `StorageService.generate_safe_preview_metadata()` and `render_safe_preview_page_png()` return re-encoded PNGs or extracted sanitized text/JSON rather than original bytes.
- **Verification**: `tests/test_authorisation.py::test_g3_view_vs_download_permission_matrix`, `tests/test_upload.py::test_docx_upload_and_safe_preview_generation`.
- **Remaining Limitations**: A `view` user can still photograph or screenshot content already rendered on their screen.

## 5. Revoked-Link Reuse & Mid-Stream Download
- **Attack**: Recipient saves `/documents/<id>/viewer`, `/api/documents/<id>/view/page/1`, or `/api/documents/<id>/download` URLs and reuses them after the owner revokes access, or keeps a slow download stream open across revocation.
- **Danger**: Continued confidential file access after revocation.
- **Prevention**: `PermissionService` queries live MongoDB `shares` (`revoked_at: None`) on every request (`app/services/permission_service.py`). No public URLs or permanent share tokens exist. `DocumentService.prepare_download()` calls `PermissionService.is_download_still_authorized()` before yielding every chunk and aborts mid-stream upon revocation (`app/services/document_service.py`).
- **Verification**: `tests/test_revocation.py::test_g2_immediate_revocation_blocks_all_subsequent_requests`, `tests/test_revocation.py::test_g2_mid_stream_revocation_halts_large_download`.
- **Remaining Limitations**: Bytes or rendered previews already transmitted to and saved on the recipient's device prior to revocation cannot be remotely erased.

## 6. Session Theft
- **Attack**: XSS or client storage inspection attempts to steal session tokens, or attacker reuses a logged-out cookie.
- **Danger**: Account takeover.
- **Prevention**: Session tokens are 48-byte random opaque secrets stored in `HttpOnly`, `SameSite=Lax` (`Secure=true` in production) cookies (`app/security/authentication.py`). Only SHA-256 `token_hash` is persisted in MongoDB (`app/services/session_service.py`). Nothing is stored in `localStorage`/`sessionStorage`. Logout and admin suspension immediately set `revoked_at` in MongoDB.
- **Verification**: `tests/test_auth.py::test_opaque_session_hash_expiration_rotation_and_logout`, `tests/test_admin.py::test_admin_can_verify_audit_and_suspend_user`.
- **Remaining Limitations**: Compromising a user's browser OS profile or TLS MITM (if misconfigured without HTTPS) could expose live cookies.

## 7. Session Fixation
- **Attack**: Attacker tricks a victim into authenticating under a pre-known session ID.
- **Danger**: Attacker shares the authenticated session post-login.
- **Prevention**: `AuthService.login_user()` calls `SessionService.rotate_session()`, revoking any prior session and issuing a fresh random token and cookie (`app/services/auth_service.py`, `app/services/session_service.py`).
- **Verification**: `tests/test_auth.py::test_opaque_session_hash_expiration_rotation_and_logout`.
- **Remaining Limitations**: None within standard web cookie flow.

## 8. Cross-Site Request Forgery (CSRF)
- **Attack**: Malicious third-party site submits a forged `POST`/`PATCH`/`DELETE` form or fetch request using the victim's session cookie.
- **Danger**: Unauthorized uploads, sharing, revocations, deletions, or logouts.
- **Prevention**: `@csrf_protect` (`app/security/csrf.py`) validates an HMAC-SHA256 token bound to the current MongoDB `session["_id"]` (or pre-auth cookie for `/login` and `/register`) plus `Origin`/`Referer` host verification.
- **Verification**: `tests/test_auth.py::test_csrf_protection_enforced_across_state_changing_endpoints`.
- **Remaining Limitations**: Requires `TRUSTED_HOSTS` to be properly configured in production.

## 9. Brute-Force Login Attempts
- **Attack**: Automated credential stuffing or password guessing against `POST /login`.
- **Danger**: Account compromise.
- **Prevention**: MongoDB-backed persistent rate limiting (`app/security/rate_limit.py`) enforces `LOGIN_RATE_LIMIT_MAX_ATTEMPTS` (default 5 per 300s) keyed by both client IP and `normalized_email`, returning `429` and logging `login_failed`. Argon2id slows offline guessing; generic errors and dummy hash verification prevent email enumeration.
- **Verification**: `tests/test_auth.py::test_login_generic_errors_and_rate_limiting`.
- **Remaining Limitations**: Distributed botnets rotating both IPs and target accounts can still attempt low-rate sprays below per-account thresholds.

## 10. Malicious Uploads (Active Content / XSS / Macros)
- **Attack**: Attacker uploads `.html`, `.svg`, `.js`, `.exe`, or polyglot files containing scripts.
- **Danger**: Stored XSS or malware execution.
- **Prevention**: Only 8 safe extensions (`pdf, docx, xlsx, pptx, txt, png, jpg, jpeg`) are allowed (`app/services/storage_service.py`). All previews escape text via DOM `textContent` (`app/static/js/documents.js`) or render rasterized PNG images. `X-Content-Type-Options: nosniff` and `Content-Disposition: attachment` prevent browser sniffing/execution; strict CSP (`script-src 'self'`) blocks inline scripts.
- **Verification**: `tests/test_upload.py::test_reject_unsupported_extension_mime_spoofing_and_path_traversal`, `tests/test_security.py::test_xss_payload_in_txt_preview_does_not_execute_and_escapes_cleanly`.
- **Remaining Limitations**: Downloading an original `.docx`/`.xlsx` with `download` permission still delivers the original Office file to the recipient's local desktop application.

## 11. MIME Spoofing
- **Attack**: Attacker uploads HTML/script bytes with `.pdf` or `.png` extension or mismatched `Content-Type`.
- **Danger**: Bypassing extension checks or serving dangerous content.
- **Prevention**: `validate_file_content()` (`app/services/storage_service.py`) verifies extension, declared MIME compatibility, actual magic bytes (`%PDF-`, `\x89PNG`, `\xff\xd8\xff`, `PK\x03\x04` + OOXML internal directory check), and parser verification (`pymupdf`, `Pillow`, UTF-8 decoding).
- **Verification**: `tests/test_upload.py::test_reject_unsupported_extension_mime_spoofing_and_path_traversal`.
- **Remaining Limitations**: Valid polyglot archives crafted to pass both OOXML structure and external parsers remain theoretically hard to rule out 100%, though server never executes uploaded files.

## 12. Path Traversal & 13. Filename Manipulation
- **Attack**: Attacker supplies `../../etc/passwd.txt` or NUL-byte filenames (`report.txt\x00.exe`) during upload.
- **Danger**: Arbitrary file overwrite or header injection in `Content-Disposition`.
- **Prevention**: `sanitize_upload_filename()` (`app/services/storage_service.py`) rejects NUL bytes, strips directories via `Path(raw_filename).name`, applies `werkzeug.utils.secure_filename()`, and files are stored exclusively in MongoDB GridFS (no local filesystem paths).
- **Verification**: `tests/test_upload.py::test_reject_unsupported_extension_mime_spoofing_and_path_traversal`.
- **Remaining Limitations**: Special Unicode characters in original filenames are normalized to ASCII by `secure_filename`.

## 14. Audit Log Tampering & 15. Audit Log Truncation
- **Attack**: Attacker or compromised app process alters an existing `audit_events` document, deletes middle events, or truncates tail events.
- **Danger**: Covering tracks after unauthorized access.
- **Prevention**: Every event contains monotonic `sequence`, `previous_hash`, and HMAC-SHA256 `event_hash` keyed by `AUDIT_HMAC_KEY` (`app/models/audit.py`, `app/services/audit_service.py`). `audit_heads` tracks the latest sequence and hash. `AuditService.verify_chain()` and `scripts/verify_audit.py` detect modified fields, sequence gaps, broken chain links, and head mismatches. Least-privilege DB roles (`scripts/create_database_roles.js`) deny `update`/`remove` on `audit_events`.
- **Verification**: `tests/test_audit.py::test_g5_tamper_detection_detects_modification_deletion_and_head_changes`, `tests/test_security.py::test_audit_writer_restricted_privilege_enforcement_pattern`.
- **Remaining Limitations**: An operator with full database-administrator credentials AND `AUDIT_HMAC_KEY` AND backup access could rewrite the entire chain from genesis.

## 16. Concurrent Audit Writes
- **Attack**: Simultaneous requests race to read the same `audit_heads` sequence number, creating forked chains or duplicate sequence numbers.
- **Danger**: Broken audit chain or lost audit records.
- **Prevention**: `AuditService.write_event_in_session()` updates `audit_heads` with an optimistic predicate (`{"_id": AUDIT_HEAD_ID, "sequence": cur_seq, "latest_hash": prev_hash}`) inside a MongoDB transaction (and unique `sequence` index) so concurrent writers serialize or retry cleanly without forking.
- **Verification**: `tests/test_audit.py::test_g5_concurrent_audit_writes_preserve_chain_integrity`.
- **Remaining Limitations**: Under very high write contention, transaction retries may add slight latency.

## 17. Information Leakage
- **Attack**: Probing error responses, login failures, or metadata endpoints to discover user emails, document existence, stack traces, or GridFS IDs.
- **Danger**: Reconnaissance for targeted attacks.
- **Prevention**: Login returns identical generic errors with timing equalization (`_DUMMY_HASH`), document endpoints return `404` for both nonexistent and unauthorized IDs, `serialize_document()` omits `gridfs_file_id`, and custom error handlers suppress stack traces (`app/__init__.py`).
- **Verification**: `tests/test_auth.py::test_login_generic_errors_and_rate_limiting`, `tests/test_upload.py::test_valid_uploads_and_gridfs_id_not_exposed`, `tests/test_authorisation.py`.
- **Remaining Limitations**: Server logs (`logging`) still record operational diagnostics for operators (excluding passwords and session tokens).

## 18. Browser Caching
- **Attack**: Shared computer user presses Back or inspects browser disk cache to recover previously viewed/downloaded confidential documents.
- **Danger**: Post-logout or post-revocation local cache exposure.
- **Prevention**: `middleware.py` and `routes/documents.py` attach `Cache-Control: no-store, no-cache, must-revalidate, private, max-age=0`, `Pragma: no-cache`, and `Expires: 0` to all non-static responses.
- **Verification**: `tests/test_security.py::test_security_headers_and_no_store_cache_control`, `tests/test_authorisation.py::test_g3_view_vs_download_permission_matrix`.
- **Remaining Limitations**: User-initiated explicit browser downloads ("Save As") persist on the user's disk until deleted by the user.

## 19. Database Credential Compromise
- **Attack**: Application runtime database credentials are leaked or abused via injection/RCE to erase audit trails.
- **Danger**: Silent tampering with `audit_events`.
- **Prevention**: `scripts/create_database_roles.js` separates `trustvaultAppRole` (`trustvault` DB) from `trustvaultAuditWriterRole` (`trustvault_audit` DB), granting `audit_events` ONLY `find` and `insert` (never `update`/`remove`) and never granting `dbAdmin`/`userAdmin`/`root`. Fail-closed `execute_audited_operation()` aborts business writes if audit writing fails.
- **Verification**: `tests/test_audit.py::test_g5_fail_closed_aborts_upload_and_share_when_audit_write_fails`, `tests/test_security.py::test_audit_writer_restricted_privilege_enforcement_pattern`.
- **Remaining Limitations**: Real DB-level role enforcement must be applied on the target MongoDB/Atlas instance via `scripts/create_database_roles.js` (or Atlas Custom Roles); unit tests using `mongomock` simulate `OperationFailure` rather than enforcing MongoDB server ACLs.

## 20. Administrator Misuse
- **Attack**: Administrator attempts to read confidential user files by leveraging admin role.
- **Danger**: Insider breach of user privacy.
- **Prevention**: `PermissionService.resolve_effective_permission()` (`app/services/permission_service.py`) does not grant `view` or `download` access based on `role == "admin"`. Admins can only verify audit integrity, view audit metadata, and suspend/activate user accounts (`app/routes/admin.py`).
- **Verification**: `tests/test_admin.py::test_admin_cannot_access_private_document_contents`.
- **Remaining Limitations**: A malicious operator with direct MongoDB shell access to `fs.chunks` and `documents` bypasses application-level authorization.
