# TrustVault — Secure Document Sharing & Access Management System

TrustVault is a security-focused web application built with **Python, Flask, Jinja2, Vanilla JavaScript, CSS3, MongoDB, and GridFS**. It enables users to store confidential documents privately, grant granular `view` or `download` permissions to specific registered users, immediately revoke access, and verify all security operations against an HMAC-SHA256 hash-chained audit trail.

---

## Key Security Architecture

- **Server-Enforced Authorization (`app/services/permission_service.py`)**: Every document metadata, preview, page render, download, share, and delete request is checked live against MongoDB. Frontend visibility never gates backend access.
- **Zero-Exposure Storage (`app/services/storage_service.py`)**: Confidential binaries live in MongoDB GridFS (`fs.files` / `fs.chunks`). Internal `gridfs_file_id` values are never returned in API responses or used as access credentials.
- **View vs. Download Isolation (G3)**: View-only recipients receive sanitized previews (rendered PNG pages for PDF/images; escaped text/tables/slides for TXT/DOCX/XLSX/PPTX) and are rejected (`403`) on `/api/documents/<document_id>/download`.
- **Immediate & Mid-Stream Revocation (G2)**: Active shares are queried live on every request, `Cache-Control: no-store, no-cache, must-revalidate, private, max-age=0` prevents browser caching, and large GridFS downloads re-verify authorization on every streamed chunk.
- **Opaque Server-Side Sessions (`app/services/session_service.py`)**: Cryptographically random tokens are sent in `HttpOnly`, `SameSite=Lax` cookies (`Secure` in production) while only SHA-256 token hashes are stored in MongoDB. Sessions rotate on login and revoke immediately on logout or admin suspension.
- **Argon2id & Persistent Brute-Force Protection (`app/security/passwords.py`, `app/security/rate_limit.py`)**: Passwords use Argon2id (`argon2-cffi`); failed login attempts are throttled via MongoDB `rate_limits` across IP and normalized email.
- **Session-Bound CSRF (`app/security/csrf.py`)**: All state-changing `POST`/`PATCH`/`DELETE` requests validate HMAC-SHA256 CSRF tokens bound to the active session (or pre-auth cookie) and check `Origin`/`Referer` headers.
- **Tamper-Evident Audit Trail (`app/services/audit_service.py`)**: Security events reside in a separate `trustvault_audit` database with monotonic sequence numbers, `previous_hash` links, HMAC-SHA256 digests, atomic `audit_heads` concurrency checks, and fail-closed transactions.

---

## Project Structure

```text
trustvault/
├── app/
│   ├── __init__.py          # Flask application factory (create_app)
│   ├── config.py            # Environment-driven config & production validation
│   ├── database.py          # MongoDB connections, indexes, transaction helpers
│   ├── extensions.py        # Shared DB/GridFS handles
│   ├── middleware.py        # Request IDs, Trusted Hosts, CSP & no-store headers
│   ├── models/              # Users, sessions, documents, shares, audit schemas
│   ├── routes/              # auth, dashboard, documents, sharing, audit, admin, api
│   ├── services/            # Centralized business, permission, storage & audit logic
│   ├── security/            # Argon2id passwords, session auth, CSRF, rate limiter
│   ├── templates/           # Jinja2 HTML5 views & error templates
│   └── static/              # CSS3, Vanilla JS, SVG branding
├── scripts/
│   ├── setup_database.py    # Creates collections, indexes, and audit genesis head
│   ├── create_database_roles.js # Least-privilege MongoDB roles & users
│   ├── create_admin.py      # Secure server-side admin bootstrap
│   └── verify_audit.py      # Independent HMAC chain verifier CLI
├── tests/                   # Pytest security & integration test suite
├── Procfile
├── wsgi.py
├── requirements.txt
├── .env.example
├── THREATS.md
├── PROMPTS.md
└── SUBMISSION_CHECKLIST.md
```

---

## Local Development Setup

### 1. Create and activate a virtual environment

Windows:
```bash
python -m venv venv
venv\Scripts\activate
```

Linux / macOS:
```bash
python3 -m venv venv
source venv/bin/activate
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure environment variables

Copy `.env.example` to `.env` and populate secrets:

```bash
cp .env.example .env
```

Generate strong secrets (e.g. `python -c "import secrets; print(secrets.token_hex(32))"`):
- `SECRET_KEY`
- `AUDIT_HMAC_KEY`
- `ADMIN_BOOTSTRAP_SECRET`
- `MONGODB_URI` (local MongoDB replica set such as `mongodb://127.0.0.1:27017/?replicaSet=rs0` or MongoDB Atlas URI)

### 4. Initialize MongoDB collections, indexes, and least-privilege roles

Start a local MongoDB replica set (required for multi-document ACID transactions), then run:

```bash
python scripts/setup_database.py
mongosh "mongodb://127.0.0.1:27017/admin?replicaSet=rs0" scripts/create_database_roles.js
```

### 5. Bootstrap platform super-admin account

Public platform-wide `super_admin` registration is strictly disabled. Create the platform super-admin exclusively from the server CLI:

```bash
python scripts/create_admin.py --name "Vault Admin" --email "admin@example.com"
```

(Organisational workspaces can self-onboard a new, isolated Company ID and its tenant-scoped `organisation_admin` via `/api/auth/admin-register` with mandatory 6-digit Email OTP verification; duplicate Company IDs are rejected with `409 Conflict`.)

### 6. Start the development server

```bash
flask --app wsgi:app run --debug
```

Open `http://127.0.0.1:5000`.

### 7. Run automated tests and audit verification

```bash
pytest -v
python scripts/verify_audit.py
```

---

## API Reference

### Authentication & Session
- `GET /register`, `POST /register` — Register personal `user` account (triggers 6-digit Email OTP verification, CSRF-protected)
- `POST /api/auth/admin-register` — Intentional tenant onboarding: create a **new** isolated Organisation (unique Company ID) and its `organisation_admin` (requires 6-digit Email OTP verification; `super_admin` creation remains CLI-only)
- `GET /login`, `POST /login` — Authenticate with email/username + password, rotate session, set `HttpOnly` cookie
- `POST /logout` — Revoke server-side session and clear cookie
- `GET /api/auth/me` — Return authenticated user profile

### Documents
- `GET /api/documents?scope=owned|shared` — List owned or actively shared documents
- `POST /api/documents/upload` — Upload validated file (`pdf, docx, xlsx, pptx, txt, png, jpg, jpeg`) into GridFS
- `GET /api/documents/<document_id>` — Authorized metadata (excludes `gridfs_file_id`)
- `GET /api/documents/<document_id>/view` — Safe non-original preview payload + `view` audit event
- `GET /api/documents/<document_id>/view/page/<page_number>` — Rendered PNG preview page for PDF/images
- `GET /api/documents/<document_id>/download` — Stream original file (`owner` or `download` permission only; mid-stream revocation enforced)
- `DELETE /api/documents/<document_id>` — Owner-only two-phase deletion

### Sharing & Revocation
- `GET /api/documents/<document_id>/shares` — Owner-only share history
- `POST /api/documents/<document_id>/shares` — Grant `view` or `download` access
- `PATCH /api/documents/<document_id>/shares/<recipient_id>` — Modify permission level
- `DELETE /api/documents/<document_id>/shares/<recipient_id>` — Immediate access revocation

### Users, Audit & Admin
- `GET /api/users/search?q=<query>` — Search active users for sharing
- `GET /api/users/me`, `PATCH /api/users/me` — View/update display name (role changes ignored)
- `GET /api/documents/<document_id>/audit` — Owner-only document audit log
- `GET /api/admin/audit`, `GET /api/admin/audit/verify` — Admin audit inspection and HMAC verification
- `GET /api/admin/users`, `PATCH /api/admin/users/<user_id>/status` — Admin user governance (`active` / `suspended`)
- `GET /health` — Database connectivity health check

---

## Production Deployment (Render + MongoDB Atlas)

1. Provision a MongoDB Atlas cluster (M0+ supports replica-set sessions/transactions).
2. Create least-privilege database accounts matching `scripts/create_database_roles.js` (`trustvault_runtime` with `trustvaultAppRole` on `trustvault` and `trustvaultAuditWriterRole` on `trustvault_audit`, or a dedicated `MONGODB_AUDIT_URI`).
3. Run `scripts/setup_database.py` and `scripts/create_admin.py` against Atlas.
4. Create a Python Web Service on Render using:
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `gunicorn wsgi:app --workers 2 --threads 4 --bind 0.0.0.0:$PORT`
5. Set environment variables on Render:
   - `APP_ENV=production`
   - `SESSION_COOKIE_SECURE=true`
   - `SECRET_KEY`, `AUDIT_HMAC_KEY`, `ADMIN_BOOTSTRAP_SECRET` (strong unique 64-hex secrets)
   - `MONGODB_URI`, `MONGODB_DATABASE=trustvault`, `MONGODB_AUDIT_DATABASE=trustvault_audit`
   - `TRUSTED_HOSTS=<your-service>.onrender.com`
6. Verify `GET /health`, register two accounts, test upload, view-only isolation, download, immediate revocation, and `/api/admin/audit/verify` over HTTPS.
