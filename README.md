# SecureVault

**SecureVault** is a security-focused private notes management web application built with Python and Flask. It demonstrates how secure software engineering practices—memory-hard Argon2id authentication, AES-256-GCM encryption at rest, role-based access control (RBAC), server-side ownership enforcement, HTTP security headers, and audit logging—are integrated across the Software Development Lifecycle (SDLC).

---

## Project Objectives

- Provide registered users with a private vault to create, search, view, edit, and delete personal notes.
- Enforce strict isolation so users can access only their own notes (preventing IDOR).
- Separate standard user workflows from administrator account governance and audit-log monitoring.
- Defend against common web vulnerabilities (broken access control, SQL injection, stored XSS, CSRF, brute-force attacks, and session fixation).

## Key Features

- **Secure Authentication**: Registration and login (via username or email) with server-side complexity rules, Argon2id hashing, generic login failure messages, rate limiting, and CSRF-protected POST logout.
- **Encrypted Private Notes (CRUD)**: Full create, read, update, and confirmed-delete workflows with AES-256-GCM encryption at rest (unique 96-bit nonce and owner-bound AAD per note).
- **Role-Based Access Control (RBAC)**:
  - `user` role: Personal dashboard, note search/filter, encrypted note CRUD, account status view.
  - `admin` role: Administrator dashboard, user status governance (suspend / reactivate), and filterable security audit logs—without any interface to read users' private note contents.
- **Security Audit Logging**: Chronological `audit_events` recording registrations, logins (success/failure/blocked), logouts, note operations, account suspensions/reactivations, rate limits, CSRF failures, and unauthorized access attempts.
- **Clean Responsive UI**: Simple dark-navy Bootstrap 5 interface with password strength feedback, character counters, and custom `403`, `404`, `429`, and `500` error pages.

## Technology Stack

- **Backend**: Python 3, Flask 3, Flask-Login, Flask-WTF, WTForms, SQLAlchemy 2, Flask-Migrate, Flask-Limiter, `argon2-cffi`, `cryptography`, `python-dotenv`
- **Frontend**: HTML5, CSS3, JavaScript (CSP-compliant external script), Jinja2 templates, Bootstrap 5
- **Database**: SQLite (default local development), PostgreSQL-compatible via `psycopg` (`postgresql+psycopg://`)

---

## Installation & Environment Setup

### 1. Clone and Create Virtual Environment

```powershell
git clone https://github.com/VEDAANSH2104/SDLC-PROJECT.git SecureVault
cd SecureVault
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

*(On Linux/macOS: `source .venv/bin/activate`)*

### 2. Configure Environment Variables

Copy `.env.example` to `.env` and set strong secrets:

```powershell
Copy-Item .env.example .env
```

Generate cryptographic keys:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
python -c "import os, base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
```

Update `.env`:

```env
FLASK_APP=run.py
FLASK_ENV=development
SECRET_KEY=<generated-64-char-hex>
DATABASE_URL=sqlite:///securevault.db
VAULT_ENCRYPTION_KEY=<generated-base64-key>
RATELIMIT_STORAGE_URI=memory://
SESSION_COOKIE_SECURE=false
ENABLE_HSTS=false
```

> **PostgreSQL Configuration**: `psycopg[binary]` is included in `requirements.txt`. Set:
> `DATABASE_URL=postgresql+psycopg://securevault_user:strong_password@localhost:5432/securevault`
> In production (`FLASK_ENV=production`), set `SESSION_COOKIE_SECURE=true`, `ENABLE_HSTS=true`, and use Redis for `RATELIMIT_STORAGE_URI`.

### 3. Initialize Database & Migrations

```powershell
flask db upgrade
```

*(Alternatively, `flask init-db` initializes tables directly via SQLAlchemy metadata. If migrating older plaintext notes, run `flask encrypt-notes`.)*

### 4. Create the First Administrator Account

Administrator credentials are never hardcoded. Create an admin securely from the CLI:

```powershell
flask create-admin
```

Follow the interactive prompts for username, email, and password (minimum 12 characters with uppercase, lowercase, digit, and special character).

### 5. Run the Application

```powershell
python run.py
```

Open `http://127.0.0.1:5000` in your browser.

---

## Security Architecture Highlights

- **Argon2id Hashing**: Memory-hard (`64 MiB`, `time_cost=3`, `parallelism=2`) password hashing via `argon2-cffi`.
- **Authenticated Encryption at Rest**: AES-256-GCM (`app/security/crypto.py`) encrypts note bodies before persistence and authenticates against `owner_id`.
- **CSRF & XSS Protections**: Flask-WTF CSRF tokens on all POST forms; Jinja2 autoescaping and a strict Content-Security-Policy (`app/security/headers.py`) with zero inline scripts.
- **Access Control & Session Hardening**: Server-side ownership checks (`_get_owned_note_or_abort`), `@admin_required` RBAC decorator, instant session revocation for suspended users, `HttpOnly` + `SameSite=Lax` cookies, and `Cache-Control: no-store` on authenticated responses.

See the [docs/](docs/) directory for detailed design artifacts:
- [Architecture & Requirements](docs/architecture.md)
- [Database Design](docs/database-design.md)
- [Data Flow Diagram](docs/data-flow.md)
- [Threat Model & Abuse Cases](docs/threat-model.md)
- [Security Controls](docs/security-controls.md)

---

## Repository Structure

```text
SecureVault/
├── app/
│   ├── __init__.py
│   ├── extensions.py
│   ├── models/
│   ├── routes/
│   ├── forms/
│   ├── security/
│   ├── services/
│   ├── templates/
│   └── static/
├── docs/
├── migrations/
├── config.py
├── run.py
├── requirements.txt
├── .env.example
└── .gitignore
```

## Known Limitations

- Rate limiting defaults to `memory://` in single-process local development; distributed production deployments require Redis (`RATELIMIT_STORAGE_URI`).
- Note encryption relies on `VAULT_ENCRYPTION_KEY` (or `instance/.dev_vault.key` in development); losing this key without a key-rotation procedure makes stored notes unrecoverable.
- Self-service password recovery via email is outside the current scope.

## References

1. OWASP Foundation, *OWASP Top 10:2021*, 2021. https://owasp.org/Top10/
2. OWASP Foundation, *OWASP Cheat Sheet Series*, 2024. https://cheatsheetseries.owasp.org/
3. NIST, *SP 800-63B: Digital Identity Guidelines*, 2017. https://pages.nist.gov/800-63-3/sp800-63b.html
4. Pallets Projects, *Flask 3.1 Documentation*, 2025. https://flask.palletsprojects.com/
5. SQLAlchemy Authors, *SQLAlchemy 2.0 Documentation*, 2025. https://docs.sqlalchemy.org/
