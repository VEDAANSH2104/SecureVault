# SecureVault Architecture & Requirements

## 1. Introduction

**SecureVault** is a secure private notes management web application built with Python and Flask to demonstrate how security-by-design principles can be embedded throughout the Software Development Lifecycle (SDLC). Registered users can create, store, view, edit, and delete private notes isolated to their own account, while administrators oversee account status and security audit telemetry without accessing private note contents.

## 2. Problem Statement

Personal and enterprise note-taking tools frequently store sensitive information—such as recovery instructions, operational checklists, and private drafts—making them high-value targets for credential stuffing, Broken Object Level Authorization (IDOR), Cross-Site Scripting (XSS), Cross-Site Request Forgery (CSRF), and insider over-privilege. SecureVault addresses these risks by enforcing defense-in-depth across presentation, application logic, cryptography, and persistence layers.

## 3. Requirements

### 3.1 Functional Requirements

| ID | Requirement | Role |
|---|---|---|
| FR-1 | Users can register with a unique username, unique email, and strong password. | Unauthenticated |
| FR-2 | Users can sign in using username or email and sign out securely. | Standard User / Admin |
| FR-3 | Standard users can view a personal dashboard with note counts, recent notes, and search filtering. | Standard User |
| FR-4 | Standard users can create, view, edit, and delete (with confirmation) their own notes. | Standard User |
| FR-5 | Authenticated users can view their account profile and status. | Standard User / Admin |
| FR-6 | Administrators can view platform user statistics, list users, suspend active accounts, and reactivate suspended accounts. | Administrator |
| FR-7 | Administrators can inspect and filter chronological security audit logs. | Administrator |
| FR-8 | Operators can create the initial administrator account safely via Flask CLI (`flask create-admin`). | Operator (CLI) |

### 3.2 Non-Functional Requirements

- **Maintainability**: Clean separation across routes (`app/routes`), validation (`app/forms`), security controls (`app/security`), services (`app/services`), models (`app/models`), and templates (`app/templates`).
- **Portability**: SQLite default for local development; SQLAlchemy and Alembic/Flask-Migrate configuration compatible with PostgreSQL (`postgresql+psycopg://`).
- **Usability & Responsiveness**: Clean dark-navy Bootstrap 5 interface with responsive layouts across desktop and mobile viewports.
- **Availability & Abuse Resistance**: Request size cap (`MAX_CONTENT_LENGTH = 1 MiB`) and rate limiting on authentication endpoints.

### 3.3 Security Requirements

- **SR-1**: Passwords must be hashed with salted Argon2id (`argon2-cffi`); plaintext passwords and hashes must never be exposed.
- **SR-2**: Note contents must be protected at rest using authenticated AES-256-GCM encryption bound to the owning user ID.
- **SR-3**: All state-changing POST operations must require valid CSRF tokens.
- **SR-4**: Server-side ownership and role-based access control (RBAC) must prevent IDOR and horizontal/vertical privilege escalation.
- **SR-5**: Suspended accounts must be blocked at login and immediately revoked on active sessions.
- **SR-6**: Security-relevant events must be recorded in `audit_events` without logging secrets, cookies, or note contents.

## 4. Multi-Layer Architecture

```mermaid
flowchart TB
    Browser["Client Browser (HTML5 / Bootstrap 5 / CSP-Compliant JS)"]
    Headers["HTTP Security Headers & Rate Limiter"]
    Routes["Presentation & Blueprint Routes (main, auth, notes, admin)"]
    Forms["WTForms Server-Side Validation & Flask-WTF CSRF"]
    Security["Security Layer (RBAC Decorators, Ownership Checks, AES-256-GCM Crypto)"]
    Services["Application Services (Audit Logging Service)"]
    Models["Data Access Layer (SQLAlchemy ORM & Flask-Migrate)"]
    DB[("SQLite (Dev) / PostgreSQL (Prod)")]

    Browser -->|"HTTPS / HTTP + CSRF Cookie"| Headers
    Headers --> Routes
    Routes --> Forms
    Routes --> Security
    Routes --> Services
    Security --> Models
    Services --> Models
    Models --> DB
```

## 5. Known Limitations

1. **In-Memory Rate Limiter in Default Dev Mode**: Default configuration uses `memory://` storage; multi-worker production deployments must configure Redis (`RATELIMIT_STORAGE_URI=redis://...`).
2. **Server-Side Application-Key Encryption**: Note encryption uses an environment-managed AES-256-GCM key (`VAULT_ENCRYPTION_KEY`) rather than per-user client-held keys; rotating or losing the key without re-encryption makes existing notes undecryptable.
3. **No Password Reset Email Workflow**: To avoid unauthenticated email-token attack surface within scope, self-service password reset is omitted; administrators govern account lockouts/reactivations.

## 6. Conclusion

SecureVault demonstrates a complete, layered Flask web application where authentication hardening, cryptographic protection, strict authorization, input validation, and security observability are integrated directly into the application design.

## 7. References

1. OWASP Foundation, *OWASP Top 10:2021*, 2021. Available: https://owasp.org/Top10/
2. OWASP Foundation, *OWASP Cheat Sheet Series (Authentication, Password Storage, Cross-Site Request Forgery Prevention, Content Security Policy)*, 2024. Available: https://cheatsheetseries.owasp.org/
3. Pallets Projects, *Flask Documentation (3.1.x)*, 2025. Available: https://flask.palletsprojects.com/
4. SQLAlchemy Authors, *SQLAlchemy 2.0 Documentation*, 2025. Available: https://docs.sqlalchemy.org/
5. National Institute of Standards and Technology (NIST), *Digital Identity Guidelines (SP 800-63B)*, 2017. Available: https://pages.nist.gov/800-63-3/sp800-63b.html
