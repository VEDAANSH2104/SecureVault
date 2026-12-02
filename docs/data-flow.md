# SecureVault Data Flow Diagram

## 1. Trust Boundaries & Data Flows

SecureVault separates untrusted client input from authenticated application processing, cryptographic operations, and relational storage across three primary trust boundaries:

1. **Client / Browser Boundary**: Untrusted HTTP requests, form inputs, and session cookies.
2. **Application Server Boundary**: Flask routes, CSRF validation, WTForms validation, rate limiting, RBAC decorators, and AES-256-GCM cryptography.
3. **Persistence Boundary**: SQLite / PostgreSQL database and external environment secret storage (`.env` / OS environment variables).

```mermaid
flowchart LR
    subgraph TB1["Untrusted Client Boundary"]
        U["Standard User Browser"]
        A["Administrator Browser"]
    end

    subgraph TB2["Application Server Trust Boundary"]
        WAF["Security Headers & Rate Limiter"]
        Auth["Auth Blueprint (/auth/*) + Argon2id"]
        Notes["Notes Blueprint (/notes/*) + Ownership Check"]
        Admin["Admin Blueprint (/admin/*) + @admin_required"]
        Crypto["AES-256-GCM Module (app/security/crypto.py)"]
        Audit["Audit Service (app/services/audit_service.py)"]
    end

    subgraph TB3["Persistence & Secrets Boundary"]
        DB[("Database: users, notes, audit_events")]
        ENV["Environment Secrets (SECRET_KEY, VAULT_ENCRYPTION_KEY)"]
    end

    U -->|"HTTPS/HTTP + CSRF Token"| WAF
    A -->|"HTTPS/HTTP + CSRF Token"| WAF
    WAF --> Auth
    WAF --> Notes
    WAF --> Admin

    Auth -->|"Verify/Hash Password"| DB
    Auth -->|"Record Login/Reg/Logout"| Audit

    Notes -->|"Verify owner_id == current_user.id"| DB
    Notes <-->|"Encrypt / Decrypt Note Body"| Crypto
    ENV -.->|"Provides 256-bit Key"| Crypto
    Notes -->|"Record CRUD & Denied Access"| Audit

    Admin -->|"Read Users & Update Status (No Notes)"| DB
    Admin -->|"Query Audit Logs"| DB
    Admin -->|"Record Suspend/Reactivate"| Audit

    Audit -->|"Insert Sanitized Event"| DB
```

## 2. Sensitive Data Handling Rules

- **Credentials**: Plaintext passwords enter `Auth` over POST, are immediately hashed/verified via Argon2id, and are never persisted or written to `audit_events`.
- **Private Note Bodies**: Plaintext note content is encrypted in memory by `Crypto` using AES-256-GCM (`96-bit` random nonce + `owner_id` AAD) before `db.session.commit()`.
- **Administrative Isolation**: `Admin` routes query only `users` and `audit_events` tables and are explicitly blocked (`403 Forbidden`) from accessing `/notes/*`.
