# SecureVault Security Controls

## 1. Control Matrix

| Control Area | Implementation Location | Mechanism & Configuration |
|---|---|---|
| **Password Hashing** | `app/extensions.py`, `app/models/user.py` | `argon2.PasswordHasher` with `Type.ID` (Argon2id), `time_cost=3`, `memory_cost=65536` (64 MiB), `parallelism=2`, `hash_len=32`, `salt_len=16`, automatic rehash check on login. |
| **Password Complexity** | `app/forms/auth_forms.py` | Server-side validation requiring 12–128 characters with uppercase, lowercase, digit, and special character. |
| **Note Encryption at Rest** | `app/security/crypto.py` | AES-256-GCM (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`) with random 96-bit `os.urandom(12)` nonce per save and AAD `securevault:note:owner:<id>`. Safe `(plaintext, ok)` handling catches `InvalidTag` without crashing. |
| **SQL Injection Prevention** | `app/models/*`, `app/routes/*` | Exclusive use of SQLAlchemy ORM and parameterized expressions (`filter_by`, `func.lower(...)`, bound parameters); zero raw string-concatenated SQL. |
| **XSS Defense** | `app/templates/*`, `app/security/headers.py` | Jinja2 autoescaping enabled globally (`*.html`); no `|safe` filter on untrusted fields; strict CSP (`script-src 'self' https://cdn.jsdelivr.net`, `object-src 'none'`). |
| **CSRF Protection** | `app/extensions.py`, `app/forms/*`, `app/__init__.py` | `Flask-WTF` `CSRFProtect` enforced on all POST endpoints (including login, registration, logout, note CRUD, and admin suspend/reactivate); `CSRFError` returns `403`. |
| **IDOR & RBAC Enforcement** | `app/routes/notes.py`, `app/security/decorators.py` | Server-side `_get_owned_note_or_abort()` checks `note.owner_id == current_user.id`; `@admin_required` enforces `current_user.is_admin`; `@standard_user_required` prevents admin note access. |
| **Session Security** | `config.py`, `app/__init__.py`, `app/routes/auth.py` | `SESSION_COOKIE_HTTPONLY=True`, `SESSION_COOKIE_SAMESITE="Lax"`, `SESSION_COOKIE_SECURE` configurable for HTTPS, `PERMANENT_SESSION_LIFETIME=30m`, `session_protection="strong"`, `session.clear()` on login/logout, `Cache-Control: no-store` on authenticated views. |
| **Rate Limiting** | `app/extensions.py`, `app/routes/auth.py` | `Flask-Limiter`: `5 per minute` on `/auth/login`, `10 per minute` on `/auth/register`, `200 per hour` global default; `429` error handler logs `rate_limit_triggered`. |
| **HTTP Security Headers** | `app/security/headers.py` | `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, and conditional `Strict-Transport-Security` (only when `ENABLE_HSTS=true` and HTTPS is active). |
| **Secrets Management** | `config.py`, `.env.example`, `.gitignore` | `.env` and `instance/` excluded from Git; `ProductionConfig.init_app()` aborts startup if `SECRET_KEY` or `VAULT_ENCRYPTION_KEY` is missing. |
| **Audit Logging** | `app/services/audit_service.py`, `app/models/audit_event.py` | Records registrations, login successes/failures, logouts, note CRUD, suspensions/reactivations, CSRF failures, rate limits, and denied accesses without storing passwords, hashes, tokens, cookies, keys, or note bodies. |

## 2. Key Management & Recovery Limitations (AES-256-GCM)

- **Key Isolation**: `VAULT_ENCRYPTION_KEY` is supplied via environment variables in production and is never committed to Git or stored in the database. In `DevelopmentConfig` (`ALLOW_DEV_VAULT_KEY=True`), if `VAULT_ENCRYPTION_KEY` is omitted, a development-only key is generated in `instance/.dev_vault.key` (gitignored).
- **Recovery Limitation**: If `VAULT_ENCRYPTION_KEY` is lost or rotated without re-encrypting existing rows, stored note ciphertexts cannot be decrypted (`decrypt_note_body` safely returns `("", False)` and displays a warning rather than exposing corrupted data or crashing).

## 3. References

1. OWASP Foundation, *Password Storage Cheat Sheet*, 2024. Available: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
2. OWASP Foundation, *Session Management Cheat Sheet*, 2024. Available: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
3. NIST, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) (SP 800-38D)*, 2007. Available: https://csrc.nist.gov/publications/detail/sp/800-38d/final
4. Flask-WTF Documentation, *CSRF Protection*, 2024. Available: https://flask-wtf.readthedocs.io/en/stable/csrf/
