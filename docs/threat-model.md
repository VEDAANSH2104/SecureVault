# SecureVault Threat Model & Abuse Cases

## 1. STRIDE Threat Analysis

| STRIDE Category | Threat Scenario | Target Component | Implemented Mitigation |
|---|---|---|---|
| **Spoofing** | Attacker brute-forces user credentials or replays stolen session cookies. | `/auth/login`, Flask session | Rate limiting (`5/min` on login), Argon2id password hashing, dummy hash verification on unknown users, `session.clear()` on login (prevents session fixation), `HttpOnly`, `SameSite=Lax`, `session_protection="strong"`. |
| **Tampering** | Attacker modifies note ID in URL/POST body, alters stored ciphertext, or submits forged cross-site POST requests. | `/notes/<id>/*`, `/admin/*`, DB `notes.body` | Flask-WTF CSRF validation on all state-changing POST routes, strict server-side `note.owner_id == current_user.id` check, AES-256-GCM authenticated encryption with `owner_id` AAD (detects ciphertext or owner tampering). |
| **Repudiation** | User or admin denies performing sensitive actions (logins, note deletion, account suspension). | Authentication, CRUD, Admin | `audit_events` table logs registrations, login successes/failures, logouts, note CRUD, suspensions, reactivations, CSRF failures, rate limits, and denied access attempts with UTC timestamps. |
| **Information Disclosure** | XSS leaks session/notes; error stack traces reveal internals; admin reads private notes; SQLi dumps tables. | Templates, Error handlers, Admin, SQLAlchemy | Jinja2 autoescaping, strict CSP (`object-src 'none'`, no inline scripts), generic login errors, custom `403`/`404`/`429`/`500` templates, `Cache-Control: no-store` on authenticated views, SQLAlchemy parameterized queries, admin blocked from `/notes/*`. |
| **Denial of Service** | Automated flooding of login/registration endpoints or oversized payloads. | `/auth/login`, `/auth/register`, HTTP parser | Flask-Limiter (`5/min` login, `10/min` register, `200/hr` default) and `MAX_CONTENT_LENGTH = 1 MiB`. |
| **Elevation of Privilege** | Standard user accesses `/admin/*`, tampers with role parameter on signup, or suspended user uses stale session. | Registration, Admin routes, `@before_request` | Role hardcoded to `ROLE_USER` on registration, `@admin_required` server-side decorator on all admin routes, `enforce_active_session` hook revokes suspended user sessions immediately, self-suspension blocked. |

## 2. Abuse and Misuse Cases

### Abuse Case 1: Horizontal Privilege Escalation (IDOR)
- **Actor**: Authenticated standard user (`bob`).
- **Action**: Inspects `/notes/1` belonging to `alice` by guessing sequential note IDs or submitting POSTs to `/notes/1/edit` or `/notes/1/delete`.
- **System Response**: `_get_owned_note_or_abort()` verifies `note.owner_id == current_user.id`, logs `unauthorized_note_access` (`outcome="denied"`) in `audit_events`, and returns HTTP `403 Forbidden`.

### Abuse Case 2: Stored Cross-Site Scripting (XSS)
- **Actor**: Malicious user storing `<script>...</script>` or event-handler payloads inside note title or body.
- **Action**: Attempts script execution when viewing dashboard, note list, or note detail view.
- **System Response**: Jinja2 autoescaping HTML-encodes all output, and `Content-Security-Policy` blocks inline script execution.

### Abuse Case 3: Privilege Escalation by Parameter Tampering or Admin Over-Reach
- **Actor**: Standard user attempting to submit `role=admin` during registration, or administrator attempting to browse `/notes/`.
- **System Response**: `RegistrationForm` does not accept a `role` field and `auth.register` explicitly assigns `ROLE_USER`. Administrators requesting `/notes/*` are denied with `403 Forbidden` and logged via `admin_note_interface_denied`.

### Abuse Case 4: Continued Access After Account Suspension
- **Actor**: User whose account is suspended by an administrator while holding an existing session cookie.
- **System Response**: `User.is_active` returns `False` and `enforce_active_session` (`before_request`) immediately logs out the user, clears session state, logs `suspended_session_revoked`, and redirects to `/auth/login`.

## 3. References

1. Microsoft / Shostack, A., *Threat Modeling: Designing for Security*, Wiley, 2014 (STRIDE methodology).
2. OWASP Foundation, *Broken Object Level Authorization (API1) & Broken Access Control (A01:2021)*, 2021. Available: https://owasp.org/Top10/A01_2021-Broken_Access_Control/
3. NIST, *Guide to General Server Security (SP 800-123)*, 2008. Available: https://csrc.nist.gov/publications/detail/sp/800-123/final
