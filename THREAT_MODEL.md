# Threat model

## Scope and security goals

This local-only reference API stores two tenants' users and items in SQLite. It demonstrates that a tenant is derived exclusively from an authenticated server-side session; users cannot select a tenant, enumerate another tenant's items, or read, alter, or delete an object belonging to another tenant. It also demonstrates revocable sessions and security-relevant audit events.

## Assets and trust boundaries

- **Tenant data:** item titles and bodies, plus tenant membership.
- **Identity/session material:** password hashes and opaque session tokens.
- **Audit trail:** actor, tenant, action, resource identifier, outcome, and timestamp.
- **Untrusted inputs:** HTTP headers, cookies, JSON bodies, and path IDs.
- **Boundary:** the API process authenticates every request and applies tenant predicates in database reads and writes. The browser/client is never trusted to provide an authoritative user or tenant ID.

## Threats and controls

| Threat | Control in this example | Evidence |
|---|---|---|
| Broken object-level authorization (IDOR/BOLA) | Every item lookup, update, and delete is constrained by both object ID and the session's tenant ID. Foreign and nonexistent IDs return the same 404. | Cross-tenant GET/PATCH/DELETE tests |
| Tenant spoofing or mass assignment | Login selects a server-side user; creates accept only `title` and `body`, and tenant ownership is taken from the session. | Forged `tenant_id` test |
| Session theft or fixation | Cryptographically random opaque session IDs; only SHA-256 token digests are stored; login replaces prior sessions; cookies are `HttpOnly`, `SameSite=Strict`, `Secure` by default, and time-limited. Logout revokes server-side state. | Cookie, rotation, digest-storage, and logout tests |
| Cross-site state changes | Strict SameSite cookie plus rejection of mismatched `Origin` on state-changing methods. No CORS access is enabled. | Cross-origin POST test |
| Untraceable access or denial | Audit records successful login/logout, item list/read/create/update/delete, denied item access, and unauthenticated access; credentials and session tokens are never recorded. | Audit assertion in cross-tenant test |
| Input abuse | JSON object validation and 64 KiB request-body cap. | API validation paths |

## Assumptions and residual risks

This is an educational, single-process local demo, not a production-ready service. It has no TLS termination, distributed session store, account lockout/rate limiting, password reset, deployment hardening, backup strategy, tamper-resistant remote audit sink, or schema migration framework. The demo credentials are deliberately public and disposable. Production use would require those controls, managed secrets, HTTPS, operational monitoring, and a security review. SQLite file access and audit records are trusted to the local operator; a privileged process can alter them.

The local demo disables the `Secure` cookie attribute only when explicitly configured with `COOKIE_SECURE=0`; use that setting only on loopback HTTP. The default cookie is Secure and requires HTTPS to be sent by browsers.
