# Threat-modeled multi-tenant API

A dependency-free Python API demonstrating tenant isolation, object-level
authorization, secure session handling, and audit logging. It runs locally on
Python 3.10+ and uses SQLite; no external services or production credentials are
required.

## Run the demo

```powershell
$env:COOKIE_SECURE = "0"  # Loopback HTTP only; Secure is enabled by default.
python app.py --demo
```

In another terminal, sign in and use the session cookie:

```powershell
$login = Invoke-WebRequest http://127.0.0.1:8000/api/login -Method Post `
  -ContentType "application/json" `
  -Body '{"username":"alice","password":"demo-only-alice-password"}' `
  -SessionVariable session
Invoke-WebRequest http://127.0.0.1:8000/api/items -WebSession $session
```

The other disposable account is `bob` / `demo-only-bob-password` in a separate
tenant. Demo credentials and records are intentionally public and must never be
used outside a local demonstration. The server stores its database in
`api.sqlite3` by default; set `API_DB_PATH` to choose another local path.

## Run tests

```powershell
python -m unittest discover -s tests -v
```

The standard-library tests start an ephemeral local HTTP server and exercise
both valid tenant use and cross-tenant read/write attempts. CI runs the same
suite on Python 3.12.

## API

- `POST /api/login` with `{"username":"...","password":"..."}` sets a server-side session.
- `POST /api/logout` revokes the current session.
- `GET /api/items` lists only the authenticated user's tenant records.
- `POST /api/items` creates a record from `{"title":"...","body":"..."}`.
- `GET`, `PATCH`, and `DELETE /api/items/{id}` are tenant-scoped.

The tenant is never accepted from the client. Responses are not cacheable;
foreign and nonexistent item IDs both return `404`. The session cookie is
`HttpOnly`, `SameSite=Strict`, `Secure` by default, and expires after 30 minutes.
State-changing requests with a mismatched `Origin` are rejected.

See [THREAT_MODEL.md](THREAT_MODEL.md) for assets, trust boundaries, mitigations,
and residual risks. This is a portfolio demonstration, not a production-ready
service.
