#!/usr/bin/env python3
"""A small, dependency-free multi-tenant API security demonstration."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


COOKIE_NAME = "sid"
SESSION_TTL_SECONDS = 30 * 60
PASSWORD_ITERATIONS = 310_000
MAX_BODY_BYTES = 64 * 1024
DEMO_USERS = {
    "alice": ("tenant-red", "demo-only-alice-password"),
    "bob": ("tenant-blue", "demo-only-bob-password"),
}
DEMO_ITEMS = {
    "tenant-red": ("Red team's roadmap", "Private planning notes for tenant red."),
    "tenant-blue": ("Blue team's inventory", "Private inventory notes for tenant blue."),
}


def hash_password(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    salt = salt or secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return salt, derived


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class ApiApplication:
    def __init__(self, database_path: str | Path, cookie_secure: bool = True):
        self.database_path = str(database_path)
        self.cookie_secure = cookie_secure
        self._initialize_database()

    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(self.database_path, timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def _initialize_database(self) -> None:
        with self._connect() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL,
                    password_salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    expires_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    body TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS items_by_tenant ON items(tenant_id, id);
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    occurred_at TEXT NOT NULL,
                    actor_user_id INTEGER,
                    tenant_id TEXT,
                    action TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    resource_id TEXT,
                    outcome TEXT NOT NULL
                );
                """
            )

    def seed_demo(self) -> None:
        with self._connect() as db:
            for username, (tenant_id, password) in DEMO_USERS.items():
                salt, password_hash = hash_password(password)
                db.execute(
                    """INSERT OR IGNORE INTO users
                       (username, tenant_id, password_salt, password_hash)
                       VALUES (?, ?, ?, ?)""",
                    (username, tenant_id, salt, password_hash),
                )
            for tenant_id, (title, body) in DEMO_ITEMS.items():
                exists = db.execute(
                    "SELECT 1 FROM items WHERE tenant_id = ? LIMIT 1", (tenant_id,)
                ).fetchone()
                if exists is None:
                    now = self._now()
                    db.execute(
                        """INSERT INTO items
                           (tenant_id, title, body, created_at, updated_at)
                           VALUES (?, ?, ?, ?, ?)""",
                        (tenant_id, title, body, now, now),
                    )

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    def _audit(
        self,
        db: sqlite3.Connection,
        actor_id: int | None,
        tenant_id: str | None,
        action: str,
        resource_type: str,
        resource_id: str | None,
        outcome: str,
    ) -> None:
        db.execute(
            """INSERT INTO audit_events
               (occurred_at, actor_user_id, tenant_id, action, resource_type,
                resource_id, outcome)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                self._now(),
                actor_id,
                tenant_id,
                action,
                resource_type,
                resource_id,
                outcome,
            ),
        )

    def _cookie(self, token: str, max_age: int) -> str:
        secure = "; Secure" if self.cookie_secure else ""
        return (
            f"{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict"
            f"; Max-Age={max_age}{secure}"
        )

    @staticmethod
    def _session_token(headers: dict[str, str]) -> str | None:
        cookie = SimpleCookie()
        try:
            cookie.load(headers.get("cookie", ""))
        except CookieError:
            return None
        morsel = cookie.get(COOKIE_NAME)
        return morsel.value if morsel else None

    def _current_user(
        self, db: sqlite3.Connection, headers: dict[str, str]
    ) -> tuple[sqlite3.Row, str] | None:
        token = self._session_token(headers)
        if not token:
            return None
        row = db.execute(
            """SELECT users.id, users.username, users.tenant_id, sessions.token_hash
               FROM sessions JOIN users ON users.id = sessions.user_id
               WHERE sessions.token_hash = ? AND sessions.expires_at > ?""",
            (token_digest(token), int(time.time())),
        ).fetchone()
        return (row, token_digest(token)) if row else None

    @staticmethod
    def _json_body(body: bytes) -> dict:
        if len(body) > MAX_BODY_BYTES:
            raise ValueError("body_too_large")
        try:
            value = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("invalid_json") from None
        if not isinstance(value, dict):
            raise ValueError("invalid_json")
        return value

    @staticmethod
    def _response(status: int, data: dict | list, extra_headers=None):
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        }
        if extra_headers:
            headers.update(extra_headers)
        return status, json.dumps(data).encode("utf-8"), headers

    def _deny_cross_origin(self, headers: dict[str, str]) -> bool:
        origin = headers.get("origin")
        if not origin:
            return False
        host = headers.get("host", "")
        return origin not in (f"http://{host}", f"https://{host}")

    def handle(
        self, method: str, target: str, headers: dict[str, str], body: bytes
    ):
        headers = {key.lower(): value for key, value in headers.items()}
        path = urlsplit(target).path
        if method in ("POST", "PATCH", "DELETE") and self._deny_cross_origin(headers):
            return self._response(403, {"error": "cross_origin_request"})

        if path == "/api/login":
            if method != "POST":
                return self._response(405, {"error": "method_not_allowed"})
            return self._login(headers, body)

        with self._connect() as db:
            session = self._current_user(db, headers)
            if session is None:
                self._audit(
                    db, None, None, "authentication.required", "request", path, "denied"
                )
                return self._response(401, {"error": "authentication_required"})
            user, token_hash = session

            if path == "/api/logout":
                if method != "POST":
                    return self._response(405, {"error": "method_not_allowed"})
                db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                self._audit(
                    db, user["id"], user["tenant_id"], "session.logout",
                    "session", None, "success"
                )
                return self._response(
                    200,
                    {"ok": True},
                    {"Set-Cookie": self._cookie("", 0)},
                )

            if path == "/api/items":
                if method == "GET":
                    rows = db.execute(
                        """SELECT id, title, body, created_at, updated_at
                           FROM items WHERE tenant_id = ? ORDER BY id""",
                        (user["tenant_id"],),
                    ).fetchall()
                    self._audit(
                        db, user["id"], user["tenant_id"], "item.list",
                        "item", None, "success"
                    )
                    return self._response(200, [dict(row) for row in rows])
                if method == "POST":
                    try:
                        data = self._json_body(body)
                    except ValueError as exc:
                        return self._response(
                            413 if str(exc) == "body_too_large" else 400,
                            {"error": str(exc)},
                        )
                    if set(data) != {"title", "body"} or not all(
                        isinstance(data[field], str) and data[field].strip()
                        for field in ("title", "body")
                    ):
                        return self._response(400, {"error": "invalid_item"})
                    now = self._now()
                    cursor = db.execute(
                        """INSERT INTO items
                           (tenant_id, title, body, created_at, updated_at)
                           VALUES (?, ?, ?, ?, ?)""",
                        (
                            user["tenant_id"],
                            data["title"].strip(),
                            data["body"].strip(),
                            now,
                            now,
                        ),
                    )
                    item_id = str(cursor.lastrowid)
                    self._audit(
                        db, user["id"], user["tenant_id"], "item.create",
                        "item", item_id, "success"
                    )
                    return self._response(
                        201,
                        {
                            "id": cursor.lastrowid,
                            "title": data["title"].strip(),
                            "body": data["body"].strip(),
                            "created_at": now,
                            "updated_at": now,
                        },
                    )
                return self._response(405, {"error": "method_not_allowed"})

            match = re.fullmatch(r"/api/items/([0-9]+)", path)
            if match:
                item_id = match.group(1)
                if method not in ("GET", "PATCH", "DELETE"):
                    return self._response(405, {"error": "method_not_allowed"})
                # The tenant constraint belongs in every object lookup, not just a
                # later check: foreign and nonexistent IDs share the same response.
                item = db.execute(
                    """SELECT id, tenant_id, title, body, created_at, updated_at
                       FROM items WHERE id = ? AND tenant_id = ?""",
                    (item_id, user["tenant_id"]),
                ).fetchone()
                if item is None:
                    self._audit(
                        db, user["id"], user["tenant_id"], "item.access",
                        "item", item_id, "denied"
                    )
                    return self._response(404, {"error": "not_found"})
                if method == "GET":
                    self._audit(
                        db, user["id"], user["tenant_id"], "item.read",
                        "item", item_id, "success"
                    )
                    return self._response(200, dict(item))
                if method == "DELETE":
                    db.execute(
                        "DELETE FROM items WHERE id = ? AND tenant_id = ?",
                        (item_id, user["tenant_id"]),
                    )
                    self._audit(
                        db, user["id"], user["tenant_id"], "item.delete",
                        "item", item_id, "success"
                    )
                    return self._response(200, {"ok": True})
                try:
                    data = self._json_body(body)
                except ValueError as exc:
                    return self._response(
                        413 if str(exc) == "body_too_large" else 400,
                        {"error": str(exc)},
                    )
                if not data or not set(data).issubset({"title", "body"}) or not all(
                    isinstance(value, str) and value.strip()
                    for value in data.values()
                ):
                    return self._response(400, {"error": "invalid_item"})
                updated = {
                    "title": data.get("title", item["title"]).strip(),
                    "body": data.get("body", item["body"]).strip(),
                }
                now = self._now()
                db.execute(
                    """UPDATE items SET title = ?, body = ?, updated_at = ?
                       WHERE id = ? AND tenant_id = ?""",
                    (updated["title"], updated["body"], now, item_id, user["tenant_id"]),
                )
                self._audit(
                    db, user["id"], user["tenant_id"], "item.update",
                    "item", item_id, "success"
                )
                return self._response(
                    200, {**dict(item), **updated, "updated_at": now}
                )

            return self._response(404, {"error": "not_found"})

    def _login(self, headers: dict[str, str], body: bytes):
        try:
            data = self._json_body(body)
        except ValueError as exc:
            return self._response(
                413 if str(exc) == "body_too_large" else 400,
                {"error": str(exc)},
            )
        if set(data) != {"username", "password"} or not all(
            isinstance(data[field], str) for field in ("username", "password")
        ):
            return self._response(400, {"error": "invalid_credentials"})
        with self._connect() as db:
            user = db.execute(
                """SELECT id, username, tenant_id, password_salt, password_hash
                   FROM users WHERE username = ?""",
                (data["username"],),
            ).fetchone()
            salt = user["password_salt"] if user else bytes(16)
            expected_hash = user["password_hash"] if user else bytes(32)
            _, actual_hash = hash_password(data["password"], salt)
            valid = user is not None and hmac.compare_digest(actual_hash, expected_hash)
            if not valid:
                self._audit(
                    db, None, None, "session.login", "session", None, "denied"
                )
                return self._response(401, {"error": "invalid_credentials"})

            token = secrets.token_urlsafe(32)
            db.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))
            db.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
                (
                    token_digest(token),
                    user["id"],
                    int(time.time()) + SESSION_TTL_SECONDS,
                ),
            )
            self._audit(
                db, user["id"], user["tenant_id"], "session.login",
                "session", None, "success"
            )
            return self._response(
                200,
                {"user": user["username"], "tenant": user["tenant_id"]},
                {"Set-Cookie": self._cookie(token, SESSION_TTL_SECONDS)},
            )


def make_handler(app: ApiApplication):
    class RequestHandler(BaseHTTPRequestHandler):
        def _handle_request(self):
            length = self.headers.get("Content-Length", "0")
            try:
                length = int(length)
            except ValueError:
                length = -1
            if length < 0:
                status, payload, response_headers = app._response(
                    400, {"error": "invalid_content_length"}
                )
            elif length > MAX_BODY_BYTES:
                status, payload, response_headers = app._response(
                    413, {"error": "body_too_large"}
                )
            else:
                body = self.rfile.read(length) if length else b""
                status, payload, response_headers = app.handle(
                    self.command,
                    self.path,
                    {key: value for key, value in self.headers.items()},
                    body,
                )
            self.send_response(status)
            for key, value in response_headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = _handle_request
        do_POST = _handle_request
        do_PATCH = _handle_request
        do_DELETE = _handle_request

        def log_message(self, _format, *_args):
            return

    return RequestHandler


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true", help="seed disposable demo data")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    database_path = Path(os.environ.get("API_DB_PATH", "api.sqlite3"))
    cookie_secure = os.environ.get("COOKIE_SECURE", "1") != "0"
    app = ApiApplication(database_path, cookie_secure=cookie_secure)
    if args.demo:
        app.seed_demo()
        print(f"Seeded disposable demo data in {database_path.resolve()}")
    server = ThreadingHTTPServer((args.host, args.port), make_handler(app))
    print(f"Listening on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping API")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
