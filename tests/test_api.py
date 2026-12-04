import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from http.server import ThreadingHTTPServer

from app import ApiApplication, DEMO_USERS, make_handler


class ApiSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.app = ApiApplication(Path(cls.temp_dir.name) / "test.sqlite3")
        cls.app.seed_demo()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.app))
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.address = cls.server.server_address

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()
        cls.temp_dir.cleanup()

    def request(self, method, path, *, token=None, data=None, headers=None):
        connection = http.client.HTTPConnection(*self.address)
        request_headers = dict(headers or {})
        body = None
        if data is not None:
            body = json.dumps(data)
            request_headers["Content-Type"] = "application/json"
        if token:
            request_headers["Cookie"] = f"sid={token}"
        connection.request(method, path, body=body, headers=request_headers)
        response = connection.getresponse()
        result = response.status, json.loads(response.read()), dict(response.getheaders())
        connection.close()
        return result

    def login(self, username):
        _tenant, password = DEMO_USERS[username]
        status, body, headers = self.request(
            "POST", "/api/login", data={"username": username, "password": password}
        )
        self.assertEqual(status, 200)
        cookie = headers["Set-Cookie"]
        token = cookie.split(";", 1)[0].split("=", 1)[1]
        return token, cookie, body

    def item_id_for(self, username, token):
        _status, items, _headers = self.request("GET", "/api/items", token=token)
        title, _body = {
            "alice": ("Red team's roadmap", "Private planning notes for tenant red."),
            "bob": ("Blue team's inventory", "Private inventory notes for tenant blue."),
        }[username]
        return next(item["id"] for item in items if item["title"] == title)

    def test_login_sets_hardened_cookie_and_reports_authenticated_tenant(self):
        token, cookie, body = self.login("alice")
        self.assertTrue(token)
        self.assertEqual(body, {"user": "alice", "tenant": "tenant-red"})
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertIn("Secure", cookie)
        self.assertIn("Path=/", cookie)

    def test_login_rotates_and_persists_only_a_digest_of_the_session(self):
        first_token, _cookie, _body = self.login("alice")
        second_token, _cookie, _body = self.login("alice")
        self.assertNotEqual(first_token, second_token)
        with self.app._connect() as db:
            sessions = db.execute(
                """SELECT sessions.token_hash FROM sessions
                   JOIN users ON users.id = sessions.user_id
                   WHERE users.username = 'alice'"""
            ).fetchall()
        self.assertEqual(len(sessions), 1)
        self.assertNotEqual(sessions[0]["token_hash"], second_token)

    def test_list_and_create_are_scoped_to_session_tenant(self):
        alice_token, _cookie, _body = self.login("alice")
        bob_token, _cookie, _body = self.login("bob")
        status, alice_items, _headers = self.request(
            "GET", "/api/items", token=alice_token
        )
        self.assertEqual(status, 200)
        self.assertTrue(alice_items)
        self.assertTrue(all(item["title"] != "Blue team's inventory" for item in alice_items))

        status, created, _headers = self.request(
            "POST",
            "/api/items",
            token=alice_token,
            data={"title": "Alice note", "body": "Tenant-red only"},
        )
        self.assertEqual(status, 201)
        self.assertEqual(created["title"], "Alice note")
        status, bob_items, _headers = self.request(
            "GET", "/api/items", token=bob_token
        )
        self.assertEqual(status, 200)
        self.assertNotIn(created["id"], [item["id"] for item in bob_items])

    def test_owner_can_read_update_and_delete_own_item(self):
        token, _cookie, _body = self.login("alice")
        item_id = self.item_id_for("alice", token)
        status, item, _headers = self.request(
            "PATCH",
            f"/api/items/{item_id}",
            token=token,
            data={"title": "Updated by owner"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(item["title"], "Updated by owner")
        status, body, _headers = self.request(
            "DELETE", f"/api/items/{item_id}", token=token
        )
        self.assertEqual((status, body), (200, {"ok": True}))
        status, body, _headers = self.request(
            "GET", f"/api/items/{item_id}", token=token
        )
        self.assertEqual((status, body), (404, {"error": "not_found"}))

    def test_cross_tenant_read_update_and_delete_are_denied_and_audited(self):
        alice_token, _cookie, _body = self.login("alice")
        bob_token, _cookie, _body = self.login("bob")
        bob_item_id = self.item_id_for("bob", bob_token)

        status, body, _headers = self.request(
            "GET", f"/api/items/{bob_item_id}", token=alice_token
        )
        self.assertEqual((status, body), (404, {"error": "not_found"}))
        status, body, _headers = self.request(
            "PATCH",
            f"/api/items/{bob_item_id}",
            token=alice_token,
            data={"title": "stolen"},
        )
        self.assertEqual((status, body), (404, {"error": "not_found"}))
        status, body, _headers = self.request(
            "DELETE", f"/api/items/{bob_item_id}", token=alice_token
        )
        self.assertEqual((status, body), (404, {"error": "not_found"}))

        status, item, _headers = self.request(
            "GET", f"/api/items/{bob_item_id}", token=bob_token
        )
        self.assertEqual(status, 200)
        self.assertEqual(item["title"], "Blue team's inventory")
        with self.app._connect() as db:
            denied = db.execute(
                """SELECT COUNT(*) FROM audit_events
                   WHERE tenant_id = 'tenant-red' AND resource_id = ?
                     AND action = 'item.access' AND outcome = 'denied'""",
                (str(bob_item_id),),
            ).fetchone()[0]
        self.assertEqual(denied, 3)

    def test_logout_revokes_session(self):
        token, _cookie, _body = self.login("alice")
        status, _body, headers = self.request("POST", "/api/logout", token=token)
        self.assertEqual(status, 200)
        self.assertIn("Max-Age=0", headers["Set-Cookie"])
        status, body, _headers = self.request("GET", "/api/items", token=token)
        self.assertEqual((status, body), (401, {"error": "authentication_required"}))

    def test_authentication_and_cross_origin_requests_are_rejected(self):
        status, body, _headers = self.request("GET", "/api/items")
        self.assertEqual((status, body), (401, {"error": "authentication_required"}))
        token, _cookie, _body = self.login("alice")
        status, body, _headers = self.request(
            "POST",
            "/api/items",
            token=token,
            data={"title": "forbidden", "body": "cross-site"},
            headers={"Origin": "https://attacker.example"},
        )
        self.assertEqual((status, body), (403, {"error": "cross_origin_request"}))

    def test_client_cannot_choose_tenant_or_assign_foreign_owner(self):
        token, _cookie, _body = self.login("alice")
        status, body, _headers = self.request(
            "POST",
            "/api/items",
            token=token,
            data={
                "tenant_id": "tenant-blue",
                "title": "forged",
                "body": "foreign tenant",
            },
        )
        self.assertEqual((status, body), (400, {"error": "invalid_item"}))


if __name__ == "__main__":
    unittest.main()
