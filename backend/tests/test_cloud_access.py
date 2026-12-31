"""Cloud access authentication, WebSocket, and security tests."""

import base64
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from alpha_harness import updates
from alpha_harness.cloud_access import (
    ACCESS_COOKIE_NAME,
    MAX_FAILED_GLOBAL,
    MAX_FAILED_PER_IP,
    LoginRateLimiter,
    access_credentials,
    authorized,
    cloud_mode,
    issue_session_token,
    verify_session_token,
)
from alpha_harness.main import WEB, create_app


class CloudAccessTests(unittest.TestCase):
    def test_local_install_does_not_require_website_credentials(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(cloud_mode())
            self.assertIsNone(access_credentials())
            self.assertTrue(authorized({}))

    def test_cloud_mode_fails_closed_without_both_credentials(self) -> None:
        with (
            patch.dict(os.environ, {"ALPHA_HARNESS_CLOUD": "1"}, clear=True),
            self.assertRaisesRegex(RuntimeError, "not both configured"),
        ):
            access_credentials()

    def test_valid_basic_credentials_are_accepted(self) -> None:
        token = base64.b64encode(b"hardik:correct horse battery staple").decode("ascii")
        env = {
            "ALPHA_HARNESS_CLOUD": "1",
            "ALPHA_HARNESS_ACCESS_USERNAME": "hardik",
            "ALPHA_HARNESS_ACCESS_PASSWORD": "correct horse battery staple",
        }
        with patch.dict(os.environ, env, clear=True):
            self.assertTrue(authorized({"authorization": f"Basic {token}"}))

    def test_invalid_and_missing_credentials_are_rejected(self) -> None:
        env = {
            "ALPHA_HARNESS_CLOUD": "1",
            "ALPHA_HARNESS_ACCESS_USERNAME": "hardik",
            "ALPHA_HARNESS_ACCESS_PASSWORD": "right-password",
        }
        wrong = base64.b64encode(b"hardik:wrong-password").decode("ascii")
        with patch.dict(os.environ, env, clear=True):
            self.assertFalse(authorized({}))
            self.assertFalse(authorized({"authorization": f"Basic {wrong}"}))
            self.assertFalse(authorized({"authorization": "Bearer not-basic"}))

    def test_username_cannot_contain_basic_auth_separator(self) -> None:
        env = {
            "ALPHA_HARNESS_CLOUD": "1",
            "ALPHA_HARNESS_ACCESS_USERNAME": "bad:name",
            "ALPHA_HARNESS_ACCESS_PASSWORD": "password",
        }
        with (
            patch.dict(os.environ, env, clear=True),
            self.assertRaisesRegex(RuntimeError, "must not contain a colon"),
        ):
            access_credentials()

    def test_signed_cookie_round_trip_expiry_and_password_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            data_dir = Path(folder)
            token = issue_session_token(
                "hardik", "right-password", data_dir=data_dir, ttl_seconds=60, now=1000
            )
            self.assertTrue(
                verify_session_token(
                    token, ("hardik", "right-password"), data_dir=data_dir, now=1030
                )
            )
            self.assertFalse(
                verify_session_token(
                    token, ("hardik", "right-password"), data_dir=data_dir, now=1060
                )
            )
            self.assertFalse(
                verify_session_token(
                    token, ("hardik", "rotated-password"), data_dir=data_dir, now=1030
                )
            )
            self.assertFalse(
                verify_session_token(
                    f"{token}tampered", ("hardik", "right-password"), data_dir=data_dir, now=1030
                )
            )

    def test_rate_limiter_per_ip_and_global(self) -> None:
        limiter = LoginRateLimiter()
        for idx in range(MAX_FAILED_PER_IP - 1):
            self.assertIsNone(limiter.record_failure("1.2.3.4", now=100.0 + idx))
        retry = limiter.record_failure("1.2.3.4", now=105.0)
        self.assertIsNotNone(retry)
        self.assertIsNotNone(limiter.check("1.2.3.4", now=106.0))
        limiter.reset("1.2.3.4")
        self.assertIsNone(limiter.check("1.2.3.4", now=106.0))

        for idx in range(MAX_FAILED_GLOBAL):
            limiter.record_failure(f"10.0.0.{idx}", now=200.0)
        self.assertIsNotNone(limiter.check("10.0.9.9", now=201.0))


class CloudAppIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)
        self._orig_auto = updates.auto_install
        self._orig_hours = updates.check_hours
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("ALPHA_HARNESS_") and not key.startswith("RENDER")
        }
        env.update(
            {
                "ALPHA_HARNESS_CLOUD": "1",
                "ALPHA_HARNESS_DATA_DIR": str(self.data_dir),
                "ALPHA_HARNESS_ACCESS_USERNAME": "hardik",
                "ALPHA_HARNESS_ACCESS_PASSWORD": "very-secret-test-password",
                "ALPHA_HARNESS_ALLOWED_HOSTS": "alpha-harness.onrender.com",
                "ALPHA_HARNESS_ALLOWED_ORIGINS": "https://alpha-harness.onrender.com",
            }
        )
        self._patch = patch.dict(os.environ, env, clear=True)
        self._patch.start()

    def tearDown(self) -> None:
        updates.auto_install = self._orig_auto
        updates.check_hours = self._orig_hours
        self._patch.stop()
        self._tmp.cleanup()

    def test_http_https_auth_websocket_and_cloud_safeguards(self) -> None:
        app = create_app()
        with TestClient(app, base_url="https://alpha-harness.onrender.com") as client:
            # 1. Healthz is unauthenticated and minimal.
            healthz = client.get("/healthz")
            self.assertEqual(healthz.status_code, 200)
            self.assertEqual(healthz.json(), {"ok": True})
            self.assertEqual(healthz.headers.get("cache-control"), "no-store")

            # 2. Untrusted Host header is refused.
            bad_host = client.get("/healthz", headers={"Host": "evil.example"})
            self.assertEqual(bad_host.status_code, 400)

            # 3. Plain HTTP via proxy is redirected on GET and rejected on writes.
            plain_get = client.get(
                "/", headers={"X-Forwarded-Proto": "http"}, follow_redirects=False
            )
            self.assertEqual(plain_get.status_code, 308)
            self.assertTrue((plain_get.headers.get("location") or "").startswith("https://"))

            plain_post = client.post(
                "/_access/login",
                headers={"X-Forwarded-Proto": "http", "X-Harness-Client": "1"},
                json={"username": "hardik", "password": "wrong"},
            )
            self.assertEqual(plain_post.status_code, 403)

            # 4. Unauthenticated browser page gets 401 HTML gate without Basic challenge.
            anon_page = client.get("/", headers={"Accept": "text/html"})
            self.assertEqual(anon_page.status_code, 401)
            self.assertNotIn("www-authenticate", anon_page.headers)
            self.assertIn("Private Access", anon_page.text)
            self.assertEqual(anon_page.headers.get("x-frame-options"), "DENY")
            self.assertEqual(anon_page.headers.get("x-content-type-options"), "nosniff")
            self.assertIn("max-age=", anon_page.headers.get("strict-transport-security", ""))

            # 5. Unauthenticated API gets 401 JSON.
            anon_api = client.get("/api/health")
            self.assertEqual(anon_api.status_code, 401)
            self.assertEqual(anon_api.json()["detail"]["code"], "private_access_required")

            # 6. Unauthenticated WebSocket is refused.
            with (
                self.assertRaises(WebSocketDisconnect),
                client.websocket_connect(
                    "wss://alpha-harness.onrender.com/ws",
                    headers={"Origin": "https://alpha-harness.onrender.com"},
                ),
            ):
                pass

            # 7. Wrong credentials trigger 401 then 429 rate limit.
            for idx in range(MAX_FAILED_PER_IP - 1):
                resp = client.post(
                    "/_access/login",
                    headers={"X-Harness-Client": "1"},
                    json={"username": "hardik", "password": f"wrong-{idx}"},
                )
                self.assertEqual(resp.status_code, 401)
            locked = client.post(
                "/_access/login",
                headers={"X-Harness-Client": "1"},
                json={"username": "hardik", "password": "wrong-final"},
            )
            self.assertEqual(locked.status_code, 429)
            self.assertIn("retry-after", locked.headers)

            # Reset limiter for valid login test.
            app.state.access_limiter.reset("testclient")

            # 8. Valid login issues HttpOnly, Secure, SameSite=lax cookie.
            login_ok = client.post(
                "/_access/login",
                headers={"X-Harness-Client": "1"},
                json={"username": "hardik", "password": "very-secret-test-password"},
            )
            self.assertEqual(login_ok.status_code, 200)
            self.assertIn(ACCESS_COOKIE_NAME, login_ok.cookies)
            set_cookie = login_ok.headers.get("set-cookie", "").lower()
            self.assertIn("httponly", set_cookie)
            self.assertIn("secure", set_cookie)
            self.assertIn("samesite=lax", set_cookie)

            # 9. Authenticated API works and uses configured data_dir.
            health = client.get("/api/health")
            self.assertEqual(health.status_code, 200)
            self.assertEqual(Path(health.json()["dataDir"]).resolve(), self.data_dir.resolve())

            # 10. Authenticated WebSocket rejects wrong Origin, accepts HTTPS Origin.
            with (
                self.assertRaises(WebSocketDisconnect),
                client.websocket_connect(
                    "wss://alpha-harness.onrender.com/ws",
                    headers={"Origin": "https://evil.example"},
                ),
            ):
                pass

            with client.websocket_connect(
                "wss://alpha-harness.onrender.com/ws",
                headers={"Origin": "https://alpha-harness.onrender.com"},
            ) as ws:
                msg = ws.receive_json()
                self.assertEqual(msg["topic"], "session")

            # 11. Desktop-only endpoints refuse cleanly in cloud mode.
            self.assertEqual(
                client.post("/api/quit", headers={"X-Harness-Client": "1"}).status_code, 409
            )
            self.assertEqual(
                client.post("/api/update", headers={"X-Harness-Client": "1"}).status_code, 409
            )
            self.assertEqual(
                client.post(
                    "/api/diagnostics/export", headers={"X-Harness-Client": "1"}
                ).status_code,
                409,
            )

            # 12. Preferences update cannot re-enable desktop self-updater in cloud mode.
            prefs = client.get("/api/preferences").json()
            prefs["autoUpdate"] = True
            prefs["updateCheckHours"] = 1
            put_prefs = client.put(
                "/api/preferences", headers={"X-Harness-Client": "1"}, json=prefs
            )
            self.assertEqual(put_prefs.status_code, 200)
            self.assertFalse(updates.auto_install)
            self.assertEqual(updates.check_hours, 0)

            # 12b. When built frontend assets exist, every SPA route serves index.html.
            if (WEB / "index.html").is_file():
                for route in (
                    "/dashboard",
                    "/matrix",
                    "/data",
                    "/labs/search",
                    "/labs/template",
                    "/labs/evolution",
                    "/labs/power-pool",
                    "/labs/remix",
                    "/labs/super-alpha",
                    "/tools/settings-sampler",
                    "/tasks",
                    "/pool/stored",
                    "/portfolio",
                    "/pyramids",
                    "/sync",
                    "/ai/providers",
                ):
                    page = client.get(route, headers={"Accept": "text/html"})
                    self.assertEqual(page.status_code, 200, route)
                    self.assertIn('<div id="root"></div>', page.text, route)

            # 13. Logout invalidates browser cookie session.
            logout = client.post("/_access/logout", headers={"X-Harness-Client": "1"})
            self.assertEqual(logout.status_code, 200)
            after_logout = client.get("/api/health")
            self.assertEqual(after_logout.status_code, 401)


if __name__ == "__main__":
    unittest.main()
