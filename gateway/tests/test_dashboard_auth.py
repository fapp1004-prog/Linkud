"""대시보드 관리자 로그인: 비밀번호가 설정되면 로그인 전에는 화면·API·승인 모두 막힌다."""
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from gateway import dashboard
from gateway.admin_auth import AdminAuth
from gateway.cache import TrustStore


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class DashboardAuthTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        keys = ("LINKUD_AUDIT", "LINKUD_DEV_CHECKERS", "LINKUD_DB", "LINKUD_ADMIN_PASSWORD", "LINKUD_RATE_ADMIN")
        self.old_env = {k: os.environ.get(k) for k in keys}
        os.environ.update(LINKUD_AUDIT=str(Path(self.tmp.name) / "a.jsonl"), LINKUD_DB=str(Path(self.tmp.name) / "t.db"),
                          LINKUD_DEV_CHECKERS="1", LINKUD_ADMIN_PASSWORD="pw-test-123")
        dashboard.Handler.store = TrustStore()
        dashboard.Handler.auth = AdminAuth()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.opener = urllib.request.build_opener(NoRedirect)

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        for k, v in self.old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def req(self, method, path, data=None, headers=None):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        h = {"Content-Type": "application/x-www-form-urlencoded"} if data is not None else {}
        h.update(headers or {})
        try:
            r = self.opener.open(urllib.request.Request(self.base + path, body, h, method=method), timeout=10)
            return r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def test_blocked_until_login(self):
        code, headers, _ = self.req("GET", "/")
        self.assertEqual(code, 303)
        self.assertEqual(headers["Location"], "/login")
        self.assertEqual(self.req("GET", "/api/status")[0], 401)
        self.assertEqual(self.req("GET", "/dev.csv")[0], 401)
        self.assertEqual(self.req("POST", "/api/approve", None, {"Content-Type": "application/json"})[0], 401)
        code, headers, body = self.req("GET", "/login")
        self.assertEqual(code, 200)
        self.assertIn("관리자 비밀번호".encode(), body)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])

    def test_login_logout_flow(self):
        self.assertEqual(self.req("POST", "/login", {"password": "wrong"})[0], 403)
        code, headers, _ = self.req("POST", "/login", {"password": "pw-test-123"}, {"X-Forwarded-Proto": "https"})
        self.assertEqual(code, 303)
        cookie = headers["Set-Cookie"]
        for flag in ("HttpOnly", "SameSite=Strict", "Secure", "Path=/"):
            self.assertIn(flag, cookie)
        jar = {"Cookie": cookie.split(";")[0]}
        self.assertEqual(self.req("GET", "/api/status", headers=jar)[0], 200)
        self.assertEqual(self.req("POST", "/logout", headers=jar)[0], 303)
        self.assertEqual(self.req("GET", "/api/status", headers=jar)[0], 401)      # 로그아웃한 세션은 무효
        self.assertEqual(self.req("GET", "/api/status", headers={"Cookie": "lk_admin=forged"})[0], 401)

    def test_wrong_password_lockout(self):
        os.environ["LINKUD_RATE_ADMIN"] = "2/600"
        self.assertEqual(self.req("POST", "/login", {"password": "a"})[0], 403)
        self.assertEqual(self.req("POST", "/login", {"password": "b"})[0], 403)
        code, headers, _ = self.req("POST", "/login", {"password": "pw-test-123"})
        self.assertEqual(code, 429)                                 # 잠긴 동안은 맞는 비밀번호도 거절
        self.assertIn("Retry-After", headers)

    def test_no_password_means_open_local(self):
        os.environ.pop("LINKUD_ADMIN_PASSWORD")
        self.assertEqual(self.req("GET", "/api/status")[0], 200)


if __name__ == "__main__":
    unittest.main()
