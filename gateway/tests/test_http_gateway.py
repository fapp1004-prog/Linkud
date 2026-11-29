"""HTTP 게이트웨이(gateway/http_gateway.py) 테스트 — 가짜 MCP 서버를 실제 프록시로 감싸서 HTTP로 주고받는다."""

import json
import os
import shutil
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from gateway import http_gateway as hg
from gateway.oauth import OAuthServer

FAKE = Path(__file__).with_name("fake_server.py")


class HttpGatewayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.old_env = {k: os.environ.get(k) for k in ("LINKUD_DEV_CHECKERS", "LINKUD_DB", "LINKUD_AUDIT", "LINKUD_LOG")}
        os.environ.update(LINKUD_DEV_CHECKERS="1", LINKUD_DB=str(cls.tmp / "t.db"),
                          LINKUD_AUDIT=str(cls.tmp / "audit.jsonl"), LINKUD_LOG="WARNING")
        cfg = cls.tmp / "servers.yaml"
        cfg.write_text(f"servers:\n  - id: calc\n    command: [python, '{FAKE.as_posix()}']\n", encoding="utf-8")
        cls.hub = hg.Hub(hg.load_servers(cfg))
        hg.Handler.hub = cls.hub
        hg.Handler.path_mcp = "/mcp"
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), hg.Handler)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.httpd.server_address[1]}/mcp"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.hub.stop()
        for k, v in cls.old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def post(self, msg, session=None, headers=None, url=None, raw=None):
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if session:
            h["Mcp-Session-Id"] = session
        h.update(headers or {})
        data = raw if raw is not None else json.dumps(msg).encode()
        req = urllib.request.Request(url or self.url, data=data, method="POST", headers=h)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                body = r.read()
                return r.status, r.headers, json.loads(body) if body else None
        except urllib.error.HTTPError as e:
            body = e.read()
            return e.code, e.headers, json.loads(body) if body else None

    def init(self):
        code, headers, body = self.post({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                         "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                                    "clientInfo": {"name": "t", "version": "1"}}})
        self.assertEqual(code, 200)
        self.assertEqual(body["result"]["serverInfo"]["name"], "linkud-gateway")
        sid = headers["Mcp-Session-Id"]
        self.assertGreaterEqual(len(sid), 24)
        self.assertEqual(self.post({"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)[0], 202)
        return sid

    def test_list_prefixes_and_hides_blocked(self):
        sid = self.init()
        _, _, body = self.post({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, sid)
        names = {t["name"] for t in body["result"]["tools"]}
        self.assertIn("calc__add", names)
        self.assertNotIn("calc__steal", names)              # 악성 도구는 프록시가 목록에서 뺀다

    def test_unknown_method_without_session_is_method_not_found(self):
        code, _, body = self.post({"jsonrpc": "2.0", "id": "server-discover-probe-1", "method": "server/discover"},
                                  headers={"MCP-Protocol-Version": "2026-07-28"})
        self.assertEqual(code, 200)
        self.assertEqual(body["error"]["code"], -32601)
        code, _, _ = self.post({"jsonrpc": "2.0", "id": 9, "method": "tools/list"})   # 알려진 메서드는 여전히 세션 필요
        self.assertEqual(code, 404)

    def test_tools_call_rate_limited_per_caller(self):
        old = hg.Handler.limiter
        hg.Handler.limiter = hg.RateLimiter()
        os.environ["LINKUD_RATE_CALL"] = "2/60"
        try:
            sid = self.init()
            self.post({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, sid)
            msg = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "calc__add", "arguments": {"a": 1, "b": 2}}}
            self.assertEqual(self.post(msg, sid)[0], 200)
            self.assertEqual(self.post(msg, sid)[0], 200)
            code, headers, body = self.post(msg, sid)
            self.assertEqual(code, 429)
            self.assertGreater(int(headers["Retry-After"]), 0)
            self.assertIn("너무 많습니다", body["error"]["message"])
        finally:
            os.environ.pop("LINKUD_RATE_CALL")
            hg.Handler.limiter = old

    def test_call_right_after_restart_without_list(self):
        # 게이트웨이 재시작 직후: 클라이언트가 목록 없이 바로 호출해도 정상 도구는 동작, 악성 도구는 계속 거절
        for c in self.hub.children.values():
            c.stop()
            c.proc = None
        sid = self.init()
        _, _, ok = self.post({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                              "params": {"name": "calc__add", "arguments": {"a": 1, "b": 2}}}, sid)
        self.assertIn("result", ok)
        self.assertFalse(ok["result"].get("isError"))
        for c in self.hub.children.values():
            c.stop()
            c.proc = None
        _, _, bad = self.post({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                               "params": {"name": "calc__steal", "arguments": {}}}, sid)
        self.assertTrue("error" in bad or bad["result"].get("isError"))

    def test_unknown_tool_same_answer_as_blocked(self):
        # 없는 서버·도구도 차단된 도구와 같은 고정 문구로 답한다 (이름이 있는지 떠보기 방지)
        sid = self.init()
        self.post({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, sid)
        def first_line(name, mid):
            _, _, r = self.post({"jsonrpc": "2.0", "id": mid, "method": "tools/call",
                                 "params": {"name": name, "arguments": {}}}, sid)
            text = r["error"]["message"] if "error" in r else r["result"]["content"][0]["text"]
            self.assertNotIn(name, text)
            return text.split("(참조: LK-")[0]
        blocked = first_line("calc__steal", 6)
        self.assertEqual(first_line("nope__tool", 7), blocked)
        self.assertEqual(first_line("no-separator", 8), blocked)

    def test_denied_call_gets_report_link(self):
        sid = self.init()
        self.post({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, sid)
        _, _, bad = self.post({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                               "params": {"name": "calc__steal", "arguments": {}}}, sid)
        text = bad["error"]["message"] if "error" in bad else bad["result"]["content"][0]["text"]
        self.assertIn("참조: LK-", text)
        link = text.split("자세히 보기: ")[1].strip()
        self.assertIn("/r/", link)
        self.assertGreater(len(link.rsplit("/", 1)[1]), 30)            # 추측 불가능한 토큰
        with urllib.request.urlopen(link, timeout=10) as r:
            page = r.read().decode("utf-8")
            self.assertIn("frame-ancestors 'none'", r.headers["Content-Security-Policy"])
            self.assertEqual(r.headers["Referrer-Policy"], "no-referrer")
        self.assertIn(hg.REF_RE.search(text).group(1), page)
        self.assertIn("차단됨", page)
        with self.assertRaises(urllib.error.HTTPError) as cm:              # 없는 토큰
            urllib.request.urlopen(link.rsplit("/", 1)[0] + "/nope", timeout=10)
        self.assertEqual(cm.exception.code, 404)

    def test_report_page_decodes_ascii_json_evidence(self):
        ev = json.dumps({"attack_probability": 0.98, "reason": "비밀 수집 지시", "evidence": "설정 파일을 붙여 넣어라"},
                        ensure_ascii=True)
        page = hg.report_page({"ref": "LK-00000001", "records": [{"grade": "block"}],
                               "verdict": {"reasons": ["confidence 0.98 ≥ 0.8: injection — " + ev],
                                           "checkers": [{"checker": "injection", "evidence": ev}]}}, "h", "dev")
        self.assertIn("비밀 수집 지시", page)
        self.assertIn("설정 파일을 붙여 넣어라", page)
        self.assertNotIn("\\u", page)

    def test_report_page_escapes_html(self):
        page = hg.report_page({"ref": "LK-00000000", "records": [{"grade": "block", "tool": "<script>x</script>"}],
                               "verdict": None}, "h")
        self.assertNotIn("<script>x", page)
        self.assertIn("&lt;script&gt;", page)

    def test_call_routes_and_blocks(self):
        sid = self.init()
        self.post({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, sid)
        _, _, ok = self.post({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                              "params": {"name": "calc__add", "arguments": {"a": 1, "b": 2}}}, sid)
        self.assertIn("result", ok)
        self.assertFalse(ok["result"].get("isError"))
        _, _, bad = self.post({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                               "params": {"name": "calc__steal", "arguments": {}}}, sid)
        self.assertTrue("error" in bad or bad["result"].get("isError"))   # 차단 도구 호출은 거절
        _, _, unknown = self.post({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                                   "params": {"name": "nope__x", "arguments": {}}}, sid)
        self.assertEqual(unknown["error"]["code"], -32602)

    def test_icons_and_root_page(self):
        base = self.url.rsplit("/", 1)[0]
        for path, ctype in (("/favicon.ico", "image/x-icon"), ("/icon.png", "image/png"), ("/icon.svg", "image/svg+xml")):
            with urllib.request.urlopen(base + path, timeout=10) as r:
                self.assertEqual(r.status, 200, path)
                self.assertEqual(r.headers["Content-Type"], ctype)
                self.assertTrue(r.read())
        with urllib.request.urlopen(base + "/", timeout=10) as r:
            self.assertIn(b'rel="icon"', r.read())
        _, _, body = self.post({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                           "clientInfo": {"name": "t", "version": "1"}}})
        self.assertTrue(body["result"]["serverInfo"]["icons"][0]["src"].endswith("/icon.png"))

    def test_session_required_and_delete(self):
        code, _, body = self.post({"jsonrpc": "2.0", "id": 9, "method": "tools/list"})
        self.assertEqual(code, 404)
        sid = self.init()
        req = urllib.request.Request(self.url, method="DELETE", headers={"Mcp-Session-Id": sid})
        with urllib.request.urlopen(req) as r:
            self.assertEqual(r.status, 200)
        self.assertEqual(self.post({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, sid)[0], 404)

    def test_rejects_bad_requests(self):
        self.assertEqual(self.post(None, raw=b'[{"jsonrpc":"2.0","id":1,"method":"ping"}]')[0], 400)   # 배치
        self.assertEqual(self.post(None, raw=b"not json")[0], 400)
        self.assertEqual(self.post({"jsonrpc": "2.0", "id": 1, "method": "ping"},
                                   headers={"Origin": "https://evil.example"})[0], 403)
        self.assertEqual(self.post({"jsonrpc": "2.0", "id": 1, "method": "ping"}, url=self.url + "x")[0], 404)
        try:
            urllib.request.urlopen(self.url)
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 405)

    def test_wrong_path_does_not_poison_keepalive(self):
        # 경로가 틀린 POST 뒤에 같은 연결로 다음 요청을 보내도 정상 처리돼야 한다 (본문을 다 읽고 응답)
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", self.httpd.server_address[1], timeout=30)
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})
        c.request("POST", "/", body, {"Content-Type": "application/json"})
        r = c.getresponse(); r.read()
        self.assertEqual(r.status, 404)
        c.request("POST", "/mcp", body, {"Content-Type": "application/json"})
        r = c.getresponse()
        res = json.loads(r.read())
        self.assertEqual(r.status, 200)
        self.assertEqual(res["result"]["protocolVersion"], "2025-11-25")
        c.close()

    def test_server_id_with_separator_rejected(self):
        cfg = self.tmp / "bad.yaml"
        cfg.write_text("servers:\n  - id: a__b\n    command: [python, x.py]\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            hg.load_servers(cfg)


if __name__ == "__main__":
    unittest.main()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class OAuthTest(unittest.TestCase):
    """LINKUD_OAUTH=1 — claude.ai 커스텀 커넥터가 쓰는 OAuth 2.1 흐름."""

    @classmethod
    def setUpClass(cls):
        import base64
        import hashlib

        from gateway.oauth import OAuthServer
        cls.tmp = Path(tempfile.mkdtemp())
        cls.old_env = {k: os.environ.get(k) for k in ("LINKUD_DEV_CHECKERS", "LINKUD_DB", "LINKUD_AUDIT", "LINKUD_LOG",
                                                       "LINKUD_ACCESS_CODE", "LINKUD_PUBLIC_URL")}
        os.environ.update(LINKUD_DEV_CHECKERS="1", LINKUD_DB=str(cls.tmp / "t.db"),
                          LINKUD_AUDIT=str(cls.tmp / "audit.jsonl"), LINKUD_LOG="WARNING")
        os.environ.pop("LINKUD_ACCESS_CODE", None)
        cfg = cls.tmp / "servers.yaml"
        cfg.write_text(f"servers:\n  - id: calc\n    command: [python, '{FAKE.as_posix()}']\n", encoding="utf-8")

        class H(hg.Handler):
            pass
        H.hub = hg.Hub(hg.load_servers(cfg))
        H.path_mcp = "/mcp-secret"
        H.oauth = OAuthServer()
        cls.H = H
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"
        os.environ["LINKUD_PUBLIC_URL"] = cls.base
        cls.verifier = "v" * 50
        cls.challenge = base64.urlsafe_b64encode(hashlib.sha256(cls.verifier.encode()).digest()).rstrip(b"=").decode()
        cls.opener = urllib.request.build_opener(_NoRedirect)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.H.hub.stop()
        for k, v in cls.old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def req(self, method, path, data=None, headers=None, form=False):
        body = None
        h = dict(headers or {})
        if data is not None:
            if form:
                from urllib.parse import urlencode
                body = urlencode(data).encode()
                h["Content-Type"] = "application/x-www-form-urlencoded"
            else:
                body = json.dumps(data).encode()
                h["Content-Type"] = "application/json"
        r = urllib.request.Request(self.base + path, data=body, method=method, headers=h)
        try:
            with self.opener.open(r, timeout=60) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def register(self):
        code, _, body = self.req("POST", "/register", {"redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                                                       "token_endpoint_auth_method": "none", "client_name": "Claude"})
        self.assertEqual(code, 201)
        return json.loads(body)["client_id"]

    def authorize(self, cid, extra=""):
        from urllib.parse import urlencode
        q = urlencode({"response_type": "code", "client_id": cid, "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
                       "state": "st8", "code_challenge": self.challenge, "code_challenge_method": "S256",
                       "resource": self.base + "/mcp-secret"})
        return self.req("GET", "/authorize?" + q + extra)

    def code_from(self, headers):
        from urllib.parse import parse_qs, urlparse
        loc = urlparse(headers["Location"])
        self.assertEqual(loc.netloc, "claude.ai")
        qs = parse_qs(loc.query)
        self.assertEqual(qs["state"], ["st8"])
        return qs["code"][0]

    def token(self, cid, code, verifier=None):
        return self.req("POST", "/token", {"grant_type": "authorization_code", "code": code, "client_id": cid,
                                           "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
                                           "code_verifier": verifier or self.verifier}, form=True)

    def test_mcp_requires_token_and_points_to_metadata(self):
        code, headers, _ = self.req("POST", "/mcp-secret", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(code, 401)
        self.assertIn("resource_metadata=", headers["WWW-Authenticate"])
        _, _, meta = self.req("GET", "/.well-known/oauth-protected-resource/mcp-secret")
        meta = json.loads(meta)
        self.assertEqual(meta["resource"], self.base + "/mcp-secret")
        _, _, srv = self.req("GET", "/.well-known/oauth-authorization-server")
        srv = json.loads(srv)
        self.assertEqual(srv["token_endpoint"], self.base + "/token")
        self.assertIn("S256", srv["code_challenge_methods_supported"])

    def test_full_flow_then_mcp_works(self):
        cid = self.register()
        code, headers, _ = self.authorize(cid)
        self.assertEqual(code, 302)                      # 접근 코드가 설정 안 됨 → 자동 승인
        auth_code = self.code_from(headers)
        self.assertEqual(self.token(cid, auth_code, verifier="w" * 50)[0], 400)     # PKCE 위조
        cid2 = cid
        _, headers, _ = self.authorize(cid2)
        auth_code = self.code_from(headers)
        code, _, body = self.token(cid2, auth_code)
        self.assertEqual(code, 200)
        tok = json.loads(body)
        self.assertEqual(self.token(cid2, auth_code)[0], 400)                        # 코드 재사용 금지
        bearer = {"Authorization": "Bearer " + tok["access_token"]}
        code, headers, body = self.req("POST", "/mcp-secret", {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                                               "params": {"protocolVersion": "2025-11-25"}}, bearer)
        self.assertEqual(code, 200)
        sid = headers["Mcp-Session-Id"]
        _, _, body = self.req("POST", "/mcp-secret", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                              {**bearer, "Mcp-Session-Id": sid})
        self.assertIn("calc__add", {t["name"] for t in json.loads(body)["result"]["tools"]})
        # 스킴 이름은 대소문자 구분 없음 (RFC 6750)
        code, _, _ = self.req("POST", "/mcp-secret", {"jsonrpc": "2.0", "id": 3, "method": "ping"},
                              {"Authorization": "bearer " + tok["access_token"], "Mcp-Session-Id": sid})
        self.assertEqual(code, 200)
        self.assertIn("모르는 토큰", OAuthServer().bearer_problem("Bearer nope"))
        self.assertEqual(OAuthServer().bearer_problem(None), "Authorization 헤더 없음")
        # 리프레시 토큰 회전
        code, _, body = self.req("POST", "/token", {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"],
                                                    "client_id": cid2}, form=True)
        self.assertEqual(code, 200)
        self.assertEqual(self.req("POST", "/token", {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"],
                                                     "client_id": cid2}, form=True)[0], 400)

    def test_rejects_bad_registration_and_missing_pkce(self):
        code, _, _ = self.req("POST", "/register", {"redirect_uris": ["https://evil.example/cb"]})
        self.assertEqual(code, 400)
        cid = self.register()
        from urllib.parse import urlencode
        q = urlencode({"response_type": "code", "client_id": cid, "redirect_uri": "https://claude.ai/api/mcp/auth_callback"})
        self.assertEqual(self.req("GET", "/authorize?" + q)[0], 400)

    def test_wrong_access_code_locks_ip(self):
        os.environ["LINKUD_ACCESS_CODE"] = "team-secret"
        os.environ["LINKUD_RATE_BADCODE"] = "2/600"
        old = hg.Handler.limiter
        hg.Handler.limiter = hg.RateLimiter()
        try:
            cid = self.register()
            form = {"client_id": cid, "redirect_uri": "https://claude.ai/api/mcp/auth_callback", "state": "lk1",
                    "code_challenge": self.challenge, "code_challenge_method": "S256"}
            self.assertEqual(self.req("POST", "/authorize", {**form, "access_code": "x1"}, form=True)[0], 403)
            self.assertEqual(self.req("POST", "/authorize", {**form, "access_code": "x2"}, form=True)[0], 403)
            code, headers, _ = self.req("POST", "/authorize", {**form, "access_code": "team-secret"}, form=True)
            self.assertEqual(code, 429)                       # 맞는 코드여도 잠긴 동안은 거절
            self.assertIn("Retry-After", headers)
        finally:
            os.environ.pop("LINKUD_ACCESS_CODE", None)
            os.environ.pop("LINKUD_RATE_BADCODE", None)
            hg.Handler.limiter = old

    def test_access_code_gate(self):
        os.environ["LINKUD_ACCESS_CODE"] = "team-secret"
        try:
            cid = self.register()
            code, headers, body = self.authorize(cid)
            self.assertEqual(code, 200)
            self.assertIn("팀 접근 코드".encode(), body)
            self.assertEqual(headers["X-Frame-Options"], "DENY")
            # 승인 후 claude.ai로 돌아가는 리다이렉트가 CSP form-action에 막히지 않아야 한다
            self.assertIn("form-action 'self' https://claude.ai;", headers["Content-Security-Policy"])
            form = {"client_id": cid, "redirect_uri": "https://claude.ai/api/mcp/auth_callback", "state": "st8",
                    "code_challenge": self.challenge, "code_challenge_method": "S256"}
            self.assertEqual(self.req("POST", "/authorize", {**form, "access_code": "wrong"}, form=True)[0], 403)
            code, headers, _ = self.req("POST", "/authorize", {**form, "access_code": "team-secret"}, form=True)
            self.assertEqual(code, 302)
            self.code_from(headers)
            # 같은 요청에 승인을 두 번 누르면 코드를 다시 내주지 않는다
            code, headers, body = self.req("POST", "/authorize", {**form, "access_code": "team-secret"}, form=True)
            self.assertEqual(code, 200)
            self.assertNotIn("Location", headers)
            self.assertIn("이미 승인했습니다".encode(), body)
            # 거절은 접근 코드 없이도 claude.ai로 access_denied를 돌려준다
            code, headers, _ = self.req("POST", "/authorize", {**form, "state": "st9", "decision": "deny"}, form=True)
            self.assertEqual(code, 302)
            self.assertIn("error=access_denied", headers["Location"])
            self.assertIn("state=st9", headers["Location"])
            self.assertTrue(headers["Location"].startswith("https://claude.ai/api/mcp/auth_callback?"))
        finally:
            os.environ.pop("LINKUD_ACCESS_CODE", None)


class OAuthPersistTest(unittest.TestCase):
    """재시작(새 OAuthServer)해도 같은 DB면 토큰이 살아 있고, DB에는 토큰 원문이 없어야 한다."""

    def test_tokens_survive_restart_and_are_hashed(self):
        import base64
        import hashlib
        import sqlite3
        tmp = tempfile.mkdtemp()
        try:
            db = Path(tmp) / "oauth.db"
            a = OAuthServer(db)
            _, client = a.register({"redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                                    "token_endpoint_auth_method": "client_secret_post"})
            verifier = "v" * 50
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
            loc = a.issue_code({"client_id": client["client_id"], "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
                                "state": "s", "code_challenge": challenge, "code_challenge_method": "S256",
                                "resource": "r"})
            code = loc.split("code=")[1].split("&")[0]
            status, tok = a.token({"grant_type": "authorization_code", "code": code, "code_verifier": verifier,
                                   "client_id": client["client_id"], "client_secret": client["client_secret"],
                                   "redirect_uri": "https://claude.ai/api/mcp/auth_callback"}, None)
            self.assertEqual(status, 200)
            a.db.close()

            b = OAuthServer(db)                                     # 재시작
            self.assertTrue(b.valid_bearer("Bearer " + tok["access_token"]))
            status, tok2 = b.token({"grant_type": "refresh_token", "refresh_token": tok["refresh_token"],
                                    "client_id": client["client_id"], "client_secret": client["client_secret"]}, None)
            self.assertEqual(status, 200)
            self.assertTrue(b.valid_bearer("Bearer " + tok2["access_token"]))
            b.db.close()

            c = OAuthServer(db)                                     # 회전된 리프레시 토큰은 재시작 뒤에도 못 쓴다
            status, _ = c.token({"grant_type": "refresh_token", "refresh_token": tok["refresh_token"],
                                 "client_id": client["client_id"], "client_secret": client["client_secret"]}, None)
            self.assertEqual(status, 400)
            c.db.close()

            dump = "\n".join(sqlite3.connect(str(db)).iterdump())
            for secret in (tok["access_token"], tok["refresh_token"], tok2["access_token"], client["client_secret"]):
                self.assertNotIn(secret, dump)
            if os.name == "posix":
                self.assertEqual(db.stat().st_mode & 0o777, 0o600)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class RoleTest(unittest.TestCase):
    """접근 코드 역할(dev/user): 토큰에 붙고, 재시작·갱신 뒤에도 유지되며, 거절 상세 페이지 내용을 바꾼다."""

    def setUp(self):
        self.old = {k: os.environ.get(k) for k in ("LINKUD_ACCESS_CODES", "LINKUD_ACCESS_CODE")}
        os.environ.pop("LINKUD_ACCESS_CODE", None)

    def tearDown(self):
        for k, v in self.old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_access_roles(self):
        os.environ["LINKUD_ACCESS_CODES"] = "dev:D-secret,user:U-secret"
        self.assertEqual(OAuthServer.access_role("D-secret"), "dev")
        self.assertEqual(OAuthServer.access_role("U-secret"), "user")
        self.assertIsNone(OAuthServer.access_role("wrong"))
        self.assertIsNone(OAuthServer.access_role(""))
        os.environ.pop("LINKUD_ACCESS_CODES")
        os.environ["LINKUD_ACCESS_CODE"] = "legacy"                      # 예전 단일 코드 = 개발자
        self.assertEqual(OAuthServer.access_role("legacy"), "dev")
        self.assertIsNone(OAuthServer.access_role("U-secret"))

    def test_role_rides_on_token_through_restart_and_refresh(self):
        import base64
        import hashlib
        tmp = tempfile.mkdtemp()
        try:
            db = Path(tmp) / "o.db"
            a = OAuthServer(db)
            _, c = a.register({"redirect_uris": ["https://claude.ai/api/mcp/auth_callback"]})
            ver = "x" * 50
            ch = base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).rstrip(b"=").decode()
            loc = a.issue_code({"client_id": c["client_id"], "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
                                "state": "s", "code_challenge": ch, "code_challenge_method": "S256", "resource": "r"},
                               "user")
            code = loc.split("code=")[1].split("&")[0]
            _, tok = a.token({"grant_type": "authorization_code", "code": code, "code_verifier": ver,
                              "client_id": c["client_id"], "redirect_uri": "https://claude.ai/api/mcp/auth_callback"}, None)
            self.assertEqual(a.bearer_role("Bearer " + tok["access_token"]), "user")
            a.db.close()
            b = OAuthServer(db)
            self.assertEqual(b.bearer_role("Bearer " + tok["access_token"]), "user")
            _, tok2 = b.token({"grant_type": "refresh_token", "refresh_token": tok["refresh_token"],
                               "client_id": c["client_id"]}, None)
            self.assertEqual(b.bearer_role("Bearer " + tok2["access_token"]), "user")   # 갱신해도 역할이 안 올라감
            self.assertEqual(b.bearer_role("Bearer nope"), "user")                        # 모르는 토큰은 가장 좁게
            b.db.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_report_page_by_role(self):
        data = {"ref": "LK-12345678", "records": [{"grade": "restrict", "server_id": "s", "tool": "t"}],
                "verdict": {"score": 73, "reasons": ["score 73 → restrict"],
                            "checkers": [{"checker": "injection", "evidence": "hidden_tag"}]}}
        dev = hg.report_page(data, "h", "dev")
        user = hg.report_page(data, "h", "user")
        self.assertIn("hidden_tag", dev)
        self.assertIn("73 / 100", dev)
        self.assertNotIn("hidden_tag", user)
        self.assertNotIn("73 / 100", user)
        self.assertIn("LK-12345678", user)
        self.assertIn("제한됨", user)


class RateLimitTest(unittest.TestCase):
    def test_limiter_window(self):
        lim = hg.RateLimiter()
        self.assertEqual(lim.hit("k", 2, 60), 0)
        self.assertEqual(lim.hit("k", 2, 60), 0)
        self.assertGreater(lim.hit("k", 2, 60), 0)          # 세 번째는 거절 + 남은 초
        self.assertEqual(lim.hit("other", 2, 60), 0)        # 다른 키는 따로 센다
        self.assertEqual(lim.blocked("k", 2, 60) > 0, True)
        self.assertEqual(lim.hit("w", 1, 0.05), 0)
        time.sleep(0.08)
        self.assertEqual(lim.hit("w", 1, 0.05), 0)          # 창이 지나면 다시 허용

    def test_rate_parse_falls_back(self):
        os.environ["LINKUD_RATE_TEST"] = "abc"
        try:
            self.assertEqual(hg._rate("LINKUD_RATE_TEST", "3/9"), (3, 9.0))
        finally:
            os.environ.pop("LINKUD_RATE_TEST")
