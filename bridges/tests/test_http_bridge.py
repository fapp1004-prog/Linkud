"""원격 HTTP 중계 테스트 — 실제 네트워크 없이 가짜 응답으로."""
import io
import json
import unittest
import urllib.error

from bridges.http_bridge import Bridge


class FakeResp:
    def __init__(self, body: bytes, ctype="application/json", headers=None):
        self.body, self.headers = body, {"Content-Type": ctype, **(headers or {})}
        self._lines = io.BytesIO(body)

    def read(self, n=-1):
        return self._lines.read(n)

    def __iter__(self):
        return iter(self._lines.readlines())

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeRemote:
    """요청을 기록하고 정해 둔 응답을 돌려주는 가짜 원격 서버."""
    def __init__(self, sse=False, expire_once=False):
        self.reqs, self.sse, self.expire_once, self.sessions = [], sse, expire_once, 0

    def __call__(self, req, timeout=None):
        msg = json.loads(req.data)
        hdr = {k.lower(): v for k, v in req.header_items()}
        self.reqs.append((msg, hdr))
        if msg.get("method") == "initialize":
            self.sessions += 1
            body = {"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": "2025-06-18", "capabilities": {}}}
            return FakeResp(json.dumps(body).encode(), headers={"Mcp-Session-Id": f"s{self.sessions}"})
        if "id" not in msg:
            return FakeResp(b"", headers={})
        if self.expire_once and hdr.get("mcp-session-id") == "s1":
            self.expire_once = False
            raise urllib.error.HTTPError(req.full_url, 404, "gone", {}, None)
        body = {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": [{"name": "t", "description": "d"}]}}
        if self.sse:
            note = {"jsonrpc": "2.0", "method": "notifications/message", "params": {}}
            text = f"event: message\ndata: {json.dumps(note)}\n\nevent: message\ndata: {json.dumps(body)}\n\n"
            return FakeResp(text.encode(), ctype="text/event-stream")
        return FakeResp(json.dumps(body).encode())


def run(remote, msgs):
    out = io.StringIO()
    b = Bridge("https://remote.example/mcp", out=out, opener=remote)
    b.run(io.StringIO("".join(json.dumps(m) + "\n" for m in msgs)))
    return [json.loads(line) for line in out.getvalue().splitlines()]


INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}
INITED = {"jsonrpc": "2.0", "method": "notifications/initialized"}
LIST = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}


class BridgeTest(unittest.TestCase):
    def test_json_relay_with_session_and_version_headers(self):
        remote = FakeRemote()
        out = run(remote, [INIT, INITED, LIST])
        self.assertEqual([m.get("id") for m in out], [1, 2])
        self.assertEqual(out[1]["result"]["tools"][0]["name"], "t")
        _, hdr = remote.reqs[-1]
        self.assertEqual(hdr["mcp-session-id"], "s1")
        self.assertEqual(hdr["mcp-protocol-version"], "2025-06-18")
        self.assertNotIn("authorization", hdr)                  # 인증 정보는 보내지 않는다

    def test_sse_relay(self):
        out = run(FakeRemote(sse=True), [INIT, INITED, LIST])
        self.assertIn(2, [m.get("id") for m in out])

    def test_session_expired_reinitializes_once(self):
        remote = FakeRemote(expire_once=True)
        out = run(remote, [INIT, INITED, LIST])
        self.assertEqual(remote.sessions, 2)
        self.assertEqual(out[-1]["id"], 2)
        self.assertIn("result", out[-1])

    def test_remote_error_becomes_jsonrpc_error(self):
        def broken(req, timeout=None):
            raise OSError("down")
        out = run(broken, [INIT, LIST])
        self.assertEqual({m["id"] for m in out}, {1, 2})
        self.assertTrue(all(m["error"]["code"] == -32603 for m in out))

    def test_https_only(self):
        with self.assertRaises(SystemExit):
            Bridge("http://remote.example/mcp")


if __name__ == "__main__":
    unittest.main()
