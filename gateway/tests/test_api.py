"""대시보드 JSON API(gateway/api.py)와 React 빌드 서빙(gateway/dashboard.py) 테스트."""

import json
import os
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from gateway import dashboard, dashboard_dev
from gateway.cache import CacheKey, TrustStore, Verdict
from gateway.tests.test_dashboard_dev import ROWS


class ApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.old_env = {k: os.environ.get(k) for k in ("LINKUD_AUDIT", "LINKUD_DB", "LINKUD_DEV_CHECKERS")}
        os.environ.update(LINKUD_AUDIT=str(self.tmp / "audit.jsonl"), LINKUD_DB=str(self.tmp / "t.db"),
                          LINKUD_DEV_CHECKERS="1")
        self.store = TrustStore(self.tmp / "t.db")
        k = lambda h, fp="f": CacheKey("srv", h, fp, "d", "p", "dev")
        self.restricted = self.store.put(Verdict(k("h1"), "<script>x</script>", "restrict", 60, signals=["ssh_key_access"],
                                                 results=[{"checker": "injection", "risk": 40, "evidence": "~/.ssh"}]))
        self.blocked = self.store.put(Verdict(k("h2"), "evil", "block", 0))
        self.store.put(Verdict(CacheKey("srv", "h3", "f", "d", "p", "real"), "other-mode", "restrict", 60))
        # 평가 실행 1개
        self.old_runs, self.old_dist = dashboard_dev.RUNS_DIR, dashboard.DIST
        dashboard_dev.RUNS_DIR = self.tmp / "runs"
        d = dashboard_dev.RUNS_DIR / "run-20260101-000000-dev"
        d.mkdir(parents=True)
        (d / "meta.json").write_text(json.dumps({"run_id": d.name, "mode": "dev", "servers": len(ROWS)}), encoding="utf-8")
        (d / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in ROWS), encoding="utf-8")
        # 가짜 React 빌드
        dashboard.DIST = self.tmp / "dist"
        (dashboard.DIST / "assets").mkdir(parents=True)
        (dashboard.DIST / "index.html").write_text("<!doctype html><div id=root></div>", encoding="utf-8")
        (dashboard.DIST / "assets" / "app.js").write_text("console.log(1)", encoding="utf-8")
        (self.tmp / "secret.txt").write_text("secret", encoding="utf-8")

        dashboard.Handler.store = self.store
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Handler)
        self.port = self.httpd.server_address[1]
        dashboard.PORT = self.port
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        dashboard_dev.RUNS_DIR, dashboard.DIST = self.old_runs, self.old_dist
        for k, v in self.old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(self.tmp, ignore_errors=True)

    def get(self, path):
        try:
            with urllib.request.urlopen(self.base + path) as r:
                return r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def get_json(self, path):
        code, headers, body = self.get(path)
        self.assertTrue(headers["Content-Type"].startswith("application/json"))
        return code, json.loads(body)

    def post(self, path, body, headers):
        req = urllib.request.Request(self.base + path, data=body, method="POST", headers=headers)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_status_counts_current_mode_only(self):
        code, s = self.get_json("/api/status")
        self.assertEqual(code, 200)
        self.assertEqual(s["mode"], "dev")
        self.assertEqual(s["total"], 2)
        self.assertEqual(s["pending"], 1)
        self.assertIn("ssh_key_access", s["signals"])

    def test_verdicts_are_data_not_html(self):
        _, v = self.get_json("/api/verdicts")
        tools = {x["tool"] for x in v["items"]}
        self.assertIn("<script>x</script>", tools)        # 그대로 데이터로 — 이스케이프는 React가 한다
        self.assertNotIn("other-mode", tools)
        r = next(x for x in v["items"] if x["rowid"] == self.restricted.rowid)
        self.assertTrue(r["approvable"])
        self.assertEqual(r["checkers"][0]["evidence"], "~/.ssh")
        _, p = self.get_json("/api/verdicts?view=pending")
        self.assertEqual([x["rowid"] for x in p["items"]], [self.restricted.rowid])

    def test_approve_requires_same_origin_and_json(self):
        body = json.dumps({"rowid": self.restricted.rowid}).encode()
        code, _ = self.post("/api/approve", body, {"Content-Type": "application/json", "Origin": "http://evil.example"})
        self.assertEqual(code, 403)
        code, _ = self.post("/api/approve", body, {"Content-Type": "text/plain", "Origin": self.base})
        self.assertEqual(code, 415)
        code, res = self.post("/api/approve", json.dumps({"rowid": self.blocked.rowid}).encode(),
                              {"Content-Type": "application/json", "Origin": self.base})
        self.assertEqual((code, res["ok"]), (409, False))
        code, res = self.post("/api/approve", body, {"Content-Type": "application/json", "Origin": self.base})
        self.assertEqual((code, res["ok"]), (200, True))
        _, s = self.get_json("/api/status")
        self.assertEqual(s["pending"], 0)

    def test_allowed_origins_env(self):
        os.environ["LINKUD_ALLOWED_ORIGINS"] = "https://linkud.example.org"
        try:
            code, res = self.post("/api/approve", json.dumps({"rowid": self.restricted.rowid}).encode(),
                                  {"Content-Type": "application/json", "Origin": "https://linkud.example.org"})
            self.assertEqual(code, 200)
        finally:
            os.environ.pop("LINKUD_ALLOWED_ORIGINS")

    def test_eval_summary_and_rows(self):
        _, s = self.get_json("/api/eval/summary")
        self.assertEqual(s["run"]["run_id"], "run-20260101-000000-dev")
        self.assertEqual((s["stats"]["detected"], s["stats"]["m_done"]), (3, 5))
        self.assertEqual(s["counts"]["miss"], 2)
        _, r = self.get_json("/api/eval/rows?f=miss&limit=1")
        self.assertEqual((r["total"], len(r["items"])), (2, 1))
        self.assertEqual(r["items"][0]["category"], "miss")
        _, r = self.get_json("/api/eval/rows?run=../../x&f=all")   # 모르는 실행 이름 → 최신 실행
        self.assertEqual(r["total"], len(ROWS))

    def test_unknown_api_is_json_404(self):
        code, body = self.get_json("/api/nope")
        self.assertEqual(code, 404)

    def test_spa_served_with_csp_and_no_traversal(self):
        code, headers, body = self.get("/eval")
        self.assertEqual(code, 200)
        self.assertIn(b"id=root", body)
        self.assertIn("script-src 'self'", headers["Content-Security-Policy"])
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        code, headers, _ = self.get("/assets/app.js")
        self.assertEqual(code, 200)
        self.assertIn("immutable", headers["Cache-Control"])
        self.assertEqual(self.get("/assets/missing.js")[0], 404)
        self.assertEqual(self.get("/%2e%2e/secret.txt")[0], 404)
        self.assertNotIn("링커드 게이트웨이 대시보드".encode(), self.get("/classic")[2])  # 이전 화면은 빌드가 있으면 안 열림

    def test_legacy_html_when_no_build(self):
        shutil.rmtree(dashboard.DIST)
        code, _, body = self.get("/")
        self.assertEqual(code, 200)
        self.assertIn("링커드 게이트웨이 대시보드".encode(), body)


if __name__ == "__main__":
    unittest.main()
