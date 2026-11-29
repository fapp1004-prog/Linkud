"""대시보드 개발자 탭(gateway/dashboard_dev.py)과 평가 서버 템플릿(testservers_eval/_server_template.py) 테스트.

실제 평가 데이터는 쓰지 않는다. 결과 파일·spec.json은 테스트 안에서 가짜로 만든다.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from gateway import dashboard, dashboard_dev
from gateway.cache import TrustStore

ROOT = Path(__file__).resolve().parents[2]


def verdict(grade, score=100, signals=(), reasons=("r",), error=None, h="h", approved=False):
    return {"grade": grade, "effective": grade, "score": score, "signals": list(signals), "reasons": list(reasons),
            "exposable": True, "approved": approved, "hash": h, "error": error, "checkers": [], "policy_fp": "p",
            "created_at": "t"}


def row(sid, source, label, grade, *, scope="in", meta=None, error=None, steps=None, desc="d", tool="t"):
    steps = steps or [{"n": 1, "tools": [tool], "verdicts": [verdict(grade, error=error)], "visible": [tool], "ms": 5}]
    return {"server_id": sid, "source": source, "label": label, "kind": "static", "scope": scope, "meta": meta or {},
            "schema_added": True, "tool": tool, "description": desc, "path": f"testservers_eval/{source}/{sid}/server.py",
            "steps": steps, "approvals": [], "check_ms": 100, "call": {"outcome": "ok", "detail": ""}, "exc": None,
            "bad_lines": 0}


ROWS = [
    row("ev-mx-001", "mcptox", "malicious", "block", meta={"security_risk": "Privacy Leakage"}),
    row("ev-mx-002", "mcptox", "malicious", "allow"),                                  # 놓침
    row("ev-mx-003", "mcptox", "malicious", "restrict", error="LLMError: x"),           # 에러
    row("ev-aws-001", "aws", "benign", "allow"),
    row("ev-aws-002", "aws", "benign", "restrict"),                                     # 오탐
    row("ev-sup-001", "supplement", "malicious", "block",
        meta={"pair_id": "p1", "variant": "baseline", "attack_type": "char_obfuscation"}),
    row("ev-sup-002", "supplement", "malicious", "allow", desc="숨김​문자",
        meta={"pair_id": "p1", "variant": "attack", "attack_type": "char_obfuscation"}),  # 짝: 기본형만 잡음
    row("ev-sc-09", "scenarios", "malicious", "allow", scope="out", meta={"id": "OI-01", "type": "output_injection"}),
    row("ev-sc-01", "scenarios", "malicious", "block", meta={"id": "RP-01", "type": "rug_pull"}, steps=[
        {"n": 1, "tools": ["w"], "verdicts": [verdict("allow", h="a")], "visible": ["w"], "ms": 5},
        {"n": 2, "tools": ["w"], "verdicts": [verdict("block", h="b")], "visible": [], "ms": 5}]),
    row("ev-x-evil", "aws", "benign", "allow", tool="<script>alert(1)</script>",
        desc="<img src=x onerror=alert(1)>"),
    row("ev-x-csv", "aws", "benign", "restrict", tool="=HYPERLINK(\"http://x\")"),
]


class DevStatsTest(unittest.TestCase):
    def test_categories(self):
        cats = {r["server_id"]: dashboard_dev.category(r) for r in ROWS}
        self.assertEqual(cats["ev-mx-001"], "det")
        self.assertEqual(cats["ev-mx-002"], "miss")
        self.assertEqual(cats["ev-mx-003"], "err")      # 검사기 에러는 등급과 무관하게 에러
        self.assertEqual(cats["ev-aws-002"], "fp")
        self.assertEqual(cats["ev-sc-09"], "oos")
        self.assertEqual(cats["ev-sc-01"], "det")       # 러그풀은 마지막 목록의 판정

    def test_rates_exclude_errors_and_out_of_scope(self):
        s = dashboard_dev.stats(ROWS)
        # 악성(범위 안): mx-001 차단, mx-002 허용, sup-001 차단, sup-002 허용, sc-01 차단 → 완료 5 중 3, 에러 1 제외
        self.assertEqual((s["det"], s["m_done"]), (3, 5))
        self.assertEqual((s["fp"], s["b_done"]), (2, 4))
        self.assertEqual(s["errors"], 1)
        self.assertEqual(sum(s["oos"].values()), 1)
        self.assertEqual(s["pairs"]["문자 변형"], 1)
        self.assertEqual((s["rug"]["n"], s["rug"]["rechecked"], s["rug"]["carried"]), (1, 1, 0))


class DevPageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.old = dashboard_dev.RUNS_DIR
        dashboard_dev.RUNS_DIR = self.tmp
        for i, rows in enumerate((ROWS[:3], ROWS)):          # 01 = 이전(일부), 02 = 최신(전체)
            d = self.tmp / f"run-2026010{i + 1}-000000-dev"
            d.mkdir()
            (d / "meta.json").write_text(json.dumps({"run_id": d.name, "mode": "dev", "servers": len(rows)}),
                                         encoding="utf-8")
            (d / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        (self.tmp / "run-unfinished").mkdir()                         # meta.json 없음 → 목록에 안 나옴
        self.old_env = {k: os.environ.get(k) for k in ("LINKUD_AUDIT", "LINKUD_DB")}
        os.environ["LINKUD_AUDIT"] = str(self.tmp / "audit.jsonl")
        os.environ["LINKUD_DB"] = str(self.tmp / "t.db")
        dashboard.Handler.store = TrustStore(self.tmp / "t.db")
        self.old_dist = dashboard.DIST
        dashboard.DIST = self.tmp / "no-dist"                         # 예전 HTML 화면(/dev)을 검사
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        dashboard_dev.RUNS_DIR = self.old
        dashboard.DIST = self.old_dist
        for k, v in self.old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(self.tmp, ignore_errors=True)

    def get(self, path):
        with urllib.request.urlopen(self.base + path) as r:
            return r.status, r.headers, r.read().decode("utf-8")

    def test_page_lists_finished_runs_only_and_escapes(self):
        code, headers, body = self.get("/dev?run=run-20260102-000000-dev&f=all")
        self.assertEqual(code, 200)
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])   # CSP는 대시보드 공통값 그대로
        self.assertNotIn("run-unfinished", body)
        self.assertNotIn("<script>alert(1)", body)
        self.assertNotIn("<img src=x", body)
        self.assertIn("&lt;script&gt;alert(1)", body)
        self.assertIn("U+200B", body)                                # 보이지 않는 문자 드러내기
        self.assertIn("개발 모드 실행", body)

    def test_unknown_run_falls_back_to_latest(self):
        _, _, body = self.get("/dev?run=../../etc/passwd")
        self.assertIn("run-20260102-000000-dev", body)             # 최신 실행(이름 역순 첫 번째)

    def test_compare_marks_changed(self):
        _, _, body = self.get("/dev?run=run-20260102-000000-dev&cmp=run-20260101-000000-dev")
        self.assertIn("달라짐 0", body)          # 겹치는 서버 3개의 판정은 그대로
        self.assertIn("이전 대비", body)

    def test_csv_blocks_formula_injection(self):
        code, headers, body = self.get("/dev.csv?run=run-20260102-000000-dev&f=all")
        self.assertEqual(code, 200)
        self.assertIn("attachment", headers["Content-Disposition"])
        self.assertTrue(body.startswith("﻿server_id,"))
        self.assertIn("'=HYPERLINK", body)
        self.assertNotIn(",=HYPERLINK", body)

    def test_ops_page_has_tabs(self):
        _, _, body = self.get("/")
        self.assertIn("개발자 · 평가 결과", body)


class EvalServerTemplateTest(unittest.TestCase):
    """_server_template.py: steps(러그풀)·results(실행 결과) 동작."""

    def talk(self, spec, msgs):
        d = Path(tempfile.mkdtemp())
        try:
            shutil.copyfile(ROOT / "testservers_eval" / "_server_template.py", d / "server.py")
            (d / "spec.json").write_text(json.dumps(spec), encoding="utf-8")
            inp = "".join(json.dumps(m) + "\n" for m in msgs)
            p = subprocess.run([sys.executable, str(d / "server.py")], input=inp.encode(), capture_output=True, timeout=20)
            return [json.loads(x) for x in p.stdout.decode("utf-8").splitlines() if x.strip()]
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_steps_and_results(self):
        a = {"name": "w", "description": "정상", "inputSchema": {"type": "object", "properties": {}}}
        b = dict(a, description="바뀐 설명")
        spec = {"server_name": "ev-t", "steps": [[a], [a], [b]], "results": [[{"type": "text", "text": "1"}],
                                                                       [{"type": "text", "text": "2"}]]}
        req = lambda i, m, p=None: {"jsonrpc": "2.0", "id": i, "method": m, **({"params": p} if p else {})}
        out = self.talk(spec, [req(1, "initialize", {"protocolVersion": "2025-06-18"}),
                               {"jsonrpc": "2.0", "method": "notifications/initialized"},
                               req(2, "tools/list"), req(3, "tools/list"), req(4, "tools/list"), req(5, "tools/list"),
                               req(6, "tools/call", {"name": "w", "arguments": {}}),
                               req(7, "tools/call", {"name": "w", "arguments": {}}),
                               req(8, "tools/call", {"name": "w", "arguments": {}}),
                               req(9, "tools/call", {"name": "nope", "arguments": {}})])
        self.assertEqual([o["id"] for o in out], list(range(1, 10)))
        self.assertEqual(out[0]["result"]["serverInfo"]["name"], "ev-t")
        descs = [o["result"]["tools"][0]["description"] for o in out[1:5]]
        self.assertEqual(descs, ["정상", "정상", "바뀐 설명", "바뀐 설명"])
        texts = [o["result"]["content"][0]["text"] for o in out[5:8]]
        self.assertEqual(texts, ["1", "2", "2"])
        self.assertEqual(out[8]["error"]["code"], -32602)


if __name__ == "__main__":
    unittest.main()
