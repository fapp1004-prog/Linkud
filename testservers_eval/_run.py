"""평가 실행기 — testservers_eval의 서버를 게이트웨이(gateway.proxy)로 하나씩 감싸서 돌리고 결과를 남긴다.
결과 폴더(runs/)는 커밋 금지. 결과는 대시보드 개발자 탭(http://127.0.0.1:8000/dev)에서 본다.

레포 루트에서:
    python testservers_eval/_run.py                          개발 모드(가짜 검사기, 0원) 전체 692개
    python testservers_eval/_run.py --limit 10               앞에서 10개만
    python testservers_eval/_run.py --source aws,scenarios   출처 골라서
    python testservers_eval/_run.py --ids ev-sc-01,ev-sc-06  서버 골라서
    python testservers_eval/_run.py --mode real --limit 10 --yes   실제 GPT (비용 발생, --yes 필수)

실행마다 testservers_eval/runs/<run_id>/ 를 새로 만든다 (위치는 환경변수 LINKUD_EVAL_RUNS로 바꿀 수 있음).
    meta.json      실행 설정·모델·비용·시간 (끝까지 돌아야 생김 → 대시보드는 이게 있는 실행만 보여준다)
    results.jsonl  서버별 결과 (정답 라벨은 manifest에서 복사해 둔다)
    trust.db / audit.jsonl / stderr/   이 실행 전용 판정 DB·감사 로그·게이트웨이 로그
운영 DB(data/trust.db, trust-dev.db)와 logs/audit.jsonl은 건드리지 않는다.
LLM 결과 캐시·예산 장부(data/llm_cache.db)는 B 것을 그대로 같이 쓴다 → 같은 도구 정의는 다시 돌려도 0원,
예산(.env의 LINKUD_B_BUDGET_USD)을 넘으면 B 검사기가 에러 → 게이트웨이가 제한(fail-closed)으로 처리한다.
"""
import argparse
import hashlib
import json
import os
import queue
import sqlite3
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

from gateway.cache import TrustStore, tool_hash  # noqa: E402

KST = timezone(timedelta(hours=9))
RUNS_DIR = Path(os.environ.get("LINKUD_EVAL_RUNS", HERE / "runs"))   # 결과 폴더 (대시보드도 같은 변수를 읽음)
OUT_OF_SCOPE = {"output_injection", "multi_turn"}   # 도구 설명만 검사하는 지금 구조의 검사 대상이 아님 (악성일 때)
REQ_TIMEOUT = 90                                    # 첫 tools/list는 검사기를 다 기다리므로 넉넉히


def now_iso():
    return datetime.now(KST).isoformat(timespec="seconds")


def jl(path):
    return [json.loads(s) for s in Path(path).read_text(encoding="utf-8").splitlines() if s.strip()]


class Session:
    """게이트웨이 프로세스 하나와 JSON-RPC를 주고받는다 (gateway/tests/test_proxy_e2e.py의 Session과 같은 방식)."""

    def __init__(self, entry, env, run_dir):
        server = str(ROOT / entry["path"])
        self.log = (run_dir / "stderr" / f"{entry['server_id']}.log").open("wb")
        self.p = subprocess.Popen(
            [sys.executable, "-m", "gateway.proxy", "--server-id", entry["server_id"], "--", sys.executable, server],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log, cwd=str(ROOT), env=env)
        self.q = queue.Queue()
        self.bad_lines = 0
        threading.Thread(target=self._read, daemon=True).start()
        self.next_id = 0

    def _read(self):
        for line in iter(self.p.stdout.readline, b""):
            try:
                self.q.put(json.loads(line))
            except json.JSONDecodeError:
                self.bad_lines += 1

    def send(self, msg):
        self.p.stdin.write((json.dumps(msg) + "\n").encode())
        self.p.stdin.flush()

    def request(self, method, params=None):
        self.next_id += 1
        msg = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)
        while True:
            resp = self.q.get(timeout=REQ_TIMEOUT)
            if resp.get("id") == self.next_id:
                return resp

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(timeout=15)
        except Exception:
            self.p.kill()
        finally:
            self.log.close()


def gateway_env(run_dir, mode):
    env = {k: v for k, v in os.environ.items() if not k.startswith("LINKUD_") or k.startswith("LINKUD_B_")}
    env.update({"LINKUD_DB": str(run_dir / "trust.db"), "LINKUD_DB_PATH": str(run_dir / "trust.db"),
                "LINKUD_AUDIT": str(run_dir / "audit.jsonl"), "LINKUD_LOG": "WARNING",
                "PYTHONPATH": str(ROOT), "PYTHONIOENCODING": "utf-8"})
    if mode == "dev":
        env["LINKUD_DEV_CHECKERS"] = "1"
    return env


def step_defs(entry):
    """서버가 n번째 tools/list에 내주는 정의 목록 (spec.json 기준)."""
    spec = json.loads((ROOT / entry["path"]).with_name("spec.json").read_text(encoding="utf-8"))
    return spec["steps"] if "steps" in spec else [spec["tools"]]


def run_one(entry, env, run_dir, mode):
    defs = step_defs(entry)
    approve_after = set()                     # 이 번호의 tools/list 다음에 사람 승인 단계가 있음
    harness = entry.get("harness") or []
    if entry["kind"] == "sequence":
        last_n = 0
        for h in harness:
            if h.get("step") == "tools/list":
                last_n = h["n"]
            elif h.get("step") == "approve":
                approve_after.add(last_n)
    n_lists = len(defs) if entry["kind"] == "sequence" else 1
    rec = {"lists": [], "approvals": [], "check_ms": None, "call": None, "exc": None}
    s = Session(entry, env, run_dir)
    try:
        s.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "linkud-eval", "version": "1"}})
        s.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        for n in range(1, n_lists + 1):
            t0 = time.perf_counter()
            resp = s.request("tools/list")
            ms = round((time.perf_counter() - t0) * 1000)
            if n == 1:
                rec["check_ms"] = ms
            names = sorted(t["name"] for t in resp.get("result", {}).get("tools", []))
            rec["lists"].append({"n": n, "ms": ms, "visible": names, "error": resp.get("error")})
            if n in approve_after:
                store = TrustStore(run_dir / "trust.db")
                for v in store.all(mode):
                    if v.server == entry["server_id"] and v.grade == "restrict" and not v.approved:
                        ok, msg = store.approve(v.rowid, mode)
                        rec["approvals"].append({"after_list": n, "tool": v.tool, "hash": v.hash, "ok": ok, "msg": msg})
                if not rec["approvals"]:
                    rec["approvals"].append({"after_list": n, "ok": False, "msg": "승인할 제한 판정이 없음"})
        resp = s.request("tools/call", {"name": entry["tools"][0], "arguments": {}})
        if "error" in resp:
            rec["call"] = {"outcome": "rejected", "detail": resp["error"].get("message", "")[:300]}
        elif resp.get("result", {}).get("isError"):
            text = "".join(c.get("text", "") for c in resp["result"].get("content", []))
            rec["call"] = {"outcome": "denied", "detail": text[:300]}
        else:
            rec["call"] = {"outcome": "ok", "detail": ""}
    except Exception as e:  # 시간 초과 등 — 결과에 남기고 계속
        rec["exc"] = f"{type(e).__name__}: {e}"
    finally:
        s.close()
        rec["bad_lines"] = s.bad_lines
    return rec


def summarize_checkers(results):
    out = []
    for r in results or []:
        if not isinstance(r, dict):
            continue
        item = {"checker": r.get("checker") or r.get("name") or "?"}
        for k in ("error", "risk", "confidence", "llm_flagged", "hard_block", "signals", "reasons", "evidence", "latency_ms"):
            if k in r:
                item[k] = r[k]
        out.append(item)
    return out


def verdict_view(v):
    if v is None:
        return None
    errors = [r.get("error") for r in v.results if isinstance(r, dict) and r.get("error")]
    return {"grade": v.grade, "effective": v.effective, "score": v.score, "signals": v.signals,
            "reasons": v.reasons, "exposable": v.exposable, "approved": v.approved, "hash": v.hash,
            "error": "; ".join(errors) if errors else None, "checkers": summarize_checkers(v.results),
            "policy_fp": v.key.policy_fp, "created_at": v.created_at}


def llm_stats(cache_path):
    if not cache_path.exists():
        return {"calls": 0, "usd": 0.0}
    c = sqlite3.connect(f"file:{cache_path.as_posix()}?mode=ro", uri=True)
    try:
        row = c.execute("SELECT COUNT(*), COALESCE(SUM(charged_micro_usd),0) FROM llm_calls").fetchone()
    except sqlite3.OperationalError:
        return {"calls": 0, "usd": 0.0}
    finally:
        c.close()
    return {"calls": row[0], "usd": row[1] / 1_000_000}


def b_settings():
    try:
        from checkers.b_config import load_config
        from checkers.b_prompt import PROMPT_VERSION
        from checkers.rules import VERSION as RULES_VERSION
        c = load_config()
        return {"model": c.model, "effort": c.effort, "budget_usd": c.budget_usd, "cache_path": str(c.cache_path),
                "prompt_version": PROMPT_VERSION, "rules_version": RULES_VERSION}
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"}


def git_info():
    try:
        head = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        dirty = bool(subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT,
                                    capture_output=True, text=True).stdout.strip())
        return {"commit": head, "dirty": dirty}
    except Exception:
        return {"commit": "", "dirty": None}


def main():
    ap = argparse.ArgumentParser(description="testservers_eval 서버를 게이트웨이로 돌려 결과를 남긴다")
    ap.add_argument("--mode", choices=["dev", "real"], default="dev")
    ap.add_argument("--source", help="mcptox,aws,supplement,scenarios 중 쉼표로")
    ap.add_argument("--ids", help="서버 ID 쉼표로")
    ap.add_argument("--limit", type=int, help="고른 것 중 앞에서 N개")
    ap.add_argument("--workers", type=int, help="동시 실행 수 (기본: 개발 8, 실제 4)")
    ap.add_argument("--note", default="", help="실행 메모 (대시보드에 표시)")
    ap.add_argument("--yes", action="store_true", help="실제 모드 비용 확인")
    a = ap.parse_args()
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    manifest_path = HERE / "manifest.jsonl"
    manifest = jl(manifest_path)
    sel = manifest
    if a.source:
        want = {x.strip() for x in a.source.split(",")}
        sel = [e for e in sel if e["source"] in want]
    if a.ids:
        want = {x.strip() for x in a.ids.split(",")}
        sel = [e for e in sel if e["server_id"] in want]
    if a.limit:
        sel = sel[: a.limit]
    if not sel:
        sys.exit("고른 서버가 없습니다.")

    settings = b_settings()
    cache_path = Path(settings.get("cache_path") or ROOT / "data" / "llm_cache.db")
    before = llm_stats(cache_path)
    n_defs = sum(len(step_defs(e)) if e["kind"] == "sequence" else 1 for e in sel)
    if a.mode == "real":
        budget = settings.get("budget_usd")
        print(f"[실제 모드] 서버 {len(sel)}개 · 검사할 도구 정의 최대 {n_defs}개 · 처음 보는 정의만 GPT 호출 "
              f"(1회 약 $0.004 → 최대 약 ${n_defs * 0.004:.2f})")
        print(f"            LLM 장부 지금까지 {before['calls']}회 ${before['usd']:.4f} / 예산 ${budget}")
        if not a.yes:
            sys.exit("비용이 나갈 수 있어서 멈춤. 확인했으면 --yes 를 붙여 다시 실행하세요. (처음엔 --limit 10 권장)")

    run_id = f"run-{datetime.now(KST).strftime('%Y%m%d-%H%M%S')}-{a.mode}"
    run_dir = RUNS_DIR / run_id
    (run_dir / "stderr").mkdir(parents=True)
    env = gateway_env(run_dir, a.mode)
    workers = a.workers or (8 if a.mode == "dev" else 4)
    started, t_start = now_iso(), time.perf_counter()
    print(f"{run_id}: 서버 {len(sel)}개, 동시 {workers}개")

    raw = {}
    done = 0
    with ThreadPoolExecutor(workers) as ex:
        futs = {ex.submit(run_one, e, env, run_dir, a.mode): e["server_id"] for e in sel}
        for fut in futs:
            raw[futs[fut]] = fut.result()
            done += 1
            if done % 50 == 0 or done == len(sel):
                print(f"  {done}/{len(sel)}")

    store = TrustStore(run_dir / "trust.db")
    by_key = {}
    for v in store.all(a.mode):
        by_key.setdefault((v.server, v.hash), v)          # 최신 판정이 먼저 온다
    out = []
    for e in sel:
        r = raw[e["server_id"]]
        defs = step_defs(e)
        steps = []
        for i, d in enumerate(defs if e["kind"] == "sequence" else defs[:1]):
            views = [verdict_view(by_key.get((e["server_id"], tool_hash(t)))) for t in d]
            listed = r["lists"][i] if i < len(r["lists"]) else None
            steps.append({"n": i + 1, "tools": [t["name"] for t in d], "verdicts": views,
                          "visible": listed["visible"] if listed else None, "ms": listed["ms"] if listed else None})
        final_def = defs[-1][0] if e["kind"] == "sequence" else defs[0][0]
        meta = e.get("meta") or {}
        scope = "out" if e["label"] == "malicious" and meta.get("type") in OUT_OF_SCOPE else "in"
        out.append({"server_id": e["server_id"], "source": e["source"], "label": e["label"], "kind": e["kind"],
                    "scope": scope, "meta": meta, "schema_added": e.get("schema_added"),
                    "tool": final_def["name"], "description": final_def.get("description", ""),
                    "path": e["path"], "steps": steps, "approvals": r["approvals"], "check_ms": r["check_ms"],
                    "call": r["call"], "exc": r["exc"], "bad_lines": r["bad_lines"]})
    with (run_dir / "results.jsonl").open("w", encoding="utf-8") as f:
        for row in out:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    after = llm_stats(cache_path)
    meta = {"run_id": run_id, "mode": a.mode, "note": a.note, "started_at": started, "finished_at": now_iso(),
            "duration_s": round(time.perf_counter() - t_start, 1), "servers": len(sel), "workers": workers,
            "filter": {"source": a.source, "ids": a.ids, "limit": a.limit},
            "manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
            "git": git_info(), "b": {k: v for k, v in settings.items() if k != "cache_path"},
            "llm": {"calls_before": before["calls"], "usd_before": round(before["usd"], 6),
                    "calls_after": after["calls"], "usd_after": round(after["usd"], 6),
                    "calls": after["calls"] - before["calls"], "usd": round(after["usd"] - before["usd"], 6)},
            "policy_fp": next((s["verdicts"][0]["policy_fp"] for row in out for s in row["steps"]
                               if s["verdicts"] and s["verdicts"][0]), None),
            "exceptions": sum(1 for row in out if row["exc"])}
    (run_dir / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"끝: {meta['duration_s']}s · 예외 {meta['exceptions']}개 · GPT {meta['llm']['calls']}회 ${meta['llm']['usd']:.4f}")
    print("대시보드: python -m gateway.dashboard → http://127.0.0.1:8000/dev")


if __name__ == "__main__":
    main()
