"""(A) api.py — 대시보드 JSON API. 담당: A.

React 프론트(frontend/)가 이 API만 부른다. 화면 HTML은 만들지 않는다.

GET  /api/status                         현재 모드·DB·판정 개수
GET  /api/verdicts?view=all|pending      현재 모드의 판정 목록
POST /api/approve        {"rowid": N}    제한 판정 승인 (같은 출처 + JSON 요청만)
GET  /api/audit?limit=N                  최근 감사 기록 (현재 모드)
GET  /api/ref?ref=LK-...                 참조번호 조회
GET  /api/eval/runs                      평가 실행 목록 (testservers_eval/runs)
GET  /api/eval/summary?run=&cmp=         실행 요약 (탐지율·혼동표·유형별·짝 비교·러그풀)
GET  /api/eval/rows?run=&cmp=&f=&q=&offset=&limit=   실행 결과 행 (페이지 단위)

보안:
- 응답은 JSON만. 도구 이름·설명·근거는 공격자가 쓴 글일 수 있으나 React가 텍스트로만 그린다(HTML로 넣지 않음).
- 승인은 POST + Content-Type: application/json + 같은 출처(Origin/Referer)일 때만 받는다 (CSRF 방지).
- 실행 ID는 목록에 있는 이름만 연다 (경로 조작 방지).
"""

import json
from collections import Counter

from checkers.base import SIGNALS
from gateway import audit, dashboard_dev as dev, paths
from gateway.cache import TrustStore, Verdict

RESULT_KEYS = ("checker", "risk", "confidence", "llm_flagged", "hard_block", "signals", "reasons", "evidence",
               "latency_ms", "error")
ROWS_MAX = 200


def why_not_approvable(v: Verdict) -> str:
    if v.grade != "restrict":
        return "제한 등급 아님"
    if not v.exposable:
        return "안전하게 정제할 수 없어 승인할 수 없음"
    if not v.key.complete:
        return "서버 지문이 없어 승인할 수 없음"
    return ""


def checker_view(r) -> dict:
    if not isinstance(r, dict):
        return {"checker": "?", "error": str(r)}
    return {k: r[k] for k in RESULT_KEYS if k in r}


def verdict_json(v: Verdict) -> dict:
    return {"rowid": v.rowid, "server": v.server, "server_name": v.server_name, "server_version": v.server_version,
            "tool": v.tool, "hash": v.hash, "mode": v.key.mode, "grade": v.grade, "effective": v.effective,
            "score": v.score, "signals": v.signals, "reasons": v.reasons, "exposable": v.exposable,
            "approved": v.approved, "approvable": v.approvable and not v.approved,
            "why_not": "" if v.approvable else why_not_approvable(v),
            "checkers": [checker_view(r) for r in v.results],
            "error": any(isinstance(r, dict) and r.get("error") for r in v.results),
            "created_at": v.created_at, "approved_at": v.approved_at}


def _q(query: dict, key: str, default: str = "") -> str:
    return (query.get(key) or [default])[0].strip()


def _int(query: dict, key: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(_q(query, key, str(default)))))
    except ValueError:
        return default


# ---------- 운영 ----------

def status(store: TrustStore) -> dict:
    mode = paths.mode()
    vs = store.all(mode)
    counts = Counter(v.effective for v in vs)
    return {"mode": mode, "db": str(paths.db_path()), "total": len(vs),
            "counts": {k: counts.get(k, 0) for k in ("allow", "approved", "restrict", "block")},
            "pending": sum(1 for v in vs if v.grade == "restrict" and not v.approved),
            "errors": sum(1 for v in vs if any(isinstance(r, dict) and r.get("error") for r in v.results)),
            "signals": SIGNALS}


def verdicts(store: TrustStore, query: dict) -> dict:
    vs = store.all(paths.mode())
    if _q(query, "view") == "pending":
        vs = [v for v in vs if v.grade == "restrict" and not v.approved]
    return {"items": [verdict_json(v) for v in vs]}


def audit_recent(query: dict) -> dict:
    limit = _int(query, "limit", 100, 1, 500)
    mode = paths.mode()
    return {"items": [r for r in audit.read_recent(limit * 3) if r.get("mode") == mode][:limit]}


def ref_lookup(store: TrustStore, query: dict) -> dict:
    ref = _q(query, "ref")[:40]
    if not ref:
        return {"ref": "", "records": [], "verdict": None}
    mode = paths.mode()
    found = [r for r in audit.find_ref(ref) if r.get("mode") == mode]
    v = None
    for rec in found:
        if isinstance(rec.get("rowid"), int):
            cand = store.by_rowid(rec["rowid"])
            if cand and cand.key.mode == mode:
                v = verdict_json(cand)
    return {"ref": ref, "records": found, "verdict": v}


def approve(store: TrustStore, body: bytes) -> tuple[int, dict]:
    try:
        data = json.loads(body.decode("utf-8") or "{}")
        rowid = int(data["rowid"])
    except (ValueError, KeyError, TypeError):
        return 400, {"ok": False, "message": "rowid가 필요합니다."}
    ok, msg = store.approve(rowid, paths.mode())
    if ok:
        v = store.by_rowid(rowid)
        audit.write("approved", server_id=v.server, tool=v.tool, hash=v.hash, rowid=rowid, grade="approved",
                    signals=v.signals)
    return (200 if ok else 409), {"ok": ok, "message": msg}


# ---------- 평가 (개발자) ----------

def _counter(c: Counter) -> dict:
    return {k: c.get(k, 0) for k in ("allow", "restrict", "block", "err")}


def _pick_runs(query: dict):
    runs = dev.list_runs()
    ids = [r["run_id"] for r in runs]
    run_id = _q(query, "run") if _q(query, "run") in ids else (ids[0] if ids else "")
    cmp_id = _q(query, "cmp") if _q(query, "cmp") in ids and _q(query, "cmp") != run_id else ""
    return runs, run_id, cmp_id


def _changed(rows, cmp_rows) -> set:
    prev = {r["server_id"]: dev.grade_col(r) for r in cmp_rows}
    return {r["server_id"] for r in rows if r["server_id"] in prev and prev[r["server_id"]] != dev.grade_col(r)}


def eval_runs() -> dict:
    return {"items": dev.list_runs()}


def stats_json(s: dict) -> dict:
    names = [g for g in dev.GROUP_ORDER if g in s["groups"]] + [g for g in s["groups"] if g not in dev.GROUP_ORDER]
    groups = []
    for name in names:
        c = s["groups"][name]
        kind = "oos" if name == "시나리오 · 범위 밖" else ("benign" if name in ("AWS 정상", "시나리오 · 대조군") else "malicious")
        groups.append({"name": name, "kind": kind, "counts": _counter(c), "n": sum(c.values())})
    return {"malicious": _counter(s["m"]), "benign": _counter(s["b"]), "m_done": s["m_done"], "b_done": s["b_done"],
            "detected": s["det"], "false_pos": s["fp"], "det_rate": s["det_rate"], "fp_rate": s["fp_rate"],
            "errors": s["errors"], "out_of_scope": _counter(s["oos"]), "groups": groups,
            "pairs": dict(s["pairs"]), "rug": {"n": s["rug"]["n"], "rechecked": s["rug"]["rechecked"],
                                                "carried": s["rug"]["carried"], "after": _counter(s["rug"]["after"])},
            "time_ms": {"avg": s["t_avg"], "p95": s["t_p95"], "max": s["t_max"]}}


def eval_summary(query: dict) -> dict:
    runs, run_id, cmp_id = _pick_runs(query)
    if not run_id:
        return {"run": None}
    rows = dev.load_results(run_id, runs)
    cmp_rows = dev.load_results(cmp_id, runs) if cmp_id else []
    cats = Counter(dev.category(r) for r in rows)
    return {"run": next(r for r in runs if r["run_id"] == run_id), "cmp": cmp_id or None,
            "stats": stats_json(dev.stats(rows)), "cmp_stats": stats_json(dev.stats(cmp_rows)) if cmp_id else None,
            "counts": {"miss": cats["miss"], "fp": cats["fp"], "err": cats["err"], "oos": cats["oos"],
                       "det": cats["det"], "ok": cats["ok"], "all": len(rows),
                       "changed": len(_changed(rows, cmp_rows)) if cmp_id else None}}


def row_json(r: dict) -> dict:
    return {"server_id": r["server_id"], "source": r["source"], "source_label": dev.source_label(r),
            "group": dev.group(r), "label": r["label"], "scope": r.get("scope"), "kind": r.get("kind"),
            "category": dev.category(r), "grade": dev.grade_col(r), "verdict": dev.final_verdict(r),
            "steps": r.get("steps"), "approvals": r.get("approvals"), "meta": r.get("meta"),
            "tool": r.get("tool"), "description": r.get("description") or "", "schema_added": r.get("schema_added"),
            "check_ms": r.get("check_ms"), "call": r.get("call"), "exc": r.get("exc"), "path": r.get("path")}


def eval_rows(query: dict) -> dict:
    runs, run_id, cmp_id = _pick_runs(query)
    if not run_id:
        return {"items": [], "total": 0}
    rows = dev.load_results(run_id, runs)
    changed = _changed(rows, dev.load_results(cmp_id, runs)) if cmp_id else set()
    f = _q(query, "f", "all")
    if f not in dict(dev.FILTERS):
        f = "all"
    shown = dev.filter_rows(rows, f, _q(query, "q")[:100], changed)
    offset = _int(query, "offset", 0, 0, 100_000)
    limit = _int(query, "limit", 50, 1, ROWS_MAX)
    return {"items": [row_json(r) for r in shown[offset:offset + limit]], "total": len(shown),
            "offset": offset, "limit": limit, "filter": f}


GET_ROUTES = {
    "/api/status": lambda store, q: status(store),
    "/api/verdicts": verdicts,
    "/api/audit": lambda store, q: audit_recent(q),
    "/api/ref": ref_lookup,
    "/api/eval/runs": lambda store, q: eval_runs(),
    "/api/eval/summary": lambda store, q: eval_summary(q),
    "/api/eval/rows": lambda store, q: eval_rows(q),
}
