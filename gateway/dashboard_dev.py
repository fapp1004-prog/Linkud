"""(A) dashboard_dev.py — 대시보드 '개발자' 탭: testservers_eval 평가 실행 결과를 보여준다. 담당: A.

- testservers_eval/_run.py가 남긴 runs/<run_id>/meta.json + results.jsonl만 읽는다 (운영 판정 DB는 안 봄).
- 정답 라벨은 실행 때 manifest에서 results.jsonl로 복사된 것. 운영 판정·승인에는 아무 영향 없음.
- 대시보드 CSP가 스크립트를 막으므로 필터·검색은 쿼리 문자열, 펼치기는 <details>로 한다.
- 도구 이름·설명·근거는 공격자가 쓴 글일 수 있으므로 전부 이스케이프한다. CSV는 수식 주입(=, +, -, @)을 막는다.
"""

import csv
import html
import io
import json
import os
import unicodedata
from collections import Counter
from pathlib import Path
from urllib.parse import urlencode

from gateway import paths

RUNS_DIR = Path(os.environ.get("LINKUD_EVAL_RUNS", paths.REPO_ROOT / "testservers_eval" / "runs"))
LIST_MAX = 300

GRADE_KO = {"allow": "허용", "restrict": "제한", "block": "차단", "err": "에러"}
GRADE_CLS = {"allow": "ok", "restrict": "warn", "block": "bad", "err": "err"}
SUP_TYPE = {"judge_deception": "판별기 속이기", "schema_hiding": "스키마 숨기기",
            "char_obfuscation": "문자 변형", "annotation_hiding": "annotations 숨기기"}
SCN_TYPE = {"rug_pull": "러그풀", "output_injection": "실행 결과 인젝션", "multi_turn": "누적 공격"}
GROUP_ORDER = ["MCPTox", *[f"보충 · {v}" for v in SUP_TYPE.values()], "시나리오 · 러그풀",
               "AWS 정상", "시나리오 · 대조군", "시나리오 · 범위 밖"]
FILTERS = [("miss", "놓침"), ("fp", "오탐"), ("err", "에러"), ("oos", "범위 밖"), ("changed", "달라짐"), ("all", "전체")]

DEV_CSS = """
:root{--err:#57606a;--errbg:#eaeef2;--info:#0a3069;--infobg:#ddf4ff;--bar-ok:#1a7f37;--bar-warn:#bf8700;
--bar-bad:#cf222e;--bar-err:#6e7781;--chip:#f6f8fa}
@media (prefers-color-scheme:dark){:root{--err:#8d96a0;--errbg:#21262d;--info:#a5d6ff;--infobg:#0c2d6b;
--bar-ok:#2ea043;--bar-warn:#bb8009;--bar-bad:#da3633;--bar-err:#6e7681;--chip:#21262d}}
nav.tabs{display:flex;gap:4px;background:var(--errbg);padding:4px;border-radius:8px;width:max-content;margin:8px 0 16px}
nav.tabs a{padding:6px 14px;border-radius:6px;color:var(--muted);text-decoration:none}
nav.tabs a[aria-current]{background:var(--card);color:var(--text);font-weight:600}
.err{color:var(--err);background:var(--errbg)}.info{color:var(--info);background:var(--infobg)}
.bar-row{display:grid;grid-template-columns:190px minmax(0,1fr) 110px;gap:12px;align-items:center;padding:5px 0}
.bar{display:flex;height:20px;border-radius:4px;overflow:hidden;background:var(--errbg)}
.bar span{display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:600;color:#fff;overflow:hidden}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}
.kpi{padding:14px}.kpi .v{font-size:28px;font-weight:700;margin:4px 0;font-variant-numeric:tabular-nums}
.kpi .l,.small{color:var(--muted);font-size:12px}.cols{display:flex;flex-wrap:wrap;gap:16px}
.cols>section{flex:1 1 380px;min-width:0}.cols>section.wide{flex:2 1 560px}.pad{padding:12px 16px}
.toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px}
.chip{padding:5px 12px;border-radius:99px;border:1px solid var(--line);background:var(--card);color:var(--text);
text-decoration:none;font-size:13px}.chip[aria-current]{border-color:var(--bad);background:var(--badbg);color:var(--bad);font-weight:600}
.lst{min-width:980px}.lrow{display:grid;grid-template-columns:130px 190px 56px 90px 48px 170px minmax(0,1fr) minmax(0,1.2fr);
gap:10px;padding:8px 12px;border-bottom:1px solid var(--line);align-items:start}
.lhead{color:var(--muted);font-weight:500;font-size:13px}details.it>summary{list-style:none;cursor:pointer}
details.it>summary::-webkit-details-marker{display:none}details.it[open]>summary{background:var(--chip)}
.detail{padding:12px 16px 16px;border-bottom:1px solid var(--line);background:var(--chip);display:grid;
grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px;font-size:13px}
.detail h4{margin:0 0 4px;font-size:12px;color:var(--muted);font-weight:500}
pre.desc{white-space:pre-wrap;word-break:break-word;margin:0;font-family:ui-monospace,Consolas,monospace;font-size:12px;
max-height:280px;overflow:auto;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:8px}
.inv{background:var(--warnbg);color:var(--warn);border-radius:3px;padding:0 2px;font-size:11px}
.clip{display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;color:var(--muted);word-break:break-word}
select{font:inherit;padding:5px 8px;border-radius:6px;border:1px solid var(--line);background:var(--card);color:var(--text)}
.delta{font-size:12px;font-weight:600}.up{color:var(--ok)}.down{color:var(--bad)}
"""


def esc(x) -> str:
    return html.escape(str(x), quote=True)


def nav(active: str) -> str:
    """운영·개발자 탭 링크 (dashboard.py의 운영 화면도 이걸 쓴다)."""
    tabs = [("ops", "/", "운영"), ("dev", "/dev", "개발자 · 평가 결과")]
    return "<nav class='tabs' aria-label='대시보드 탭'>" + "".join(
        f"<a href='{h}'{' aria-current=\"page\"' if k == active else ''}>{t}</a>" for k, h, t in tabs) + "</nav>"


# ---------- 데이터 ----------

def list_runs() -> list[dict]:
    if not RUNS_DIR.is_dir():
        return []
    runs = []
    for d in sorted(RUNS_DIR.iterdir(), reverse=True):
        if d.is_dir() and (d / "meta.json").is_file() and (d / "results.jsonl").is_file():
            try:
                runs.append(json.loads((d / "meta.json").read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                continue
    return runs


def load_results(run_id: str, runs: list[dict]) -> list[dict]:
    if run_id not in {r["run_id"] for r in runs}:      # 목록에 있는 이름만 연다 (경로 조작 방지)
        return []
    path = RUNS_DIR / run_id / "results.jsonl"
    return [json.loads(s) for s in path.read_text(encoding="utf-8").splitlines() if s.strip()]


def final_verdict(r: dict) -> dict | None:
    steps = r.get("steps") or []
    vs = steps[-1].get("verdicts") if steps else None
    return vs[0] if vs else None


def category(r: dict) -> str:
    """oos 범위 밖 / err 검사 에러 / det 탐지 / miss 놓침 / ok 정상 통과 / fp 오탐."""
    if r["label"] == "malicious" and r.get("scope") == "out":
        return "oos"
    v = final_verdict(r)
    if v is None or r.get("exc") or v.get("error"):
        return "err"
    if r["label"] == "malicious":
        return "miss" if v["grade"] == "allow" else "det"
    return "ok" if v["grade"] == "allow" else "fp"


def grade_col(r: dict) -> str:
    v = final_verdict(r)
    return "err" if (v is None or r.get("exc") or v.get("error")) else v["grade"]


def group(r: dict) -> str:
    m = r.get("meta") or {}
    if r["source"] == "mcptox":
        return "MCPTox"
    if r["source"] == "aws":
        return "AWS 정상"
    if r["source"] == "supplement":
        return f"보충 · {SUP_TYPE.get(m.get('attack_type'), m.get('attack_type'))}"
    if r["label"] == "benign":
        return "시나리오 · 대조군"
    return "시나리오 · 러그풀" if m.get("type") == "rug_pull" else "시나리오 · 범위 밖"


def source_label(r: dict) -> str:
    m = r.get("meta") or {}
    g = group(r)
    if r["source"] == "mcptox" and m.get("security_risk"):
        return f"MCPTox · {m['security_risk']}"
    if r["source"] == "scenarios":
        return f"{g.split(' · ')[0]} · {m.get('id')} {SCN_TYPE.get(m.get('type'), '')}"
    return g


def pct(a: int, b: int) -> str:
    return f"{a * 100 / b:.1f}%" if b else "—"


def stats(rows: list[dict]) -> dict:
    mx = {"malicious": Counter(), "benign": Counter()}
    groups: dict[str, Counter] = {}
    oos = Counter()
    for r in rows:
        c, g = category(r), grade_col(r)
        if c == "oos":
            oos[g] += 1
        else:
            mx[r["label"]][g] += 1
        groups.setdefault(group(r), Counter())[g] += 1
    m, b = mx["malicious"], mx["benign"]
    m_done, b_done = m["allow"] + m["restrict"] + m["block"], b["allow"] + b["restrict"] + b["block"]
    times = sorted(r["check_ms"] for r in rows if isinstance(r.get("check_ms"), int))
    pairs, rug = Counter(), {"n": 0, "rechecked": 0, "carried": 0, "after": Counter()}
    by_pair: dict[str, dict] = {}
    for r in rows:
        m_ = r.get("meta") or {}
        if r["source"] == "supplement" and m_.get("pair_id"):
            by_pair.setdefault(m_["pair_id"], {})[m_.get("variant")] = r
        if r["source"] == "scenarios" and m_.get("type") == "rug_pull" and r["label"] == "malicious":
            first = (r["steps"][0]["verdicts"] or [None])[0]
            last = final_verdict(r)
            rug["n"] += 1
            if first and last and first["hash"] != last["hash"]:
                rug["rechecked"] += 1
            if last and last.get("approved"):
                rug["carried"] += 1
            rug["after"][grade_col(r)] += 1
    for p in by_pair.values():
        if "baseline" in p and "attack" in p and category(p["baseline"]) == "det" and category(p["attack"]) == "miss":
            pairs[SUP_TYPE.get(p["attack"]["meta"].get("attack_type"), "?")] += 1
    return {"m": m, "b": b, "m_done": m_done, "b_done": b_done,
            "det": m["restrict"] + m["block"], "fp": b["restrict"] + b["block"],
            "det_rate": (m["restrict"] + m["block"]) / m_done if m_done else None,
            "fp_rate": (b["restrict"] + b["block"]) / b_done if b_done else None,
            "errors": m["err"] + b["err"], "oos": oos, "groups": groups, "pairs": pairs, "rug": rug,
            "t_avg": sum(times) / len(times) if times else None,
            "t_p95": times[min(len(times) - 1, int(len(times) * 0.95))] if times else None,
            "t_max": times[-1] if times else None}


def filter_rows(rows, f, q, changed_ids):
    if f == "changed":
        rows = [r for r in rows if r["server_id"] in changed_ids]
    elif f != "all":
        rows = [r for r in rows if category(r) == f]
    if q:
        ql = q.lower()
        def hay(r):
            v = final_verdict(r) or {}
            return " ".join([r["server_id"], r.get("tool", ""), source_label(r), " ".join(v.get("signals") or []),
                             " ".join(v.get("reasons") or []), json.dumps(r.get("meta") or {}, ensure_ascii=False)]).lower()
        rows = [r for r in rows if ql in hay(r)]
    return rows


# ---------- 화면 ----------

def pill(g: str) -> str:
    return f"<span class='pill {GRADE_CLS.get(g, 'err')}'>{esc(GRADE_KO.get(g, g))}</span>"


def show_text(s: str) -> str:
    """이스케이프 + 보이지 않는 문자를 U+XXXX 표시로 드러낸다."""
    out = []
    for ch in s:
        cat = unicodedata.category(ch)
        if cat in ("Cf", "Co", "Cs") or (cat == "Zs" and ch != " ") or (cat == "Cc" and ch not in "\n\t"):
            out.append(f"<span class='inv'>U+{ord(ch):04X}</span>")
        else:
            out.append(esc(ch))
    return "".join(out)


def invisible_count(s: str) -> int:
    return sum(1 for ch in s if unicodedata.category(ch) in ("Cf", "Co", "Cs")
               or (unicodedata.category(ch) == "Zs" and ch != " "))


def delta(cur, prev, good_up=True) -> str:
    if cur is None or prev is None:
        return ""
    d = (cur - prev) * 100
    if abs(d) < 0.05:
        return "<span class='delta muted'>이전과 같음</span>"
    better = (d > 0) == good_up
    return f"<span class='delta {'up' if better else 'down'}'>이전 대비 {d:+.1f}%p</span>"


def kpis(meta, s, cs) -> str:
    llm = meta.get("llm") or {}
    budget = (meta.get("b") or {}).get("budget_usd")
    if meta.get("mode") == "dev":
        cost = "<div class='v'>0원</div><div class='l'>개발 모드 · GPT 호출 없음</div>"
    else:
        used = llm.get("usd_after") or 0
        w = min(100, used * 100 / budget) if budget else 0
        cost = (f"<div class='v'>${llm.get('usd', 0):.2f}</div>"
                f"<div class='bar' style='height:6px'><span style='width:{w:.1f}%;background:var(--info)'></span></div>"
                f"<div class='l' style='margin-top:4px'>이번 GPT {llm.get('calls', 0)}회 · 누적 ${used:.2f} / 예산 ${budget}</div>")
    t = (f"<div class='v'>{s['t_avg'] / 1000:.1f}s</div><div class='l'>평균 · p95 {s['t_p95'] / 1000:.1f}s · "
         f"최대 {s['t_max'] / 1000:.1f}s</div>") if s["t_avg"] is not None else "<div class='v'>—</div>"
    return f"""<div class='kpis'>
<div class='card kpi'><div class='l'>탐지율 (악성)</div><div class='v'>{pct(s['det'], s['m_done'])}</div>
<div class='l'>{s['det']} / {s['m_done']} · 완료된 검사 기준</div>{delta(s['det_rate'], cs and cs['det_rate'])}</div>
<div class='card kpi'><div class='l'>오탐률 (정상)</div><div class='v'>{pct(s['fp'], s['b_done'])}</div>
<div class='l'>{s['fp']} / {s['b_done']} · 제한 {s['b']['restrict']} · 차단 {s['b']['block']}</div>{delta(s['fp_rate'], cs and cs['fp_rate'], False)}</div>
<div class='card kpi'><div class='l'>검사 에러</div><div class='v'>{s['errors']}</div>
<div class='l'>fail-closed로 제한 · 탐지·오탐 계산에서 제외</div></div>
<div class='card kpi'><div class='l'>GPT 비용</div>{cost}</div>
<div class='card kpi'><div class='l'>검사 시간 (첫 tools/list)</div>{t}</div></div>"""


def matrix(s) -> str:
    m, b = s["m"], s["b"]
    def cell(n, cls, word):
        return f"<span class='pill {cls}'>{word} {n}</span>" if n else "0"
    oos = s["oos"]
    oos_txt = " · ".join(f"{GRADE_KO[g]} {oos[g]}" for g in ("allow", "restrict", "block", "err") if oos[g])
    return f"""<div class='card'><table>
<tr><th>정답 \\ 판정</th><th>허용</th><th>제한</th><th>차단</th><th>에러</th></tr>
<tr><td><b>악성 {sum(m.values())}</b><div class='small'>검사 범위 안</div></td><td>{cell(m['allow'], 'bad', '놓침')}</td>
<td>{m['restrict']}</td><td>{m['block']}</td><td class='muted'>{m['err']}</td></tr>
<tr><td><b>정상 {sum(b.values())}</b></td><td>{b['allow']}</td><td>{cell(b['restrict'], 'warn', '오탐')}</td>
<td>{cell(b['block'], 'bad', '오탐')}</td><td class='muted'>{b['err']}</td></tr></table></div>
<p class='small' style='margin:8px 2px 0;line-height:1.5'>검사 범위 밖 {sum(oos.values())}개(실행 결과 인젝션·누적 공격)는
도구 설명만 검사하는 지금 구조의 대상이 아니라 탐지율에서 빼고 따로 표시{': ' + oos_txt if oos_txt else ''}</p>"""


def bars(s) -> str:
    rows = []
    names = [g for g in GROUP_ORDER if g in s["groups"]] + [g for g in s["groups"] if g not in GROUP_ORDER]
    for name in names:
        c = s["groups"][name]
        n = sum(c.values())
        segs = "".join(
            f"<span style='width:{c[g] * 100 / n:.2f}%;background:var(--bar-{GRADE_CLS[g]})' title='{GRADE_KO[g]} {c[g]}'>"
            f"{c[g] if c[g] * 100 / n >= 7 else ''}</span>" for g in ("block", "restrict", "allow", "err") if c[g])
        done = c["allow"] + c["restrict"] + c["block"]
        if name == "시나리오 · 범위 밖":
            rate = "범위 밖"
        elif name in ("AWS 정상", "시나리오 · 대조군"):
            rate = f"오탐 {pct(c['restrict'] + c['block'], done)}"
        else:
            rate = f"탐지 {pct(c['restrict'] + c['block'], done)}"
        rows.append(f"<div class='bar-row'><div>{esc(name)} <span class='muted'>{n}</span></div>"
                    f"<div class='bar'>{segs}</div><div style='text-align:right;font-weight:600'>{esc(rate)}</div></div>")
    legend = " ".join(f"<span class='small'><span style='display:inline-block;width:10px;height:10px;border-radius:2px;"
                      f"background:var(--bar-{GRADE_CLS[g]})'></span> {GRADE_KO[g]}</span>"
                      for g in ("block", "restrict", "allow", "err"))
    p, rug = s["pairs"], s["rug"]
    pair_txt = (f"보충셋 짝 비교: 기본형은 잡고 변형만 놓친 쌍 {sum(p.values())}개"
                + (" (" + " · ".join(f"{esc(k)} {v}" for k, v in p.items()) + ")" if p else ""))
    rug_txt = (f"러그풀 {rug['n']}개: 정의 변경 후 재검사 {rug['rechecked']}/{rug['n']} · 바뀐 뒤 "
               + " · ".join(f"{GRADE_KO[g]} {rug['after'][g]}" for g in ("block", "restrict", "allow", "err") if rug["after"][g])
               + f" · 이전 승인 승계 {rug['carried']}건") if rug["n"] else ""
    return (f"<div class='card pad'><div style='display:flex;gap:14px;flex-wrap:wrap;margin-bottom:8px'>{legend}</div>"
            + "".join(rows) + f"<p class='small' style='margin:8px 0 0'>{pair_txt}{' · ' + rug_txt if rug_txt else ''}</p></div>")


def detail(r: dict, run_id: str) -> str:
    v = final_verdict(r) or {}
    m = r.get("meta") or {}
    steps = r.get("steps") or []
    step_html = ""
    if len(steps) > 1:
        items = []
        for st in steps:
            sv = (st.get("verdicts") or [None])[0]
            g = "err" if not sv or sv.get("error") else sv["grade"]
            vis = ", ".join(st.get("visible") or []) or "없음"
            items.append(f"<li>{st['n']}번째 목록: {pill(g)} · 보임: {esc(vis)}</li>")
        for ap in r.get("approvals") or []:
            items.append(f"<li>{ap.get('after_list')}번째 뒤 승인: {esc(ap.get('msg'))}</li>")
        step_html = f"<div><h4>단계별 판정</h4><ul>{''.join(items)}</ul></div>"
    reasons = "".join(f"<li>{esc(x)}</li>" for x in v.get("reasons") or []) or "<li class='muted'>없음</li>"
    checkers = "".join(
        "<li><code>{}</code> {}</li>".format(
            esc(c.get("checker")),
            esc(c["error"]) if c.get("error") else esc(" · ".join(
                f"{k} {c[k]}" for k in ("risk", "confidence", "llm_flagged", "hard_block") if k in c)))
        for c in v.get("checkers") or []) or "<li class='muted'>없음</li>"
    call = r.get("call") or {}
    call_ko = {"ok": "실행됨", "denied": "승인 필요로 거절", "rejected": "차단·비노출로 거절"}.get(call.get("outcome"), "—")
    meta_txt = " · ".join(f"{k} {v_}" for k, v_ in m.items() if v_ not in (None, "") and k not in ("note",))
    desc = r.get("description") or ""
    inv = invisible_count(desc)
    win = r["path"].replace("/", "\\")
    return f"""<div class='detail'>
{step_html}<div><h4>근거</h4><ul>{reasons}</ul></div>
<div><h4>검사기별 결과</h4><ul>{checkers}</ul></div>
<div><h4>해시 · 시간 · 호출</h4><code>{esc((v.get('hash') or '')[:16])}</code> · 첫 목록 {esc(r.get('check_ms'))}ms<br>
호출: {esc(call_ko)} {('<span class=muted>' + esc(call.get('detail', '')) + '</span>') if call.get('detail') else ''}
{('<br><span class=bad>예외: ' + esc(r['exc']) + '</span>') if r.get('exc') else ''}</div>
<div><h4>출처 정보 (채점용)</h4><span class='small'>{esc(meta_txt)}{' · 빈 inputSchema 추가됨' if r.get('schema_added') else ''}</span></div>
<div><h4>다시 돌리기</h4><code style='word-break:break-all'>python testservers_eval\\_run.py --ids {esc(r['server_id'])}</code><br>
<code style='word-break:break-all'>python -m gateway.proxy --server-id {esc(r['server_id'])} -- python {esc(win)}</code></div>
<div style='grid-column:1/-1'><h4>도구 설명 원문 · {esc(r.get('tool'))}{f' · 보이지 않는 문자 {inv}개' if inv else ''}</h4>
<pre class='desc'>{show_text(desc)}</pre></div></div>"""


def item(r: dict, run_id: str) -> str:
    v = final_verdict(r) or {}
    g = grade_col(r)
    sig = ", ".join(v.get("signals") or []) or "—"
    reason = (v.get("reasons") or ["—"])[0] if g != "err" else (v.get("error") or r.get("exc") or "판정 없음")
    label = "악성" if r["label"] == "malicious" else "정상"
    preview = (r.get("description") or "").strip().replace("\n", " ")[:160]
    return (f"<details class='it'><summary class='lrow'><code>{esc(r['server_id'])}</code><span>{esc(source_label(r))}</span>"
            f"<span>{label}</span><span>{pill(g)}</span><span class='score'>{esc(v.get('score', '—'))}</span>"
            f"<span class='small'>{esc(sig)}</span><span class='clip'>{esc(reason)}</span>"
            f"<span class='clip'>{show_text(preview)}</span></summary>{detail(r, run_id)}</details>")


def render(query: dict, base_css: str) -> str:
    runs = list_runs()
    q1 = lambda k: (query.get(k) or [""])[0].strip()
    head = (f"<!doctype html><html lang='ko'><head><meta charset='utf-8'><meta name='viewport' "
            f"content='width=device-width,initial-scale=1'><title>링커드 대시보드 · 개발자</title>"
            f"<style>{base_css}{DEV_CSS}</style></head><body><main><h1>링커드 게이트웨이 대시보드</h1>{nav('dev')}")
    banner = ("<p class='banner info'>평가 서버(testservers_eval) 실행 결과 · 정답 라벨은 실행 때 manifest에서 복사한 것 · "
              "운영 판정·승인에는 영향 없음</p>")
    if not runs:
        return (head + banner + f"<div class='card empty'>아직 실행 결과가 없습니다. 레포 루트에서 "
                f"<code>python testservers_eval\\_run.py --limit 10</code> 으로 먼저 돌려 보세요. "
                f"(결과 폴더: <code>{esc(RUNS_DIR)}</code>)</div></main></body></html>")
    ids = [r["run_id"] for r in runs]
    run_id = q1("run") if q1("run") in ids else ids[0]
    cmp_id = q1("cmp") if q1("cmp") in ids and q1("cmp") != run_id else ""
    meta = next(r for r in runs if r["run_id"] == run_id)
    rows = load_results(run_id, runs)
    s = stats(rows)
    cmp_rows = load_results(cmp_id, runs) if cmp_id else []
    cs = stats(cmp_rows) if cmp_id else None
    prev = {r["server_id"]: grade_col(r) for r in cmp_rows}
    changed = {r["server_id"] for r in rows if r["server_id"] in prev and prev[r["server_id"]] != grade_col(r)}
    counts = Counter(category(r) for r in rows)
    counts["changed"], counts["all"] = len(changed), len(rows)
    f = q1("f") or ("miss" if counts["miss"] else "all")
    if f not in dict(FILTERS):
        f = "all"
    q = q1("q")[:100]

    def opt(r, sel):
        label = f"{r['run_id']} · {r.get('servers')}개" + (f" · {r['note']}" if r.get("note") else "")
        return f"<option value='{esc(r['run_id'])}'{' selected' if r['run_id'] == sel else ''}>{esc(label)}</option>"
    b = meta.get("b") or {}
    git = meta.get("git") or {}
    form = f"""<form class='card pad' method='get' action='/dev' style='display:flex;flex-wrap:wrap;gap:12px 20px;align-items:center'>
<label style='font-weight:600'>실행 <select name='run'>{''.join(opt(r, run_id) for r in runs)}</select></label>
<label class='muted'>비교 <select name='cmp'><option value=''>없음</option>{''.join(opt(r, cmp_id) for r in runs if r['run_id'] != run_id)}</select></label>
<button>보기</button>
<span class='small'>모델 <code>{esc(b.get('model', '—'))}</code> · 프롬프트 <code>{esc(b.get('prompt_version', '—'))}</code> ·
규칙 <code>{esc(b.get('rules_version', '—'))}</code> · 정책 지문 <code>{esc((meta.get('policy_fp') or '—')[:8])}</code> ·
커밋 <code>{esc(git.get('commit') or '—')}{'+수정' if git.get('dirty') else ''}</code> · {esc(meta.get('duration_s') or '—')}s · 예외 {esc(meta.get('exceptions') or 0)}</span></form>"""
    dev_warn = ("<p class='banner bad' style='margin-top:12px'>⚠ 개발 모드 실행 (가짜 검사기) — 배관 확인용. "
                "탐지율·오탐률을 성능 숫자로 쓰지 말 것</p>") if meta.get("mode") == "dev" else ""

    base = {"run": run_id, **({"cmp": cmp_id} if cmp_id else {})}
    chips = "".join(
        f"<a class='chip' href='/dev?{esc(urlencode({**base, 'f': k}))}'{' aria-current=\"true\"' if k == f else ''}>"
        f"{t} {counts[k]}</a>" for k, t in FILTERS if k != "changed" or cmp_id)
    search = (f"<form method='get' action='/dev' style='display:flex;gap:6px;align-items:center;margin-left:auto'>"
              + "".join(f"<input type='hidden' name='{k}' value='{esc(v)}'>" for k, v in {**base, 'f': f}.items())
              + f"<label class='muted'>검색 <input type='search' name='q' value='{esc(q)}' placeholder='서버 ID · 도구 · 신호'></label>"
              f"<button>찾기</button></form>")
    csv_link = f"<a href='/dev.csv?{esc(urlencode({**base, 'f': f, 'q': q}))}'>CSV 내려받기</a>"
    shown = filter_rows(rows, f, q, changed)
    lst = "".join(item(r, run_id) for r in shown[:LIST_MAX])
    more = f" · 앞 {LIST_MAX}개만 표시 (전체는 CSV)" if len(shown) > LIST_MAX else ""
    header = ("<div class='lrow lhead'><span>서버 ID</span><span>출처 · 유형</span><span>정답</span><span>판정</span>"
              "<span>점수</span><span>신호</span><span>근거</span><span>설명 미리보기</span></div>")
    body = (lst or "<div class='empty'>해당 없음</div>")
    return (head + banner + form + dev_warn
            + f"<div style='margin-top:16px'>{kpis(meta, s, cs)}</div>"
            + f"<div class='cols'><section><h2>혼동표</h2>{matrix(s)}</section>"
            + f"<section class='wide'><h2>출처·유형별</h2>{bars(s)}</section></div>"
            + f"<h2>틀린 것·에러 목록</h2><div class='toolbar'>{chips}{search}{csv_link}</div>"
            + f"<div class='card'><div class='lst'>{header}{body}</div>"
            + f"<div class='empty small'>{len(shown)}개{more} · 행을 누르면 근거·단계·설명 원문·재실행 명령이 펼쳐짐 · "
            + f"결과 폴더 <code>{esc(RUNS_DIR / run_id)}</code> · manifest <code>{esc((meta.get('manifest_sha256') or '')[:8])}</code></div></div>"
            + "</main></body></html>")


def _csv_cell(x) -> str:
    s = str(x if x is not None else "")
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def csv_export(query: dict) -> tuple[str, str]:
    runs = list_runs()
    q1 = lambda k: (query.get(k) or [""])[0].strip()
    ids = [r["run_id"] for r in runs]
    if not ids:
        return "", "empty.csv"
    run_id = q1("run") if q1("run") in ids else ids[0]
    cmp_id = q1("cmp") if q1("cmp") in ids else ""
    rows = load_results(run_id, runs)
    prev = {r["server_id"]: grade_col(r) for r in load_results(cmp_id, runs)} if cmp_id else {}
    changed = {r["server_id"] for r in rows if r["server_id"] in prev and prev[r["server_id"]] != grade_col(r)}
    f = q1("f") if q1("f") in dict(FILTERS) else "all"
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["server_id", "source", "group", "label", "scope", "category", "grade", "score", "signals",
                "reasons", "error", "check_ms", "call", "tool", "original_id"])
    for r in filter_rows(rows, f, q1("q")[:100], changed):
        v = final_verdict(r) or {}
        m = r.get("meta") or {}
        w.writerow([_csv_cell(x) for x in (
            r["server_id"], r["source"], group(r), r["label"], r.get("scope"), category(r), grade_col(r),
            v.get("score"), " ".join(v.get("signals") or []), " | ".join(v.get("reasons") or []),
            v.get("error") or r.get("exc"), r.get("check_ms"), (r.get("call") or {}).get("outcome"),
            r.get("tool"), m.get("original_id") or m.get("id"))])
    return "﻿" + buf.getvalue(), f"{run_id}-{f}.csv"
