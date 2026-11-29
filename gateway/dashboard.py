"""(A) dashboard.py — 담당: A. 다른 사람은 고치지 않는다.

점수·등급·승인 버튼을 보여주는 웹 대시보드. (SPEC 8장)
게이트웨이와 별개 프로그램으로 실행하고, 같은 SQLite·감사 로그 파일을 읽는다.

실행:
    python -m gateway.dashboard          → http://127.0.0.1:8000

보안:
- 127.0.0.1에만 연다.
- 도구 이름·설명·근거는 공격자가 쓴 글일 수 있으므로 화면에 넣기 전에 전부 이스케이프한다(XSS 방지).
- 승인은 POST로만, 같은 출처(127.0.0.1/localhost)에서 온 요청만 받는다(다른 웹사이트가 몰래 승인시키는 CSRF 방지).
"""

import html
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from gateway import audit, dashboard_dev, paths
from gateway.cache import TrustStore, Verdict

HOST = "127.0.0.1"
PORT = int(os.environ.get("LINKUD_DASHBOARD_PORT", "8000"))

LABEL = {"allow": ("허용", "ok"), "approved": ("승인됨", "ok"), "restrict": ("제한", "warn"),
         "block": ("차단", "bad"), "unknown": ("판정 없음", "bad")}

CSS = """
:root{--bg:#f6f7f9;--card:#fff;--text:#1f2328;--muted:#656d76;--line:#d0d7de;
--ok:#1a7f37;--okbg:#dafbe1;--warn:#9a6700;--warnbg:#fff8c5;--bad:#cf222e;--badbg:#ffebe9}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--card:#161b22;--text:#e6edf3;--muted:#8d96a0;
--line:#30363d;--ok:#3fb950;--okbg:#12261e;--warn:#d29922;--warnbg:#272115;--bad:#f85149;--badbg:#2d1214}}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,'Malgun Gothic',sans-serif;
background:var(--bg);color:var(--text);font-size:14px}
main{max-width:1200px;margin:0 auto;padding:24px 16px}h1{font-size:20px;margin:0 0 4px}
h2{font-size:16px;margin:28px 0 10px}.sub{color:var(--muted);margin:0 0 16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;overflow-x:auto}
table{width:100%;border-collapse:collapse}th,td{padding:8px 10px;border-bottom:1px solid var(--line);
text-align:left;vertical-align:top}th{color:var(--muted);font-weight:500;white-space:nowrap}
tr:last-child td{border-bottom:none}.pill{display:inline-block;padding:2px 8px;border-radius:99px;
font-size:12px;font-weight:600;white-space:nowrap}.ok{color:var(--ok);background:var(--okbg)}
.warn{color:var(--warn);background:var(--warnbg)}.bad{color:var(--bad);background:var(--badbg)}
code{font-family:ui-monospace,Consolas,monospace;font-size:12px}.muted{color:var(--muted)}
ul{margin:0;padding-left:18px}button{font:inherit;padding:4px 12px;border-radius:6px;cursor:pointer;
border:1px solid var(--ok);background:var(--ok);color:#fff}
form.search{display:flex;gap:8px;margin-bottom:12px}input{font:inherit;padding:5px 8px;border-radius:6px;
border:1px solid var(--line);background:var(--card);color:var(--text);width:220px}
.empty{padding:16px;color:var(--muted)}.score{font-variant-numeric:tabular-nums}
.banner{padding:10px 14px;border-radius:8px;margin:0 0 16px;font-weight:600}
"""


def esc(x) -> str:
    return html.escape(str(x), quote=True)


def pill(state: str) -> str:
    label, cls = LABEL.get(state, (state, "bad"))
    return f'<span class="pill {cls}">{esc(label)}</span>'


def why_not_approvable(v: Verdict) -> str:
    if v.grade != "restrict":
        return "제한 등급 아님"
    if not v.exposable:
        return "정제 불가 → 승인 불가"
    if not v.key.complete:
        return "서버 지문 없음 → 승인 불가"
    return ""


def verdict_rows(vs: list[Verdict], with_button: bool) -> str:
    if not vs:
        return '<div class="empty">없음</div>'
    rows = []
    for v in vs:
        btn = ""
        if with_button:
            why = why_not_approvable(v)
            btn = (f'<span class="muted">{esc(why)}</span>' if why else
                   f'<form method="post" action="/approve"><input type="hidden" name="rowid" value="{v.rowid}">'
                   f'<button>승인</button></form>')
        reasons = "".join(f"<li>{esc(r)}</li>" for r in v.reasons)
        signals = ", ".join(f"<code>{esc(s)}</code>" for s in v.signals) or '<span class="muted">-</span>'
        name = f" <span class='muted'>({esc(v.server_name)})</span>" if v.server_name else ""
        rows.append(
            f"<tr><td>{pill(v.effective)}</td><td class='score'>{v.score}</td>"
            f"<td>{esc(v.server)}{name}</td><td><b>{esc(v.tool)}</b><br><code class='muted'>{esc(v.hash[:12])}</code></td>"
            f"<td>{signals}</td><td><ul>{reasons}</ul></td><td class='muted'>{esc(v.created_at)}</td>"
            + (f"<td>{btn}</td>" if with_button else "") + "</tr>")
    head = ("<tr><th>상태</th><th>점수</th><th>서버 ID</th><th>도구</th><th>신호</th><th>근거</th><th>판정 시각</th>"
            + ("<th></th>" if with_button else "") + "</tr>")
    return f"<div class='card'><table>{head}{''.join(rows)}</table></div>"


def audit_rows(recs: list[dict]) -> str:
    if not recs:
        return '<div class="empty">없음</div>'
    rows = []
    for r in recs:
        detail = r.get("ref") or r.get("error") or (f"{r.get('score')}점" if "score" in r else "")
        state = r.get("grade", "")
        rows.append(f"<tr><td class='muted'>{esc(r.get('ts', ''))}</td><td><code>{esc(r.get('event', ''))}</code></td>"
                    f"<td>{esc(r.get('server_id', ''))}</td><td>{esc(r.get('tool', ''))}</td>"
                    f"<td>{pill(state) if state else ''}</td><td><code>{esc(detail)}</code></td></tr>")
    return ("<div class='card'><table><tr><th>시각</th><th>이벤트</th><th>서버 ID</th><th>도구</th><th>등급</th>"
            f"<th>참조번호·비고</th></tr>{''.join(rows)}</table></div>")


def mode_banner() -> str:
    """지금 보고 있는 DB가 어느 모드인지 항상 위에 띄운다 (SPEC 8·12장)."""
    if paths.mode() == "dev":
        return ("<p class='banner bad'>⚠ 개발 모드 (가짜 검사기) — 이 화면의 판정은 시연·평가에 쓰지 않습니다 · "
                f"DB <code>{esc(paths.db_path())}</code></p>")
    return f"<p class='banner ok'>실제 모드 · DB <code>{esc(paths.db_path())}</code></p>"


def render(store: TrustStore, ref: str = "", notice: str = "") -> str:
    mode = paths.mode()
    all_v = store.all(mode)  # 현재 모드의 판정만 (다른 모드 판정은 보이지도, 승인되지도 않는다)
    pending = [v for v in all_v if v.grade == "restrict" and not v.approved]
    ref_html = ""
    if ref:
        found = [r for r in audit.find_ref(ref) if r.get("mode") == mode]
        extra = ""
        for rec in found:
            v = store.by_rowid(rec["rowid"]) if isinstance(rec.get("rowid"), int) else None
            if v and v.key.mode == mode:
                extra = "<h2>그 도구의 판정</h2>" + verdict_rows([v], False)
        ref_html = f"<h2>참조번호 {esc(ref)} 조회</h2>" + audit_rows(found) + extra
    note = f"<p class='pill ok'>{esc(notice)}</p>" if notice else ""
    recent = [r for r in audit.read_recent(200) if r.get("mode") == mode][:50]
    return f"""<!doctype html><html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="5">
<title>링커드 게이트웨이 대시보드</title><style>{CSS}{dashboard_dev.DEV_CSS}</style></head><body><main>
<h1>링커드 게이트웨이 대시보드</h1>{dashboard_dev.nav('ops')}{mode_banner()}<p class="sub">5초마다 새로고침 · 도구 {len(all_v)}개 판정 · 승인 대기 {len(pending)}개</p>{note}
<form class="search" method="get" action="/"><input name="ref" placeholder="참조번호 (LK-...)" value="{esc(ref)}"><button>조회</button></form>
{ref_html}
<h2>승인 대기</h2>{verdict_rows(pending, True)}
<h2>전체 판정</h2>{verdict_rows(all_v, False)}
<h2>최근 기록</h2>{audit_rows(recent)}
</main></body></html>"""


class Handler(BaseHTTPRequestHandler):
    store: TrustStore = None  # serve()에서 채움

    def log_message(self, fmt, *args):
        sys.stderr.write("[dashboard] " + fmt % args + "\n")

    def _send(self, code: int, body: str, ctype="text/html; charset=utf-8", headers=None):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/dev":         # 개발자 탭: 평가 실행 결과 (testservers_eval, 로컬 전용)
            return self._send(200, dashboard_dev.render(parse_qs(url.query), CSS))
        if url.path == "/dev.csv":
            body, name = dashboard_dev.csv_export(parse_qs(url.query))
            return self._send(200, body, "text/csv; charset=utf-8",
                              {"Content-Disposition": f'attachment; filename="{name}"'})
        if url.path != "/":
            return self._send(404, "not found", "text/plain; charset=utf-8")
        q = parse_qs(url.query)
        self._send(200, render(self.store, q.get("ref", [""])[0].strip(), q.get("msg", [""])[0]))

    def _same_origin(self) -> bool:
        allowed = {f"http://{HOST}:{PORT}", f"http://localhost:{PORT}"}
        origin = self.headers.get("Origin")
        if origin:
            return origin in allowed
        referer = self.headers.get("Referer", "")
        return any(referer.startswith(a + "/") or referer == a for a in allowed)

    def do_POST(self):
        if urlparse(self.path).path != "/approve":
            return self._send(404, "not found", "text/plain; charset=utf-8")
        if not self._same_origin():
            return self._send(403, "다른 출처에서 온 승인 요청은 받지 않습니다.", "text/plain; charset=utf-8")
        length = min(int(self.headers.get("Content-Length", "0") or 0), 10_000)
        form = parse_qs(self.rfile.read(length).decode("utf-8"))
        raw = form.get("rowid", [""])[0]
        if not raw.isdigit():
            return self._send(400, "rowid가 필요합니다.", "text/plain; charset=utf-8")
        rowid = int(raw)
        ok, msg = self.store.approve(rowid, paths.mode())
        if ok:
            v = self.store.by_rowid(rowid)
            audit.write("approved", server_id=v.server, tool=v.tool, hash=v.hash, rowid=rowid, grade="approved",
                        signals=v.signals)
        from urllib.parse import quote
        self._send(303, "", headers={"Location": "/?msg=" + quote(msg)})


def serve() -> None:
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    Handler.store = TrustStore()
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"대시보드: http://{HOST}:{PORT}  (종료: Ctrl+C)", file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    serve()
