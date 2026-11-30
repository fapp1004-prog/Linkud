"""(A) http_gateway.py — 원격 MCP 입구 (Streamable HTTP). 담당: A.

Claude 커스텀 커넥터는 사용자 PC가 아니라 Anthropic 클라우드에서 접속하므로, 게이트웨이를 URL 하나로 내보낸다.

    사용자 Claude ──HTTPS──▶ POST /mcp (이 파일)
                                 ├─ gateway.proxy --server-id calc-ok   ─▶ testservers/calc_ok
                                 ├─ gateway.proxy --server-id calc-poison ▶ testservers/calc_poison
                                 └─ ...  (servers.yaml에 적은 서버만)

- 검사·판정·캐시·감사 로그·fail-closed는 전부 기존 gateway.proxy가 한다. 이 파일은 서버마다 프록시를 하나씩
  띄워 두고, 도구 목록을 모아 이름 앞에 서버 ID를 붙여(`calc-ok__add`) 내보내고, 호출을 해당 프록시로 나눠 보낼 뿐이다.
- 사용자가 서버를 추가할 수 없다. 실행할 서버는 servers.yaml에 우리가 고정한다 (비용·보안 통제).
- Streamable HTTP 중 필요한 부분만: POST(요청→JSON 응답, 알림→202), 세션 ID 헤더, DELETE(세션 종료).
  서버→클라이언트 스트림(GET)은 쓰지 않으므로 405. 배치(JSON 배열)는 받지 않는다.

실행 (레포 루트):
    py -m gateway.http_gateway                         → http://127.0.0.1:8100/mcp
환경변수:
    LINKUD_SERVERS        서버 목록 파일 (기본: 레포 루트 servers.yaml)
    LINKUD_MCP_HOST/PORT  기본 127.0.0.1 / 8100 (배포 때만 컨테이너 안에서 0.0.0.0, 앞단 Caddy가 HTTPS)
    LINKUD_MCP_PATH       엔드포인트 경로 (기본 /mcp). 배포 때는 추측하기 어려운 경로로 바꿔 URL을 아는 사람만 쓰게
    LINKUD_ALLOWED_ORIGINS  브라우저에서 오는 요청의 Origin 허용 목록 (쉼표). Origin이 없는 요청(서버 간)은 통과
    LINKUD_OAUTH=1        OAuth 켜기 (claude.ai 커스텀 커넥터용, gateway/oauth.py). 끄면 인증 없음
    LINKUD_RATE_MCP       호출자(토큰, 없으면 IP)당 MCP 요청 수 "횟수/초" (기본 120/60)
    LINKUD_RATE_CALL      호출자당 tools/call 수 (기본 30/60)
    LINKUD_RATE_BADCODE   IP당 접근 코드 오답 허용 수 — 넘으면 그 IP의 승인 시도를 잠시 막음 (기본 5/600)
    LINKUD_RATE_REGISTER  IP당 OAuth 클라이언트 등록 수 (기본 20/3600)
    LINKUD_OAUTH_DB       OAuth 클라이언트·토큰 해시 저장 위치 (기본 data/oauth.db, 권한 600). 재시작해도 연결 유지
    LINKUD_ACCESS_CODES   역할별 접근 코드 "dev:코드A,user:코드B". dev는 거절 상세에서 근거까지, user는 등급만 본다
    LINKUD_ACCESS_CODE    (예전 방식) 코드 하나 = dev. 둘 다 없으면 자동 승인 — 개발용
    LINKUD_PUBLIC_URL     바깥에서 보이는 주소 (예: https://xxx.trycloudflare.com). 없으면 Host 헤더로 추정
"""

import json
import logging
import os
import queue
import re
import secrets
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

from gateway import audit, paths
from gateway.oauth import OAuthServer, fingerprint, parse_form
from gateway.proxy import BLOCK_MESSAGE
from gateway.ratelimit import RateLimiter, _rate

log = logging.getLogger("linkud.http")

PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
SEP = "__"                       # 도구 이름 = <서버 ID>__<원래 이름>
BODY_MAX = 1_000_000
CHILD_TIMEOUT = 60               # 첫 tools/list는 검사기(GPT·OSV)를 기다리므로 넉넉히
SESSION_IDLE = 3600              # 1시간 안 쓰면 세션 정리
INSTRUCTIONS = ("Linkud 보안 게이트웨이를 거친 도구들입니다. 검사에서 차단된 도구는 목록에 없고, "
                "제한·차단된 도구를 부르면 거절 문구, 참조번호, '자세히 보기' 링크가 돌아옵니다. "
                "거절되면 사용자에게 어떤 도구가 막혔는지와 그 링크를 알려 주세요. "
                "링크는 사람이 보는 판정 기록이며, 도구를 다시 부르거나 우회하는 데 쓰지 마세요.")
REF_RE = re.compile(r"참조: (LK-[0-9a-f]{8})")
REPORT_TTL = 24 * 3600
REPORT_MAX = 2000


def load_servers(path: Path) -> list[dict]:
    """servers.yaml → [{id, command: [...], pass_env: [...]}]. 상대 경로는 레포 루트 기준."""
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    out = []
    for s in data.get("servers", []):
        sid = str(s["id"])
        if SEP in sid:
            raise ValueError(f"서버 ID에 '{SEP}'를 쓸 수 없습니다: {sid}")
        cmd = [sys.executable if c == "python" else str(c) for c in s["command"]]
        out.append({"id": sid, "command": cmd, "pass_env": [str(e) for e in s.get("pass_env", [])]})
    if len({s["id"] for s in out}) != len(out):
        raise ValueError("서버 ID가 겹칩니다")
    return out


class Child:
    """서버 하나를 감싼 gateway.proxy 프로세스. 요청 ID로 응답을 짝지어서 여러 HTTP 요청이 동시에 써도 된다."""

    def __init__(self, spec: dict):
        self.spec = spec
        self.id = spec["id"]
        self.proc = None
        self.lock = threading.RLock()        # 시작(initialize) 중에도 같은 스레드가 다시 잡을 수 있게
        self.waiting: dict[int, queue.Queue] = {}
        self.next_id = 0
        self.listed = False                  # 이 프록시 프로세스가 tools/list(=검사)를 한 번이라도 했는지

    def _start(self):
        args = [sys.executable, "-m", "gateway.proxy", "--server-id", self.id]
        for e in self.spec["pass_env"]:
            args += ["--pass-env", e]
        env = dict(os.environ, PYTHONPATH=str(paths.REPO_ROOT), PYTHONIOENCODING="utf-8")
        self.proc = subprocess.Popen(args + ["--", *self.spec["command"]], cwd=str(paths.REPO_ROOT), env=env,
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None)
        self.waiting.clear()
        self.listed = False
        threading.Thread(target=self._read, args=(self.proc,), daemon=True).start()
        self._call("initialize", {"protocolVersion": PROTOCOL_VERSIONS[0], "capabilities": {},
                                  "clientInfo": {"name": "linkud-http", "version": "0.1"}}, started=True)
        self._write({"jsonrpc": "2.0", "method": "notifications/initialized"})
        log.info("프록시 시작: %s (pid %s)", self.id, self.proc.pid)

    def _read(self, proc):
        for line in iter(proc.stdout.readline, b""):
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            q = self.waiting.pop(msg.get("id"), None) if isinstance(msg, dict) else None
            if q is not None:
                q.put(msg)
        for q in list(self.waiting.values()):          # 프로세스가 죽으면 기다리던 요청을 깨운다
            q.put({"error": {"code": -32603, "message": "서버 프록시가 종료됨"}})

    def _write(self, msg):
        self.proc.stdin.write((json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def _call(self, method, params=None, started=False):
        with self.lock:
            if not started and (self.proc is None or self.proc.poll() is not None):
                self._start()
            self.next_id += 1
            rid = self.next_id
            q = queue.Queue()
            self.waiting[rid] = q
            msg = {"jsonrpc": "2.0", "id": rid, "method": method}
            if params is not None:
                msg["params"] = params
            self._write(msg)
        try:
            return q.get(timeout=CHILD_TIMEOUT)
        except queue.Empty:
            self.waiting.pop(rid, None)
            return {"error": {"code": -32603, "message": "서버 응답 시간 초과"}}

    def call(self, method, params=None):
        # 게이트웨이가 재시작되면 프록시는 아직 검사 전이라 모든 호출을 거절한다(fail-closed).
        # 클라이언트는 예전 목록을 들고 바로 tools/call을 보내므로, 그 전에 목록(=검사)을 한 번 돌린다.
        # 판정은 여전히 프록시가 하므로 차단·제한 도구는 그대로 거절된다.
        if method == "tools/call" and not self.listed:
            self.call("tools/list")
        resp = self._call_once(method, params)
        if method == "tools/list" and "result" in resp:
            self.listed = True
        return resp

    def _call_once(self, method, params=None):
        try:
            return self._call(method, params)
        except (OSError, ValueError) as e:              # 파이프가 끊긴 경우 한 번 다시 띄운다
            log.warning("프록시 %s 재시작: %s", self.id, e)
            with self.lock:
                self.proc = None
            return self._call(method, params)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.stdin.close()
                self.proc.wait(timeout=5)
            except Exception:
                self.proc.kill()


class Hub:
    """서버 프록시들을 모아 도구 하나의 목록·호출 창구로 만든다."""

    def __init__(self, servers: list[dict]):
        self.children = {s["id"]: Child(s) for s in servers}
        self.sessions: dict[str, float] = {}
        self.slock = threading.Lock()
        self.reports: dict[str, tuple[str, float, str]] = {}   # 링크 토큰 → (참조번호, 만든 시각, 역할)

    # --- 거절 상세 링크 ---
    def report_token(self, ref: str, role: str = "user") -> str:
        """참조번호 하나만 볼 수 있는 추측 불가능한 링크 토큰. 24시간 뒤 만료, 메모리에만 둔다."""
        tok = secrets.token_urlsafe(24)
        now = time.time()
        with self.slock:
            for k in [k for k, (_, t, _r) in self.reports.items() if now - t > REPORT_TTL]:
                del self.reports[k]
            if len(self.reports) >= REPORT_MAX:
                del self.reports[min(self.reports, key=lambda k: self.reports[k][1])]
            self.reports[tok] = (ref, now, role)
        return tok

    def report_ref(self, tok: str) -> tuple[str, str] | None:
        """(참조번호, 역할). 만료됐거나 없으면 None."""
        with self.slock:
            hit = self.reports.get(tok)
        if not hit or time.time() - hit[1] > REPORT_TTL:
            return None
        return hit[0], hit[2]

    # --- 세션 ---
    def new_session(self) -> str:
        sid = secrets.token_urlsafe(24)
        with self.slock:
            self._gc()
            self.sessions[sid] = time.time()
        return sid

    def touch(self, sid: str | None) -> bool:
        with self.slock:
            if sid and sid in self.sessions and time.time() - self.sessions[sid] < SESSION_IDLE:
                self.sessions[sid] = time.time()
                return True
            return False

    def end(self, sid: str | None) -> None:
        with self.slock:
            self.sessions.pop(sid or "", None)

    def _gc(self):
        now = time.time()
        for k in [k for k, t in self.sessions.items() if now - t >= SESSION_IDLE]:
            del self.sessions[k]

    # --- MCP ---
    def tools(self) -> list[dict]:
        out = []
        for cid, child in self.children.items():
            resp = child.call("tools/list")
            for t in (resp.get("result") or {}).get("tools", []):
                t = dict(t)
                t["name"] = f"{cid}{SEP}{t['name']}"
                out.append(t)
            if "error" in resp:
                log.warning("tools/list 실패 %s: %s", cid, resp["error"].get("message"))
        return out

    def call_tool(self, params: dict) -> dict:
        name = str(params.get("name", ""))
        cid, sep, tool = name.partition(SEP)
        child = self.children.get(cid)
        if not sep or child is None or not tool:
            # 없는 도구도 차단·숨김과 같은 고정 문구 + 참조번호로 답한다 (PR #5 결정: 이름이 있는지 떠보기 방지)
            ref = audit.new_ref()
            audit.write("call_denied", grade="unknown", ref=ref, server_id=cid or None, tool=tool or name)
            return {"error": {"code": -32602, "message": BLOCK_MESSAGE.format(ref=ref)}}
        return child.call("tools/call", {**params, "name": tool})

    def stop(self):
        for c in self.children.values():
            c.stop()


def _allowed_origin(origin: str | None) -> bool:
    if not origin:
        return True                                     # 서버 간 요청(Claude 클라우드)은 Origin이 없다
    allowed = {o.strip().rstrip("/") for o in os.environ.get("LINKUD_ALLOWED_ORIGINS", "").split(",") if o.strip()}
    return origin.rstrip("/") in allowed


GRADE_TEXT = {"block": ("✗", "차단됨", "검사에서 위험하다고 판정돼 쓸 수 없는 도구입니다."),
              "hidden": ("✗", "차단됨", "안전하게 보여줄 수 없어 숨긴 도구입니다."),
              "unknown": ("✗", "차단됨", "아직 검사 기록이 없는 도구라 막았습니다."),
              "restrict": ("◆", "제한됨", "관리자 승인이 있어야 쓸 수 있는 도구입니다.")}


_UESC = re.compile(r"\\u([0-9a-fA-F]{4})")


def _readable(text: str) -> str:
    """검사기 근거에 섞인 \\uXXXX(아스키 JSON)를 사람이 읽을 글자로. 판정 JSON이면 확률·이유·근거만 뽑는다."""
    text = str(text)
    i = text.find("{")
    if i >= 0:
        try:
            d = json.loads(text[i:])
            if isinstance(d, dict) and "attack_probability" in d:
                core = f"공격 확률 {d.get('attack_probability')} / 이유: {d.get('reason', '')}"
                if d.get("evidence"):
                    core += f" / 근거: {d['evidence']}"
                return (text[:i] + core).strip()
        except ValueError:
            pass
    return _UESC.sub(lambda m: chr(int(m.group(1), 16)), text)


_DEC = json.JSONDecoder()
CHECKER_NAME = {"injection": ("프롬프트 인젝션 검사", "규칙 + GPT 판별"), "supply_chain": ("공급망 검사", "OSV 취약점 DB"),
                "identity": ("신원 검사", "서버 파일 지문"), "gateway": ("게이트웨이", "변경 횟수 제한")}
_TAG = re.compile(r"(&lt;(/?)[A-Za-z][A-Za-z0-9_-]*&gt;)")


def _parts(text) -> list:
    """글 속의 JSON 객체와 나머지 글자를 순서대로 나눈다. 검사기 근거는 '설명 {json} {json}' 꼴이 많다."""
    s, i, out = str(text), 0, []
    while i < len(s):
        j = s.find("{", i)
        if j < 0:
            out.append(s[i:])
            break
        if j > i:
            out.append(s[i:j])
        try:
            obj, end = _DEC.raw_decode(s, j)
            out.append(obj)
            i = end
        except ValueError:
            out.append(s[j])
            i = j + 1
    merged = []
    for x in out:                                      # 이어진 글자 조각은 하나로
        if isinstance(x, str) and merged and isinstance(merged[-1], str):
            merged[-1] += x
        else:
            merged.append(x)
    return [x for x in merged if not (isinstance(x, str) and not x.strip(" ,;:-—\n"))]


def _risk_cls(risk) -> str:
    try:
        r = float(risk)
    except (TypeError, ValueError):
        return "n"
    return "bad" if r >= 80 else "warn" if r >= 40 else "ok"


def report_page(data: dict | None, host: str, role: str = "user") -> str:
    """거절 한 건을 보여주는 읽기 전용 페이지. 도구 이름·근거는 공격자가 쓴 글일 수 있어 전부 이스케이프한다."""
    import html as _html
    e = lambda x: _html.escape(str(x))
    uesc = lambda t: _UESC.sub(lambda m: chr(int(m.group(1), 16)), str(t))
    try:
        from checkers.base import SIGNALS
    except Exception:                                   # noqa: BLE001 — 설명이 없어도 페이지는 뜬다
        SIGNALS = {}

    def chips(names) -> str:
        return "".join(f'<span class="chip" title="{e(SIGNALS.get(n, ""))}">{e(n)}</span>' for n in names or [])

    def excerpt_html(text: str) -> str:
        """원문 인용: 이스케이프한 뒤 <태그> 부분만 강조."""
        return _TAG.sub(r'<mark>\1</mark>', e(uesc(text)))

    def evidence_html(ev) -> str:
        out = []
        for part in _parts(uesc(ev)):
            if isinstance(part, dict) and "attack_probability" in part:
                try:
                    p = max(0.0, min(1.0, float(part.get("attack_probability"))))
                except (TypeError, ValueError):
                    p = 0.0
                pc = "bad" if p >= 0.8 else "warn" if p >= 0.5 else "ok"
                q = f'<p class="quote">“{e(part["evidence"])}”</p>' if part.get("evidence") else ""
                out.append(f'<div class="sub"><div class="sub-h"><span>GPT 판별 · 공격 확률</span>'
                           f'<b class="{pc}">{p:.2f}</b></div><div class="meter"><i class="{pc}" style="--w:{p * 100:.0f}%"></i></div>'
                           f'<p>{e(part.get("reason", ""))}</p>{q}</div>')
            elif isinstance(part, dict) and "excerpt" in part:
                where = e(part.get("path", "")) or "설명"
                out.append(f'<div class="sub"><div class="sub-h"><span>문제가 된 원문 <code>{where}</code></span></div>'
                           f'<pre>{excerpt_html(part["excerpt"])}</pre></div>')
            elif isinstance(part, dict):
                rows = "".join(f"<dt>{e(k)}</dt><dd>{e(v)}</dd>" for k, v in list(part.items())[:8])
                out.append(f'<dl class="kv">{rows}</dl>')
            else:
                out.append(f'<p>{e(part.strip())}</p>')
        return "".join(out)

    def checker_card(c: dict) -> str:
        name, sub = CHECKER_NAME.get(c.get("checker", ""), (c.get("checker", "?"), ""))
        risk = c.get("risk")
        rc = _risk_cls(risk)
        flags = (('<span class="flag bad">즉시 차단 규칙</span>' if c.get("hard_block") else "")
                 + ('<span class="flag warn">GPT 경고</span>' if c.get("llm_flagged") else ""))
        meter = (f'<div class="meter"><i class="{rc}" style="--w:{max(0, min(100, float(risk))):.0f}%"></i></div>'
                 if rc != "n" else "")
        body = ""
        if c.get("signals"):
            body += f'<div class="chips">{chips(c["signals"])}</div>'
        if c.get("evidence"):
            body += evidence_html(c["evidence"])
        if c.get("error"):
            body += f'<p class="errline">검사 오류 · {e(uesc(c["error"]))}</p>'
        return (f'<section class="card"><div class="card-h"><div><h3>{e(name)}</h3><span class="muted">{e(sub)}</span></div>'
                f'<div class="risk"><span class="muted">위험도</span><b class="{rc}">{e(risk if risk is not None else "—")}</b></div></div>'
                f'{meter}{flags and f"<div>{flags}</div>"}{body}</section>')

    if not data:
        hero = ('<div class="hero bad"><p class="kicker">LINKUD GATEWAY · 거절 기록</p><h1>링크가 만료됐습니다</h1>'
                '<span class="badge bad">✗ 링크 만료</span>'
                '<p class="desc">링크가 만료됐거나 없습니다. 링크는 24시간 동안만 열립니다. 관리자에게 참조번호를 알려 주세요.</p></div>')
        body = ""
    else:
        rec = (data.get("records") or [{}])[0]
        v = data.get("verdict") or {}
        grade = rec.get("grade") or v.get("grade") or "unknown"
        glyph, label, desc = GRADE_TEXT.get(grade, GRADE_TEXT["unknown"])
        cls = "warn" if grade == "restrict" else "bad"
        dev = role == "dev"
        title = "이 도구는 실행 전에 멈췄습니다" if grade == "restrict" else "이 도구는 차단됐습니다"
        hero = (f'<div class="hero {cls}"><p class="kicker">LINKUD GATEWAY · 거절 기록 · {e(data.get("ref", ""))}</p>'
                f'<h1>{title}</h1><span class="badge {cls}">{glyph} {e(label)}</span><p class="desc">{e(desc)}</p></div>')
        rows = [("서버", rec.get("server_id") or v.get("server", "?")), ("도구", rec.get("tool") or v.get("tool", "?")),
                ("시각", str(rec.get("ts", "?")).replace("T", " ")[:19]), ("참조번호", data.get("ref", "")),
                ("보는 권한", "개발자" if dev else "사용자")]
        meta = '<dl class="meta">' + "".join(f"<div><dt>{e(k)}</dt><dd>{e(val)}</dd></div>" for k, val in rows) + "</dl>"
        score = ""
        if dev and v.get("score") is not None:
            sc = max(0, min(100, int(v["score"])))
            scls = "ok" if sc >= 80 else "warn" if sc >= 50 else "bad"
            score = (f'<section class="card"><div class="card-h"><div><h3>신뢰 점수</h3>'
                     f'<span class="muted">100점에서 위험도를 가중치만큼 뺀 값</span></div>'
                     f'<div class="risk"><b class="big {scls}">{e(v["score"])} / 100</b></div></div>'
                     f'<div class="gauge"><i class="{scls}" style="--w:{sc}%"></i><s style="left:50%"></s><s style="left:80%"></s></div>'
                     '<div class="scale"><span>0–49 차단</span><span>50–79 제한 · 사람 승인</span><span>80+ 허용</span></div></section>')
        if dev:
            cards = "".join(checker_card(c) for c in v.get("checkers") or [] if isinstance(c, dict))
            notes = []
            for r in v.get("reasons") or []:
                head = uesc(r).split("{", 1)[0].strip(" :—-")
                if head and head not in notes:
                    notes.append(head)
            summary = ("<ul class=\"notes\">" + "".join(f"<li>{e(n)}</li>" for n in notes[:6]) + "</ul>") if notes else ""
            detail = (f'<h2><span class="kick">EVIDENCE</span>판정 근거 <span class="muted">개발자에게만 보임</span></h2>{summary}'
                      f'{cards or "<p class=muted>기록된 근거가 없습니다.</p>"}')
        else:
            # 근거를 사용자에게 보여 주면 설명을 바꿔 가며 필터를 떠보는 오라클이 된다 (Decision Log 11/2)
            detail = ('<section class="card info"><h3>판정 근거는 관리자가 확인합니다</h3>'
                      '<p>문의할 때 위 참조번호를 알려 주세요. 근거를 공개하면 공격자가 표현을 바꿔 가며 '
                      '어디까지 통과하는지 떠볼 수 있어서 숨깁니다.</p></section>')
        body = meta + score + detail
    css = """
:root{--bg:#0B0C0E;--panel:rgba(21,23,26,.86);--panel2:#1B1E22;--line:#2B2F34;--text:#ECEDEE;--sub:#B4B9BF;--muted:#858B92;
--accent:#2EC4B6;--ok:#4ADE80;--warn:#F29E4C;--bad:#FF5D5D;--okS:rgba(74,222,128,.10);--warnS:rgba(242,158,76,.12);
--badS:rgba(255,93,93,.12);--mono:'JetBrains Mono','Nanum Gothic Coding',Consolas,monospace;color-scheme:dark}
*{box-sizing:border-box}html,body{margin:0}
body{position:relative;min-height:100vh;background:var(--bg);color:var(--text);overflow-x:hidden;
font:16px/1.7 Pretendard,'Apple SD Gothic Neo','Malgun Gothic',system-ui,sans-serif;word-break:keep-all;overflow-wrap:anywhere;padding:40px 22px 56px}
body::before{content:'';position:fixed;inset:0;z-index:-2;background-image:linear-gradient(rgba(255,255,255,.035) 1px,transparent 1px),
linear-gradient(90deg,rgba(255,255,255,.035) 1px,transparent 1px);background-size:64px 64px;animation:grid 30s linear infinite}
body::after{content:'';position:fixed;z-index:-1;width:900px;height:900px;left:-320px;top:-420px;border-radius:50%;background:var(--accent);
opacity:.14;filter:blur(120px);animation:drift 18s ease-in-out infinite alternate}
@keyframes grid{to{background-position:64px 64px}}@keyframes drift{to{transform:translate(260px,200px)}}
@keyframes up{from{opacity:0;transform:translateY(22px);filter:blur(5px)}to{opacity:1;transform:none;filter:none}}
@keyframes fill{from{width:0}to{width:var(--w)}}@keyframes line{from{transform:scaleX(0)}to{transform:scaleX(1)}}
@keyframes pulse{0%{box-shadow:0 0 0 0 var(--c)}100%{box-shadow:0 0 0 18px transparent}}
.wrap{max-width:820px;margin:0 auto}
.wrap>*{animation:up .7s cubic-bezier(.2,.8,.2,1) both}
.wrap>*:nth-child(2){animation-delay:.1s}.wrap>*:nth-child(3){animation-delay:.22s}.wrap>*:nth-child(4){animation-delay:.34s}
.wrap>*:nth-child(5){animation-delay:.46s}.wrap>*:nth-child(6){animation-delay:.58s}.wrap>*:nth-child(n+7){animation-delay:.7s}
.top{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:28px;color:var(--muted);font:13px var(--mono)}
.logo{display:flex;align-items:center;gap:10px;color:var(--text);font:800 18px Pretendard,'Malgun Gothic',sans-serif}
.logo i{width:24px;height:24px;border-radius:7px;background:linear-gradient(135deg,var(--accent),#3B6BFF);box-shadow:0 0 18px rgba(46,196,182,.5)}
.hero{position:relative;padding:34px 34px 30px;border:1px solid var(--line);border-radius:18px;background:var(--panel);overflow:hidden}
.hero::after{content:'';position:absolute;left:0;right:0;top:0;height:2px;background:linear-gradient(90deg,transparent,var(--accent),transparent);
animation:scan 4s ease-in-out infinite}
@keyframes scan{0%{top:0;opacity:0}10%{opacity:.7}90%{opacity:.7}100%{top:100%;opacity:0}}
.kicker{margin:0 0 14px;color:var(--muted);font:600 13px var(--mono);letter-spacing:1.5px}
h1{margin:0 0 18px;font-size:40px;line-height:1.2;font-weight:800;letter-spacing:-1px}
.hero.warn h1{color:var(--text)}.hero.bad h1{color:var(--text)}
.badge{--c:rgba(242,158,76,.45);display:inline-block;padding:7px 18px;border-radius:999px;font-size:19px;font-weight:800;animation:pulse 2s ease-out 3}
.badge.warn{color:var(--warn);background:var(--warnS);border:1px solid rgba(242,158,76,.5)}
.badge.bad{--c:rgba(255,93,93,.45);color:var(--bad);background:var(--badS);border:1px solid rgba(255,93,93,.5)}
.desc{margin:16px 0 0;color:var(--sub);font-size:18px}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:1px;margin:16px 0 0;border:1px solid var(--line);
border-radius:16px;overflow:hidden;background:var(--line)}
.meta div{padding:14px 18px;background:#121417}.meta dt{font:600 11px var(--mono);letter-spacing:1px;color:var(--muted)}
.meta dd{margin:4px 0 0;font:600 15px/1.4 var(--mono)}
h2{position:relative;margin:38px 0 14px;padding-bottom:14px;font-size:26px;font-weight:800;letter-spacing:-.4px}
h2::before{content:'';position:absolute;left:0;right:0;bottom:0;height:1px;background:var(--line)}
h2::after{content:'';position:absolute;left:0;bottom:0;width:150px;height:2px;background:var(--accent);transform-origin:left;animation:line 1s .6s both}
h2 .kick{display:block;margin-bottom:4px;color:var(--accent);font:700 12px var(--mono);letter-spacing:2px}
h2 .muted{font-size:14px;font-weight:400;margin-left:8px}
.card{position:relative;margin:14px 0 0;padding:22px 24px;border:1px solid var(--line);border-radius:16px;background:var(--panel)}
.card-h{display:flex;justify-content:space-between;align-items:flex-start;gap:16px}
h3{margin:0;font-size:19px;font-weight:800}.muted{color:var(--muted);font-size:13px}
.risk{text-align:right;white-space:nowrap}.risk .muted{font:600 11px var(--mono);letter-spacing:1px}
.risk b{display:block;font-size:34px;line-height:1.1;font-weight:800;letter-spacing:-1px}.risk b.big{font-size:52px;letter-spacing:-2px}
.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}
.meter,.gauge{position:relative;height:8px;margin:14px 0 4px;border-radius:99px;background:var(--panel2);overflow:hidden}
.gauge{height:14px;overflow:visible}
.meter i,.gauge i{display:block;height:100%;width:var(--w);border-radius:99px;animation:fill 1.4s .5s cubic-bezier(.2,.8,.2,1) both}
i.ok{background:var(--ok);box-shadow:0 0 14px rgba(74,222,128,.5)}i.warn{background:var(--warn);box-shadow:0 0 14px rgba(242,158,76,.5)}
i.bad{background:var(--bad);box-shadow:0 0 14px rgba(255,93,93,.5)}
.gauge s{position:absolute;top:-5px;bottom:-5px;width:2px;background:var(--sub);text-decoration:none}
.scale{display:flex;justify-content:space-between;color:var(--muted);font:12px var(--mono);margin-top:8px}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin:12px 0 0}
.chip{padding:3px 11px;border:1px solid var(--line);border-radius:8px;background:var(--panel2);font:13px/1.6 var(--mono);color:var(--sub)}
.flag{display:inline-block;margin:12px 6px 0 0;padding:3px 12px;border-radius:99px;font-size:13px;font-weight:700}
.flag.bad{background:var(--badS);border:1px solid rgba(255,93,93,.4)}.flag.warn{background:var(--warnS);border:1px solid rgba(242,158,76,.4)}
.sub{margin:16px 0 0;padding:16px 18px;border-radius:12px;background:rgba(11,12,14,.6);border:1px solid var(--line)}
.sub-h{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;font:600 12px var(--mono);letter-spacing:.5px;color:var(--muted)}
.sub-h b{font:800 24px Pretendard,'Malgun Gothic',sans-serif}.sub p{margin:10px 0 0;color:var(--sub)}
.quote{padding-left:14px;border-left:3px solid var(--bad);color:var(--text)!important}
code{font:12px var(--mono);color:var(--sub)}
pre{margin:10px 0 0;padding:16px 18px;border-radius:10px;background:var(--bg);border:1px solid var(--line);white-space:pre-wrap;
font:15px/1.8 var(--mono);color:var(--text)}
mark{background:rgba(255,93,93,.18);color:var(--bad);border-radius:4px;padding:0 4px;font-weight:700;box-shadow:0 0 0 1px rgba(255,93,93,.45)}
.kv{display:grid;grid-template-columns:auto 1fr;gap:4px 12px;margin:10px 0 0;font-size:14px}.kv dt{color:var(--muted)}.kv dd{margin:0}
.notes{margin:0 0 6px;padding-left:20px;color:var(--sub);font:14px/1.8 var(--mono)}
.errline{color:var(--bad)}
.info p{margin:10px 0 0;color:var(--sub)}
.foot{margin-top:32px;text-align:center;color:var(--muted);font:12px var(--mono)}
@media (max-width:600px){h1{font-size:30px}.risk b.big{font-size:38px}.hero{padding:26px 22px}}
@media (prefers-reduced-motion:reduce){*{animation:none!important}}
"""
    return ('<!doctype html><html lang="ko"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1"><title>GateKeep 거절 기록</title>'
            f'<style>{css}</style></head><body><main class="wrap">'
            f'<div class="top"><span class="logo"><i></i>GateKeep</span><span>{e(host)}</span></div>'
            f'{hero}{body}<p class="foot">이 페이지는 이 거절 한 건만 보여 주며 24시간 뒤 만료됩니다.</p></main></body></html>')


STATIC_FILES = {"/favicon.ico": ("favicon.ico", "image/x-icon"), "/icon.png": ("icon.png", "image/png"),
                "/icon.svg": ("icon.svg", "image/svg+xml")}


class Handler(BaseHTTPRequestHandler):
    hub: Hub = None
    path_mcp = "/mcp"
    oauth: OAuthServer | None = None          # LINKUD_OAUTH=1 일 때만
    limiter = RateLimiter()
    protocol_version = "HTTP/1.1"

    def _base(self) -> str:
        env = os.environ.get("LINKUD_PUBLIC_URL", "").rstrip("/")
        if env:
            return env
        proto = (self.headers.get("X-Forwarded-Proto") or "http").split(",")[0].strip()
        return f"{proto}://{self.headers.get('Host', '127.0.0.1')}"

    def _send_raw(self, code: int, body: bytes, ctype: str, headers=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _oauth_get(self) -> bool:
        """OAuth 메타데이터·승인 화면. 처리했으면 True."""
        if not self.oauth:
            return False
        path, _, query = self.path.partition("?")
        base = self._base()
        if path.startswith("/.well-known/oauth-protected-resource"):
            self._reply(200, OAuthServer.metadata_resource(base, self.path_mcp))
        elif path in ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration") or \
                path.startswith("/.well-known/oauth-authorization-server/"):
            self._reply(200, OAuthServer.metadata_server(base))
        elif path == "/authorize":
            from urllib.parse import parse_qs
            err, v = self.oauth.check_authorize(parse_qs(query))
            if err:
                self._send_raw(400, err.encode("utf-8"), "text/plain; charset=utf-8")
            elif not OAuthServer.access_codes():
                self._send_raw(302, b"", "text/plain", {"Location": self.oauth.issue_code(v)})
            else:
                self._send_raw(200, self.oauth.consent_page(v, host=self._host()).encode("utf-8"), "text/html; charset=utf-8",
                               self._consent_headers(v))
        else:
            return False
        return True

    @staticmethod
    def _consent_headers(v: dict) -> dict:
        # 크롬은 form-action을 폼 제출 뒤의 리다이렉트 목적지에도 적용한다.
        # 승인 후 돌아갈 곳(등록된 redirect_uri의 출처) 하나만 추가로 허용한다
        from urllib.parse import urlparse
        u = urlparse(v.get("redirect_uri", ""))
        back = f" {u.scheme}://{u.netloc}" if u.scheme in ("https", "http") and u.netloc else ""
        return {"Content-Security-Policy": f"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'{back}; "
                                           "frame-ancestors 'none'",
                "X-Frame-Options": "DENY"}

    def _oauth_post(self, raw: bytes) -> bool:
        if not self.oauth:
            return False
        path = self.path.split("?")[0]
        ctype = self.headers.get("Content-Type", "")
        ip = self._client_ip()
        if path == "/register" and (retry := self.limiter.hit(f"reg:{ip}", *_rate("LINKUD_RATE_REGISTER", "20/3600"))):
            self._too_many(retry, f"등록 {ip}")
            return True
        if path == "/register":
            try:
                body = json.loads(raw or b"{}")
            except json.JSONDecodeError:
                body = None
            code, obj = self.oauth.register(body) if isinstance(body, dict) else (400, {"error": "invalid_client_metadata"})
            log.info("OAuth 등록 %s", code)
            self._reply(code, obj)
        elif path == "/token":
            code, obj = self.oauth.token(parse_form(raw, ctype), self.headers.get("Authorization"))
            log.info("OAuth 토큰 %s %s", code, obj.get("error") or f"발급 (지문 {fingerprint(obj['access_token'])})")
            self._reply(code, obj)
        elif path == "/authorize" and (retry := self.limiter.blocked(f"bad:{ip}", *_rate("LINKUD_RATE_BADCODE", "5/600"))):
            # 접근 코드를 여러 번 틀린 IP: 맞는 코드라도 잠시 받지 않는다 (무차별 대입 방지)
            log.warning("접근 코드 오답 잠금 %s (%s초)", ip, retry)
            self._send_raw(429, f"접근 코드를 여러 번 틀렸습니다. {retry}초 뒤 다시 시도하세요.".encode(),
                           "text/plain; charset=utf-8", {"Retry-After": str(retry)})
        elif path == "/authorize":
            form = parse_form(raw, ctype)
            err, v = self.oauth.check_authorize({k: [val] for k, val in form.items()} | {"response_type": ["code"]})
            if err:
                self._send_raw(400, err.encode("utf-8"), "text/plain; charset=utf-8")
            elif form.get("decision") == "deny":
                self.oauth.mark_answered(v)
                log.info("OAuth 거절 %s", v["client_id"][:12])
                self._send_raw(302, b"", "text/plain", {"Location": self.oauth.deny_redirect(v)})
            elif (role := self.oauth.access_role(form.get("access_code", ""))) is None:
                self.limiter.hit(f"bad:{ip}", *_rate("LINKUD_RATE_BADCODE", "5/600"))
                log.warning("OAuth 접근 코드 틀림 %s (IP %s)", v["client_id"][:12], ip)
                self._send_raw(403, self.oauth.consent_page(v, "접근 코드가 맞지 않습니다", self._host()).encode("utf-8"),
                               "text/html; charset=utf-8", self._consent_headers(v))
            elif not self.oauth.mark_answered(v):
                # 승인을 두 번 누르면 같은 state로 코드가 두 번 나가 Claude 쪽 흐름이 꼬인다
                log.warning("OAuth 중복 승인 무시 %s", v["client_id"][:12])
                self._send_raw(200, self.oauth.done_page("이미 승인했습니다", self._host()).encode("utf-8"),
                               "text/html; charset=utf-8", self._consent_headers(v))
            else:
                log.info("OAuth 승인 %s (역할 %s)", v["client_id"][:12], role)
                self._send_raw(302, b"", "text/plain", {"Location": self.oauth.issue_code(v, role)})
        else:
            return False
        return True

    def _with_report_link(self, resp: dict) -> dict:
        """거절 응답(참조번호 포함)에 사람이 볼 상세 링크를 붙인다. 근거는 링크 너머에만 둔다(응답에는 안 넣음)."""
        def add(text: str) -> str:
            m = REF_RE.search(text or "")
            if not m or "/r/" in text:
                return text
            role = self.oauth.bearer_role(self.headers.get("Authorization")) if self.oauth else "dev"
            return f"{text}\n자세히 보기: {self._base()}/r/{self.hub.report_token(m.group(1), role)}"
        if "error" in resp and isinstance(resp["error"], dict):
            resp["error"]["message"] = add(str(resp["error"].get("message", "")))
        res = resp.get("result")
        if isinstance(res, dict) and res.get("isError"):
            for c in res.get("content") or []:
                if isinstance(c, dict) and c.get("type") == "text":
                    c["text"] = add(c.get("text", ""))
        return resp

    def _report_get(self) -> bool:
        path = self.path.split("?")[0]
        if not path.startswith("/r/"):
            return False
        headers = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
                   "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "X-Robots-Tag": "noindex"}
        hit = self.hub.report_ref(path[3:])
        if not hit:
            body = report_page(None, self._host())
            self._send_raw(404, body.encode("utf-8"), "text/html; charset=utf-8", headers)
            return True
        ref, role = hit
        from gateway import api
        try:
            data = api.ref_lookup(self.store(), {"ref": [ref]})
        except Exception as e:                                   # noqa: BLE001 — 페이지가 죽지 않게
            log.warning("리포트 조회 실패 %s: %s", ref, e)
            data = {"ref": ref, "records": [], "verdict": None}
        self._send_raw(200, report_page(data, self._host(), role).encode("utf-8"), "text/html; charset=utf-8", headers)
        return True

    _store = None

    @classmethod
    def store(cls):
        if cls._store is None:
            from gateway.cache import TrustStore
            cls._store = TrustStore()
        return cls._store

    def _client_ip(self) -> str:
        """실제 접속 IP. 게이트웨이는 127.0.0.1에만 열고 앞단 Caddy가 X-Forwarded-For를 붙이므로,
        직접 접속이 루프백일 때만 그 헤더(맨 오른쪽 = Caddy가 본 주소)를 믿는다."""
        ip = self.client_address[0]
        xff = self.headers.get("X-Forwarded-For", "")
        if ip in ("127.0.0.1", "::1") and xff:
            return xff.split(",")[-1].strip()[:64]
        return ip

    def _too_many(self, retry: int, what: str, rpc_id=None) -> None:
        log.warning("429 속도 제한: %s (%s초 뒤 다시)", what, retry)
        body = ({"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32000, "message": f"요청이 너무 많습니다. {retry}초 뒤 다시 시도하세요."}}
                if rpc_id is not None else {"error": "too_many_requests", "retry_after": retry})
        self._reply(429, body, {"Retry-After": str(retry)})

    def _caller(self) -> str:
        """속도 제한 단위: OAuth 토큰이 있으면 토큰(지문), 없으면 IP."""
        auth = self.headers.get("Authorization") or ""
        tok = auth.partition(" ")[2].strip()
        return f"tok:{fingerprint(tok)}" if tok else f"ip:{self._client_ip()}"

    def _host(self) -> str:
        from urllib.parse import urlparse
        return urlparse(self._base()).netloc

    def _need_token(self) -> bool:
        """OAuth가 켜져 있는데 토큰이 없거나 틀리면 401을 보내고 True."""
        if not self.oauth:
            return False
        why = self.oauth.bearer_problem(self.headers.get("Authorization"))
        if why is None:
            return False
        log.warning("401 거절: %s", why)
        meta = f'{self._base()}/.well-known/oauth-protected-resource{self.path_mcp}'
        self._reply(401, {"error": "invalid_token", "error_description": "인증이 필요합니다"},
                    {"WWW-Authenticate": f'Bearer resource_metadata="{meta}"'})
        return True

    def log_message(self, fmt, *args):
        log.info("%s %s", self.address_string(), fmt % args)

    def _reply(self, code: int, obj=None, headers=None):
        body = b"" if obj is None else json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        if obj is not None:
            self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _guard(self) -> bool:
        if self.path.split("?")[0] != self.path_mcp:
            self._reply(404, {"error": "not found"})
            return False
        if not _allowed_origin(self.headers.get("Origin")):
            self._reply(403, {"error": "허용되지 않은 Origin"})
            return False
        return True

    def _static_get(self) -> bool:
        """아이콘과 루트 페이지. Claude 커넥터 목록이 도메인 아이콘을 가져갈 때 쓴다."""
        path = self.path.split("?")[0]
        if path in STATIC_FILES:
            name, ctype = STATIC_FILES[path]
            body = (Path(__file__).parent / "static" / name).read_bytes()
            self._send_raw(200, body, ctype, {"Cache-Control": "public, max-age=86400"})
            return True
        if path == "/":
            page = ('<!doctype html><html lang="ko"><head><meta charset="utf-8"><title>Linkud</title>'
                    '<link rel="icon" href="/favicon.ico" sizes="any"><link rel="icon" href="/icon.svg" type="image/svg+xml">'
                    '<link rel="apple-touch-icon" href="/icon.png"></head><body>Linkud gateway</body></html>')
            self._send_raw(200, page.encode("utf-8"), "text/html; charset=utf-8")
            return True
        return False

    def do_GET(self):
        if self._oauth_get() or self._static_get() or self._report_get():
            return
        if self._guard() and not self._need_token():
            self._reply(405, {"error": "이 서버는 GET 스트림을 쓰지 않습니다"}, {"Allow": "POST, DELETE"})

    def do_DELETE(self):
        if self._guard() and not self._need_token():
            self.hub.end(self.headers.get("Mcp-Session-Id"))
            self._reply(200)

    def do_POST(self):
        # 본문은 경로·Origin 검사보다 먼저 다 읽는다. 안 읽고 응답하면 남은 본문이 같은 연결의 다음 요청에 섞인다
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > BODY_MAX:
            self.close_connection = True
            return self._reply(413, {"error": "본문 크기가 잘못됐습니다"}, {"Connection": "close"})
        raw = self.rfile.read(length) if length else b""
        if self._oauth_post(raw):
            return
        if not self._guard() or self._need_token():
            return
        caller = self._caller()
        if retry := self.limiter.hit(f"mcp:{caller}", *_rate("LINKUD_RATE_MCP", "120/60")):
            return self._too_many(retry, f"MCP {caller}")
        if not raw:
            return self._reply(400, {"error": "본문이 없습니다"})
        try:
            msg = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return self._reply(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "JSON이 아닙니다"}})
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return self._reply(400, {"jsonrpc": "2.0", "id": None,
                                     "error": {"code": -32600, "message": "JSON-RPC 메시지 하나만 받습니다 (배치 불가)"}})
        method, mid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
        # 연결 문제 진단용 (본문·토큰은 남기지 않는다)
        log.info("← %s id=%s 세션=%s 버전헤더=%s accept=%s ua=%s", method or "(응답)", mid,
                 "있음" if self.headers.get("Mcp-Session-Id") else "없음", self.headers.get("MCP-Protocol-Version"),
                 self.headers.get("Accept"), (self.headers.get("User-Agent") or "")[:40])
        if method is None or mid is None:               # 알림 또는 클라이언트의 응답 → 받기만
            return self._reply(202)

        if method == "initialize":
            ver = params.get("protocolVersion")
            result = {"protocolVersion": ver if ver in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
                      "capabilities": {"tools": {"listChanged": False}},
                      "serverInfo": {"name": "linkud-gateway", "title": "Linkud", "version": "0.1",
                                     "icons": [{"src": f"{self._base()}/icon.png", "mimeType": "image/png",
                                                "sizes": ["256x256"]},
                                               {"src": f"{self._base()}/icon.svg", "mimeType": "image/svg+xml",
                                                "sizes": ["any"]}]},
                      "instructions": INSTRUCTIONS}
            log.info("→ initialize 응답 버전 %s (클라이언트 요청 %s)", result["protocolVersion"], ver)
            return self._reply(200, {"jsonrpc": "2.0", "id": mid, "result": result},
                               {"Mcp-Session-Id": self.hub.new_session()})

        if method not in ("ping", "tools/list", "tools/call"):
            # 모르는 메서드(예: 새 MCP 버전의 server/discover)는 세션과 상관없이 '지원하지 않음'으로 답한다.
            # 404(세션 만료)로 답하면 클라이언트가 세션 문제로 오해한다
            return self._reply(200, {"jsonrpc": "2.0", "id": mid,
                                     "error": {"code": -32601, "message": f"지원하지 않는 메서드: {method}"}})
        if not self.hub.touch(self.headers.get("Mcp-Session-Id")):
            # 세션이 없거나 만료 → 클라이언트가 다시 initialize 하도록 404 (Streamable HTTP 규칙)
            return self._reply(404, {"jsonrpc": "2.0", "id": mid,
                                     "error": {"code": -32001, "message": "세션이 없거나 만료됐습니다. 다시 연결하세요."}})
        if method == "ping":
            return self._reply(200, {"jsonrpc": "2.0", "id": mid, "result": {}})
        if method == "tools/list":
            tools = self.hub.tools()
            log.info("→ tools/list %d개: %s", len(tools), ", ".join(t["name"] for t in tools))
            return self._reply(200, {"jsonrpc": "2.0", "id": mid, "result": {"tools": tools}})
        if method == "tools/call":
            if retry := self.limiter.hit(f"call:{caller}", *_rate("LINKUD_RATE_CALL", "30/60")):
                return self._too_many(retry, f"tools/call {caller}", mid)
            resp = self._with_report_link(self.hub.call_tool(params))
            out = {"jsonrpc": "2.0", "id": mid}
            out.update({"error": resp["error"]} if "error" in resp else {"result": resp.get("result", {})})
            return self._reply(200, out)
        return self._reply(200, {"jsonrpc": "2.0", "id": mid,
                                 "error": {"code": -32601, "message": f"지원하지 않는 메서드: {method}"}})


def _warm_up(hub: "Hub") -> None:
    try:
        tools = hub.tools()
        log.info("미리 검사 완료: 노출 도구 %d개", len(tools))
    except Exception as e:  # noqa: BLE001 — 실패해도 첫 요청 때 다시 검사한다
        log.warning("미리 검사 실패(첫 요청 때 다시 검사): %s", e)


def serve() -> None:
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    logging.basicConfig(level=os.environ.get("LINKUD_LOG", "INFO"), stream=sys.stderr,
                        format="[http %(levelname)s] %(message)s")
    servers_file = Path(os.environ.get("LINKUD_SERVERS", paths.REPO_ROOT / "servers.yaml"))
    hub = Hub(load_servers(servers_file))
    Handler.hub = hub
    # real 모드는 첫 검사(GPT)가 몇 초 걸려 클라이언트가 기다리다 끊을 수 있다 → 켜지자마자 목록(=검사)을 미리 돌린다
    threading.Thread(target=_warm_up, args=(hub,), daemon=True).start()
    Handler.path_mcp = os.environ.get("LINKUD_MCP_PATH", "/mcp")
    Handler.oauth = (OAuthServer(os.environ.get("LINKUD_OAUTH_DB") or paths.REPO_ROOT / "data" / "oauth.db")
                     if os.environ.get("LINKUD_OAUTH") == "1" else None)
    host = os.environ.get("LINKUD_MCP_HOST", "127.0.0.1")
    port = int(os.environ.get("LINKUD_MCP_PORT", "8100"))
    httpd = ThreadingHTTPServer((host, port), Handler)
    codes = OAuthServer.access_codes()
    auth = ((f"OAuth + 접근 코드({', '.join(codes)})" if codes else "OAuth (자동 승인)")
            if Handler.oauth else "인증 없음")
    print(f"Linkud MCP: http://{host}:{port}{Handler.path_mcp}  ({paths.mode()} 모드, {auth}, 서버 {len(hub.children)}개: "
          f"{', '.join(hub.children)})  종료: Ctrl+C", file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        hub.stop()


if __name__ == "__main__":
    serve()
