"""(A) oauth.py — HTTP 게이트웨이용 최소 OAuth 2.1 인가 서버. 담당: A.

claude.ai 커스텀 커넥터는 인증 없는 서버에 붙지 못하는 경우가 있어서(anthropics/claude-ai-mcp #457·#697),
MCP 인가 규격대로 OAuth를 붙인다. 동시에 "URL을 알아도 접근 코드를 모르면 못 쓰게" 막는 역할을 한다.

- 메타데이터: /.well-known/oauth-protected-resource[/<경로>], /.well-known/oauth-authorization-server
- 동적 클라이언트 등록: POST /register (redirect_uri는 허용 목록만)
- 인가: GET/POST /authorize — 접근 코드를 넣어야 승인. 코드마다 역할이 있다
  (LINKUD_ACCESS_CODES="dev:코드A,user:코드B"). 예전 LINKUD_ACCESS_CODE 하나만 있으면 그 코드는 dev.
  코드가 하나도 없으면 자동 승인(개발용, 역할 dev). 역할은 토큰에 붙어 거절 상세 페이지 내용을 정한다.
- 토큰: POST /token — authorization_code(PKCE S256 필수) · refresh_token(회전)
- 저장: db 경로를 주면 클라이언트·토큰을 SQLite에 남겨 재시작해도 Claude 연결이 유지된다.
  토큰과 client_secret은 원문이 아니라 sha256 해시만 저장한다 (DB가 새도 토큰으로 못 쓴다).
  인가 코드(5분)·중복 승인 기록은 메모리에만 둔다. db를 안 주면 전부 메모리(테스트용).
"""

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

CODE_TTL = 300
ROLES = ("dev", "user")
ACCESS_TTL = 24 * 3600
REFRESH_TTL = 14 * 24 * 3600
DEFAULT_REDIRECTS = ("https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback")


def _h(secret: str) -> str:
    """저장용 해시. 토큰·client_secret 원문은 메모리 키에도 DB에도 남기지 않는다."""
    return hashlib.sha256(secret.encode()).hexdigest()


def _s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def allowed_redirect(uri: str) -> bool:
    extra = [u.strip() for u in os.environ.get("LINKUD_OAUTH_REDIRECTS", "").split(",") if u.strip()]
    if uri in DEFAULT_REDIRECTS or uri in extra:
        return True
    p = urlparse(uri)   # MCP Inspector·Claude Code 같은 로컬 클라이언트
    return p.scheme == "http" and p.hostname in ("localhost", "127.0.0.1")


class OAuthServer:
    def __init__(self, db: str | Path | None = None):
        self.lock = threading.Lock()
        self.clients: dict[str, dict] = {}
        self.codes: dict[str, dict] = {}
        self.tokens: dict[str, dict] = {}     # 키: 액세스 토큰의 sha256
        self.refresh: dict[str, dict] = {}    # 키: 리프레시 토큰의 sha256
        self.answered: set[tuple[str, str]] = set()
        self.db: sqlite3.Connection | None = None
        if db:
            self._open(Path(db))

    # ---------- 저장 ----------
    def _open(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        new = not path.exists()
        self.db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        if new:
            os.chmod(path, 0o600)
        self.db.execute("CREATE TABLE IF NOT EXISTS clients (client_id TEXT PRIMARY KEY, data TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS tokens (hash TEXT PRIMARY KEY, kind TEXT NOT NULL, "
                        "client_id TEXT NOT NULL, exp REAL NOT NULL, resource TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'dev')")
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(tokens)")}
        if "role" not in cols:          # 역할 기능 전에 만든 DB: 그때 토큰은 모두 팀(개발자) 코드로 받은 것
            self.db.execute("ALTER TABLE tokens ADD COLUMN role TEXT NOT NULL DEFAULT 'dev'")
        now = time.time()
        self.db.execute("DELETE FROM tokens WHERE exp < ?", (now,))
        for cid, data in self.db.execute("SELECT client_id, data FROM clients"):
            self.clients[cid] = json.loads(data)
        for h, kind, cid, exp, res, role in self.db.execute(
                "SELECT hash, kind, client_id, exp, resource, role FROM tokens"):
            (self.tokens if kind == "access" else self.refresh)[h] = {"client_id": cid, "exp": exp, "resource": res,
                                                                       "role": role}

    def _save_client(self, client: dict) -> None:
        if self.db:
            self.db.execute("INSERT OR REPLACE INTO clients VALUES (?, ?)", (client["client_id"], json.dumps(client)))

    def _save_token(self, kind: str, h: str, rec: dict) -> None:
        if self.db:
            self.db.execute("INSERT OR REPLACE INTO tokens (hash, kind, client_id, exp, resource, role) "
                            "VALUES (?, ?, ?, ?, ?, ?)",
                            (h, kind, rec["client_id"], rec["exp"], rec["resource"], rec.get("role", "user")))

    def _drop_token(self, h: str) -> None:
        if self.db:
            self.db.execute("DELETE FROM tokens WHERE hash = ?", (h,))

    # ---------- 메타데이터 ----------
    @staticmethod
    def metadata_resource(base: str, mcp_path: str) -> dict:
        return {"resource": base + mcp_path, "authorization_servers": [base], "bearer_methods_supported": ["header"],
                "resource_name": "Linkud gateway"}

    @staticmethod
    def metadata_server(base: str) -> dict:
        return {"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token",
                "registration_endpoint": base + "/register", "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
                "scopes_supported": ["mcp"]}

    # ---------- 등록 ----------
    def register(self, body: dict) -> tuple[int, dict]:
        uris = body.get("redirect_uris")
        if not isinstance(uris, list) or not uris or not all(isinstance(u, str) and allowed_redirect(u) for u in uris):
            return 400, {"error": "invalid_redirect_uri", "error_description": "허용되지 않은 redirect_uri"}
        method = body.get("token_endpoint_auth_method", "none")
        if method not in ("none", "client_secret_post", "client_secret_basic"):
            method = "none"
        cid = "lk_" + secrets.token_urlsafe(16)
        client = {"client_id": cid, "redirect_uris": uris, "token_endpoint_auth_method": method,
                  "client_name": str(body.get("client_name", ""))[:100], "grant_types": ["authorization_code", "refresh_token"],
                  "response_types": ["code"], "client_id_issued_at": int(time.time())}
        reply = dict(client)
        if method != "none":
            secret = secrets.token_urlsafe(32)
            reply["client_secret"] = secret          # 원문은 등록 응답으로 한 번만 나간다
            client["secret_hash"] = _h(secret)
        with self.lock:
            self.clients[cid] = client
            self._save_client(client)
        return 201, reply

    # ---------- 인가 ----------
    def check_authorize(self, q: dict) -> tuple[str | None, dict]:
        """요청 검사. (에러 문구 또는 None, 정리된 값)"""
        g = lambda k: (q.get(k) or [""])[0]
        client = self.clients.get(g("client_id"))
        v = {k: g(k) for k in ("client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method",
                               "scope", "resource")}
        if not client:
            return "등록되지 않은 클라이언트", v
        if v["redirect_uri"] not in client["redirect_uris"]:
            return "redirect_uri가 등록된 값과 다름", v
        if g("response_type") != "code":
            return "response_type은 code만 지원", v
        if not v["code_challenge"] or v["code_challenge_method"] != "S256":
            return "PKCE(S256)가 필요함", v
        return None, v

    def issue_code(self, v: dict, role: str = "dev") -> str:
        code = secrets.token_urlsafe(32)
        with self.lock:
            self.codes[code] = {**v, "role": role, "exp": time.time() + CODE_TTL}
        q = {"code": code}
        if v.get("state"):
            q["state"] = v["state"]
        sep = "&" if "?" in v["redirect_uri"] else "?"
        return v["redirect_uri"] + sep + urlencode(q)

    @staticmethod
    def access_codes() -> dict[str, str]:
        """{역할: 코드}. 비어 있으면 자동 승인."""
        out = {}
        for part in os.environ.get("LINKUD_ACCESS_CODES", "").split(","):
            role, _, code = part.strip().partition(":")
            if role in ROLES and code:
                out[role] = code
        if not out and os.environ.get("LINKUD_ACCESS_CODE"):
            out["dev"] = os.environ["LINKUD_ACCESS_CODE"]
        return out

    @classmethod
    def access_role(cls, given: str) -> str | None:
        """입력한 접근 코드의 역할. 틀리면 None. 코드가 설정 안 됐으면 dev(개발용 자동 승인)."""
        codes = cls.access_codes()
        if not codes:
            return "dev"
        hit = None
        for role, code in codes.items():          # 모든 코드를 다 비교한다 (어느 역할에서 멈췄는지 시간으로 새지 않게)
            if hmac.compare_digest(given.encode(), code.encode()):
                hit = role
        return hit

    @classmethod
    def access_code_ok(cls, given: str) -> bool:
        return cls.access_role(given) is not None

    # ---------- 승인 화면 ----------
    _PAGE_CSS = """
:root{--bg:#161513;--panel:#1e1d1a;--line:#35332e;--text:#ece8df;--dim:#a39f95;--faint:#858177;
--accent:#7cc4cc;--restrict:#e3b25a;--block:#ec846c;--btn-ink:#161513;color-scheme:dark}
@media (prefers-color-scheme:light){:root{--bg:#faf9f5;--panel:#ffffff;--line:#d9d5ca;--text:#29271f;--dim:#625e55;
--faint:#76726a;--accent:#1f7480;--restrict:#8f620c;--block:#b23f27;--btn-ink:#ffffff;color-scheme:light}}
*{box-sizing:border-box}
html,body{margin:0;min-height:100%}
body{background:var(--bg);color:var(--text);display:grid;place-items:center;min-height:100vh;padding:24px;
word-break:keep-all;font:15px/1.75 'D2Coding','Cascadia Mono','Nanum Gothic Coding',Consolas,ui-monospace,monospace}
.term{width:100%;max-width:600px;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
.bar{display:flex;justify-content:space-between;gap:12px;padding:9px 16px;border-bottom:1px solid var(--line);
font-size:13px;color:var(--faint)}
.bar b{color:var(--accent);font-weight:700}
.bar span:last-child{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
.bar span:first-child{white-space:nowrap}
.body{padding:20px 22px 22px}
.cmd{color:var(--dim);margin:0 0 14px}.cmd i{font-style:normal;color:var(--faint);margin-right:8px}
.ask{margin:0 0 14px;font-weight:700}.ask .g{color:var(--restrict);margin-right:8px}
dl{display:grid;grid-template-columns:max-content 1fr;gap:2px 18px;margin:0 0 20px;padding-left:22px}
dt{color:var(--faint)}dd{margin:0}
.prompt{display:flex;align-items:baseline;gap:10px;padding-left:0;margin:0}
.prompt label{color:var(--accent);white-space:nowrap}
.prompt input{flex:1;min-width:0;background:transparent;border:0;border-bottom:1px dashed var(--line);color:var(--text);
font:inherit;padding:2px 0;outline:none;caret-color:var(--accent)}
.prompt input:focus{border-bottom:1px solid var(--accent)}
.bad .prompt input{border-bottom-color:var(--block)}
.err{color:var(--block);margin:6px 0 0 0}
.actions{display:flex;align-items:center;gap:10px;margin-top:22px}
button{font:inherit;font-size:14px;border-radius:6px;padding:6px 16px;cursor:pointer}
.ok{background:var(--accent);color:var(--btn-ink);border:1px solid var(--accent);font-weight:700}
.no{background:transparent;color:var(--dim);border:1px solid var(--line)}
button:hover{filter:brightness(1.08)}
button:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
.prompt input:focus-visible{outline:none}
.hint{margin-left:auto;font-size:12px;color:var(--faint)}
.done{color:var(--accent);font-weight:700;margin:0 0 8px}
@media (max-width:520px){dl{grid-template-columns:1fr;padding-left:0}dt{margin-top:6px}.hint{display:none}}
"""

    def _shell(self, inner: str, title: str, host: str) -> str:
        return (f'<!doctype html><html lang="ko"><head><meta charset="utf-8">'
                f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title>'
                f'<style>{self._PAGE_CSS}</style></head><body><main class="term">'
                f'<div class="bar"><span><b>▲ linkud</b> gateway</span><span>{html.escape(host)}</span></div>'
                f'<div class="body">{inner}</div></main></body></html>')

    def consent_page(self, v: dict, error: str = "", host: str = "") -> str:
        hidden = "".join(f'<input type="hidden" name="{k}" value="{html.escape(val, quote=True)}">'
                         for k, val in v.items() if val)
        back = urlparse(v.get("redirect_uri", "")).netloc or "알 수 없음"
        name = (self.clients.get(v.get("client_id", ""), {}).get("client_name") or "").strip() or back
        err = f'<p class="err" role="alert">✗ {html.escape(error)}</p>' if error else ""
        inner = f"""<p class="cmd"><i>$</i>linkud authorize</p>
<p class="ask"><span class="g">◆</span>{html.escape(name[:60])} 이(가) 이 게이트웨이에 연결하려고 합니다</p>
<dl><dt>돌아갈 곳</dt><dd>{html.escape(back)}</dd>
<dt>받는 권한</dt><dd>도구 목록 보기, 도구 호출</dd>
<dt>먼저 검사</dt><dd>Linkud가 차단한 도구는 목록에도 안 보입니다</dd>
<dt>유효 기간</dt><dd>24시간, 이후 자동 갱신</dd></dl>
<form method="post" action="/authorize"{' class="bad"' if error else ""}>{hidden}
<p class="prompt"><label for="ac">? 팀 접근 코드</label>
<input id="ac" type="password" name="access_code" autocomplete="off" autofocus aria-invalid="{"true" if error else "false"}"></p>
{err}<div class="actions"><button class="ok" type="submit" name="decision" value="approve">승인</button>
<button class="no" type="submit" name="decision" value="deny" formnovalidate>거절</button>
<span class="hint">Enter = 승인</span></div></form>"""
        return self._shell(inner, "Linkud 연결 승인", host)

    def done_page(self, msg: str, host: str = "") -> str:
        inner = (f'<p class="cmd"><i>$</i>linkud authorize</p><p class="done">✓ {html.escape(msg)}</p>'
                 '<p class="cmd">이 탭은 닫아도 됩니다.</p>')
        return self._shell(inner, "Linkud", host)

    def mark_answered(self, v: dict) -> bool:
        """같은 승인 요청(client_id+state)에 두 번 답하는 걸 막는다. 처음이면 True."""
        key = (v.get("client_id", ""), v.get("state", ""))
        if not key[1]:
            return True
        with self.lock:
            if key in self.answered:
                return False
            self.answered.add(key)
            return True

    @staticmethod
    def deny_redirect(v: dict) -> str:
        q = {"error": "access_denied"}
        if v.get("state"):
            q["state"] = v["state"]
        sep = "&" if "?" in v["redirect_uri"] else "?"
        return v["redirect_uri"] + sep + urlencode(q)

    # ---------- 토큰 ----------
    def _client_auth(self, form: dict, auth_header: str | None) -> dict | None:
        cid, secret = form.get("client_id", ""), form.get("client_secret", "")
        if auth_header and auth_header.startswith("Basic "):
            try:
                cid, _, secret = base64.b64decode(auth_header[6:]).decode().partition(":")
            except ValueError:
                return None
        client = self.clients.get(cid)
        if not client:
            return None
        if client["token_endpoint_auth_method"] != "none":
            if not hmac.compare_digest(_h(secret), client.get("secret_hash", "")):
                return None
        return client

    def _new_tokens(self, client_id: str, resource: str, role: str = "user") -> dict:
        access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        now = time.time()
        a = {"client_id": client_id, "exp": now + ACCESS_TTL, "resource": resource, "role": role}
        r = {"client_id": client_id, "exp": now + REFRESH_TTL, "resource": resource, "role": role}
        self.tokens[_h(access)], self.refresh[_h(refresh)] = a, r
        self._save_token("access", _h(access), a)
        self._save_token("refresh", _h(refresh), r)
        return {"access_token": access, "token_type": "Bearer", "expires_in": ACCESS_TTL,
                "refresh_token": refresh, "scope": "mcp"}

    def token(self, form: dict, auth_header: str | None) -> tuple[int, dict]:
        client = self._client_auth(form, auth_header)
        if client is None:
            return 401, {"error": "invalid_client"}
        grant = form.get("grant_type")
        with self.lock:
            if grant == "authorization_code":
                c = self.codes.pop(form.get("code", ""), None)        # 한 번만 쓸 수 있다
                if (not c or c["exp"] < time.time() or c["client_id"] != client["client_id"]
                        or c["redirect_uri"] != form.get("redirect_uri", c["redirect_uri"])):
                    return 400, {"error": "invalid_grant"}
                if not hmac.compare_digest(_s256(form.get("code_verifier", "")), c["code_challenge"]):
                    return 400, {"error": "invalid_grant", "error_description": "PKCE 검증 실패"}
                return 200, self._new_tokens(client["client_id"], c.get("resource", ""), c.get("role", "user"))
            if grant == "refresh_token":
                rh = _h(form.get("refresh_token", ""))
                r = self.refresh.pop(rh, None)                              # 회전: 쓰면 버리고 새로 준다
                self._drop_token(rh)
                if not r or r["exp"] < time.time() or r["client_id"] != client["client_id"]:
                    return 400, {"error": "invalid_grant"}
                return 200, self._new_tokens(client["client_id"], r["resource"], r.get("role", "user"))
        return 400, {"error": "unsupported_grant_type"}

    def bearer_problem(self, auth_header: str | None) -> str | None:
        """토큰이 유효하면 None, 아니면 거절 이유(토큰 값은 담지 않는다)."""
        if not auth_header:
            return "Authorization 헤더 없음"
        scheme, _, tok = auth_header.strip().partition(" ")
        if scheme.lower() != "bearer":          # RFC 6750: 스킴 이름은 대소문자 구분 없음
            return f"스킴이 Bearer가 아님({scheme[:10]!r})"
        tok = tok.strip()
        t = self.tokens.get(_h(tok))
        if not t:
            return f"모르는 토큰(지문 {fingerprint(tok)}, 길이 {len(tok)}, 보관 중 {len(self.tokens)}개)"
        if t["exp"] <= time.time():
            return "만료된 토큰"
        return None

    def bearer_role(self, auth_header: str | None) -> str:
        """유효한 토큰의 역할. 모르면 가장 좁은 user."""
        if self.bearer_problem(auth_header) is not None:
            return "user"
        tok = auth_header.strip().partition(" ")[2].strip()
        return self.tokens.get(_h(tok), {}).get("role", "user")

    def valid_bearer(self, auth_header: str | None) -> bool:
        return self.bearer_problem(auth_header) is None


def fingerprint(tok: str) -> str:
    """로그용 토큰 지문. 원문은 남기지 않는다."""
    return hashlib.sha256(tok.encode()).hexdigest()[:8]


def parse_form(raw: bytes, ctype: str) -> dict:
    if ctype.startswith("application/json"):
        try:
            d = json.loads(raw or b"{}")
            return {k: str(v) for k, v in d.items()} if isinstance(d, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace")).items()}
