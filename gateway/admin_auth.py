"""(A) admin_auth.py — 대시보드 관리자 로그인. 담당: A.

- 비밀번호는 환경변수 LINKUD_ADMIN_PASSWORD (서버의 .env 파일에만, 권한 600). 코드·로그에 넣지 않는다.
- 비밀번호가 없으면 로그인 없이 연다(로컬 개발용, 127.0.0.1). 공개 배포(LINKUD_DASHBOARD_PUBLIC=1)인데
  비밀번호가 없으면 대시보드가 아예 시작하지 않는다 (fail-closed).
- 로그인하면 추측 불가능한 세션 토큰을 HttpOnly·SameSite=Strict 쿠키로 준다. 세션은 메모리에만(재시작하면 다시 로그인).
- 비밀번호 오답은 IP당 5번/10분까지. 넘으면 잠시 받지 않는다.
"""

import hmac
import html
import os
import secrets
import threading
import time

from gateway.oauth import OAuthServer
from gateway.ratelimit import RateLimiter, _rate

COOKIE = "lk_admin"
SESSION_TTL = 12 * 3600


class AdminAuth:
    def __init__(self):
        self.sessions: dict[str, float] = {}
        self.lock = threading.Lock()
        self.limiter = RateLimiter()

    @staticmethod
    def password() -> str:
        return os.environ.get("LINKUD_ADMIN_PASSWORD", "")

    @property
    def enabled(self) -> bool:
        return bool(self.password())

    def locked(self, ip: str) -> int:
        return self.limiter.blocked(f"admin-bad:{ip}", *_rate("LINKUD_RATE_ADMIN", "5/600"))

    def login(self, given: str, ip: str) -> str | None:
        """맞으면 새 세션 토큰, 틀리면 None (오답 횟수를 센다)."""
        if hmac.compare_digest(given.encode(), self.password().encode()):
            tok = secrets.token_urlsafe(32)
            now = time.time()
            with self.lock:
                for k in [k for k, t in self.sessions.items() if t < now]:
                    del self.sessions[k]
                self.sessions[tok] = now + SESSION_TTL
            return tok
        self.limiter.hit(f"admin-bad:{ip}", *_rate("LINKUD_RATE_ADMIN", "5/600"))
        return None

    def session_of(self, cookie_header: str | None) -> str | None:
        for part in (cookie_header or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE and v:
                with self.lock:
                    exp = self.sessions.get(v)
                if exp and exp > time.time():
                    return v
        return None

    def logout(self, tok: str | None) -> None:
        if tok:
            with self.lock:
                self.sessions.pop(tok, None)

    @staticmethod
    def cookie(tok: str, secure: bool, clear: bool = False) -> str:
        value = "" if clear else tok
        age = 0 if clear else SESSION_TTL
        return f"{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}" + ("; Secure" if secure else "")

    @staticmethod
    def page(error: str = "") -> str:
        err = f'<p class="err" role="alert">✗ {html.escape(error)}</p>' if error else ""
        inner = (f'<p class="cmd"><i>$</i>linkud admin login</p>'
                 '<p class="ask"><span class="g">◆</span>관리자 대시보드</p>'
                 '<p class="cmd">판정 기록, 감사 로그, 승인은 관리자만 볼 수 있습니다.</p>'
                 f'<form method="post" action="/login"{" class=bad" if error else ""}>'
                 '<p class="prompt"><label for="pw">? 관리자 비밀번호</label>'
                 '<input id="pw" type="password" name="password" autocomplete="current-password" autofocus></p>'
                 f'{err}<div class="actions"><button class="ok" type="submit">로그인</button></div></form>')
        return ('<!doctype html><html lang="ko"><head><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width,initial-scale=1"><title>Linkud 관리자</title>'
                f'<style>{OAuthServer._PAGE_CSS}.err{{color:var(--block)}}</style></head><body><main class="term">'
                '<div class="bar"><span><b>▲ linkud</b> admin</span><span></span></div>'
                f'<div class="body">{inner}</div></main></body></html>')
