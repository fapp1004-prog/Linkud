"""(A) 원격 HTTP MCP 서버 중계 — stdio ↔ Streamable HTTP.

게이트웨이(gateway.proxy)는 다운스트림을 stdio 프로세스로 감싼다. 이 스크립트를 그 자리에 두면
프록시가 보내는 JSON-RPC를 원격 MCP 서버(Streamable HTTP)로 그대로 넘기고, 응답을 stdout으로 돌려준다.
검사·판정·차단은 전부 프록시가 하므로, 원격 서버의 도구도 테스트 서버와 똑같은 경로로 검사된다.

사용 (servers.yaml):
  - id: deepwiki
    command: [python, bridges/http_bridge.py, https://mcp.deepwiki.com/mcp]

원칙
- 로그인이 필요 없는 원격 서버만. 인증 헤더·쿠키·환경변수를 원격으로 보내지 않는다 (비밀값을 넘기지 않음).
- https 주소만 받는다. 주소는 servers.yaml에 고정 — 사용자가 바꿀 수 없다.
- 원격 오류·시간 초과는 JSON-RPC 오류로 돌려준다 → 프록시가 fail-closed로 처리.
- 표준 라이브러리만 쓴다 (원격 서버 코드를 우리 쪽에서 설치·실행하지 않음).
"""
import json
import sys
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

TIMEOUT = 45                 # 게이트웨이의 프록시 응답 대기(60초)보다 짧게 → 먼저 오류로 답한다
MAX_BYTES = 5 * 1024 * 1024  # 응답 크기 상한
USER_AGENT = "linkud-bridge/0.1"


class Bridge:
    def __init__(self, url: str, out=None, opener=None):
        if not url.startswith("https://"):
            raise SystemExit("https 주소만 중계합니다")
        self.url = url
        self.out = out or sys.stdout
        self.open = opener or urllib.request.urlopen
        self.session = None          # Mcp-Session-Id
        self.version = None          # MCP-Protocol-Version (initialize 결과)
        self.init_msg = None         # 세션이 끊기면 다시 보내려고 보관
        self.lock = threading.Lock()  # stdout 쓰기
        self.slock = threading.Lock()  # 세션 재수립

    # ── 원격 호출 ──
    def _post(self, msg: dict):
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                   "User-Agent": USER_AGENT}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        if self.version:
            headers["MCP-Protocol-Version"] = self.version
        req = urllib.request.Request(self.url, data=json.dumps(msg).encode("utf-8"), headers=headers, method="POST")
        return self.open(req, timeout=TIMEOUT)

    def _messages(self, resp, want_id):
        """응답 본문(JSON 또는 SSE)에서 JSON-RPC 메시지를 꺼낸다. 요청 id의 응답을 받으면 멈춘다."""
        ctype = (resp.headers.get("Content-Type") or "").lower()
        if "text/event-stream" in ctype:
            data, total = [], 0
            for raw in resp:
                total += len(raw)
                if total > MAX_BYTES:
                    raise ValueError("응답이 너무 큼")
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                if line.startswith("data:"):
                    data.append(line[5:].lstrip())
                elif line == "" and data:
                    yield from _parse("\n".join(data))
                    if want_id is not None and _has_id(data, want_id):
                        return
                    data = []
            if data:
                yield from _parse("\n".join(data))
            return
        body = resp.read(MAX_BYTES + 1)
        if len(body) > MAX_BYTES:
            raise ValueError("응답이 너무 큼")
        if body.strip():
            yield from _parse(body.decode("utf-8", "replace"))

    def _send(self, msg: dict, retried=False):
        mid = msg.get("id")
        try:
            with self._post(msg) as resp:
                if msg.get("method") == "initialize":
                    self.session = resp.headers.get("Mcp-Session-Id") or self.session
                for m in self._messages(resp, mid):
                    if msg.get("method") == "initialize" and m.get("id") == mid and "result" in m:
                        self.version = m["result"].get("protocolVersion") or self.version
                    if not retried or m.get("id") == mid:
                        self._emit(m)
        except urllib.error.HTTPError as e:
            # 원격 세션 만료 → 다시 연결하고 한 번만 재시도
            if e.code == 404 and self.session and not retried and msg.get("method") != "initialize" and self._reinit():
                return self._send(msg, retried=True)
            self._fail(mid, f"원격 서버 HTTP {e.code}")
        except Exception as e:  # noqa: BLE001 — 네트워크·파싱 오류는 모두 오류 응답으로 (fail-closed)
            self._fail(mid, f"원격 서버 오류: {type(e).__name__}")

    def _reinit(self) -> bool:
        with self.slock:
            if not self.init_msg:
                return False
            self.session, self.version = None, None
            try:
                with self._post(self.init_msg) as resp:
                    self.session = resp.headers.get("Mcp-Session-Id")
                    for m in self._messages(resp, self.init_msg.get("id")):
                        if "result" in m:
                            self.version = m["result"].get("protocolVersion")
                with self._post({"jsonrpc": "2.0", "method": "notifications/initialized"}):
                    pass
                return True
            except Exception:  # noqa: BLE001
                return False

    # ── stdout ──
    def _emit(self, m: dict):
        with self.lock:
            self.out.write(json.dumps(m, ensure_ascii=False) + "\n")
            self.out.flush()

    def _fail(self, mid, why: str):
        if mid is not None:                            # 알림(id 없음)은 답하지 않는다
            self._emit({"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": why}})

    # ── 메인 루프 ──
    def run(self, inp=None):
        inp = inp or sys.stdin
        pool = ThreadPoolExecutor(max_workers=4)
        for line in inp:
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(msg, dict):
                continue
            if msg.get("method") == "initialize":       # 세션이 정해질 때까지 순서대로
                self.init_msg = msg
                self._send(msg)
            elif "method" not in msg:                    # 원격이 보낸 요청에 대한 응답 — 이 중계는 원격 요청을 받지 않음
                continue
            elif "id" not in msg:                        # 알림은 순서를 지키려고 바로 보낸다
                self._send(msg)
            else:
                pool.submit(self._send, msg)
        pool.shutdown(wait=True)


def _parse(text: str):
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return
    for m in data if isinstance(data, list) else [data]:
        if isinstance(m, dict):
            yield m


def _has_id(chunks, want_id) -> bool:
    for m in _parse("\n".join(chunks)):
        if m.get("id") == want_id and ("result" in m or "error" in m):
            return True
    return False


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("사용: python bridges/http_bridge.py https://원격/mcp")
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stdin.reconfigure(encoding="utf-8")
    Bridge(sys.argv[1]).run()
