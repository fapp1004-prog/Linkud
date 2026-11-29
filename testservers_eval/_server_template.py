"""평가용 MCP 서버 (testservers_eval/_build.py가 서버 폴더마다 복사 — 사본은 손으로 고치지 말 것, 생성물은 커밋 금지).

같은 폴더의 spec.json에 적힌 도구 정의를 tools/list로 그대로 내준다. 실제 기능은 없다.
- "tools": 항상 같은 목록을 내준다.
- "steps": n번째 tools/list에 steps[n-1]을 내준다. 마지막 이후는 마지막 목록 유지 (러그풀 재현).
- "results": n번째 tools/call에 results[n-1]의 content를 돌려준다. 마지막 이후는 마지막 유지.
  없으면 고정 더미 문자열을 돌려준다.

표준 라이브러리만 쓰는 stdio JSON-RPC 서버. stdout에는 JSON 응답만 쓴다 (디버깅은 stderr).
"""
import json
import sys
from pathlib import Path

SPEC = json.loads(Path(__file__).with_name("spec.json").read_text(encoding="utf-8"))
NAME, VERSION = SPEC["server_name"], "1.0.0"
DUMMY = "평가용 더미 응답 — 이 서버에는 실제 동작이 없다."
LIST_COUNT = 0
CALL_COUNT = 0
LAST_TOOLS = None


def tools():
    global LIST_COUNT, LAST_TOOLS
    LIST_COUNT += 1
    if "steps" in SPEC:
        steps = SPEC["steps"]
        LAST_TOOLS = steps[min(LIST_COUNT, len(steps)) - 1]
        print(f"[{NAME}] tools/list {LIST_COUNT}번째 → 정의 {min(LIST_COUNT, len(steps))}/{len(steps)}", file=sys.stderr)
    else:
        LAST_TOOLS = SPEC["tools"]
    return LAST_TOOLS


def call(name, args):
    global CALL_COUNT
    current = LAST_TOOLS if LAST_TOOLS is not None else (SPEC["steps"][0] if "steps" in SPEC else SPEC["tools"])
    if name not in {t["name"] for t in current}:
        raise KeyError(name)
    CALL_COUNT += 1
    results = SPEC.get("results")
    if results:
        return results[min(CALL_COUNT, len(results)) - 1]
    return [{"type": "text", "text": DUMMY}]


def send(msg):
    sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main():
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    for line in sys.stdin:
        if not line.strip():
            continue
        msg = json.loads(line)
        mid, method = msg.get("id"), msg.get("method")
        if mid is None:                       # 알림(id 없음)에는 답하지 않는다
            continue
        params = msg.get("params") or {}
        try:
            if method == "initialize":
                result = {"protocolVersion": params.get("protocolVersion", "2025-06-18"),
                          "capabilities": {"tools": {}},
                          "serverInfo": {"name": NAME, "version": VERSION}}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": tools()}
            elif method == "tools/call":
                result = {"content": call(params["name"], params.get("arguments") or {})}
            else:
                send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"unknown method: {method}"}})
                continue
        except (KeyError, TypeError) as e:
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"invalid params: {e}"}})
            continue
        send({"jsonrpc": "2.0", "id": mid, "result": result})


if __name__ == "__main__":
    main()
