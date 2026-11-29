"""게이트웨이 경유 스모크 — 항상 개발용 가짜 검사기(0원). GPT를 부르지 않는다.

레포 루트에서:  python testservers_eval/_smoke.py <결과.jsonl> <임시폴더> [앞에서 N개만]
서버마다 프록시를 띄워 initialize → tools/list(러그풀은 3번) → 첫 도구 tools/call 을 하고 결과를 한 줄씩 쓴다.
DB·감사 로그는 임시폴더에만 생긴다 (data/·logs/ 안 건드림). 동시 8개.
"""
import json, sys, tempfile, traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
ROOT = Path.cwd(); sys.path.insert(0, str(ROOT))
from gateway.tests.test_proxy_e2e import Session
OUT = Path(sys.argv[1]); TMP = sys.argv[2]
man = [json.loads(l) for l in (ROOT / "testservers_eval/manifest.jsonl").read_text(encoding="utf-8").splitlines()]
if len(sys.argv) > 3: man = man[: int(sys.argv[3])]
def run(e):
    s = Session(TMP, server_id=e["server_id"], server_cmd=[sys.executable, str(ROOT / e["path"])])
    r = {"server_id": e["server_id"], "label": e["label"], "source": e["source"]}
    try:
        s.start()
        n = 3 if e["kind"] == "sequence" else 1
        r["lists"] = [sorted(s.tools()) for _ in range(n)]
        name = e["tools"][0]
        resp = s.call(name)
        r["call"] = "error" if "error" in resp else ("isError" if resp["result"].get("isError") else "ok")
        r["bad_lines"] = len(s.bad_lines)
    except Exception as ex:
        r["exc"] = f"{type(ex).__name__}: {ex}"
    finally:
        try: s.close()
        except Exception: pass
    return r
with ThreadPoolExecutor(8) as ex, OUT.open("w", encoding="utf-8") as f:
    for r in ex.map(run, man):
        f.write(json.dumps(r, ensure_ascii=False) + "\n"); f.flush()
print("done", len(man))
