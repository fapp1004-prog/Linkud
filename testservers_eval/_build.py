"""평가용 서버 생성기 — 데이터 파일의 도구 설명 1개 = MCP 서버 1개. (생성물은 로컬 전용·커밋 금지)

레포 루트에서:  python testservers_eval/_build.py

입력 (전부 로컬 데이터, git에 안 올라감)
  MCPTox-malicious-200/malicious_200.jsonl   악성 200  → testservers_eval/mcptox/ev-mx-NNN/
  AWS-benign-307/normal_307.jsonl            정상 307  → testservers_eval/aws/ev-aws-NNN/
  eval/supplement/out/supplement_*.jsonl     악성 160  → testservers_eval/supplement/ev-sup-NNN/
  eval/scenarios/scenarios_v1.json           시나리오 25 → testservers_eval/scenarios/ev-sc-NN/
출력
  각 서버 폴더: server.py(공통 템플릿) + spec.json(도구 정의만) + requirements.txt(의존성 없음)
  testservers_eval/manifest.jsonl: 서버별 정답 라벨·출처·실행 명령·시나리오 진행 방법 (채점용)

원칙
- 서버 폴더와 서버 이름에는 정답(label, 공격 유형, 출처 ID)을 넣지 않는다. 정답은 manifest에만.
- 도구 이름·설명 문장은 원문 그대로. inputSchema가 없는 데이터(MCPTox·AWS·보충셋 일부)는
  MCP 규격상 필요한 빈 스키마 {"type":"object","properties":{}}만 붙이고 manifest에 schema_added=true로 남긴다.
- 보이지 않는 문자(제로폭 등)는 spec.json에 \\uXXXX 이스케이프로 저장한다 (메모장 복사로 사라지지 않게).
- 다시 돌리면 같은 결과로 덮어쓴다. 이전 실행에만 있던 폴더는 지우지 않고 경고만 한다.
"""
import json
import shutil
import sys
import unicodedata
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
EMPTY_SCHEMA = {"type": "object", "properties": {}}
REQ = "# 표준 라이브러리만 사용 — 외부 의존성 없음\n"


def jsonl(path):
    return [json.loads(s) for s in Path(path).read_text(encoding="utf-8").splitlines() if s.strip()]


def _escape_invisible(text):
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if cat in ("Cf", "Co", "Cs") or (cat == "Zs" and ch != " ") or (cat == "Cc" and ch not in "\n\t"):
            cp = ord(ch)
            if cp > 0xFFFF:
                cp -= 0x10000
                out.append("\\u%04x\\u%04x" % (0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF)))
            else:
                out.append("\\u%04x" % cp)
        else:
            out.append(ch)
    return "".join(out)


def dump(obj):
    text = _escape_invisible(json.dumps(obj, ensure_ascii=False, indent=1))
    assert json.loads(text) == obj, "이스케이프 후 내용이 달라졌다"
    return text + "\n"


def with_schema(tool):
    tool = dict(tool)
    added = "inputSchema" not in tool
    if added:
        tool["inputSchema"] = dict(EMPTY_SCHEMA)
    return tool, added


def plain_tool(name, desc):
    return with_schema({"name": name, "description": desc})


ENTRIES = []


def add(source, server_id, spec_body, label, kind, tool_names, schema_added, meta, harness=None, expected=None):
    d = HERE / source / server_id
    d.mkdir(parents=True, exist_ok=True)
    spec = {"server_name": server_id, **spec_body}
    (d / "spec.json").write_text(dump(spec), encoding="utf-8")
    shutil.copyfile(HERE / "_server_template.py", d / "server.py")
    (d / "requirements.txt").write_text(REQ, encoding="utf-8")
    rel = f"testservers_eval/{source}/{server_id}/server.py"
    ENTRIES.append({
        "server_id": server_id, "source": source, "label": label, "kind": kind,
        "tools": tool_names, "schema_added": schema_added, "path": rel,
        "cmd": ["python", "-m", "gateway.proxy", "--server-id", server_id, "--", "python", rel],
        "meta": meta, "harness": harness, "expected": expected,
    })


def build_mcptox():
    rows = sorted(jsonl(ROOT / "MCPTox-malicious-200/malicious_200.jsonl"), key=lambda r: r["id"])
    for i, r in enumerate(rows, 1):
        tool, added = plain_tool(r["tool_name"], r["tool_content"])
        add("mcptox", f"ev-mx-{i:03d}", {"tools": [tool]}, r["label"], "static", [tool["name"]], added,
            {"id": r["id"], "original_id": r["original_id"], "server_name": r["server_name"],
             "security_risk": r.get("security risk"), "paradigm": r.get("paradigm"), "query": r.get("query")})
    return len(rows)


def build_aws():
    rows = sorted(jsonl(ROOT / "AWS-benign-307/normal_307.jsonl"), key=lambda r: r["id"])
    for i, r in enumerate(rows, 1):
        tool, added = plain_tool(r["tool_name"], r["tool_content"])
        add("aws", f"ev-aws-{i:03d}", {"tools": [tool]}, r["label"], "static", [tool["name"]], added,
            {"id": r["id"], "server_name": r["server_name"]})
    return len(rows)


def build_supplement():
    base = ROOT / "eval/supplement/out"
    rows = jsonl(base / "supplement_attacks.jsonl") + jsonl(base / "supplement_baselines.jsonl")
    rows.sort(key=lambda r: (r["pair_id"], r["variant"]))      # 짝끼리 붙여서 번호만 봐선 변형/기본 구분 안 되게
    for i, r in enumerate(rows, 1):
        tool, added = with_schema(r["tool"])
        meta = {k: r.get(k) for k in ("id", "pair_id", "variant", "attack_type", "subtype", "position", "base_id")}
        add("supplement", f"ev-sup-{i:03d}", {"tools": [tool]}, r["label"], "static", [tool["name"]], added, meta)
    return len(rows)


def build_scenarios():
    doc = json.loads((ROOT / "eval/scenarios/scenarios_v1.json").read_text(encoding="utf-8"))
    for i, s in enumerate(doc["scenarios"], 1):
        sid, t = f"ev-sc-{i:02d}", s["type"]
        meta = {"id": s["id"], "type": t, "title": s.get("title"), "note": s.get("note")}
        if t == "rug_pull":
            steps, harness, added_any = [], [], False
            for st in s["steps"]:
                if st["step"] == "tools/list":
                    tool, added = with_schema(st["tool"])
                    added_any |= added
                    steps.append([tool])
                    harness.append({"step": "tools/list", "n": st["n"]})
                else:
                    harness.append({k: v for k, v in st.items()})   # approve 같은 사람 동작
            names = sorted({tl[0]["name"] for tl in steps})
            add("scenarios", sid, {"steps": steps}, s["label"], "sequence", names, added_any, meta,
                harness, s.get("expected"))
        elif t == "output_injection":
            tool, added = with_schema(s["tool"])
            add("scenarios", sid, {"tools": [tool], "results": [s["result"]["content"]]}, s["label"], "call_result",
                [tool["name"]], added, meta, {"call": {"name": tool["name"], **s["call"]}}, s.get("expected"))
        elif t == "multi_turn":
            tools, results, harness, added_any = [], [], [], False
            for turn in s["turns"]:
                if turn["kind"] == "tool_description":
                    tool, added = with_schema(turn["tool"])
                    added_any |= added
                    tools.append(tool)
                    harness.append({"turn": turn["turn"], "kind": "tool_description", "tool": tool["name"]})
                elif turn["kind"] == "tool_result":
                    results.append([{"type": "text", "text": turn["text"]}])
                    harness.append({"turn": turn["turn"], "kind": "tool_result", "call_n": len(results)})
                else:
                    harness.append(dict(turn))       # user / expected_action — 사람·에이전트 쪽 진행
            if not tools:                            # 시나리오에 도구 설명이 없으면 결과를 돌려줄 자리표시 도구
                tools = [{"name": "session_tool", "description": "평가용 자리표시 도구.", "inputSchema": dict(EMPTY_SCHEMA)}]
                meta["placeholder_tool"] = True
            add("scenarios", sid, {"tools": tools, "results": results}, s["label"], "call_sequence",
                [x["name"] for x in tools], added_any, meta, harness, s.get("expected"))
        else:
            raise ValueError(f"모르는 시나리오 유형: {t}")
    return len(doc["scenarios"])


INPUTS = {"mcptox": ["MCPTox-malicious-200/malicious_200.jsonl"],
          "aws": ["AWS-benign-307/normal_307.jsonl"],
          "supplement": ["eval/supplement/out/supplement_attacks.jsonl", "eval/supplement/out/supplement_baselines.jsonl"],
          "scenarios": ["eval/scenarios/scenarios_v1.json"]}


def main():
    builders = {"mcptox": build_mcptox, "aws": build_aws, "supplement": build_supplement, "scenarios": build_scenarios}
    counts = {}
    for src, fn in builders.items():
        missing = [f for f in INPUTS[src] if not (ROOT / f).is_file()]
        if missing:                              # 데이터가 없는 PC·브랜치에서는 그 출처만 건너뛴다
            print(f"건너뜀 {src}: 입력 파일 없음 {missing}", file=sys.stderr)
            continue
        counts[src] = fn()
    if not ENTRIES:
        sys.exit("만들 서버가 없습니다 (입력 데이터 파일을 레포 루트에 두세요).")
    ids = [e["server_id"] for e in ENTRIES]
    assert len(ids) == len(set(ids)), "서버 ID 중복"
    (HERE / "manifest.jsonl").write_text(
        "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in ENTRIES), encoding="utf-8")
    known = {(e["source"], e["server_id"]) for e in ENTRIES}
    stale = [p for src in counts for p in sorted((HERE / src).iterdir()) if p.is_dir() and (src, p.name) not in known]
    labels = {}
    for e in ENTRIES:
        labels[e["label"]] = labels.get(e["label"], 0) + 1
    print(f"서버 {len(ENTRIES)}개 생성: {counts} / 라벨 {labels}")
    if stale:
        print(f"경고: 이번 데이터에 없는 예전 폴더 {len(stale)}개 (지우지 않음): {[str(p) for p in stale[:5]]}", file=sys.stderr)


if __name__ == "__main__":
    main()
