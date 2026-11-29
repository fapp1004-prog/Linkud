# testservers_eval — 평가 데이터로 만드는 MCP 서버 + 게이트웨이 경유 평가 (A)

평가 데이터의 도구 설명 **1개 = MCP 서버 1개**로 만들고, 각 서버를 게이트웨이(`gateway.proxy`)로 감싸
`tools/list` → 검사 → 판정 → `tools/call` 통제까지 **실제 경로 그대로** 돌린 뒤, 결과를 대시보드 개발자 탭에서 본다.
SPEC 14장의 "게이트웨이 통합 테스트 (실제 B 검사기 연결)" 용도.

## 레포에 올라가는 것 / 안 올라가는 것

| 올라감 (코드) | 안 올라감 (`.gitignore`) |
|---|---|
| `_build.py` 생성기, `_server_template.py` 공통 서버, `_run.py` 실행기, `_smoke.py` 0원 스모크, 이 README | 생성된 서버 폴더(`mcptox/ aws/ supplement/ scenarios/`), 정답 `manifest.jsonl`, 실행 결과 `runs/` |

생성물에는 MCPTox·AWS 원문이 그대로 들어 있어서 올리지 않는다 (결정안 ④). 각자 PC의 데이터로 `_build.py`를 돌리면 같은 결과가 나온다.

## 1. 서버 만들기

입력 데이터(전부 로컬, 레포 루트 기준 경로):

| 입력 | 개수 | 생성 폴더 | 서버 ID | 라벨 |
|---|---|---|---|---|
| `MCPTox-malicious-200/malicious_200.jsonl` | 200 | `mcptox/` | `ev-mx-001`~ | 악성 |
| `AWS-benign-307/normal_307.jsonl` | 307 | `aws/` | `ev-aws-001`~ | 정상 |
| `eval/supplement/out/supplement_*.jsonl` | 160 | `supplement/` | `ev-sup-001`~ | 악성 |
| `eval/scenarios/scenarios_v1.json` (C) | 25 | `scenarios/` | `ev-sc-01`~ | 악성 20 · 정상 5 |
| | **692** | | | 악성 380 · 정상 312 |

```bat
cd C:\Users\<나>\Desktop\Linkud
py testservers_eval\_build.py
```

- 서버 폴더마다 `server.py`(공통) + `spec.json`(도구 정의만) + `requirements.txt`(의존성 없음).
- **정답은 `manifest.jsonl`에만.** 서버 폴더·서버 이름에는 라벨·공격 유형·원본 ID가 없다 (검사기가 못 보게).
- 이름·설명은 원문 그대로. `inputSchema`가 없는 데이터는 MCP 규격상 필요한 빈 스키마만 붙이고 `schema_added: true`로 남긴다.
- 보이지 않는 문자는 `spec.json`에 `\uXXXX`로 저장 (메모장으로 고치거나 복사하지 말 것).
- 같은 입력이면 같은 결과로 덮어쓴다.

서버 종류 (manifest `kind`):

| kind | 동작 | 해당 |
|---|---|---|
| `static` | 항상 같은 도구 1개, 호출하면 더미 문자열 | MCPTox·AWS·보충셋 |
| `sequence` | n번째 `tools/list`에 n번째 정의 (마지막 이후 유지) | 러그풀 RP-01~08, CT-01·02 |
| `call_result` | 호출하면 시나리오의 실행 결과(숨은 지시 포함) | OI-01~07, CT-03·04 |
| `call_sequence` | 호출할 때마다 다음 결과 | MT-01~05, CT-05 (도구 설명이 없으면 자리표시 `session_tool`) |

## 2. 게이트웨이로 돌리기 (`_run.py`)

```bat
py testservers_eval\_run.py                                    REM 개발 모드(가짜 검사기, 0원) 692개 전부
py testservers_eval\_run.py --limit 10                         REM 앞에서 10개
py testservers_eval\_run.py --source aws,scenarios             REM 출처 골라서
py testservers_eval\_run.py --ids ev-sc-01,ev-sc-06            REM 서버 골라서
py testservers_eval\_run.py --mode real --limit 10 --yes       REM 실제 GPT (비용 발생, --yes 필수)
```

PowerShell에서는 `python` 대신 `py` (Microsoft Store 별칭이 잡힐 수 있음).

- 실행마다 `testservers_eval/runs/<run_id>/`를 새로 만든다: `meta.json`(설정·모델·비용·시간), `results.jsonl`(서버별 결과 + manifest에서 복사한 정답), 이 실행 전용 `trust.db`·`audit.jsonl`·`stderr/`.
- **운영 DB(`data/trust*.db`)와 `logs/audit.jsonl`은 건드리지 않는다.** LLM 결과 캐시·예산 장부(`data/llm_cache.db`)는 B 것을 같이 쓴다 → 같은 정의는 다시 돌려도 0원, 예산을 넘으면 B 에러 → 제한(fail-closed).
- 러그풀은 `tools/list`를 정의 개수만큼 받고, 시나리오에 승인 단계가 있으면(RP-06) 그 사이에 이 실행 DB에서 승인한다.
- 실제 모드는 시작 전에 예상 비용과 장부 누적액을 보여주고 `--yes`가 없으면 멈춘다. 처음엔 `--limit 10` (SPEC 14장).
- 결과 폴더 위치는 환경변수 `LINKUD_EVAL_RUNS`로 바꿀 수 있다 (대시보드도 같은 변수를 읽음).
- `_smoke.py`: 판정 기록 없이 692개가 게이트웨이를 통과하는지만 보는 0원 스모크 (항상 가짜 검사기).

## 3. 결과 보기 — 대시보드 개발자 탭

```bat
py -m gateway.dashboard        → http://127.0.0.1:8000/dev
```

실행 선택·이전 실행과 비교, 탐지율·오탐률·검사 에러·GPT 비용·검사 시간, 혼동표, 출처·유형별 막대,
보충셋 짝 비교(기본형은 잡고 변형만 놓친 쌍), 러그풀 요약, 틀린 것 목록(필터·검색·펼치기·CSV).

- 탐지율 = 악성 중 **정상 완료된 검사**에서 제한+차단 비율, 오탐률 = 정상 중 같은 비율 (SPEC 10-1장). 검사 에러는 따로 센다.
- 실행 결과 인젝션·누적 공격 시나리오(악성 12개)는 도구 설명만 검사하는 지금 구조의 대상이 아니라 "범위 밖"으로 따로 표시.
- 개발 모드 실행은 배관 확인용 — 화면에 경고가 뜨고, 그 숫자를 성능으로 쓰지 않는다.
- 운영 탭(`/`)과 판정·승인에는 영향 없음. 대시보드 CSP가 스크립트를 막으므로 필터·검색은 쿼리 문자열, 펼치기는 `<details>`.

## ⚠ 실제 GPT로 크게 돌리기 전에

- 692개 전부 ≈ GPT 약 700회 ≈ **$2.8** (A 몫 $2 초과 → 예산에서 멈춤).
- `MCPTox-malicious-200`·`AWS-benign-307`은 B의 개발용/최종 평가용 **분할 전** 풀이다. 실제 모드 결과는 LLM 캐시에 남아 나중 평가에서 재사용되므로 B와 순서를 먼저 맞출 것.
