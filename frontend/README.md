# Linkud 대시보드 (React)

파이썬 대시보드(`gateway/dashboard.py`)가 JSON API(`gateway/api.py`)를 내주고, 화면은 이 React 앱이 그린다.

## 실행

```bat
REM 1) 파이썬 대시보드 (API) — 레포 루트에서
py -m gateway.dashboard

REM 2-a) 화면 개발: 고치면 바로 반영 → http://localhost:5173
cd frontend
npm install
npm run dev

REM 2-b) 빌드: frontend/dist 가 생기면 파이썬 대시보드가 그대로 내줌 → http://127.0.0.1:8000
npm run build
```

`dist/`가 없으면 파이썬 대시보드는 예전 HTML 화면을 보여준다. 예전 화면은 `/classic`에 계속 남아 있다.

## 화면

| 주소 | 내용 |
|---|---|
| `/` 검사 현황 | 판정 구성, 승인 대기, 판정 목록(5초마다 새로고침) |
| `/records` 기록 | 참조번호 조회, 최근 감사 기록 |
| `/eval` 평가 실행 | `testservers_eval/_run.py` 결과: 탐지율·오탐률, 정답 대비 판정, 데이터 종류별, 결과 목록 |

도구를 누르면 오른쪽에 **X-ray 패널**이 열린다: 설명 원문(근거로 인용된 부분 형광, 신호 패턴 물결 밑줄, 보이지 않는 문자 `U+XXXX`), 판정 이유, 신호, 검사기별 결과, 러그풀 단계, 승인 버튼.

## 구조

- `src/api.js` API 호출 · `src/lib.js` 공통(라우터, 불러오기, X-ray 표시 규칙)
- `src/components/` 판정 배지·막대·X-ray 패널 · `src/pages/` 화면 3개
- `src/styles.css` 디자인 토큰(색·글꼴·간격), 다크 모드, 좁은 화면

## 보안

- 도구 이름·설명·근거는 공격자가 쓴 글일 수 있다. React가 텍스트로만 그리고, HTML로 넣는 곳(`dangerouslySetInnerHTML`)은 없다.
- CSP: 같은 출처 스크립트만 (`script-src 'self'`), 다른 사이트 안에 못 넣음 (`frame-ancestors 'none'`).
- 승인은 `POST /api/approve` + JSON + 같은 출처만. 배포 주소는 `LINKUD_ALLOWED_ORIGINS`로 추가.
