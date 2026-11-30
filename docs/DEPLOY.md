# Linkud 배포 (EC2 + Caddy, 시연용 1주)

claude.ai 커스텀 커넥터·Claude Code가 원격으로 붙는 **HTTP 게이트웨이**와 **관리자 대시보드**를 한 EC2에 올린다.

```
claude.ai / Claude Code ──HTTPS──▶ Caddy ─┬─ 게이트웨이 도메인  ──▶ gateway.http_gateway :8100 ─▶ 서버별 gateway.proxy ─▶ 테스트 MCP 서버
                                          └─ 관리자 도메인     ──▶ gateway.dashboard   :8000  (로그인 필수)
                                                 둘 다 같은 data/trust*.db · logs/audit.jsonl 을 본다
```

> Cloudflare 임시 터널(trycloudflare)로는 claude.ai가 OAuth 토큰을 받은 뒤 MCP 요청을 보내지 않는다(엣지 차단으로 추정, anthropics/claude-ai-mcp #125의 1번 원인). EC2 + Caddy로 직접 열면 정상 연결된다.

## 구성 요소

| 파일 | 역할 |
|---|---|
| `gateway/http_gateway.py` | Streamable HTTP MCP 서버. `servers.yaml`의 서버를 `gateway.proxy`로 감싸 도구를 `<서버>__<도구>`로 묶는다. 재시작 직후 첫 호출 전에 목록(=검사)을 다시 돌린다 |
| `gateway/oauth.py` | MCP 인가 규격용 최소 OAuth 2.1 (DCR, PKCE S256, 회전 리프레시). 클라이언트·토큰 **해시**를 `data/oauth.db`에 저장(권한 600) |
| `gateway/ratelimit.py` | 호출자별 MCP·도구 호출 속도 제한, 접근 코드·관리자 비밀번호 오답 잠금 |
| `gateway/admin_auth.py` | 대시보드 관리자 로그인 (HttpOnly·Secure·SameSite=Strict 쿠키) |
| `gateway/dashboard.py` · `gateway/api.py` · `frontend/` | 관리자 대시보드 (React, CLI 테마) |
| `deploy/ec2_quick/*.sh` | 서버 설치·코드 교체·백업·real 모드 전환 |

## 접근 코드와 역할

승인 화면에서 넣는 코드로 역할이 정해진다 (`LINKUD_ACCESS_CODES="dev:코드A,user:코드B"`).

| 역할 | 거절 상세 페이지(`/r/<토큰>`) |
|---|---|
| `dev` | 등급·참조번호·신뢰 점수·**판정 근거 전부** |
| `user` | 등급·참조번호·서버/도구 이름만 (근거는 관리자만 — 필터 오라클 방지, Decision Log 11/2) |

## 처음 설치

1. EC2 (서울, Ubuntu 24.04, t3.micro, 크레딧 사양 표준). 보안 그룹: SSH는 내 IP만, 80·443 전체
2. DuckDNS: 게이트웨이용(`linkud`)과 관리자용(`linkudadmin`, 하이픈 이름은 DuckDNS에서 실패) 서브도메인을 같은 IP로
3. PC에서 묶음을 만들어 올림
   ```powershell
   $files = "gateway","checkers","testservers","bridges","servers.yaml","policy.yaml","requirements.txt","deploy/ec2_quick","frontend/dist"
   tar --exclude=__pycache__ --exclude=*.db --exclude=tests -czf deploy\linkud_deploy.tgz @files
   scp -i $pem deploy\linkud_deploy.tgz ubuntu@${ip}:~
   ```
4. 서버에서
   ```bash
   mkdir linkud && tar -xzf linkud_deploy.tgz -C linkud && cd linkud
   DOMAIN=linkud.duckdns.org ACCESS_CODE=임시코드 bash deploy/ec2_quick/setup.sh   # 게이트웨이 + Caddy
   bash deploy/ec2_quick/set_codes.sh                                              # dev/user 코드 새로 발급
   ADMIN_DOMAIN=linkud-admin.duckdns.org bash deploy/ec2_quick/setup_extras.sh     # 대시보드 + 매일 백업
   ```
   코드·비밀번호는 그 터미널에만 출력된다. 채팅·깃·단톡에 붙여 넣지 않는다.

## real 모드 (GPT 검사기)

서버 `~/linkud/.env`에 `OPENAI_API_KEY`만 담아 올린 뒤 (권한 600, 깃 금지):
```bash
bash ~/linkud/deploy/ec2_quick/real_mode.sh        # 되돌리기: real_mode.sh --dev
```
GPT 비용은 B의 LLM 장부 예산(`LINKUD_B_BUDGET_USD`, 기본 3달러)을 넘으면 호출하지 않고 fail-closed.

## 코드 교체

```powershell
scp -i $pem deploy\linkud_deploy.tgz ubuntu@${ip}:~
ssh -i $pem ubuntu@$ip "tar -xzf ~/linkud_deploy.tgz -C ~/linkud && sudo systemctl restart linkud linkud-dashboard"
```
`.env*`·`data/*.db`는 묶음에 없으므로 그대로 남는다(코드·토큰 유지). 서버에 도구를 추가·삭제하면 Claude 커넥터를 연결 해제 → 다시 연결해야 목록이 바뀐다.

## 철거 (12/10 이후)

감사 로그·결과 내려받기 → 인스턴스 종료 → **탄력적 IP 릴리스** → 볼륨·스냅샷·키 페어·DuckDNS 정리 → 다음날 Billing 0원 확인.
