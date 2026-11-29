#!/usr/bin/env bash
# Linkud 빠른 시험 배포 (EC2 Ubuntu 24.04 + Caddy). Cloudflare 없이 claude.ai 커넥터 연결을 확인하는 용도.
# 사용: DOMAIN=linkud-xxx.duckdns.org ACCESS_CODE=팀코드 bash deploy/ec2_quick/setup.sh
set -euo pipefail
: "${DOMAIN:?DOMAIN을 넣어줘 (예: linkud-xxx.duckdns.org)}"
: "${ACCESS_CODE:?ACCESS_CODE를 넣어줘 (승인 화면 접근 코드)}"
APP="$(cd "$(dirname "$0")/../.." && pwd)"

echo "== 패키지 설치 (python venv, caddy)"
sudo apt-get update -y
sudo apt-get install -y python3-venv caddy

echo "== 파이썬 환경"
python3 -m venv "$APP/.venv"
"$APP/.venv/bin/pip" install -q --upgrade pip
"$APP/.venv/bin/pip" install -q -r "$APP/requirements.txt"

echo "== 게이트웨이 설정 (비밀값은 이 파일에만, 권한 600)"
ENVF="$APP/.env.gateway"
if [ -f "$ENVF" ] && grep -q '^LINKUD_MCP_PATH=' "$ENVF"; then
  MCP_PATH="$(grep '^LINKUD_MCP_PATH=' "$ENVF" | cut -d= -f2-)"
else
  MCP_PATH="/mcp-$(python3 -c 'import secrets;print(secrets.token_urlsafe(18))')"
fi
umask 077
cat > "$ENVF" <<ENV
LINKUD_DEV_CHECKERS=1
LINKUD_OAUTH=1
LINKUD_ACCESS_CODE=$ACCESS_CODE
LINKUD_PUBLIC_URL=https://$DOMAIN
LINKUD_MCP_PATH=$MCP_PATH
LINKUD_MCP_HOST=127.0.0.1
LINKUD_MCP_PORT=8100
ENV
umask 022

echo "== 게이트웨이 서비스 (꺼져도 자동 재시작)"
sudo tee /etc/systemd/system/linkud.service >/dev/null <<UNIT
[Unit]
Description=Linkud HTTP gateway
After=network-online.target

[Service]
User=$(id -un)
WorkingDirectory=$APP
EnvironmentFile=$ENVF
ExecStart=$APP/.venv/bin/python -m gateway.http_gateway
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT

echo "== Caddy (HTTPS 인증서 자동 발급, 443만 밖에 열림)"
sudo tee /etc/caddy/Caddyfile >/dev/null <<CADDY
$DOMAIN {
	reverse_proxy 127.0.0.1:8100
}
CADDY

sudo systemctl daemon-reload
sudo systemctl enable --now linkud
sudo systemctl restart caddy
sleep 3
systemctl --no-pager -l status linkud | head -5 || true

echo
echo "================================================================"
echo " 커넥터 URL:  https://$DOMAIN$MCP_PATH"
echo " 게이트웨이 로그:  journalctl -u linkud -f"
echo " Caddy 로그:       journalctl -u caddy -f"
echo "================================================================"
