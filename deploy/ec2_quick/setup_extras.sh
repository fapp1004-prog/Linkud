#!/usr/bin/env bash
# 관리자 대시보드(별도 주소, 로그인 필수) + 매일 백업 설치. setup.sh 다음에 한 번 실행.
# 사용: ADMIN_DOMAIN=linkud-admin.duckdns.org bash ~/linkud/deploy/ec2_quick/setup_extras.sh
# 관리자 비밀번호는 이 터미널에만 한 번 출력된다. 채팅·깃·단톡에 붙여 넣지 말 것.
set -euo pipefail
: "${ADMIN_DOMAIN:?ADMIN_DOMAIN을 넣어줘 (예: linkud-admin.duckdns.org)}"
APP="$(cd "$(dirname "$0")/../.." && pwd)"
ME="$(id -un)"
GW_DOMAIN="$(grep '^LINKUD_PUBLIC_URL=' "$APP/.env.gateway" | cut -d/ -f3)"

echo "== 대시보드 설정 (.env.dashboard, 권한 600)"
DENV="$APP/.env.dashboard"
if [ -f "$DENV" ] && grep -q '^LINKUD_ADMIN_PASSWORD=' "$DENV"; then
  PW="(기존 비밀번호 유지)"
  sed -i "s#^LINKUD_ALLOWED_ORIGINS=.*#LINKUD_ALLOWED_ORIGINS=https://$ADMIN_DOMAIN#" "$DENV"
else
  PW="$(python3 -c 'import secrets;print(secrets.token_urlsafe(12))')"
  umask 077
  cat > "$DENV" <<ENV
LINKUD_ADMIN_PASSWORD=$PW
LINKUD_DASHBOARD_PUBLIC=1
LINKUD_DASHBOARD_HOST=127.0.0.1
LINKUD_DASHBOARD_PORT=8000
LINKUD_ALLOWED_ORIGINS=https://$ADMIN_DOMAIN
LINKUD_COOKIE_SECURE=1
ENV
  umask 022
fi

echo "== 대시보드 서비스"
sudo tee /etc/systemd/system/linkud-dashboard.service >/dev/null <<UNIT
[Unit]
Description=Linkud admin dashboard
After=network-online.target

[Service]
User=$ME
WorkingDirectory=$APP
EnvironmentFile=$APP/.env.gateway
EnvironmentFile=$APP/.env.dashboard
ExecStart=$APP/.venv/bin/python -m gateway.dashboard
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT

echo "== Caddy: 게이트웨이 주소와 관리자 주소를 나눠서"
sudo tee /etc/caddy/Caddyfile >/dev/null <<CADDY
$GW_DOMAIN {
	reverse_proxy 127.0.0.1:8100
}

$ADMIN_DOMAIN {
	header {
		X-Frame-Options DENY
		Referrer-Policy same-origin
		X-Robots-Tag noindex
	}
	reverse_proxy 127.0.0.1:8000
}
CADDY

echo "== 매일 백업 (03:30, 7일 보관)"
sudo tee /etc/cron.d/linkud-backup >/dev/null <<CRON
30 3 * * * $ME /bin/bash $APP/deploy/ec2_quick/backup.sh >> /home/$ME/backups/backup.log 2>&1
CRON
mkdir -p "/home/$ME/backups"
chmod 700 "/home/$ME/backups"

sudo systemctl daemon-reload
sudo systemctl enable --now linkud-dashboard
sudo systemctl restart linkud-dashboard
sudo systemctl reload caddy
sleep 2
systemctl is-active linkud-dashboard caddy

echo
echo "================================================================"
echo " 관리자 대시보드: https://$ADMIN_DOMAIN"
echo " 관리자 비밀번호: $PW"
echo " 백업 위치:       ~/backups (지금 한 번 해보기: bash $APP/deploy/ec2_quick/backup.sh)"
echo "================================================================"
