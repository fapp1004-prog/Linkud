#!/usr/bin/env bash
# 개발용 가짜 검사기 → 실제 검사기(GPT)로 전환. 서버 .env에 OPENAI_API_KEY가 있어야 한다.
# 사용: bash ~/linkud/deploy/ec2_quick/real_mode.sh        (되돌리기: ... real_mode.sh --dev)
set -euo pipefail
APP="$(cd "$(dirname "$0")/../.." && pwd)"
GENV="$APP/.env.gateway"
if [ "${1:-}" = "--dev" ]; then
  grep -q '^LINKUD_DEV_CHECKERS=' "$GENV" || echo 'LINKUD_DEV_CHECKERS=1' >> "$GENV"
  echo "개발 모드로 되돌림"
else
  [ -f "$APP/.env" ] || { echo "~/linkud/.env 가 없음 (OPENAI_API_KEY 필요)"; exit 1; }
  chmod 600 "$APP/.env"
  grep -q '^OPENAI_API_KEY=.\+' "$APP/.env" || { echo ".env에 OPENAI_API_KEY 값이 없음"; exit 1; }
  grep -q '^LINKUD_B_BUDGET_USD=' "$APP/.env" || echo 'LINKUD_B_BUDGET_USD=3' >> "$APP/.env"
  sed -i '/^LINKUD_DEV_CHECKERS=/d' "$GENV"
  echo "실제 모드로 전환 (GPT 예산: $(grep '^LINKUD_B_BUDGET_USD=' "$APP/.env" | cut -d= -f2)달러, 키 값은 출력하지 않음)"
fi
sudo systemctl restart linkud
systemctl list-unit-files linkud-dashboard.service >/dev/null 2>&1 && sudo systemctl restart linkud-dashboard || true
sleep 2
journalctl -u linkud -n 3 --no-pager | grep 'Linkud MCP' || true
