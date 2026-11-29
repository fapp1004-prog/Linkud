#!/usr/bin/env bash
# 역할별 접근 코드(개발자/사용자)를 무작위로 새로 만들어 .env.gateway에 넣고 게이트웨이를 재시작한다.
# 코드는 이 터미널에만 출력된다. 채팅·깃·단톡에 붙여 넣지 말 것.
# 사용: bash ~/linkud/deploy/ec2_quick/set_codes.sh
set -euo pipefail
APP="$(cd "$(dirname "$0")/../.." && pwd)"
ENVF="$APP/.env.gateway"
[ -f "$ENVF" ] || { echo ".env.gateway가 없음. setup.sh부터 실행"; exit 1; }
gen() { python3 -c 'import secrets;print(secrets.token_urlsafe(9))'; }
DEV="dev-$(gen)"; USR="user-$(gen)"
umask 077
grep -v -e '^LINKUD_ACCESS_CODE=' -e '^LINKUD_ACCESS_CODES=' "$ENVF" > "$ENVF.tmp"
echo "LINKUD_ACCESS_CODES=dev:$DEV,user:$USR" >> "$ENVF.tmp"
mv "$ENVF.tmp" "$ENVF"
sudo systemctl restart linkud
echo "개발자 코드: $DEV"
echo "사용자 코드: $USR"
echo "(이미 연결된 Claude 커넥터는 그대로 유지됨. 새로 연결하는 사람부터 새 코드를 씀)"
