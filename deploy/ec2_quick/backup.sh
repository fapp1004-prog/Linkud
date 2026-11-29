#!/usr/bin/env bash
# 판정 DB·OAuth DB·LLM 장부·감사 로그를 압축해 ~/backups에 둔다. 7일 지난 것은 지운다.
# SQLite는 쓰는 중에 그냥 복사하면 깨질 수 있어 백업 API로 떠서 넣는다.
set -euo pipefail
APP="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$HOME/backups"; mkdir -p "$OUT"; chmod 700 "$OUT"
STAMP="$(date +%Y%m%d-%H%M)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
for db in "$APP"/data/*.db; do
  [ -f "$db" ] || continue
  "$APP/.venv/bin/python" -c 'import sqlite3,sys;s=sqlite3.connect(sys.argv[1]);d=sqlite3.connect(sys.argv[2]);s.backup(d);d.close();s.close()' "$db" "$TMP/$(basename "$db")"
done
[ -f "$APP/logs/audit.jsonl" ] && cp "$APP/logs/audit.jsonl" "$TMP/"
umask 077
tar -czf "$OUT/linkud-$STAMP.tgz" -C "$TMP" .
find "$OUT" -name 'linkud-*.tgz' -mtime +7 -delete
echo "$(date -Is) 백업 완료: $OUT/linkud-$STAMP.tgz"
