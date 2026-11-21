#!/usr/bin/env bash
set -euo pipefail

# Daily PostgreSQL logical backup to Aliyun OSS (optional AES-256 client-side encryption).
# Suggested crontab on ECS (03:30 CST daily):
#   30 3 * * * /opt/xiangqix/backup-pg-oss.sh >> /var/log/xiangqix-backup.log 2>&1
#
# Required env (or source from /opt/xiangqix/.env.backup):
#   OSS_BUCKET=xiangqix-backups
#   BACKUP_ENC_PASSPHRASE=<strong-passphrase>   # optional; strongly recommended

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKUP_DIR="${BACKUP_DIR:-/opt/xiangqix/backups}"
COMPOSE_FILE="${COMPOSE_FILE:-$SCRIPT_DIR/docker-compose.prod.yml}"
ENV_FILE="${ENV_FILE:-$SCRIPT_DIR/.env.prod}"
OSS_BUCKET="${OSS_BUCKET:-}"
BACKUP_ENC_PASSPHRASE="${BACKUP_ENC_PASSPHRASE:-}"

mkdir -p "$BACKUP_DIR"
STAMP="$(date +%Y%m%d-%H%M%S)"
DUMP_FILE="$BACKUP_DIR/xiangqix-pg-${STAMP}.dump"

echo "[$(date -Iseconds)] Starting pg_dump -> $DUMP_FILE"
docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" exec -T postgres \
  pg_dump -U xqs -d xqs -Fc --no-owner --no-privileges > "$DUMP_FILE"

UPLOAD_FILE="$DUMP_FILE"
if [[ -n "$BACKUP_ENC_PASSPHRASE" ]]; then
  ENC_FILE="${DUMP_FILE}.enc"
  openssl enc -aes-256-cbc -pbkdf2 -salt \
    -pass env:BACKUP_ENC_PASSPHRASE \
    -in "$DUMP_FILE" -out "$ENC_FILE"
  rm -f "$DUMP_FILE"
  UPLOAD_FILE="$ENC_FILE"
fi

if [[ -n "$OSS_BUCKET" ]] && command -v ossutil >/dev/null 2>&1; then
  echo "[$(date -Iseconds)] Uploading $UPLOAD_FILE to oss://${OSS_BUCKET}/pg/"
  ossutil cp "$UPLOAD_FILE" "oss://${OSS_BUCKET}/pg/$(basename "$UPLOAD_FILE")"
else
  echo "[$(date -Iseconds)] OSS_BUCKET unset or ossutil missing; kept local backup at $UPLOAD_FILE"
fi

# Retain last 7 days locally on ECS (configure OSS lifecycle for 30-day retention).
find "$BACKUP_DIR" -type f -name 'xiangqix-pg-*' -mtime +7 -delete
echo "[$(date -Iseconds)] Backup finished"
