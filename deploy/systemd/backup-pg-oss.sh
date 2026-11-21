#!/usr/bin/env bash
set -euo pipefail

# Daily PostgreSQL logical backup (native systemd deployment) to Aliyun OSS.
# Suggested root crontab on ECS (03:30 CST daily):
#   30 3 * * * OSS_BUCKET=xiangqix-backups BACKUP_ENC_PASSPHRASE='...' /opt/xiangqix/backup-pg-oss.sh >> /var/log/xiangqix-backup.log 2>&1

BACKUP_DIR="${BACKUP_DIR:-/var/backups/xiangqix}"
OSS_BUCKET="${OSS_BUCKET:-}"
BACKUP_ENC_PASSPHRASE="${BACKUP_ENC_PASSPHRASE:-}"

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"
STAMP="$(date +%Y%m%d-%H%M%S)"
DUMP_FILE="$BACKUP_DIR/xiangqix-pg-${STAMP}.dump"

echo "[$(date -Iseconds)] Starting pg_dump -> $DUMP_FILE"
sudo -u postgres pg_dump -d xqs -Fc --no-owner --no-privileges > "$DUMP_FILE"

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

find "$BACKUP_DIR" -type f -name 'xiangqix-pg-*' -mtime +7 -delete
echo "[$(date -Iseconds)] Backup finished"
