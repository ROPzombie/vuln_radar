#!/bin/bash
# Encrypted database backup, run nightly by systemd/radar-backup.timer.
#
# pg_dump runs inside the db container (custom format, restorable with
# pg_restore); the dump is encrypted with gpg for BACKUP_GPG_RECIPIENT before
# it touches the disk, then old backups are removed. Settings come from
# backup.env (EnvironmentFile of the service):
#
#   BACKUP_DIR=/srv/backup/radar          where the encrypted dumps go
#   BACKUP_GPG_RECIPIENT=radar-backup@bgk-it.de   public key in root's keyring
#   BACKUP_KEEP_DAYS=30
#
# Restore: DEPLOYMENT.md, "Restore a backup".
set -euo pipefail

: "${BACKUP_DIR:?set BACKUP_DIR}"
: "${BACKUP_GPG_RECIPIENT:?set BACKUP_GPG_RECIPIENT}"
KEEP_DAYS="${BACKUP_KEEP_DAYS:-30}"

cd "$(dirname "$0")/.."
umask 077
mkdir -p "$BACKUP_DIR"
target="$BACKUP_DIR/radar-$(date -u +%Y%m%dT%H%M%SZ).dump.gpg"

# pipefail: a failing pg_dump fails the whole pipeline, so a partial dump is
# never mistaken for a backup. The temporary name is renamed only on success.
docker compose exec -T db sh -c \
    'PGPASSWORD="$(cat /run/secrets/db_owner_password)" exec pg_dump --username=radar_owner --dbname=radar --format=custom' \
    | gpg --batch --yes --trust-model always --encrypt --recipient "$BACKUP_GPG_RECIPIENT" --output "$target.partial"
mv "$target.partial" "$target"

find "$BACKUP_DIR" -maxdepth 1 -name 'radar-*.dump.gpg' -mtime +"$KEEP_DAYS" -delete
echo "backup written: $target ($(stat -c %s "$target") bytes)"
