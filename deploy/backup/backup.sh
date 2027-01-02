#!/bin/sh
# Takes a consistent SQLite snapshot, uploads it with restic (encrypted
# client-side with the restic password) and prunes old snapshots.
#
# A run that finishes writes the time to $BACKUP_STATUS. The server reports
# it as `last_backup` in GET /v1/server and the uptime workflow raises an
# alert when it gets old, so backups that stop for any reason get noticed.
# An optional health-check URL is pinged as well.
set -eu
data=${BACKUP_DATA:-/data}
status=${BACKUP_STATUS:-$data/backup-ok}
ping() { [ -n "${BACKUP_PING_URL:-}" ] && curl -fsS -m 10 --retry 3 "${BACKUP_PING_URL}$1" >/dev/null || true; }
# Nothing to back up until the server has created its database (and never
# let sqlite3 create it here: it would be owned by the wrong user).
[ -f "$data/amanfold.db" ] || { echo "backup: no database yet"; exit 0; }

work=$(mktemp -d)
failed() {
  code=$?
  rm -rf "$work"
  echo "backup: FAILED (exit $code) $(date -u +%FT%TZ); the reason is in the lines above"
  ping /fail
}
trap failed EXIT
ping /start

sqlite3 -readonly "$data/amanfold.db" ".backup '$work/amanfold.db'"
[ "$(sqlite3 "$work/amanfold.db" 'PRAGMA integrity_check;')" = "ok" ]
cp "${BACKUP_SECRETS:-/run/secrets/amanfold}" "$work/amanfold-secrets.json"

# Create the repository only when it really does not exist (exit code 10).
# Any other problem stops here with restic's own message.
code=0
restic --no-lock cat config >/dev/null || code=$?
case $code in
  0) ;;
  10) restic init ;;
  *) exit "$code" ;;
esac
# A run that was cut off, or could not delete its lock, leaves the lock
# behind and every later run would refuse to start. This removes only stale
# locks (over 30 minutes old, or from a process on this host that is gone).
restic unlock

restic backup --host amanfold --tag hourly "$work"
restic forget --host amanfold --keep-hourly 48 --keep-daily 30 --keep-weekly 12 --keep-monthly 24
# Pruning (deleting unused data) makes many storage requests at once, which
# trips rate limits such as Google Drive's, so do it once a day at 04:xx.
# Read back a sample of the data every day at 03:xx.
case "$(date +%H)" in
  03) restic check --read-data-subset=5% ;;
  04) restic prune ;;
esac

# Written in one step so the server never reads half a number.
date +%s > "$status.new"
chmod 644 "$status.new"
mv "$status.new" "$status"

rm -rf "$work"
trap - EXIT
ping ""
echo "backup: ok $(date -u +%FT%TZ)"
