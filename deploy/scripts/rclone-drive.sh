#!/bin/sh
# Connects the backup container to Google Drive (once). Run from deploy/:
#   sudo sh scripts/rclone-drive.sh
# rclone asks a few questions, then prints a command to run on a computer
# with a web browser. Paste what that command prints back here. The token
# goes from your computer straight to this server; never paste it in chat.
set -eu
cd "$(dirname "$0")/.."
mkdir -p secrets/rclone
chmod 700 secrets secrets/rclone
cat <<'MSG'
Answers to give rclone:
  n (new remote), name: gdrive, storage: drive,
  client_id and client_secret: leave empty,
  scope: drive.file (Amanfold can only see files it created),
  service_account_file: empty, advanced config: n,
  "Use web browser to automatically authenticate?": n
  Then run the "rclone authorize ..." line it shows on your own computer
  (Windows: winget install Rclone.Rclone), sign in to Google, and paste
  the result back here. Shared Drive: n. Keep this "gdrive" remote: y. Quit: q.
MSG
docker build -q -t amanfold-rclone ./backup >/dev/null
rclone() { docker run --rm -it -v "$PWD/secrets/rclone:/root/.config/rclone" --entrypoint rclone amanfold-rclone "$@"; }
rclone config
chmod 600 secrets/rclone/rclone.conf
rclone mkdir gdrive:amanfold-backups
rclone lsd gdrive: | grep -q amanfold-backups
echo "Google Drive connected. Folder: amanfold-backups"
