#!/usr/bin/env bash
# Checks that the live service answers. Used by .github/workflows/uptime.yml.
# Writes to $GITHUB_OUTPUT:
#   state        up | down | unreachable
#                (unreachable: no connection at all, which can also be the
#                network between this runner and the server)
#   failures     one line per problem
#   last_backup  Unix time, "never", or empty if the server does not report it
set -u
api="${API_URL:-https://api.amanfold.com/v1/server}"
site="${SITE_URL:-https://amanfold.com/}"
wait="${RETRY_WAIT:-30}"
# The server's public key; if it ever changes, the apps' key pinning would
# reject the server, so treat that as an outage too.
want_key="HrQD0uUFBMx2bVSXXHIRQLiUVBrzwXObKbJok-hwgH8"
body="$(mktemp)"
state=up
failures=""
last_backup=""

fail() {
  failures="$failures- $2"$'\n'
  # "down" is certain, so "unreachable" never replaces it.
  if [ "$state" != down ]; then state="$1"; fi
}

check() {
  local url="$1" code attempt
  for attempt in 1 2; do
    code=$(curl -sS --max-time 20 -o "$body" -w '%{http_code}' "$url") || true
    [ "$code" = 200 ] && return 0
    [ "$attempt" = 1 ] && sleep "$wait"
  done
  if [ "${code:-000}" = 000 ]; then
    fail unreachable "$url did not answer"
  else
    fail down "$url answered $code"
  fi
  return 1
}

if check "$api"; then
  if ! grep -qF "$want_key" "$body"; then
    fail down "api.amanfold.com is up but its public key changed"
  fi
  last_backup=$(sed -nE 's/.*"last_backup":([0-9]+|null).*/\1/p' "$body")
  [ "$last_backup" = null ] && last_backup=never
fi
check "$site" || true
rm -f "$body"

{
  echo "state=$state"
  echo "last_backup=$last_backup"
  echo "failures<<EOF"
  printf '%s' "$failures"
  echo "EOF"
} >> "$GITHUB_OUTPUT"
echo "State: $state. Last backup: ${last_backup:-not reported}."
printf '%s' "$failures"
