#!/bin/sh
# jellyfin_start.sh — PhoneCluster-managed Jellyfin launcher (no first-visitor admin).
#
# Usage: sh jellyfin_start.sh <server command...>     e.g. sh jellyfin_start.sh /jellyfin/jellyfin
#
# A fresh Jellyfin serves a setup wizard in which the first visitor creates the admin. This launcher
# starts the server and, from inside the container, completes that wizard right away through Jellyfin's
# own startup API with JELLYFIN_ADMIN_USER / JELLYFIN_ADMIN_PASSWORD (`pc apps credentials jellyfin`).
# Request bodies go to curl on stdin, so the password never appears in a process list. Once the wizard
# is complete Jellyfin locks the startup API (401), so later starts change nothing. If the wizard can't
# be completed, the launcher stops the server rather than leave it open. Without a usable password it
# refuses to start.
set -eu

ADMIN_USER="${JELLYFIN_ADMIN_USER:-phonecluster}"
ADMIN_PASSWORD="${JELLYFIN_ADMIN_PASSWORD:-}"
PORT="${JELLYFIN_PORT:-8096}"
BASE="http://127.0.0.1:${PORT}"
TIMEOUT="${PHONECLUSTER_BOOTSTRAP_TIMEOUT:-300}"

fail() {
  echo "Error: $*" >&2
  exit 1
}

[ "$#" -ge 1 ] || fail "usage: jellyfin_start.sh <server command...>"
case "${ADMIN_PASSWORD}" in
  ""|"{{"*) fail "JELLYFIN_ADMIN_PASSWORD is not set; refusing to start Jellyfin with an open setup wizard." ;;
esac
case "${ADMIN_USER}" in
  ""|*[!A-Za-z0-9._@-]*) fail "JELLYFIN_ADMIN_USER must be letters, digits, '.', '_', '@' or '-'." ;;
esac
command -v curl >/dev/null 2>&1 || fail "curl is missing from the Jellyfin image; cannot complete the setup wizard."

# JSON string escaping for the password (backslash and double quote; control characters are refused).
case "${ADMIN_PASSWORD}" in
  *[[:cntrl:]]*) fail "JELLYFIN_ADMIN_PASSWORD must not contain control characters." ;;
esac
JSON_PASSWORD=$(printf '%s' "${ADMIN_PASSWORD}" | sed 's/\\/\\\\/g; s/"/\\"/g')

# POST <path> with the JSON body read from stdin; prints the HTTP status.
post() {
  curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
    --data-binary @- "${BASE}$1" 2>/dev/null || echo 000
}

bootstrap() {
  waited=0
  until info=$(curl -fsS "${BASE}/System/Info/Public" 2>/dev/null); do
    waited=$((waited + 2))
    [ "${waited}" -lt "${TIMEOUT}" ] || { echo "phonecluster: Jellyfin did not answer within ${TIMEOUT}s." >&2; return 2; }
    sleep 2
  done
  case "${info}" in
    *'"StartupWizardCompleted":true'*) echo "phonecluster: Jellyfin already has an admin."; return 0 ;;
  esac
  # The startup API can answer 503 for a moment while the server finishes starting; retry each step.
  step() {
    path="$1"; body="$2"; tries=0
    while :; do
      code=$(printf '%s' "${body}" | post "${path}")
      [ "${code}" = "204" ] && return 0
      tries=$((tries + 1))
      [ "${tries}" -lt 30 ] || { echo "phonecluster: Jellyfin answered HTTP ${code} to ${path}." >&2; return 1; }
      sleep 2
    done
  }
  step /Startup/Configuration '{"UICulture":"en-US","MetadataCountryCode":"US","PreferredMetadataLanguage":"en"}' || return 2
  # GET creates Jellyfin's initial user; the POST below then names it and sets its password.
  curl -fsS -o /dev/null "${BASE}/Startup/User" 2>/dev/null || { echo "phonecluster: Jellyfin did not create its initial user." >&2; return 2; }
  step /Startup/User "{\"Name\":\"${ADMIN_USER}\",\"Password\":\"${JSON_PASSWORD}\"}" || return 2
  step /Startup/RemoteAccess '{"EnableRemoteAccess":true,"EnableAutomaticPortMapping":false}' || return 2
  step /Startup/Complete '{}' || return 2
  echo "phonecluster: created the Jellyfin admin ${ADMIN_USER}."
  return 0
}

# After `exec`, the server keeps this shell's PID, so the bootstrap can stop it on any failure.
SERVER_PID=$$
(
  rc=0
  bootstrap || rc=$?
  if [ "${rc}" -ne 0 ]; then
    echo "phonecluster: Jellyfin admin setup failed (exit ${rc}); stopping the server so the setup wizard is not left open." >&2
    kill -TERM "${SERVER_PID}" 2>/dev/null || true
  fi
) &
exec "$@"
