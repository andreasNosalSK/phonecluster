#!/bin/sh
# forgejo_start.sh — PhoneCluster-managed Forgejo launcher (no open install page, no first-visitor admin).
#
# Usage: sh forgejo_start.sh <image entrypoint...>     e.g. sh forgejo_start.sh /usr/bin/entrypoint
#
# A fresh Forgejo lets whoever opens it first run the install page, and with registration open the
# first account becomes the site admin. This launcher:
# - refuses to start without SECRET_KEY (generated per cluster). With SECRET_KEY set, the image writes
#   app.ini with INSTALL_LOCK=true on first start, so the install page never appears.
# - turns self-registration off in that first app.ini (DISABLE_REGISTRATION=true; you can reopen it later).
# - once the web server answers, creates the admin FORGEJO_ADMIN_USER / FORGEJO_ADMIN_PASSWORD
#   (`pc apps credentials devops-forgejo`) unless it already exists.
# Then it hands over to the image's own entrypoint unchanged. These settings only shape the first
# start of a new data folder; an existing app.ini is left alone.
set -eu

ADMIN_USER="${FORGEJO_ADMIN_USER:-phonecluster}"
ADMIN_PASSWORD="${FORGEJO_ADMIN_PASSWORD:-}"
ADMIN_EMAIL="${FORGEJO_ADMIN_EMAIL:-admin@phonecluster.lan}"
WAIT_TRIES="${PHONECLUSTER_BOOTSTRAP_TRIES:-120}"

fail() {
  echo "Error: $*" >&2
  exit 1
}

[ "$#" -ge 1 ] || fail "usage: forgejo_start.sh <image entrypoint...>"
case "${SECRET_KEY:-}" in
  ""|"{{"*) fail "SECRET_KEY is not set; refusing to start Forgejo with an open install page." ;;
esac
case "${ADMIN_PASSWORD}" in
  ""|"{{"*|-*) fail "FORGEJO_ADMIN_PASSWORD is not set or invalid; refusing to start Forgejo without an admin." ;;
esac
case "${ADMIN_USER}" in
  ""|-*|*[!A-Za-z0-9._-]*) fail "FORGEJO_ADMIN_USER must be letters, digits, '.', '_' or '-'." ;;
esac
case "${ADMIN_EMAIL}" in
  -*|*[!A-Za-z0-9._@+-]*|*@*@*|@*|*@) fail "FORGEJO_ADMIN_EMAIL is not a valid e-mail address." ;;
  *@*) ;;
  *) fail "FORGEJO_ADMIN_EMAIL is not a valid e-mail address." ;;
esac
case "${WAIT_TRIES}" in
  ""|*[!0-9]*) WAIT_TRIES=120 ;;
esac

bootstrap_admin() {
  port="${FORGEJO__server__HTTP_PORT:-${HTTP_PORT:-3000}}"
  case "${port}" in
    ""|*[!0-9]*) port=3000 ;;
  esac
  tries=0
  until wget -q -O /dev/null "http://127.0.0.1:${port}/api/healthz" 2>/dev/null; do
    tries=$((tries + 1))
    if [ "${tries}" -ge "${WAIT_TRIES}" ]; then
      echo "phonecluster: Forgejo did not answer; create its admin by hand (see docs/SECURITY.md)." >&2
      return 1
    fi
    sleep 5
  done
  # Forgejo's CLI takes the password only as an argument; it is visible to `ps` inside the container
  # for the second this command runs.
  if out="$(su-exec "${USER:-git}" forgejo admin user create --admin --username "${ADMIN_USER}" \
      --password "${ADMIN_PASSWORD}" --email "${ADMIN_EMAIL}" --must-change-password=false 2>&1)"; then
    echo "phonecluster: created Forgejo admin '${ADMIN_USER}'."
    return 0
  fi
  case "${out}" in
    *"already exists"*) echo "phonecluster: Forgejo admin '${ADMIN_USER}' already exists." ;;
    *) echo "phonecluster: could not create the Forgejo admin: ${out}" >&2 ;;
  esac
}

DISABLE_REGISTRATION="${DISABLE_REGISTRATION:-true}"
export DISABLE_REGISTRATION
bootstrap_admin &
exec "$@"
