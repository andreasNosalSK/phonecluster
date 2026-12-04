#!/bin/sh
# memos_start.sh — PhoneCluster-managed Memos launcher (no first-visitor admin).
#
# Usage: sh memos_start.sh <config_dir> <image entrypoint...>
#   e.g. sh memos_start.sh /etc/memos/config /usr/local/memos/entrypoint.sh /usr/local/memos/memos
#
# On a fresh Memos the first account to sign up becomes the admin. This launcher declares the admin
# MEMOS_ADMIN_USER / MEMOS_ADMIN_PASSWORD (`pc apps credentials memos-notes`) in Memos' declarative
# configuration (Memos 26.10+), which Memos applies on startup before it serves anyone, so later
# sign-ups get ordinary accounts. The config file only names the password variable
# (`${env:MEMOS_ADMIN_PASSWORD}`); the password itself stays in the environment. Memos sets it when
# it creates the user, and treats the declared fields (username, role, password) as managed by the
# configuration, so the app refuses to change them.
set -eu

ADMIN_USER="${MEMOS_ADMIN_USER:-phonecluster}"
ADMIN_PASSWORD="${MEMOS_ADMIN_PASSWORD:-}"

fail() {
  echo "Error: $*" >&2
  exit 1
}

[ "$#" -ge 2 ] || fail "usage: memos_start.sh <config_dir> <image entrypoint...>"
CONF_DIR="$1"
shift
case "${ADMIN_PASSWORD}" in
  ""|"{{"*) fail "MEMOS_ADMIN_PASSWORD is not set; refusing to start Memos with a first-visitor admin." ;;
esac
case "${ADMIN_USER}" in
  ""|-*|*[!a-z0-9-]*) fail "MEMOS_ADMIN_USER must be lowercase letters, digits or '-'." ;;
esac
[ "${#ADMIN_USER}" -le 32 ] || fail "MEMOS_ADMIN_USER must be at most 32 characters."

mkdir -p "${CONF_DIR}"
CONF_FILE="${CONF_DIR}/phonecluster-admin.json"
cat > "${CONF_FILE}.tmp" <<EOF
{
  "users": [
    {
      "name": "users/${ADMIN_USER}",
      "username": "${ADMIN_USER}",
      "role": "ADMIN",
      "password": "\${env:MEMOS_ADMIN_PASSWORD}"
    }
  ]
}
EOF
mv -f "${CONF_FILE}.tmp" "${CONF_FILE}"

MEMOS_CONFIG_DIR="${CONF_DIR}"
export MEMOS_CONFIG_DIR
exec "$@"
