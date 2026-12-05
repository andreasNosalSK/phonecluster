#!/bin/sh
# ntfy_start.sh — PhoneCluster-managed ntfy launcher (accounts required, no anonymous access).
#
# Usage: sh ntfy_start.sh [extra `ntfy serve` args...]
#
# Turns on ntfy access control (default access deny-all) and provisions on every start:
# - NTFY_ADMIN_USER (default "phonecluster") with NTFY_ADMIN_PASSWORD, role admin. Log in with it
#   in the ntfy app or web UI to subscribe (`pc apps credentials ntfy-alerts` shows both).
# - "phonecluster-alerts", which may only publish to ALERTS_TOPIC, with the access token
#   NTFY_ALERTS_TOKEN for `pc alerts config --ntfy-token`.
# Passwords are bcrypt-hashed with `ntfy user hash` (read from stdin) and handed to ntfy through
# NTFY_AUTH_USERS / NTFY_AUTH_ACCESS / NTFY_AUTH_TOKENS (ntfy v2.14+), never as command arguments.
# Without a usable admin password the launcher refuses to start: an anonymous ntfy lets anyone who
# guesses a topic read it and publish to it.
set -eu

ADMIN_USER="${NTFY_ADMIN_USER:-phonecluster}"
ADMIN_PASSWORD="${NTFY_ADMIN_PASSWORD:-}"
ALERTS_USER="phonecluster-alerts"
ALERTS_TOKEN="${NTFY_ALERTS_TOKEN:-}"
TOPIC="${ALERTS_TOPIC:-}"
NL='
'

fail() {
  echo "Error: $*" >&2
  exit 1
}

case "${ADMIN_PASSWORD}" in
  ""|"{{"*) fail "NTFY_ADMIN_PASSWORD is not set; refusing to start ntfy without accounts." ;;
  *"${NL}"*) fail "NTFY_ADMIN_PASSWORD must not contain line breaks." ;;
esac
case "${ADMIN_USER}" in
  ""|"${ALERTS_USER}"|*[!A-Za-z0-9._@+-]*)
    fail "NTFY_ADMIN_USER must be letters, digits, '.', '_', '@', '+' or '-' (and not ${ALERTS_USER})." ;;
esac
if [ -n "${ALERTS_TOKEN}" ]; then
  case "${ALERTS_TOKEN}" in
    tk_*) ;;
    *) fail "NTFY_ALERTS_TOKEN must be an ntfy access token (tk_ followed by 29 characters)." ;;
  esac
  if [ "${#ALERTS_TOKEN}" -ne 32 ] || [ -n "$(printf '%s' "${ALERTS_TOKEN#tk_}" | tr -d 'A-Za-z0-9')" ]; then
    fail "NTFY_ALERTS_TOKEN must be an ntfy access token (tk_ followed by 29 alphanumeric characters)."
  fi
  case "${TOPIC}" in
    ""|"{{"*|*[!A-Za-z0-9_-]*) fail "ALERTS_TOPIC must be letters, digits, '_' or '-' to grant the alerts token access." ;;
  esac
  [ "${#TOPIC}" -le 64 ] || fail "ALERTS_TOPIC must be at most 64 characters."
fi

# `ntfy user hash` reads the password and its confirmation from stdin when stdin is not a terminal.
hash_password() {
  printf '%s\n%s\n' "$1" "$1" | ntfy user hash 2>/dev/null
}

ADMIN_HASH="$(hash_password "${ADMIN_PASSWORD}")" || ADMIN_HASH=""
case "${ADMIN_HASH}" in
  '$2'*) ;;
  *) fail "'ntfy user hash' produced no bcrypt hash; ntfy v2.14 or newer is required." ;;
esac
USERS="${ADMIN_USER}:${ADMIN_HASH}:admin"

if [ -n "${ALERTS_TOKEN}" ]; then
  # The alerts user only signs in with its token, so its password is random and thrown away.
  ALERTS_HASH="$(hash_password "$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')")" || ALERTS_HASH=""
  case "${ALERTS_HASH}" in
    '$2'*) ;;
    *) fail "'ntfy user hash' produced no bcrypt hash for ${ALERTS_USER}." ;;
  esac
  USERS="${USERS},${ALERTS_USER}:${ALERTS_HASH}:user"
  NTFY_AUTH_ACCESS="${ALERTS_USER}:${TOPIC}:wo${NTFY_AUTH_ACCESS:+,${NTFY_AUTH_ACCESS}}"
  NTFY_AUTH_TOKENS="${ALERTS_USER}:${ALERTS_TOKEN}:phonecluster-alerts${NTFY_AUTH_TOKENS:+,${NTFY_AUTH_TOKENS}}"
  export NTFY_AUTH_ACCESS NTFY_AUTH_TOKENS
fi

NTFY_AUTH_USERS="${USERS}${NTFY_AUTH_USERS:+,${NTFY_AUTH_USERS}}"
NTFY_AUTH_FILE="${NTFY_AUTH_FILE:-/var/cache/ntfy/user.db}"
NTFY_AUTH_DEFAULT_ACCESS="${NTFY_AUTH_DEFAULT_ACCESS:-deny-all}"
export NTFY_AUTH_USERS NTFY_AUTH_FILE NTFY_AUTH_DEFAULT_ACCESS
unset NTFY_ADMIN_PASSWORD NTFY_ALERTS_TOKEN ADMIN_PASSWORD

exec ntfy serve "$@"
