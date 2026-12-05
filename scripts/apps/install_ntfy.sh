#!/bin/sh
# install_ntfy.sh — Checksum-verified pinned ARM64 ntfy installer & fail-closed launcher for Tier 2 Debian.
#
# Usage:
#   sh install_ntfy.sh [install]          # download, verify SHA-256, and install ntfy binary
#   sh install_ntfy.sh start [args...]    # enforce deny-all accounts & alerts token, then exec ntfy serve
#
# Never pipes `curl` directly to `tar` or `sh`; verifies SHA-256 against the pinned release checksums.txt
# (or operator-supplied NTFY_SHA256) before extracting into /srv/phonecluster/ntfy-alerts.
set -eu

ACTION="${1:-install}"
if [ "$#" -ge 1 ]; then
  shift
fi

APP_DIR="${APP_DIR:-/srv/phonecluster/ntfy-alerts}"
NTFY_VERSION="${NTFY_VERSION:-v2.14.0}"
NTFY_SHA256="${NTFY_SHA256:-}"

fail() {
  echo "Error: $*" >&2
  exit 1
}

install_ntfy() {
  mkdir -p "${APP_DIR}" "${APP_DIR}/cache" "${APP_DIR}/config"
  if [ -x "${APP_DIR}/ntfy" ]; then
    return 0
  fi

  command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required to verify ntfy archive integrity."
  case "${NTFY_VERSION}" in
    v[0-9]*.[0-9]*.[0-9]*) ;;
    *) fail "NTFY_VERSION must be a pinned semver tag (e.g. v2.14.0), got '${NTFY_VERSION}'." ;;
  esac

  VER_NUM="${NTFY_VERSION#v}"
  ASSET="ntfy_${VER_NUM}_linux_arm64.tar.gz"
  BASE_URL="https://github.com/binwiederhier/ntfy/releases/download/${NTFY_VERSION}"

  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pc-ntfy.XXXXXX")"
  trap 'rm -rf -- "${TMP_DIR}"' EXIT

  curl -fsSL -o "${TMP_DIR}/${ASSET}" "${BASE_URL}/${ASSET}"

  if [ -n "${NTFY_SHA256}" ]; then
    EXPECTED_SHA="${NTFY_SHA256}"
  else
    curl -fsSL -o "${TMP_DIR}/checksums.txt" "${BASE_URL}/checksums.txt"
    EXPECTED_SHA="$(awk -v f="${ASSET}" '$2 == f || $2 == ("*" f) || $2 == ("./" f) { print $1; exit }' "${TMP_DIR}/checksums.txt")"
  fi

  case "${EXPECTED_SHA}" in
    ""|*[!0-9a-fA-F]*) fail "Could not obtain valid SHA-256 checksum for ${ASSET}; refusing unverified binary." ;;
  esac
  [ "${#EXPECTED_SHA}" -eq 64 ] || fail "Invalid SHA-256 checksum length for ${ASSET}."

  printf '%s  %s\n' "${EXPECTED_SHA}" "${TMP_DIR}/${ASSET}" | sha256sum -c - >/dev/null

  mkdir -p "${TMP_DIR}/extract"
  tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}/extract"
  if [ -f "${TMP_DIR}/extract/ntfy_${VER_NUM}_linux_arm64/ntfy" ]; then
    BIN_SRC="${TMP_DIR}/extract/ntfy_${VER_NUM}_linux_arm64/ntfy"
  elif [ -f "${TMP_DIR}/extract/ntfy" ]; then
    BIN_SRC="${TMP_DIR}/extract/ntfy"
  else
    fail "Verified ntfy archive did not contain an ntfy binary."
  fi

  chmod 0755 "${BIN_SRC}"
  mv -f -- "${BIN_SRC}" "${APP_DIR}/ntfy"
  echo "ntfy ${NTFY_VERSION} verified and installed to ${APP_DIR}/ntfy."
}

start_ntfy() {
  NTFY_AUTH_FILE="${NTFY_AUTH_FILE:-/var/cache/ntfy/user.db}"
  NTFY_CACHE_FILE="${NTFY_CACHE_FILE:-/var/cache/ntfy/cache.db}"
  mkdir -p "$(dirname "${NTFY_CACHE_FILE}")" "$(dirname "${NTFY_AUTH_FILE}")"
  NTFY_BIN="${APP_DIR}/ntfy"
  if [ ! -x "${NTFY_BIN}" ]; then
    NTFY_BIN="$(command -v ntfy 2>/dev/null || true)"
  fi
  [ -n "${NTFY_BIN}" ] && [ -x "${NTFY_BIN}" ] || fail "ntfy binary not found; run install_ntfy.sh first."

  ADMIN_USER="${NTFY_ADMIN_USER:-phonecluster}"
  ADMIN_PASSWORD="${NTFY_ADMIN_PASSWORD:-}"
  ALERTS_USER="phonecluster-alerts"
  ALERTS_TOKEN="${NTFY_ALERTS_TOKEN:-}"
  TOPIC="${ALERTS_TOPIC:-}"
  NL='
'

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

  hash_password() {
    printf '%s\n%s\n' "$1" "$1" | "${NTFY_BIN}" user hash 2>/dev/null
  }

  ADMIN_HASH="$(hash_password "${ADMIN_PASSWORD}")" || ADMIN_HASH=""
  case "${ADMIN_HASH}" in
    '$2'*) ;;
    *) fail "'ntfy user hash' produced no bcrypt hash; ntfy v2.14 or newer is required." ;;
  esac
  USERS="${ADMIN_USER}:${ADMIN_HASH}:admin"

  if [ -n "${ALERTS_TOKEN}" ]; then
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
  NTFY_CACHE_FILE="${NTFY_CACHE_FILE:-/var/cache/ntfy/cache.db}"
  NTFY_AUTH_DEFAULT_ACCESS="${NTFY_AUTH_DEFAULT_ACCESS:-deny-all}"
  export NTFY_AUTH_USERS NTFY_AUTH_FILE NTFY_CACHE_FILE NTFY_AUTH_DEFAULT_ACCESS
  unset NTFY_ADMIN_PASSWORD NTFY_ALERTS_TOKEN ADMIN_PASSWORD

  exec "${NTFY_BIN}" serve "$@"
}

case "${ACTION}" in
  install) install_ntfy ;;
  start) start_ntfy "$@" ;;
  *) fail "Unknown action '${ACTION}' (expected 'install' or 'start')." ;;
esac
