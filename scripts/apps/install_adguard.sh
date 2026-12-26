#!/bin/sh
# install_adguard.sh — Checksum-verified pinned ARM64 AdGuard Home installer for Tier 2 Debian chroot,
# plus the first-start launcher both the native and the Docker adapters use.
#
#   sh install_adguard.sh [install]
#   sh install_adguard.sh start <binary> <work dir> <config file> <web port> <dns port>
#
# Install never pipes `curl` directly to `tar` or `sh`; it verifies SHA-256 against the pinned release
# checksums.txt (or operator-supplied ADGUARD_SHA256) before extracting into /srv/phonecluster/adguard-home.
#
# Start: a fresh AdGuard Home serves a setup wizard where the first visitor picks the admin login and
# the DNS settings of the whole network. While no config file exists, this completes the wizard itself
# through AdGuard's install API on localhost with ADGUARD_ADMIN_USER / ADGUARD_ADMIN_PASSWORD
# (`pc apps credentials adguard-home`); the request body goes through a private file, never the command
# line. If that fails, AdGuard is stopped rather than left with an open wizard. An existing config is
# left alone.
set -eu

if [ "${1:-install}" = "start" ]; then
  shift
  if [ "$#" -ne 5 ]; then
    echo "Error: usage: install_adguard.sh start <binary> <work dir> <config file> <web port> <dns port>" >&2
    exit 1
  fi
  AGH_BIN="$1" AGH_WORK="$2" AGH_CONF="$3" AGH_WEB_PORT="$4" AGH_DNS_PORT="$5"
  AGH_USER="${ADGUARD_ADMIN_USER:-phonecluster}"
  AGH_PASSWORD="${ADGUARD_ADMIN_PASSWORD:-}"
  for port in "${AGH_WEB_PORT}" "${AGH_DNS_PORT}"; do
    case "${port}" in
      ""|*[!0-9]*) echo "Error: ports must be numbers." >&2; exit 1 ;;
    esac
  done
  case "${AGH_PASSWORD}" in
    ""|"{{"*|*[!A-Za-z0-9._-]*)
      echo "Error: ADGUARD_ADMIN_PASSWORD must be set (letters, digits, '.', '_' or '-'); refusing to start AdGuard Home with an open setup wizard." >&2
      exit 1
      ;;
  esac
  if [ "${#AGH_PASSWORD}" -lt 8 ]; then
    echo "Error: ADGUARD_ADMIN_PASSWORD must be at least 8 characters." >&2
    exit 1
  fi
  case "${AGH_USER}" in
    ""|*[!A-Za-z0-9._@-]*) echo "Error: ADGUARD_ADMIN_USER must be letters, digits, '.', '_', '@' or '-'." >&2; exit 1 ;;
  esac
  mkdir -p "${AGH_WORK}" "$(dirname "${AGH_CONF}")"
  # An empty config (a power cut during the first start) has no admin: AdGuard would ask nobody for a login.
  [ -s "${AGH_CONF}" ] || rm -f -- "${AGH_CONF}"
  if [ ! -f "${AGH_CONF}" ]; then
    # The first-run setup talks to AdGuard's local API with wget (busybox in the image, apt on Tier 2).
    if ! command -v wget >/dev/null 2>&1; then
      echo "Error: wget is needed to finish AdGuard Home's first-run setup; install it (apt-get install wget)." >&2
      exit 1
    fi
    # After `exec`, AdGuard keeps this shell's PID, so the bootstrap can stop it if the setup fails.
    SERVER_PID=$$
    (
      api="http://127.0.0.1:${AGH_WEB_PORT}/control/install"
      body="$(mktemp)"
      chmod 600 "${body}"
      printf '{"web":{"ip":"0.0.0.0","port":%s},"dns":{"ip":"0.0.0.0","port":%s},"username":"%s","password":"%s"}' \
        "${AGH_WEB_PORT}" "${AGH_DNS_PORT}" "${AGH_USER}" "${AGH_PASSWORD}" > "${body}"
      tries=0
      until wget -q -O /dev/null "${api}/get_addresses" 2>/dev/null; do
        tries=$((tries + 1))
        if [ "${tries}" -ge 120 ]; then
          rm -f "${body}"
          echo "phonecluster: AdGuard Home setup wizard did not answer; stopping the server." >&2
          kill -TERM "${SERVER_PID}" 2>/dev/null || true
          exit 1
        fi
        sleep 1
      done
      if wget -q -O /dev/null --header "Content-Type: application/json" --post-file "${body}" "${api}/configure"; then
        echo "phonecluster: completed the AdGuard Home setup with admin '${AGH_USER}'."
      else
        echo "phonecluster: AdGuard Home rejected the setup; stopping the server." >&2
        kill -TERM "${SERVER_PID}" 2>/dev/null || true
      fi
      rm -f "${body}"
    ) &
  fi
  exec "${AGH_BIN}" --no-check-update -w "${AGH_WORK}" -c "${AGH_CONF}" --web-addr "0.0.0.0:${AGH_WEB_PORT}"
fi

APP_DIR="${APP_DIR:-/srv/phonecluster/adguard-home}"
ADGUARD_VERSION="${ADGUARD_VERSION:-v0.107.55}"
ADGUARD_SHA256="${ADGUARD_SHA256:-}"
ASSET="AdGuardHome_linux_arm64.tar.gz"

mkdir -p "${APP_DIR}/work" "${APP_DIR}/conf"
if [ -x "${APP_DIR}/AdGuardHome" ]; then
  exit 0
fi

if ! command -v sha256sum >/dev/null 2>&1; then
  echo "Error: sha256sum is required to verify AdGuard Home archive integrity." >&2
  exit 1
fi
case "${ADGUARD_VERSION}" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *)
    echo "Error: ADGUARD_VERSION must be a pinned semver tag (e.g. v0.107.55), got '${ADGUARD_VERSION}'." >&2
    exit 1
    ;;
esac

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pc-adguard.XXXXXX")"
trap 'rm -rf -- "${TMP_DIR}"' EXIT

BASE_URL="https://github.com/AdguardTeam/AdGuardHome/releases/download/${ADGUARD_VERSION}"
curl -fsSL -o "${TMP_DIR}/${ASSET}" "${BASE_URL}/${ASSET}"

if [ -n "${ADGUARD_SHA256}" ]; then
  EXPECTED_SHA="${ADGUARD_SHA256}"
else
  curl -fsSL -o "${TMP_DIR}/checksums.txt" "${BASE_URL}/checksums.txt"
  EXPECTED_SHA="$(awk -v f="${ASSET}" '$2 == f || $2 == ("*" f) || $2 == ("./" f) { print $1; exit }' "${TMP_DIR}/checksums.txt")"
fi

case "${EXPECTED_SHA}" in
  ""|*[!0-9a-fA-F]*)
    echo "Error: Could not obtain valid SHA-256 checksum for ${ASSET}; refusing unverified binary." >&2
    exit 1
    ;;
esac
if [ "${#EXPECTED_SHA}" -ne 64 ]; then
  echo "Error: Invalid SHA-256 checksum length for ${ASSET}." >&2
  exit 1
fi

printf '%s  %s\n' "${EXPECTED_SHA}" "${TMP_DIR}/${ASSET}" | sha256sum -c - >/dev/null

mkdir -p "${TMP_DIR}/extract"
tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}/extract"
if [ -f "${TMP_DIR}/extract/AdGuardHome/AdGuardHome" ]; then
  BIN_SRC="${TMP_DIR}/extract/AdGuardHome/AdGuardHome"
elif [ -f "${TMP_DIR}/extract/AdGuardHome" ]; then
  BIN_SRC="${TMP_DIR}/extract/AdGuardHome"
else
  echo "Error: Verified AdGuard Home archive did not contain AdGuardHome binary." >&2
  exit 1
fi

chmod 0755 "${BIN_SRC}"
mv -f -- "${BIN_SRC}" "${APP_DIR}/AdGuardHome"
echo "AdGuard Home ${ADGUARD_VERSION} verified and installed to ${APP_DIR}/AdGuardHome."
