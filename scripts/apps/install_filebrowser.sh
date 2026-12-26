#!/bin/sh
# install_filebrowser.sh — Checksum-verified pinned ARM64 File Browser installer for Tier 2 Debian,
# plus the first-start launcher both the native and the Docker adapters use.
#
#   sh install_filebrowser.sh [install]                         # verify & install the native binary
#   sh install_filebrowser.sh start <binary> <database> [args]  # create the admin, then exec File Browser
#
# Install never pipes `curl` directly to `tar` or `sh`; it verifies SHA-256 against the pinned release
# checksums (or operator-supplied FILEBROWSER_SHA256) before extracting into /srv/phonecluster/filebrowser.
#
# Start: File Browser creates admin/admin when it finds no database. Before the first start this creates
# the database itself with FILEBROWSER_ADMIN_USER / FILEBROWSER_ADMIN_PASSWORD (`pc apps credentials
# filebrowser`) as its only admin, so that default login never exists. An existing database is left alone.
# File Browser's CLI takes the password as an argument, visible to `ps` for the second it runs.
set -eu

if [ "${1:-install}" = "start" ]; then
  shift
  if [ "$#" -lt 2 ]; then
    echo "Error: usage: install_filebrowser.sh start <binary> <database> [server args...]" >&2
    exit 1
  fi
  FB_BIN="$1"
  FB_DB="$2"
  shift 2
  FB_USER="${FILEBROWSER_ADMIN_USER:-phonecluster}"
  FB_PASSWORD="${FILEBROWSER_ADMIN_PASSWORD:-}"
  case "${FB_PASSWORD}" in
    ""|"{{"*|-*)
      echo "Error: FILEBROWSER_ADMIN_PASSWORD is not set; refusing to start File Browser with its default admin/admin login." >&2
      exit 1
      ;;
  esac
  case "${FB_USER}" in
    ""|-*|*[!A-Za-z0-9._@-]*)
      echo "Error: FILEBROWSER_ADMIN_USER must be letters, digits, '.', '_', '@' or '-'." >&2
      exit 1
      ;;
  esac
  # An empty database (a power cut during the first start) counts as none for File Browser: admin/admin again.
  if [ ! -s "${FB_DB}" ]; then
    mkdir -p "$(dirname "${FB_DB}")"
    TMP_DB="${FB_DB}.new.$$"
    rm -f -- "${TMP_DB}"
    "${FB_BIN}" config init --database "${TMP_DB}" >/dev/null
    "${FB_BIN}" users add "${FB_USER}" "${FB_PASSWORD}" --perm.admin --database "${TMP_DB}" >/dev/null
    sync
    mv -f -- "${TMP_DB}" "${FB_DB}"
    echo "phonecluster: created File Browser admin '${FB_USER}'."
  fi
  exec "${FB_BIN}" --database "${FB_DB}" "$@"
fi

APP_DIR="${APP_DIR:-/srv/phonecluster/filebrowser}"
FILEBROWSER_VERSION="${FILEBROWSER_VERSION:-v2.31.2}"
FILEBROWSER_SHA256="${FILEBROWSER_SHA256:-}"
ASSET="linux-arm64-filebrowser.tar.gz"

mkdir -p "${APP_DIR}/srv" "${APP_DIR}/db" "${APP_DIR}/cfg"
if [ -x "${APP_DIR}/filebrowser" ]; then
  exit 0
fi

if ! command -v sha256sum >/dev/null 2>&1; then
  echo "Error: sha256sum is required to verify File Browser archive integrity." >&2
  exit 1
fi
case "${FILEBROWSER_VERSION}" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *)
    echo "Error: FILEBROWSER_VERSION must be a pinned semver tag (e.g. v2.31.2), got '${FILEBROWSER_VERSION}'." >&2
    exit 1
    ;;
esac

VER_NUM="${FILEBROWSER_VERSION#v}"
BASE_URL="https://github.com/filebrowser/filebrowser/releases/download/${FILEBROWSER_VERSION}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pc-filebrowser.XXXXXX")"
trap 'rm -rf -- "${TMP_DIR}"' EXIT

curl -fsSL -o "${TMP_DIR}/${ASSET}" "${BASE_URL}/${ASSET}"

if [ -n "${FILEBROWSER_SHA256}" ]; then
  EXPECTED_SHA="${FILEBROWSER_SHA256}"
else
  if ! curl -fsSL -o "${TMP_DIR}/checksums.txt" "${BASE_URL}/filebrowser_${VER_NUM}_checksums.txt"; then
    curl -fsSL -o "${TMP_DIR}/checksums.txt" "${BASE_URL}/checksums.txt"
  fi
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
tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}/extract" filebrowser
chmod 0755 "${TMP_DIR}/extract/filebrowser"
mv -f -- "${TMP_DIR}/extract/filebrowser" "${APP_DIR}/filebrowser"
echo "File Browser ${FILEBROWSER_VERSION} verified and installed to ${APP_DIR}/filebrowser."
