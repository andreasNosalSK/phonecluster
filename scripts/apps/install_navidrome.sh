#!/bin/sh
# install_navidrome.sh — Checksum-verified pinned ARM64 Navidrome installer for Tier 2 Debian chroot.
# Never pipes `curl` directly to `tar` or `sh`; verifies SHA-256 against navidrome_checksums.txt
# (or operator-supplied NAVIDROME_SHA256) before extracting into /srv/phonecluster/navidrome.
set -eu

APP_DIR="${APP_DIR:-/srv/phonecluster/navidrome}"
NAVIDROME_VERSION="${NAVIDROME_VERSION:-v0.53.3}"
NAVIDROME_SHA256="${NAVIDROME_SHA256:-}"

mkdir -p "${APP_DIR}/data" "${APP_DIR}/music"
if [ -x "${APP_DIR}/navidrome" ]; then
  exit 0
fi

if ! command -v sha256sum >/dev/null 2>&1; then
  echo "Error: sha256sum is required to verify Navidrome archive integrity." >&2
  exit 1
fi
case "${NAVIDROME_VERSION}" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *)
    echo "Error: NAVIDROME_VERSION must be a pinned semver tag (e.g. v0.53.3), got '${NAVIDROME_VERSION}'." >&2
    exit 1
    ;;
esac

VER_NUM="${NAVIDROME_VERSION#v}"
ASSET="navidrome_${VER_NUM}_linux_arm64.tar.gz"
BASE_URL="https://github.com/navidrome/navidrome/releases/download/${NAVIDROME_VERSION}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pc-navidrome.XXXXXX")"
trap 'rm -rf -- "${TMP_DIR}"' EXIT

curl -fsSL -o "${TMP_DIR}/${ASSET}" "${BASE_URL}/${ASSET}"

if [ -n "${NAVIDROME_SHA256}" ]; then
  EXPECTED_SHA="${NAVIDROME_SHA256}"
else
  curl -fsSL -o "${TMP_DIR}/checksums.txt" "${BASE_URL}/navidrome_checksums.txt"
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
tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}/extract" navidrome
chmod 0755 "${TMP_DIR}/extract/navidrome"
mv -f -- "${TMP_DIR}/extract/navidrome" "${APP_DIR}/navidrome"
echo "Navidrome ${NAVIDROME_VERSION} verified and installed to ${APP_DIR}/navidrome."
