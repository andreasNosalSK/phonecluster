#!/bin/sh
# install_beszel.sh — Checksum-verified pinned ARM64 Beszel Hub installer for Tier 2 Debian chroot.
# Never pipes `curl` directly to `tar` or `sh`; verifies SHA-256 against the pinned release checksums.txt
# (or operator-supplied BESZEL_SHA256) before extracting into /srv/phonecluster/beszel-hub.
set -eu

APP_DIR="${APP_DIR:-/srv/phonecluster/beszel-hub}"
BESZEL_VERSION="${BESZEL_VERSION:-v0.10.2}"
BESZEL_SHA256="${BESZEL_SHA256:-}"
ASSET="beszel_Linux_arm64.tar.gz"

mkdir -p "${APP_DIR}/beszel_data"
if [ -x "${APP_DIR}/beszel" ]; then
  exit 0
fi

if ! command -v sha256sum >/dev/null 2>&1; then
  echo "Error: sha256sum is required to verify Beszel archive integrity." >&2
  exit 1
fi
case "${BESZEL_VERSION}" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *)
    echo "Error: BESZEL_VERSION must be a pinned semver tag (e.g. v0.10.2), got '${BESZEL_VERSION}'." >&2
    exit 1
    ;;
esac

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pc-beszel.XXXXXX")"
trap 'rm -rf -- "${TMP_DIR}"' EXIT

BASE_URL="https://github.com/henrygd/beszel/releases/download/${BESZEL_VERSION}"
curl -fsSL -o "${TMP_DIR}/${ASSET}" "${BASE_URL}/${ASSET}"

if [ -n "${BESZEL_SHA256}" ]; then
  EXPECTED_SHA="${BESZEL_SHA256}"
else
  curl -fsSL -o "${TMP_DIR}/checksums.txt" "${BASE_URL}/checksums.txt"
  EXPECTED_SHA="$(awk -v f="${ASSET}" '$2 == f || $2 == ("*" f) { print $1; exit }' "${TMP_DIR}/checksums.txt")"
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
tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}" beszel
chmod 0755 "${TMP_DIR}/beszel"
mv -f -- "${TMP_DIR}/beszel" "${APP_DIR}/beszel"
echo "Beszel ${BESZEL_VERSION} verified and installed to ${APP_DIR}/beszel."
