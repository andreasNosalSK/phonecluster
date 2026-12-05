#!/bin/sh
# install_beszel.sh — Checksum-verified pinned ARM64 Beszel Hub installer for Tier 2 Debian chroot.
# Never pipes `curl` directly to `tar` or `sh`; verifies SHA-256 against the pinned release checksums
# file (or operator-supplied BESZEL_SHA256) before extracting into /srv/phonecluster/beszel-hub.
#
# Beszel reads USER_EMAIL / USER_PASSWORD (the generated first user) only since v0.13.0; older hubs
# let the first visitor create the admin, so they are refused.
set -eu

APP_DIR="${APP_DIR:-/srv/phonecluster/beszel-hub}"
BESZEL_VERSION="${BESZEL_VERSION:-v0.21.2}"
BESZEL_SHA256="${BESZEL_SHA256:-}"

mkdir -p "${APP_DIR}/beszel_data"
if [ -x "${APP_DIR}/beszel" ]; then
  exit 0
fi

if ! command -v sha256sum >/dev/null 2>&1; then
  echo "Error: sha256sum is required to verify Beszel archive integrity." >&2
  exit 1
fi
if ! printf '%s' "${BESZEL_VERSION}" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "Error: BESZEL_VERSION must be a pinned release tag such as v0.21.2, got '${BESZEL_VERSION}'." >&2
  exit 1
fi
VER="${BESZEL_VERSION#v}"
MAJOR="${VER%%.*}"
MINOR="${VER#*.}"
MINOR="${MINOR%%.*}"
if [ "${MAJOR}" -eq 0 ] && [ "${MINOR}" -lt 13 ]; then
  echo "Error: Beszel ${BESZEL_VERSION} ignores USER_EMAIL/USER_PASSWORD, so the first visitor would create the admin; use v0.13.0 or newer." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pc-beszel.XXXXXX")"
trap 'rm -rf -- "${TMP_DIR}"' EXIT

BASE_URL="https://github.com/henrygd/beszel/releases/download/${BESZEL_VERSION}"
# Release file names changed over time: newer releases use lowercase "linux" and a versioned checksums file.
ASSET=""
for candidate in "beszel_linux_arm64.tar.gz" "beszel_Linux_arm64.tar.gz"; do
  if curl -fsSL -o "${TMP_DIR}/${candidate}" "${BASE_URL}/${candidate}" 2>/dev/null; then
    ASSET="${candidate}"
    break
  fi
done
if [ -z "${ASSET}" ]; then
  echo "Error: no ARM64 Beszel archive found for ${BESZEL_VERSION}." >&2
  exit 1
fi

if [ -n "${BESZEL_SHA256}" ]; then
  EXPECTED_SHA="${BESZEL_SHA256}"
else
  EXPECTED_SHA=""
  for sums in "beszel_${VER}_checksums.txt" "checksums.txt"; do
    if curl -fsSL -o "${TMP_DIR}/${sums}" "${BASE_URL}/${sums}" 2>/dev/null; then
      EXPECTED_SHA="$(awk -v f="${ASSET}" '$2 == f || $2 == ("*" f) { print $1; exit }' "${TMP_DIR}/${sums}")"
      [ -n "${EXPECTED_SHA}" ] && break
    fi
  done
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
if [ -L "${TMP_DIR}/beszel" ] || [ ! -f "${TMP_DIR}/beszel" ]; then
  echo "Error: the Beszel archive did not contain a regular 'beszel' binary." >&2
  exit 1
fi
chmod 0755 "${TMP_DIR}/beszel"
mv -f -- "${TMP_DIR}/beszel" "${APP_DIR}/beszel"
echo "Beszel ${BESZEL_VERSION} verified and installed to ${APP_DIR}/beszel."
