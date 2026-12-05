#!/bin/sh
# install_forgejo_runner.sh — Checksum-verified pinned ARM64 Forgejo Runner installer for Tier 2 Debian.
# Never pipes `curl` directly to `sh` or `tar`; verifies SHA-256 against the official .sha256 file
# (or operator-supplied FORGEJO_RUNNER_SHA256) before installing into /srv/phonecluster/forgejo-runner.
set -eu

APP_DIR="${APP_DIR:-/srv/phonecluster/forgejo-runner}"
FORGEJO_RUNNER_VERSION="${FORGEJO_RUNNER_VERSION:-5.0.4}"
FORGEJO_RUNNER_SHA256="${FORGEJO_RUNNER_SHA256:-}"

mkdir -p "${APP_DIR}/data"
if [ -x "${APP_DIR}/forgejo-runner" ]; then
  exit 0
fi

if ! command -v sha256sum >/dev/null 2>&1; then
  echo "Error: sha256sum is required to verify Forgejo Runner binary integrity." >&2
  exit 1
fi

VER_NUM="${FORGEJO_RUNNER_VERSION#v}"
case "${VER_NUM}" in
  [0-9]*.[0-9]*.[0-9]*) ;;
  *)
    echo "Error: FORGEJO_RUNNER_VERSION must be a pinned semver (e.g. 5.0.4), got '${FORGEJO_RUNNER_VERSION}'." >&2
    exit 1
    ;;
esac

ASSET="forgejo-runner-${VER_NUM}-linux-arm64"
BASE_URL="https://code.forgejo.org/forgejo/runner/releases/download/v${VER_NUM}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pc-forgejo-runner.XXXXXX")"
trap 'rm -rf -- "${TMP_DIR}"' EXIT

curl -fsSL -o "${TMP_DIR}/${ASSET}" "${BASE_URL}/${ASSET}"

if [ -n "${FORGEJO_RUNNER_SHA256}" ]; then
  EXPECTED_SHA="${FORGEJO_RUNNER_SHA256}"
else
  curl -fsSL -o "${TMP_DIR}/${ASSET}.sha256" "${BASE_URL}/${ASSET}.sha256"
  EXPECTED_SHA="$(awk 'NF >= 1 { print $1; exit }' "${TMP_DIR}/${ASSET}.sha256")"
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
chmod 0755 "${TMP_DIR}/${ASSET}"
mv -f -- "${TMP_DIR}/${ASSET}" "${APP_DIR}/forgejo-runner"
echo "Forgejo Runner v${VER_NUM} verified and installed to ${APP_DIR}/forgejo-runner."
