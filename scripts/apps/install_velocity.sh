#!/bin/sh
# install_velocity.sh — Idempotent PaperMC Velocity Proxy installer for Tier 2 Debian ARM64 chroot.
# Uses the official PaperMC Fill v2 API with mandatory fail-closed SHA-256 checksum verification.
set -eu

APP_DIR="${APP_DIR:-/srv/phonecluster/velocity-proxy}"
VELOCITY_VERSION="${VELOCITY_VERSION:-latest}"

mkdir -p "${APP_DIR}"
cd "${APP_DIR}"

if ! command -v sha256sum >/dev/null 2>&1; then
  echo "Error: sha256sum is required to verify Velocity JAR integrity." >&2
  exit 1
fi

if [ "${VELOCITY_VERSION}" = "latest" ]; then
  VELOCITY_VERSION="$(curl -fsSL "https://api.papermc.io/v2/projects/velocity" | jq -r '.versions[-1]')"
fi
if [ -z "${VELOCITY_VERSION}" ] || [ "${VELOCITY_VERSION}" = "null" ]; then
  echo "Error: Could not resolve Velocity version." >&2
  exit 1
fi

BUILD="$(curl -fsSL "https://api.papermc.io/v2/projects/velocity/versions/${VELOCITY_VERSION}" | jq -r '.builds[-1]')"
if [ -z "${BUILD}" ] || [ "${BUILD}" = "null" ]; then
  echo "Error: Could not resolve latest build for Velocity ${VELOCITY_VERSION}." >&2
  exit 1
fi

META="$(curl -fsSL "https://api.papermc.io/v2/projects/velocity/versions/${VELOCITY_VERSION}/builds/${BUILD}")"
JAR_NAME="$(printf '%s' "${META}" | jq -r '.downloads.application.name')"
SHA256="$(printf '%s' "${META}" | jq -r '.downloads.application.sha256')"

if [ -z "${JAR_NAME}" ] || [ "${JAR_NAME}" = "null" ]; then
  echo "Error: Could not resolve Velocity JAR metadata." >&2
  exit 1
fi
case "${SHA256}" in
  ""|"null"|*[!0-9a-fA-F]*)
    echo "Error: PaperMC API did not return a valid SHA-256 checksum; refusing unverified JAR." >&2
    exit 1
    ;;
esac
if [ "${#SHA256}" -ne 64 ]; then
  echo "Error: PaperMC API SHA-256 checksum has invalid length; refusing unverified JAR." >&2
  exit 1
fi

DL_URL="https://api.papermc.io/v2/projects/velocity/versions/${VELOCITY_VERSION}/builds/${BUILD}/downloads/${JAR_NAME}"
TMP_JAR="${APP_DIR}/velocity.jar.tmp.$$"
trap 'rm -f -- "${TMP_JAR}"' EXIT

echo "Downloading Velocity ${VELOCITY_VERSION} build #${BUILD} (${JAR_NAME})..."
curl -fsSL -o "${TMP_JAR}" "${DL_URL}"
printf '%s  %s\n' "${SHA256}" "${TMP_JAR}" | sha256sum -c - >/dev/null
echo "SHA-256 checksum verified."

mv -f -- "${TMP_JAR}" "${APP_DIR}/velocity.jar"
trap - EXIT
echo "Velocity ${VELOCITY_VERSION} (build ${BUILD}) ready at ${APP_DIR}/velocity.jar."
