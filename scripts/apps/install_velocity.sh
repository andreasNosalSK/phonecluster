#!/bin/sh
# install_velocity.sh — Idempotent PaperMC Velocity Proxy installer for Tier 2 Debian ARM64 chroot.
# Uses the PaperMC Fill v3 API (the v2 API was shut down in 2025) with mandatory, fail-closed SHA-256
# verification against the checksum the API publishes for that build.
set -eu

APP_DIR="${APP_DIR:-/srv/phonecluster/velocity-proxy}"
VELOCITY_VERSION="${VELOCITY_VERSION:-latest}"
FILL_API="https://fill.papermc.io/v3/projects/velocity"
USER_AGENT="PhoneCluster-installer"

mkdir -p "${APP_DIR}"
cd "${APP_DIR}"

for tool in curl jq sha256sum; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "Error: ${tool} is required to download and verify Velocity." >&2
    exit 1
  fi
done

fill_get() {
  curl -fsSL -A "${USER_AGENT}" "$1"
}

# "latest": the newest release version (no snapshots or pre-releases) that has a STABLE build.
# An explicit VELOCITY_VERSION (for example 3.4.0-SNAPSHOT): the newest build of exactly that version.
if [ "${VELOCITY_VERSION}" = "latest" ]; then
  CANDIDATES="$(fill_get "${FILL_API}" | jq -r '.versions | to_entries[] | .value[]' \
    | grep -Eiv -- '-(snapshot|rc|pre|beta|alpha)' | head -n 8)" || CANDIDATES=""
  BUILD_FILTER='[.[] | select(.channel == "STABLE")] | max_by(.id) // empty'
else
  CANDIDATES="${VELOCITY_VERSION}"
  BUILD_FILTER='max_by(.id) // empty'
fi

BUILD_JSON=""
for candidate in ${CANDIDATES}; do
  if ! printf '%s' "${candidate}" | grep -Eq '^[A-Za-z0-9._-]{1,64}$'; then
    echo "Error: invalid Velocity version '${candidate}'." >&2
    exit 1
  fi
  BUILD_JSON="$(fill_get "${FILL_API}/versions/${candidate}/builds" | jq -c "${BUILD_FILTER}")" || BUILD_JSON=""
  if [ -n "${BUILD_JSON}" ]; then
    VELOCITY_VERSION="${candidate}"
    break
  fi
done
if [ -z "${BUILD_JSON}" ]; then
  echo "Error: no Velocity build found for '${VELOCITY_VERSION}'." >&2
  exit 1
fi

BUILD="$(printf '%s' "${BUILD_JSON}" | jq -r '.id')"
CHANNEL="$(printf '%s' "${BUILD_JSON}" | jq -r '.channel')"
JAR_NAME="$(printf '%s' "${BUILD_JSON}" | jq -r '.downloads["server:default"].name // empty')"
SHA256="$(printf '%s' "${BUILD_JSON}" | jq -r '.downloads["server:default"].checksums.sha256 // empty')"
DL_URL="$(printf '%s' "${BUILD_JSON}" | jq -r '.downloads["server:default"].url // empty')"

if ! printf '%s' "${JAR_NAME}" | grep -Eq '^[A-Za-z0-9._+-]+\.jar$'; then
  echo "Error: could not resolve the Velocity JAR for ${VELOCITY_VERSION} build ${BUILD}." >&2
  exit 1
fi
case "${SHA256}" in
  ""|*[!0-9a-fA-F]*)
    echo "Error: PaperMC Fill API did not return a valid SHA-256 checksum; refusing unverified JAR." >&2
    exit 1
    ;;
esac
if [ "${#SHA256}" -ne 64 ]; then
  echo "Error: PaperMC Fill API SHA-256 checksum has invalid length; refusing unverified JAR." >&2
  exit 1
fi
case "${DL_URL}" in
  https://fill-data.papermc.io/*) ;;
  *)
    echo "Error: unexpected Velocity download location '${DL_URL}'; refusing it." >&2
    exit 1
    ;;
esac

TMP_JAR="${APP_DIR}/velocity.jar.tmp.$$"
trap 'rm -f -- "${TMP_JAR}"' EXIT

echo "Downloading Velocity ${VELOCITY_VERSION} build #${BUILD} (${CHANNEL}, ${JAR_NAME})..."
curl -fsSL -A "${USER_AGENT}" -o "${TMP_JAR}" "${DL_URL}"
printf '%s  %s\n' "${SHA256}" "${TMP_JAR}" | sha256sum -c - >/dev/null
echo "SHA-256 checksum verified."

mv -f -- "${TMP_JAR}" "${APP_DIR}/velocity.jar"
trap - EXIT
echo "Velocity ${VELOCITY_VERSION} (build ${BUILD}) ready at ${APP_DIR}/velocity.jar."
