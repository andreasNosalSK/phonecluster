#!/usr/bin/env bash
# install_paper.sh — Idempotent PaperMC Minecraft Server ARM64 installer for Tier 2 Debian 13 chroot.
# Uses the PaperMC Fill v3 API (the v2 API was shut down in 2025) and refuses any JAR whose SHA-256
# does not match the checksum the API publishes for that build.
set -euo pipefail

APP_DIR="${APP_DIR:-/srv/phonecluster/minecraft-paper}"
PAPER_VERSION="${PAPER_VERSION:-latest}"
EULA="${EULA:-TRUE}"
FILL_API="https://fill.papermc.io/v3/projects/paper"
USER_AGENT="PhoneCluster-installer"

mkdir -p "${APP_DIR}"
cd "${APP_DIR}"

for tool in curl jq sha256sum; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "Error: ${tool} is required to download and verify PaperMC." >&2
    exit 1
  fi
done

fill_get() {
  curl -fsSL -A "${USER_AGENT}" "$1"
}

# "latest": the newest release version (no snapshots or pre-releases) that has a STABLE build.
# An explicit PAPER_VERSION: the newest build of exactly that version, whatever its channel.
if [[ "${PAPER_VERSION}" == "latest" ]]; then
  mapfile -t CANDIDATES < <(
    fill_get "${FILL_API}" | jq -r '.versions | to_entries[] | .value[]' \
      | grep -Eiv -- '-(snapshot|rc|pre|beta|alpha)' | head -n 8
  )
  BUILD_FILTER='[.[] | select(.channel == "STABLE")] | max_by(.id) // empty'
else
  CANDIDATES=("${PAPER_VERSION}")
  BUILD_FILTER='max_by(.id) // empty'
fi

BUILD_JSON=""
for candidate in "${CANDIDATES[@]}"; do
  if [[ ! "${candidate}" =~ ^[A-Za-z0-9._-]{1,64}$ ]]; then
    echo "Error: invalid PaperMC version '${candidate}'." >&2
    exit 1
  fi
  BUILD_JSON="$(fill_get "${FILL_API}/versions/${candidate}/builds" | jq -c "${BUILD_FILTER}")" || BUILD_JSON=""
  if [[ -n "${BUILD_JSON}" ]]; then
    PAPER_VERSION="${candidate}"
    break
  fi
done
if [[ -z "${BUILD_JSON}" ]]; then
  echo "Error: no PaperMC build found for '${PAPER_VERSION}'." >&2
  exit 1
fi

BUILD="$(jq -r '.id' <<<"${BUILD_JSON}")"
CHANNEL="$(jq -r '.channel' <<<"${BUILD_JSON}")"
JAR_NAME="$(jq -r '.downloads["server:default"].name // empty' <<<"${BUILD_JSON}")"
SHA256="$(jq -r '.downloads["server:default"].checksums.sha256 // empty' <<<"${BUILD_JSON}")"
DL_URL="$(jq -r '.downloads["server:default"].url // empty' <<<"${BUILD_JSON}")"

if [[ ! "${JAR_NAME}" =~ ^[A-Za-z0-9._+-]+\.jar$ ]]; then
  echo "Error: could not resolve the PaperMC JAR for ${PAPER_VERSION} build ${BUILD}." >&2
  exit 1
fi
if [[ ! "${SHA256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "Error: PaperMC Fill API did not return a valid SHA-256 checksum; refusing unverified JAR." >&2
  exit 1
fi
if [[ "${DL_URL}" != https://fill-data.papermc.io/* ]]; then
  echo "Error: unexpected PaperMC download location '${DL_URL}'; refusing it." >&2
  exit 1
fi

TMP_JAR="${APP_DIR}/paper.jar.tmp.$$"
trap 'rm -f "${TMP_JAR}"' EXIT

echo "Downloading PaperMC ${PAPER_VERSION} build #${BUILD} (${CHANNEL}, ${JAR_NAME})..."
curl -fsSL -A "${USER_AGENT}" -o "${TMP_JAR}" "${DL_URL}"
printf '%s  %s\n' "${SHA256}" "${TMP_JAR}" | sha256sum -c - >/dev/null
echo "SHA-256 checksum verified."

mv -f "${TMP_JAR}" "${APP_DIR}/paper.jar"
trap - EXIT

if [[ "${EULA^^}" == "TRUE" ]]; then
  printf 'eula=true\n' > "${APP_DIR}/eula.txt"
fi

echo "PaperMC ${PAPER_VERSION} (build ${BUILD}) ready at ${APP_DIR}/paper.jar."
