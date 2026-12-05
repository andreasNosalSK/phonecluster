#!/usr/bin/env bash
# install_paper.sh — Idempotent PaperMC Minecraft Server ARM64 installer for Tier 2 Debian 13 chroot.
# Uses the official PaperMC Fill v2 API with SHA-256 checksum verification.
set -euo pipefail

APP_DIR="${APP_DIR:-/srv/phonecluster/minecraft-paper}"
PAPER_VERSION="${PAPER_VERSION:-latest}"
EULA="${EULA:-TRUE}"

mkdir -p "${APP_DIR}"
cd "${APP_DIR}"

if [[ "${PAPER_VERSION}" == "latest" ]]; then
  PAPER_VERSION="$(curl -fsSL "https://api.papermc.io/v2/projects/paper" | jq -r '.versions[-1]')"
fi
if [[ -z "${PAPER_VERSION}" || "${PAPER_VERSION}" == "null" ]]; then
  echo "Error: Could not resolve PaperMC version." >&2
  exit 1
fi

BUILD="$(curl -fsSL "https://api.papermc.io/v2/projects/paper/versions/${PAPER_VERSION}" | jq -r '.builds[-1]')"
if [[ -z "${BUILD}" || "${BUILD}" == "null" ]]; then
  echo "Error: Could not resolve latest build for PaperMC ${PAPER_VERSION}." >&2
  exit 1
fi

META="$(curl -fsSL "https://api.papermc.io/v2/projects/paper/versions/${PAPER_VERSION}/builds/${BUILD}")"
JAR_NAME="$(printf '%s' "${META}" | jq -r '.downloads.application.name')"
SHA256="$(printf '%s' "${META}" | jq -r '.downloads.application.sha256')"

if [[ -z "${JAR_NAME}" || "${JAR_NAME}" == "null" ]]; then
  echo "Error: Could not resolve PaperMC JAR metadata." >&2
  exit 1
fi

DL_URL="https://api.papermc.io/v2/projects/paper/versions/${PAPER_VERSION}/builds/${BUILD}/downloads/${JAR_NAME}"
TMP_JAR="${APP_DIR}/paper.jar.tmp.$$"
trap 'rm -f "${TMP_JAR}"' EXIT

echo "Downloading PaperMC ${PAPER_VERSION} build #${BUILD} (${JAR_NAME})..."
curl -fsSL -o "${TMP_JAR}" "${DL_URL}"

if [[ -z "${SHA256}" || "${SHA256}" == "null" || ! "${SHA256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "Error: PaperMC Fill v2 API did not return a valid SHA-256 checksum; refusing unverified JAR." >&2
  exit 1
fi
if ! command -v sha256sum >/dev/null 2>&1; then
  echo "Error: sha256sum is required to verify PaperMC JAR integrity." >&2
  exit 1
fi
printf '%s  %s\n' "${SHA256}" "${TMP_JAR}" | sha256sum -c - >/dev/null
echo "SHA-256 checksum verified."

mv -f "${TMP_JAR}" "${APP_DIR}/paper.jar"
trap - EXIT

if [[ "${EULA^^}" == "TRUE" ]]; then
  printf 'eula=true\n' > "${APP_DIR}/eula.txt"
fi

echo "PaperMC ${PAPER_VERSION} (build ${BUILD}) ready at ${APP_DIR}/paper.jar."
