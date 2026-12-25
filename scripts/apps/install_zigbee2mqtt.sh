#!/bin/sh
# install_zigbee2mqtt.sh — Checksum-verified pinned Zigbee2MQTT installer for Tier 2 Debian chroot.
# Supports USB coordinators (/dev/ttyUSB0) and PoE/TCP coordinators; requires SHA-256 verification before extracting.
set -eu

APP_DIR="${APP_DIR:-/srv/phonecluster/zigbee2mqtt}"
ZIGBEE2MQTT_VERSION="${ZIGBEE2MQTT_VERSION:-2.14.4}"
ZIGBEE2MQTT_SHA256="${ZIGBEE2MQTT_SHA256:-}"

mkdir -p "${APP_DIR}/data"
if [ -f "${APP_DIR}/app/index.js" ] && [ -d "${APP_DIR}/app/node_modules" ]; then
  exit 0
fi

if ! command -v sha256sum >/dev/null 2>&1; then
  echo "Error: sha256sum is required to verify Zigbee2MQTT release archive integrity." >&2
  exit 1
fi
case "${ZIGBEE2MQTT_VERSION}" in
  [0-9]*.[0-9]*.[0-9]*) ;;
  *)
    echo "Error: ZIGBEE2MQTT_VERSION must be a pinned semver (e.g. 1.42.0), got '${ZIGBEE2MQTT_VERSION}'." >&2
    exit 1
    ;;
esac

case "${ZIGBEE2MQTT_SHA256}" in
  ""|*[!0-9a-fA-F]*)
    echo "Error: Set ZIGBEE2MQTT_SHA256 to the verified 64-hex SHA-256 of zigbee2mqtt ${ZIGBEE2MQTT_VERSION}.tar.gz before Tier 2 install (refusing unverified download)." >&2
    exit 1
    ;;
esac
if [ "${#ZIGBEE2MQTT_SHA256}" -ne 64 ]; then
  echo "Error: ZIGBEE2MQTT_SHA256 must be a 64-character hex SHA-256 digest." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pc-z2m.XXXXXX")"
trap 'rm -rf -- "${TMP_DIR}"' EXIT

ASSET="${ZIGBEE2MQTT_VERSION}.tar.gz"
curl -fsSL -o "${TMP_DIR}/${ASSET}" "https://github.com/Koenkk/zigbee2mqtt/archive/refs/tags/${ASSET}"
printf '%s  %s\n' "${ZIGBEE2MQTT_SHA256}" "${TMP_DIR}/${ASSET}" | sha256sum -c - >/dev/null

mkdir -p "${TMP_DIR}/extract"
tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}/extract"
SRC_DIR="${TMP_DIR}/extract/zigbee2mqtt-${ZIGBEE2MQTT_VERSION}"
if [ ! -d "${SRC_DIR}" ]; then
  echo "Error: Verified Zigbee2MQTT archive layout unexpected." >&2
  exit 1
fi

# Only a finished install becomes "app": one that was interrupted would be taken for complete next time.
rm -rf -- "${APP_DIR}/app.new"
mv -f -- "${SRC_DIR}" "${APP_DIR}/app.new"
cd "${APP_DIR}/app.new"
if command -v pnpm >/dev/null 2>&1; then
  pnpm install --frozen-lockfile --prod
else
  npm ci --omit=dev
fi
cd "${APP_DIR}"
rm -rf -- "${APP_DIR}/app"
mv -f -- "${APP_DIR}/app.new" "${APP_DIR}/app"

echo "Zigbee2MQTT ${ZIGBEE2MQTT_VERSION} verified and installed to ${APP_DIR}/app."
