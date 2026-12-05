#!/bin/sh
# install_vaultwarden.sh — Verified ARM64 Vaultwarden installer for Tier 2 Debian 13 chroot.
# Uses a signed Debian `apt` package when available in configured repos, or an explicit
# SHA-256-verified pinned ARM64 package/archive (VAULTWARDEN_SHA256). Never runs unverified downloads.
set -eu

APP_DIR="${APP_DIR:-/srv/phonecluster/vaultwarden}"
VAULTWARDEN_VERSION="${VAULTWARDEN_VERSION:-1.32.7}"
VAULTWARDEN_WEB_VERSION="${VAULTWARDEN_WEB_VERSION:-v2024.6.2c}"
VAULTWARDEN_DEB_URL="${VAULTWARDEN_DEB_URL:-}"
VAULTWARDEN_SHA256="${VAULTWARDEN_SHA256:-}"
VAULTWARDEN_WEB_SHA256="${VAULTWARDEN_WEB_SHA256:-}"

mkdir -p "${APP_DIR}/data" "${APP_DIR}/web-vault"
if [ -x "${APP_DIR}/vaultwarden" ]; then
  exit 0
fi

if ! command -v sha256sum >/dev/null 2>&1; then
  echo "Error: sha256sum is required to verify Vaultwarden artifacts." >&2
  exit 1
fi

case "${VAULTWARDEN_VERSION}" in
  [0-9]*.[0-9]*.[0-9]*) ;;
  *)
    echo "Error: VAULTWARDEN_VERSION must be a pinned semver (e.g. 1.32.7), got '${VAULTWARDEN_VERSION}'." >&2
    exit 1
    ;;
esac

# Prefer a signed Debian apt package if configured in the chroot's apt sources.
if [ -z "${VAULTWARDEN_DEB_URL}" ] && command -v apt-cache >/dev/null 2>&1 && apt-cache show vaultwarden >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends vaultwarden
  if [ -x /usr/bin/vaultwarden ]; then
    ln -sf /usr/bin/vaultwarden "${APP_DIR}/vaultwarden"
    echo "Vaultwarden installed from signed Debian apt package."
    exit 0
  fi
fi

# Otherwise require an explicit 64-hex SHA-256 checksum before downloading/extracting any binary or archive.
case "${VAULTWARDEN_SHA256}" in
  ""|*[!0-9a-fA-F]*)
    echo "Error: Vaultwarden is not in default Debian apt repos; configure a signed apt repo or set VAULTWARDEN_SHA256 (with VAULTWARDEN_DEB_URL), or deploy on Tier 3 Docker." >&2
    exit 1
    ;;
esac
if [ "${#VAULTWARDEN_SHA256}" -ne 64 ]; then
  echo "Error: VAULTWARDEN_SHA256 must be a 64-character hex SHA-256 digest." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pc-vaultwarden.XXXXXX")"
trap 'rm -rf -- "${TMP_DIR}"' EXIT

if [ -n "${VAULTWARDEN_DEB_URL}" ]; then
  case "${VAULTWARDEN_DEB_URL}" in
    https://*) ;;
    *)
      echo "Error: VAULTWARDEN_DEB_URL must use https://." >&2
      exit 1
      ;;
  esac
  ASSET="vaultwarden_${VAULTWARDEN_VERSION}_arm64.pkg"
  curl -fsSL -o "${TMP_DIR}/${ASSET}" "${VAULTWARDEN_DEB_URL}"
  printf '%s  %s\n' "${VAULTWARDEN_SHA256}" "${TMP_DIR}/${ASSET}" | sha256sum -c - >/dev/null
  case "${VAULTWARDEN_DEB_URL}" in
    *.deb)
      dpkg-deb -x "${TMP_DIR}/${ASSET}" "${TMP_DIR}/extract"
      BIN_PATH="$(find "${TMP_DIR}/extract" -type f -name vaultwarden | head -n 1)"
      ;;
    *.tar.gz|*.tgz)
      mkdir -p "${TMP_DIR}/extract"
      tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}/extract"
      BIN_PATH="$(find "${TMP_DIR}/extract" -type f -name vaultwarden | head -n 1)"
      ;;
    *)
      BIN_PATH="${TMP_DIR}/${ASSET}"
      ;;
  esac
  if [ -z "${BIN_PATH}" ] || [ ! -f "${BIN_PATH}" ]; then
    echo "Error: Verified package did not contain a vaultwarden executable." >&2
    exit 1
  fi
  chmod 0755 "${BIN_PATH}"
  mv -f -- "${BIN_PATH}" "${APP_DIR}/vaultwarden"
else
  ASSET="vaultwarden-${VAULTWARDEN_VERSION}.tar.gz"
  curl -fsSL -o "${TMP_DIR}/${ASSET}" "https://github.com/dani-garcia/vaultwarden/archive/refs/tags/${VAULTWARDEN_VERSION}.tar.gz"
  printf '%s  %s\n' "${VAULTWARDEN_SHA256}" "${TMP_DIR}/${ASSET}" | sha256sum -c - >/dev/null
  if ! command -v cargo >/dev/null 2>&1; then
    echo "Error: cargo is required to build verified Vaultwarden source tarball (or provide VAULTWARDEN_DEB_URL)." >&2
    exit 1
  fi
  mkdir -p "${TMP_DIR}/src"
  tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}/src"
  SRC_DIR="${TMP_DIR}/src/vaultwarden-${VAULTWARDEN_VERSION}"
  (cd "${SRC_DIR}" && cargo build --features sqlite --release)
  chmod 0755 "${SRC_DIR}/target/release/vaultwarden"
  mv -f -- "${SRC_DIR}/target/release/vaultwarden" "${APP_DIR}/vaultwarden"
fi

# Optionally install verified static web-vault bundle if VAULTWARDEN_WEB_SHA256 is supplied.
if [ -n "${VAULTWARDEN_WEB_SHA256}" ]; then
  case "${VAULTWARDEN_WEB_SHA256}" in
    *[!0-9a-fA-F]*)
      echo "Error: VAULTWARDEN_WEB_SHA256 must be a 64-character hex SHA-256 digest." >&2
      exit 1
      ;;
  esac
  if [ "${#VAULTWARDEN_WEB_SHA256}" -ne 64 ]; then
    echo "Error: VAULTWARDEN_WEB_SHA256 must be a 64-character hex SHA-256 digest." >&2
    exit 1
  fi
  WEB_ASSET="bw_web_${VAULTWARDEN_WEB_VERSION}.tar.gz"
  curl -fsSL -o "${TMP_DIR}/${WEB_ASSET}" "https://github.com/dani-garcia/bw_web_builds/releases/download/${VAULTWARDEN_WEB_VERSION}/${WEB_ASSET}"
  printf '%s  %s\n' "${VAULTWARDEN_WEB_SHA256}" "${TMP_DIR}/${WEB_ASSET}" | sha256sum -c - >/dev/null
  tar -xzf "${TMP_DIR}/${WEB_ASSET}" -C "${APP_DIR}"
fi

echo "Vaultwarden ${VAULTWARDEN_VERSION} verified and installed to ${APP_DIR}/vaultwarden."
