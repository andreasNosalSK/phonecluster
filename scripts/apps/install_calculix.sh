#!/usr/bin/env bash
# install_calculix.sh — Idempotent CalculiX (ccx) installer for Tier 2 Debian 13 chroots.
# Debian 13 dropped the `calculix-ccx` package, so ccx comes from conda-forge, which builds it for phones
# (aarch64) and PCs. micromamba is pinned by version and SHA-256; it checks every package it downloads.
set -euo pipefail

APP_DIR="${APP_DIR:-/srv/phonecluster/fea-calculix-solver}"
# Bumped by hand: the weekly pin updater follows container tags and release downloads, not conda-forge.
CALCULIX_VERSION="2.24"
MICROMAMBA_VERSION="2.10.0-1"

case "$(uname -m)" in
  aarch64|arm64) MM_ARCH="aarch64"; MM_SHA256="5f052d6b83c48b49cadd4a1819600835e8d9d33052879a9b68c9880de90e4b07" ;;
  x86_64|amd64) MM_ARCH="64"; MM_SHA256="73ffc9f5294c552c6abf3c647a014e3076a19e6dccd01286302e923a1cba9d1d" ;;
  *) echo "Error: CalculiX has no build for $(uname -m)." >&2; exit 1 ;;
esac

mkdir -p "${APP_DIR}" /usr/local/bin
export MAMBA_ROOT_PREFIX="${APP_DIR}/mamba"

if [[ ! -x "${APP_DIR}/env/bin/ccx" ]]; then
  TMP="$(mktemp "${APP_DIR}/micromamba.XXXXXX")"
  trap 'rm -f "${TMP}"' EXIT
  curl -fsSL "https://github.com/mamba-org/micromamba-releases/releases/download/${MICROMAMBA_VERSION}/micromamba-linux-${MM_ARCH}" -o "${TMP}"
  printf '%s  %s\n' "${MM_SHA256}" "${TMP}" | sha256sum -c - >/dev/null
  chmod 755 "${TMP}"
  "${TMP}" create -y -q -p "${APP_DIR}/env" --override-channels -c conda-forge "calculix=${CALCULIX_VERSION}"
  rm -rf "${MAMBA_ROOT_PREFIX}"
fi

ln -sf "${APP_DIR}/env/bin/ccx" /usr/local/bin/ccx
echo "CalculiX ready: $(ccx -v 2>&1 | grep -o 'Version [0-9.]*' | head -n 1)"
