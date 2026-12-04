#!/bin/sh
# syncthing_start.sh — PhoneCluster-managed Syncthing launcher (web GUI behind a generated login).
#
# Usage: sh syncthing_start.sh <home_dir> [extra `syncthing serve` args...]
#
# Before serving, runs `syncthing generate --gui-user/--gui-password` with SYNCTHING_GUI_USER /
# SYNCTHING_GUI_PASSWORD (generated per cluster by the Master, see `pc apps credentials syncthing`).
# `generate` only updates the GUI credentials in an existing config; the device certificate is kept.
# The password is passed on stdin, never on the command line. Without a usable password the
# launcher refuses to start, because the Syncthing GUI can share any folder with any device.
set -eu

HOME_DIR="${1:-.}"
if [ "$#" -ge 1 ]; then shift; fi
GUI_USER="${SYNCTHING_GUI_USER:-phonecluster}"
GUI_PASSWORD="${SYNCTHING_GUI_PASSWORD:-}"

case "${GUI_PASSWORD}" in
  ""|"{{"*)
    echo "Error: SYNCTHING_GUI_PASSWORD is not set; refusing to start Syncthing with an open GUI." >&2
    exit 1
    ;;
esac
case "${GUI_USER}" in
  ""|*[!A-Za-z0-9._@-]*)
    echo "Error: SYNCTHING_GUI_USER must be letters, digits, '.', '_', '@' or '-'." >&2
    exit 1
    ;;
esac

mkdir -p "${HOME_DIR}"
printf '%s' "${GUI_PASSWORD}" | syncthing generate --home="${HOME_DIR}" --gui-user="${GUI_USER}" --gui-password=- >/dev/null
exec syncthing serve --no-browser --home="${HOME_DIR}" "$@"
