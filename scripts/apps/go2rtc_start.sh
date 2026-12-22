#!/bin/sh
# go2rtc_start.sh — PhoneCluster-managed go2rtc launcher (API + RTSP behind a generated login).
#
# Usage: sh go2rtc_start.sh <config_dir> [go2rtc binary]
#
# Writes <config_dir>/phonecluster-auth.yaml with HTTP Basic auth for the API/WebUI (:1984) and the
# RTSP server (:8554) from GO2RTC_USERNAME / GO2RTC_PASSWORD (generated per cluster by the Master,
# see `pc apps credentials go2rtc-camera-hub`) and restricts `exec:` sources to ffmpeg. That file is
# loaded after your own go2rtc.yaml, so your streams stay untouched. Without a usable password the
# launcher refuses to start: an open go2rtc API lets anyone add `exec:` sources and run commands.
# `local_auth: true` makes the API ask localhost callers too (older go2rtc versions ignore it); go2rtc's
# RTSP server has no such option and still trusts localhost.
set -eu

CONF_DIR="${1:-.}"
GO2RTC_BIN="${2:-go2rtc}"
USER_NAME="${GO2RTC_USERNAME:-phonecluster}"
PASSWORD="${GO2RTC_PASSWORD:-}"

for value in "${USER_NAME}" "${PASSWORD}"; do
  case "${value}" in
    ""|"{{"*|*[!A-Za-z0-9._-]*)
      echo "Error: GO2RTC_USERNAME/GO2RTC_PASSWORD must be set to letters, digits, '.', '_' or '-'; refusing to start go2rtc without API auth." >&2
      exit 1
      ;;
  esac
done

mkdir -p "${CONF_DIR}"
# "streams: {}" is the starter file older versions wrote: go2rtc cannot add a camera to that form.
if [ ! -f "${CONF_DIR}/go2rtc.yaml" ] || [ "$(cat "${CONF_DIR}/go2rtc.yaml")" = "streams: {}" ]; then
  printf 'streams:\n' > "${CONF_DIR}/go2rtc.yaml"
fi

AUTH_FILE="${CONF_DIR}/phonecluster-auth.yaml"
(
  umask 077
  {
    echo "# phonecluster-managed: rewritten on every start from GO2RTC_USERNAME / GO2RTC_PASSWORD."
    echo "api:"
    echo "  username: \"${USER_NAME}\""
    echo "  password: \"${PASSWORD}\""
    echo "  local_auth: true"
    echo "rtsp:"
    echo "  username: \"${USER_NAME}\""
    echo "  password: \"${PASSWORD}\""
    echo "exec:"
    echo "  allow_paths: [ffmpeg]"
  } > "${AUTH_FILE}.tmp"
  mv -f "${AUTH_FILE}.tmp" "${AUTH_FILE}"
)

exec "${GO2RTC_BIN}" -config "${CONF_DIR}/go2rtc.yaml" -config "${AUTH_FILE}"
