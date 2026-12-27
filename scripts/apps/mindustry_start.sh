#!/bin/sh
# mindustry_start.sh — PhoneCluster-managed launcher for the official Mindustry dedicated server.
#
# Usage: sh mindustry_start.sh [server commands...]      e.g. sh mindustry_start.sh host
#
# Runs Anuken's own server-release.jar on a stock Java image (no third-party server image). The jar for
# MINDUSTRY_VERSION is downloaded once from the project's GitHub release into the data folder and checked
# against MINDUSTRY_SHA256 before it is ever run; a mismatch stops the start. To change versions, set both
# values (the SHA-256 is listed on the GitHub release page). Server config, maps and saves live in /data/config.
# A stop saves the game, and the next start goes on with it; delete /data/config/saves for a new one.
set -eu

VERSION="${MINDUSTRY_VERSION:-v160.8}"
SHA256="${MINDUSTRY_SHA256:-faeaf247a8b622de940181a96cb21cb20692d3c3da4e8ac3f79cb4af5059aa6c}"
DATA="${MINDUSTRY_DATA:-/data}"

fail() {
  echo "Error: $*" >&2
  exit 1
}

case "${VERSION}" in
  v[0-9]*) ;;
  *) fail "MINDUSTRY_VERSION must look like v160.8 (got '${VERSION}')." ;;
esac
case "${VERSION}" in
  *[!v0-9.]*) fail "MINDUSTRY_VERSION must look like v160.8 (got '${VERSION}')." ;;
esac
case "${SHA256}" in
  *[!0-9a-f]*|"") fail "MINDUSTRY_SHA256 must be the 64-character lowercase hex SHA-256 of server-release.jar." ;;
esac
[ "${#SHA256}" -eq 64 ] || fail "MINDUSTRY_SHA256 must be 64 hex characters."
command -v java >/dev/null 2>&1 || fail "java is missing from the image."

cd "${DATA}"
JAR="${DATA}/server-${VERSION}.jar"
verify() {
  echo "${SHA256}  $1" | sha256sum -c - >/dev/null 2>&1
}
if [ ! -f "${JAR}" ] || ! verify "${JAR}"; then
  command -v curl >/dev/null 2>&1 || fail "curl is missing from the image; cannot download the Mindustry server."
  URL="https://github.com/Anuken/Mindustry/releases/download/${VERSION}/server-release.jar"
  echo "phonecluster: downloading Mindustry server ${VERSION}."
  rm -f "${JAR}.part"
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "${JAR}.part" "${URL}" || fail "download of ${URL} failed."
  verify "${JAR}.part" || { rm -f "${JAR}.part"; fail "server-release.jar ${VERSION} does not match MINDUSTRY_SHA256; not running it."; }
  mv "${JAR}.part" "${JAR}"
fi

[ "$#" -ge 1 ] || set -- host
if [ "$*" = host ]; then
  # Go on with the newest save. (Not "load" and "host" together: they then get in each other's way and it can hang.)
  # shellcheck disable=SC2012 # the game names these files
  SAVE="$(ls -t config/saves/*.msav 2>/dev/null | head -n 1)"
  if [ -n "${SAVE}" ]; then
    SAVE="${SAVE##*/}"
    set -- "load ${SAVE%.msav}"
  else
    set -- "config autosave true,host"
  fi
fi

# The server saves only when told so on its console. So this script stays process 1 and gets the stop signal.
PIPES="$(mktemp -d)"
mkfifo "${PIPES}/console"
exec 3<>"${PIPES}/console"
rm -rf "${PIPES}"
trap 'printf "save phonecluster\nexit\n" >&3' TERM INT
# shellcheck disable=SC2086 # JAVA_OPTS is a list of JVM flags
java ${JAVA_OPTS:-} -jar "${JAR}" "$@" <&3 3<&- &
SERVER=$!
if [ -n "${SAVE:-}" ]; then  # a damaged save opens no game: begin a new one then (19A7 is port 6567, 0A is "listening")
  ( sleep 60; grep -q ':19A7 .* 0A ' /proc/net/tcp /proc/net/tcp6 || echo host >&3 ) &
fi
rc=0
while kill -s 0 "${SERVER}" 2>/dev/null; do
  rc=0
  wait "${SERVER}" || rc=$?
done
exit "${rc}"
