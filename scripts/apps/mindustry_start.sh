#!/bin/sh
# mindustry_start.sh — PhoneCluster-managed launcher for the official Mindustry dedicated server.
#
# Usage: sh mindustry_start.sh [server commands...]      e.g. sh mindustry_start.sh host
#
# Runs Anuken's own server-release.jar on a stock Java image (no third-party server image). The jar for
# MINDUSTRY_VERSION is downloaded once from the project's GitHub release into the data folder and checked
# against MINDUSTRY_SHA256 before it is ever run; a mismatch stops the start. To change versions, set both
# values (the SHA-256 is listed on the GitHub release page). Server config, maps and saves live in /data/config.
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
# shellcheck disable=SC2086 # JAVA_OPTS is a list of JVM flags
exec java ${JAVA_OPTS:-} -jar "${JAR}" "$@"
