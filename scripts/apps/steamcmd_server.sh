#!/bin/sh
# steamcmd_server.sh — PhoneCluster-managed launcher for Steam dedicated game servers (amd64 nodes only).
#
# Usage: sh steamcmd_server.sh
#
# Downloads Valve's SteamCMD bootstrap into the data folder once, checks it against STEAMCMD_SHA256, then
# installs or updates STEAM_APP_ID with an anonymous login (only dedicated servers that Valve lets anyone
# download work this way; nothing asks for or stores a Steam account). Finally it starts
# STEAM_SERVER_BIN (a path inside the install folder) with STEAM_SERVER_ARGS.
#
# Never put a password in STEAM_SERVER_ARGS: process arguments are visible to every user on the node.
# Use the game's own config file in the data folder instead.
#
# Everything lives under STEAM_DATA (default /data): steamcmd/, server/ (the game) and home/ (Steam's
# own cache). Set STEAM_UPDATE=0 to start the installed copy without checking Steam for updates.
set -eu

APP_ID="${STEAM_APP_ID:-}"
BIN="${STEAM_SERVER_BIN:-}"
ARGS="${STEAM_SERVER_ARGS:-}"
DATA="${STEAM_DATA:-/data}"
UPDATE="${STEAM_UPDATE:-1}"
SHA256="${STEAMCMD_SHA256:-cebf0046bfd08cf45da6bc094ae47aa39ebf4155e5ede41373b579b8f1071e7c}"
URL="https://steamcdn-a.akamaihd.net/client/installer/steamcmd_linux.tar.gz"

fail() {
  echo "Error: $*" >&2
  exit 1
}

case "${APP_ID}" in
  ""|*[!0-9]*) fail "STEAM_APP_ID must be the numeric Steam app id of a dedicated server (got '${APP_ID}')." ;;
esac
[ "${#APP_ID}" -le 10 ] || fail "STEAM_APP_ID is too long."
case "${BIN}" in
  ""|/*|*..*|*[!A-Za-z0-9._/-]*) fail "STEAM_SERVER_BIN must be a relative path inside the install folder (got '${BIN}')." ;;
esac
case "${ARGS}" in
  *[\;\&\|\`\$\<\>\\]*) fail "STEAM_SERVER_ARGS may not contain shell characters ( ; & | \` \$ < > \\ )." ;;
esac
case "$(printf '%s' "${ARGS}" | tr 'A-Z' 'a-z')" in
  *password*) fail "STEAM_SERVER_ARGS must not carry a password; put it in the game's config file under ${DATA}." ;;
esac
case "${SHA256}" in
  *[!0-9a-f]*|"") fail "STEAMCMD_SHA256 must be the 64-character lowercase hex SHA-256 of steamcmd_linux.tar.gz." ;;
esac
[ "${#SHA256}" -eq 64 ] || fail "STEAMCMD_SHA256 must be 64 hex characters."
case "$(uname -m)" in
  x86_64|amd64) ;;
  *) fail "Steam dedicated servers need an amd64 node (this one is $(uname -m))." ;;
esac
command -v curl >/dev/null 2>&1 || fail "curl is missing from the image."
command -v tar >/dev/null 2>&1 || fail "tar is missing from the image."

mkdir -p "${DATA}/steamcmd" "${DATA}/server" "${DATA}/home"
export HOME="${DATA}/home"
cd "${DATA}"

if [ ! -x "${DATA}/steamcmd/steamcmd.sh" ]; then
  echo "phonecluster: downloading SteamCMD."
  TGZ="${DATA}/steamcmd_linux.tar.gz.part"
  rm -f "${TGZ}"
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "${TGZ}" "${URL}" || fail "download of ${URL} failed."
  echo "${SHA256}  ${TGZ}" | sha256sum -c - >/dev/null 2>&1 || { rm -f "${TGZ}"; fail "steamcmd_linux.tar.gz does not match STEAMCMD_SHA256; not running it."; }
  # Unpacked aside first: after a power cut halfway, half a SteamCMD would never be repaired.
  rm -rf "${DATA}/steamcmd.new" "${DATA}/steamcmd"
  mkdir -p "${DATA}/steamcmd.new"
  tar -xzf "${TGZ}" -C "${DATA}/steamcmd.new" --no-same-owner
  sync
  mv "${DATA}/steamcmd.new" "${DATA}/steamcmd"
  rm -f "${TGZ}"
fi

if [ "${UPDATE}" != "0" ] || [ ! -e "${DATA}/server/${BIN}" ]; then
  echo "phonecluster: installing or updating Steam app ${APP_ID} (anonymous login)."
  # "validate" reads every file of the game again (many GB) and puts back files of the game that you edited. So
  # only the first install, an update that did not finish and a retry use it. Delete this file to check again.
  COMPLETE="${DATA}/steam-app-${APP_ID}.complete"
  validate=validate
  if [ -f "${COMPLETE}" ] && [ -e "${DATA}/server/${BIN}" ]; then validate=; fi
  rm -f "${COMPLETE}"
  # A fresh SteamCMD often answers its first app_update with "Missing configuration"; a retry fixes it.
  tries=0
  until "${DATA}/steamcmd/steamcmd.sh" +@sSteamCmdForcePlatformType linux +force_install_dir "${DATA}/server" \
      +login anonymous +app_update "${APP_ID}" ${validate} +quit; do
    tries=$((tries + 1))
    [ "${tries}" -lt 3 ] || fail "SteamCMD could not install app ${APP_ID}."
    validate=validate
    echo "phonecluster: SteamCMD failed; retrying (${tries}/2)."
  done
  sync
  : > "${COMPLETE}"
fi

[ -x "${DATA}/server/${BIN}" ] || fail "${BIN} is not in the install of app ${APP_ID}."
# Steam's runtime libraries ship next to the server binary.
export LD_LIBRARY_PATH="${DATA}/server:${DATA}/server/linux64${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
export SteamAppId="${STEAM_GAME_ID:-${APP_ID}}"
cd "$(dirname "${DATA}/server/${BIN}")"

# This script stays process 1 of the container. There a game never gets a stop signal that it does not handle, and
# its own start script would not pass one on: it was killed after 10 seconds, with all since its last autosave.
SERVER=
STOP_COMMAND=
case "${APP_ID}" in  # these save only when told so on their console
  380870) STOP_COMMAND=quit ;;   # Project Zomboid
  1169370) STOP_COMMAND=stop ;;  # Necesse: Ctrl-C ends it without saving
esac
ADMIN_PASSWORD="${PALWORLD_ADMIN_PASSWORD:-${SATISFACTORY_ADMIN_PASSWORD:-}}"
unset PALWORLD_ADMIN_PASSWORD SATISFACTORY_ADMIN_PASSWORD
case "${ADMIN_PASSWORD}" in
  *[!A-Za-z0-9\ ._!%+=@:,-]*)
    echo "phonecluster: not using the admin password: it may only have letters, digits, spaces and . _ ! % + = @ : , -"
    ADMIN_PASSWORD= ;;
esac
# Palworld saves on no signal, only through its REST API. That needs the admin password from its settings, and
# answers inside this container only (no port of it is published).
PAL_INI="${DATA}/server/Pal/Saved/Config/LinuxServer/PalWorldSettings.ini"
palworld_settings() {
  [ -n "${ADMIN_PASSWORD}" ] || return 0
  mkdir -p "${PAL_INI%/*}"
  grep -q 'OptionSettings=(' "${PAL_INI}" 2>/dev/null ||
    printf '[/Script/Pal.PalGameWorldSettings]\nOptionSettings=(RESTAPIEnabled=False)\n' >> "${PAL_INI}"
  ( umask 077; sed -f /dev/stdin "${PAL_INI}" > "${PAL_INI}.tmp" ) <<EOF
s/RESTAPIEnabled=[Ff]alse/RESTAPIEnabled=True/
/RESTAPIEnabled=/!s/OptionSettings=(/&RESTAPIEnabled=True,/
s/AdminPassword=""/AdminPassword="${ADMIN_PASSWORD}"/
/AdminPassword=/!s/OptionSettings=(/&AdminPassword="${ADMIN_PASSWORD}",/
EOF
  mv -f "${PAL_INI}.tmp" "${PAL_INI}"
}
palworld_save() {
  port="$(sed -n 's/.*RESTAPIPort=\([0-9]*\).*/\1/p' "${PAL_INI}")"
  sed -n 's/.*AdminPassword="\([^"]*\)".*/user = "admin:\1"/p' "${PAL_INI}" |
    curl -fsS -m 20 -K - -X POST -d '' "http://127.0.0.1:${port:-8212}/v1/api/save"
}

# Satisfactory does not save when it stops either. Its API does, for the admin. So the server is claimed with our
# generated password on its first start; one that a player had claimed before keeps that player's password.
satisfactory_api() {  # request on stdin, answer on stdout; $1: login token, $2: seconds to wait
  port="$(printf '%s' "${ARGS}" | sed -n 's/.*-Port=\([0-9]*\).*/\1/p')"
  login=
  [ -z "$1" ] || login="header = \"Authorization: Bearer $1\""
  curl -fsSk -m "${2:-8}" -H 'Content-Type: application/json' --data-binary @- -K /dev/fd/4 "https://127.0.0.1:${port:-7777}/api/v1" 4<<EOF
${login}
EOF
}
satisfactory_token() { sed -n 's/.*"authenticationToken": *"\([^"]*\)".*/\1/p'; }
satisfactory_claim() {
  while sleep 5; do
    answer="$(echo '{"function":"PasswordlessLogin","data":{"MinimumPrivilegeLevel":"InitialAdmin"}}' | satisfactory_api "" 2>/dev/null)" ||
      continue
    token="$(printf '%s' "${answer}" | satisfactory_token)"
    [ -n "${token}" ] || return 0  # it has an admin password
    printf '{"function":"ClaimServer","data":{"ServerName":"PhoneCluster","AdminPassword":"%s"}}' "${ADMIN_PASSWORD}" |
      satisfactory_api "${token}" >/dev/null 2>&1 || true
  done
}
satisfactory_save() {
  token="$(printf '{"function":"PasswordLogin","data":{"MinimumPrivilegeLevel":"Administrator","Password":"%s"}}' "${ADMIN_PASSWORD}" |
    satisfactory_api "" | satisfactory_token)"
  [ -n "${token}" ] || return 1
  state="$(echo '{"function":"QueryServerState"}' | satisfactory_api "${token}")" || return 1
  case "${state}" in *'"isGameRunning":true'*) ;; *) return 0 ;; esac  # nobody has begun a game yet
  session="$(printf '%s' "${state}" | sed -n 's/.*"activeSessionName": *"\([^"]*\)".*/\1/p')"
  answer="$(printf '{"function":"SaveGame","data":{"SaveName":"%s_stopped"}}' "${session}" | satisfactory_api "${token}" 20)" && [ -z "${answer}" ]
}

stop_server() {
  trap '' TERM INT
  [ -n "${SERVER}" ] || exit 0
  echo "phonecluster: stopping the game so that it can save."
  case "${APP_ID}" in
    2394010) palworld_save || echo "phonecluster: Palworld did not save when asked. The last 30 seconds may be lost." ;;
    1690800) satisfactory_save || echo "phonecluster: Satisfactory did not save when asked, so the last 5 minutes may be lost." \
      "It needs the admin password: if you chose your own, set SATISFACTORY_ADMIN_PASSWORD to it in the app's settings." ;;
  esac
  case "${APP_ID}" in
    380870|1169370) echo "${STOP_COMMAND}" >&3 ;;
    # These save and stop on Ctrl-C: Killing Floor 2, Don't Starve Together, Valheim. Palworld and Satisfactory only stop
    232130|343050|896660|1690800|2394010) kill -s INT -- "-${SERVER}" 2>/dev/null || true ;;
    *) kill -s TERM -- "-${SERVER}" 2>/dev/null || true ;;
  esac
  while kill -s 0 -- "-${SERVER}" 2>/dev/null; do sleep 0.2; done
  exit 0
}
trap stop_server TERM INT

case "${APP_ID}" in
  2394010) palworld_settings ;;
  1690800) [ -z "${ADMIN_PASSWORD}" ] || satisfactory_claim & ;;
esac
if [ -n "${STOP_COMMAND}" ]; then
  PIPES="$(mktemp -d)"
  mkfifo "${PIPES}/console"
  exec 3<>"${PIPES}/console"
  rm -rf "${PIPES}"
  # Its first start asks for the password of "admin", twice, and waits for ever for an answer.
  if [ "${APP_ID}" = 380870 ] && [ -n "${ZOMBOID_ADMIN_PASSWORD:-}" ] && ! ls "${HOME}"/Zomboid/db/*.db >/dev/null 2>&1; then
    printf '%s\n%s\n' "${ZOMBOID_ADMIN_PASSWORD}" "${ZOMBOID_ADMIN_PASSWORD}" >&3
  fi
  unset ZOMBOID_ADMIN_PASSWORD
else
  exec 3</dev/null
fi
# A program started with "&" ignores Ctrl-C until env turns it on again. setsid: the signal reaches all its processes.
# shellcheck disable=SC2086 # STEAM_SERVER_ARGS is a list of game flags, checked above
setsid env --default-signal=INT,QUIT "${DATA}/server/${BIN}" ${ARGS} <&3 3<&- &
SERVER=$!
rc=0
wait "${SERVER}" || rc=$?
exit "${rc}"
