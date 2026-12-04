#!/bin/sh
# uptime_kuma_start.sh — PhoneCluster-managed Uptime Kuma launcher (no first-visitor admin).
#
# Usage: sh uptime_kuma_start.sh <server command...>     e.g. sh uptime_kuma_start.sh node server/server.js
#
# A fresh Uptime Kuma shows a setup page where the first visitor creates the admin. This launcher
# starts the server and, from inside the container, completes that setup right away through the
# server's own socket.io `setup` call with UPTIME_KUMA_ADMIN_USER / UPTIME_KUMA_ADMIN_PASSWORD
# (`pc apps credentials uptime-kuma`). The password travels in the environment, never as an argument.
# Uptime Kuma refuses `setup` once an admin exists, so later starts change nothing. The bootstrap
# waits as long as the server needs to come up; if the server rejects the setup, the launcher stops
# the server rather than leave the setup page open. Without a usable password it refuses to start.
# Run it from the app directory (/app).
set -eu

ADMIN_USER="${UPTIME_KUMA_ADMIN_USER:-phonecluster}"
ADMIN_PASSWORD="${UPTIME_KUMA_ADMIN_PASSWORD:-}"

fail() {
  echo "Error: $*" >&2
  exit 1
}

[ "$#" -ge 1 ] || fail "usage: uptime_kuma_start.sh <server command...>"
case "${ADMIN_PASSWORD}" in
  ""|"{{"*) fail "UPTIME_KUMA_ADMIN_PASSWORD is not set; refusing to start Uptime Kuma with an open setup page." ;;
esac
case "${ADMIN_USER}" in
  ""|*[!A-Za-z0-9._@-]*) fail "UPTIME_KUMA_ADMIN_USER must be letters, digits, '.', '_', '@' or '-'." ;;
esac

# Uses socket.io-client, which every Uptime Kuma image ships for its own frontend. The script sits in
# single quotes, so it must not contain an apostrophe. Exit 0: admin created or already there;
# exit 2: the server rejected the setup. It keeps reconnecting until the server answers.
BOOTSTRAP_JS='
const { io } = require("socket.io-client");
const user = process.env.UPTIME_KUMA_ADMIN_USER || "phonecluster";
const pass = process.env.UPTIME_KUMA_ADMIN_PASSWORD;
const port = parseInt(process.env.UPTIME_KUMA_PORT || process.env.PORT || "3001", 10) || 3001;
const socket = io("http://127.0.0.1:" + port, { transports: ["websocket"], reconnectionDelay: 1000, reconnectionDelayMax: 5000 });
const finish = (code, message) => { console.log("phonecluster: " + message); socket.close(); process.exit(code); };
socket.on("connect", () => {
  socket.emit("needSetup", (need) => {
    if (!need) return finish(0, "Uptime Kuma already has an admin.");
    socket.emit("setup", user, pass, (res) => {
      if (res && res.ok) finish(0, "created the Uptime Kuma admin " + user + ".");
      else finish(2, "Uptime Kuma rejected the admin setup (" + ((res && res.msg) || "no answer") + "); stopping the server.");
    });
  });
});
'

# After `exec`, the server keeps this shell's PID, so the bootstrap can stop it if the setup fails.
SERVER_PID=$$
(
  rc=0
  node -e "${BOOTSTRAP_JS}" || rc=$?
  if [ "${rc}" -eq 2 ]; then
    kill -TERM "${SERVER_PID}" 2>/dev/null || true
  fi
) &
exec "$@"
