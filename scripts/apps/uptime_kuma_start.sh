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
# exit 2: the server rejected the setup or did not finish it in time. It keeps reconnecting until the
# server answers, and the deadline (PHONECLUSTER_BOOTSTRAP_TIMEOUT_MS) only starts then: before that
# the server shows no setup page (at most its migration page during a 1.x -> 2.x upgrade, which can
# take a long time), so a slow start or a long migration is never killed.
BOOTSTRAP_JS='
const { io } = require("socket.io-client");
const user = process.env.UPTIME_KUMA_ADMIN_USER || "phonecluster";
const pass = process.env.UPTIME_KUMA_ADMIN_PASSWORD;
const port = parseInt(process.env.UPTIME_KUMA_PORT || process.env.PORT || "3001", 10) || 3001;
const timeoutMs = parseInt(process.env.PHONECLUSTER_BOOTSTRAP_TIMEOUT_MS || "120000", 10) || 120000;
const socket = io("http://127.0.0.1:" + port, { transports: ["websocket"], reconnectionDelay: 1000, reconnectionDelayMax: 5000 });
const finish = (code, message) => { console.log("phonecluster: " + message); socket.close(); process.exit(code); };
let deadline = null;
socket.on("connect", () => {
  if (!deadline) deadline = setTimeout(() => finish(2, "Uptime Kuma did not finish the admin setup in time; stopping the server."), timeoutMs);
  socket.emit("needSetup", (need) => {
    if (!need) return finish(0, "Uptime Kuma already has an admin.");
    socket.emit("setup", user, pass, (res) => {
      if (res && res.ok) finish(0, "created the Uptime Kuma admin " + user + ".");
      else finish(2, "Uptime Kuma rejected the admin setup (" + ((res && res.msg) || "no answer") + "); stopping the server.");
    });
  });
});
'

# After `exec`, the server keeps this shell's PID, so the bootstrap stops it on ANY setup failure.
SERVER_PID=$$
(
  rc=0
  node -e "${BOOTSTRAP_JS}" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    echo "phonecluster: Uptime Kuma admin bootstrap failed (exit ${rc}); stopping the server." >&2
    kill -TERM "${SERVER_PID}" 2>/dev/null || true
  fi
) &
exec "$@"
