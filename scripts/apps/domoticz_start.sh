#!/bin/sh
# domoticz_start.sh: creates the admin with the generated login on the first start, so nobody else can.
# Domoticz itself then refuses a second setup, so a password changed later stays as it is.
set -eu
API="http://127.0.0.1:${WWW_PORT:-8080}/json.htm?type=command"
setup() {
  case "${DOMOTICZ_PASSWORD:-}" in ''|'{{'*) echo "No DOMOTICZ_PASSWORD: finish the setup page yourself." >&2; return 0 ;; esac
  hash=$(printf '%s' "$DOMOTICZ_PASSWORD" | md5sum | cut -d' ' -f1)
  n=0
  while [ $n -lt 180 ]; do
    state=$(curl -s -m 5 "$API&param=getsetuprequired" || true)
    case "$state" in
      *'"SetupRequired" : true'*)
        # -K - keeps the login out of the process list
        printf 'url = "%s&param=setupwizardcreateadmin&username=%s&password=%s"\n' "$API" "${DOMOTICZ_USERNAME:-admin}" "$hash" | curl -s -m 10 -o /dev/null -K - || true ;;
      *'"SetupRequired" : false'*) echo "Domoticz login is ready."; return 0 ;;
    esac
    n=$((n + 1)); sleep 1
  done
}
setup &
exec /usr/local/bin/docker-entrypoint.sh /opt/domoticz/domoticz
