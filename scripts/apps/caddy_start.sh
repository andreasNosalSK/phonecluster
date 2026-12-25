#!/bin/sh
# caddy_start.sh — PhoneCluster-managed Caddy launcher.
#
# Usage: sh caddy_start.sh <Caddyfile> <caddy command...>
#   e.g. sh caddy_start.sh /etc/caddy/Caddyfile caddy run --config /etc/caddy/Caddyfile --adapter caddyfile
#
# Caddy refuses to start without its Caddyfile, and a fresh deploy has none. Until you add yours (export
# routes with `pc ingress export-caddy`), this writes the same starter file the Tier 2 adapter uses: admin API
# off, HTTPS on 8444 with Caddy's internal CA (certificates issued on demand for whatever name or IP
# you use), HTTP on 8082. An existing Caddyfile is never touched.
set -eu

if [ "$#" -lt 2 ]; then
  echo "Error: usage: caddy_start.sh <Caddyfile> <caddy command...>" >&2
  exit 1
fi
CADDYFILE="$1"
shift

if [ ! -f "${CADDYFILE}" ]; then
  mkdir -p "$(dirname "${CADDYFILE}")"
  cat > "${CADDYFILE}.tmp" <<'EOF'
# phonecluster starter Caddyfile: replace it with your routes (`pc ingress export-caddy`).
{
	admin off
	https_port 8444
	http_port 8082
	auto_https disable_redirects
}

# Caddy itself would send visitors to port 443
:8082 {
	redir https://{host}:8444{uri}
}

:8444 {
	tls internal {
		on_demand
	}
	respond "PhoneCluster Local HTTPS Ready" 200
}
EOF
  mv -f "${CADDYFILE}.tmp" "${CADDYFILE}"
  echo "phonecluster: wrote a starter Caddyfile at ${CADDYFILE}; export your routes with pc ingress export-caddy."
fi
exec "$@"
