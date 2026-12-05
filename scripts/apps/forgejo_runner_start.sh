#!/bin/sh
# forgejo_runner_start.sh — PhoneCluster-managed Forgejo Actions runner launcher.
#
# Usage: sh forgejo_runner_start.sh <data dir>
#
# The runner daemon only starts once it is registered with a Forgejo instance. On the first start this
# registers it with FORGEJO_INSTANCE_URL and FORGEJO_RUNNER_TOKEN (a registration token from Forgejo's
# Site, Organization or Repository Settings -> Actions -> Runners), then runs the daemon. After that the
# `.runner` file in the data folder holds the runner's own credentials and the token is not needed.
# The runner's CLI takes the token as an argument, visible to `ps` for the second registration runs.
#
# With the default `arm64-host:host` label, workflow steps run directly in this container, so register
# the runner only with repositories you trust.
set -eu

DATA_DIR="${1:-/data}"
cd "${DATA_DIR}"

if [ ! -f .runner ]; then
  URL="${FORGEJO_INSTANCE_URL:-}"
  TOKEN="${FORGEJO_RUNNER_TOKEN:-}"
  NAME="${FORGEJO_RUNNER_NAME:-phonecluster}"
  LABELS="${FORGEJO_RUNNER_LABELS:-}"
  if [ -z "${TOKEN}" ] || [ -z "${URL}" ]; then
    echo "Error: this runner is not registered yet. Redeploy with --env FORGEJO_RUNNER_TOKEN=<registration token> and --env FORGEJO_INSTANCE_URL=http://<forgejo host>:<port> (inside Docker, 127.0.0.1 is the runner container itself)." >&2
    exit 1
  fi
  case "${URL}" in
    http://*|https://*) ;;
    *) echo "Error: FORGEJO_INSTANCE_URL must start with http:// or https://." >&2; exit 1 ;;
  esac
  case "${URL}${TOKEN}${NAME}${LABELS}" in
    *[!A-Za-z0-9._:/@,+=-]*) echo "Error: FORGEJO_INSTANCE_URL, FORGEJO_RUNNER_TOKEN, NAME and LABELS may not contain spaces or shell characters." >&2; exit 1 ;;
  esac
  forgejo-runner register --no-interactive --instance "${URL}" --token "${TOKEN}" --name "${NAME}" --labels "${LABELS}"
  echo "phonecluster: registered Forgejo runner '${NAME}' with ${URL}."
fi
exec forgejo-runner daemon
