#!/usr/bin/env bash
# onboard_device.sh — Thin wrapper invoking PhoneCluster's unified 8-stage device onboarding CLI.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "${REPO_ROOT}/phonecluster_cli.py" onboard "$@"
