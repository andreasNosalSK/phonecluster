#!/usr/bin/env bash
# install_autoupdate_timer.sh — Install a hardened systemd timer for PhoneCluster Zero-Trust Auto-Updates.
# Defaults to rootless `--user` mode. `--system` mode requires a non-root `--user-account` and applies
# full systemd sandboxing (ProtectSystem=strict, NoNewPrivileges=yes, CapabilityBoundingSet=, etc.).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="user"
USER_ACCOUNT=""
CONFIG_PATH="${PHONECLUSTER_CONFIG:-${REPO_ROOT}/config/cluster.json}"
SCHEDULE="daily"
BACKUP_DIR=""
DRY_RUN=0
UNINSTALL=0

usage() {
  cat <<'EOF'
Usage: ./scripts/install_autoupdate_timer.sh [options]

Options:
  --user                     Install rootless systemd --user timer (default)
  --system                   Install hardened system-wide timer (requires --user-account)
  --user-account <name>      Non-root Unix user for --system mode (root is refused)
  --config <path>            Path to Master cluster.json
  --repo-dir <path>          PhoneCluster repository directory
  --backup-dir <path>        Master backup directory to whitelist in ReadWritePaths
  --schedule <freq>          hourly | daily (default) | weekly
  --dry-run                  Print generated unit files without installing
  --uninstall                Disable and remove installed timer/service units
  -h, --help                 Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --user) MODE="user"; shift ;;
    --system) MODE="system"; shift ;;
    --user-account)
      [[ $# -ge 2 ]] || { echo "Error: --user-account requires a username" >&2; exit 2; }
      USER_ACCOUNT="$2"; shift 2 ;;
    --config)
      [[ $# -ge 2 ]] || { echo "Error: --config requires a path" >&2; exit 2; }
      CONFIG_PATH="$2"; shift 2 ;;
    --repo-dir)
      [[ $# -ge 2 ]] || { echo "Error: --repo-dir requires a path" >&2; exit 2; }
      REPO_ROOT="$2"; shift 2 ;;
    --backup-dir)
      [[ $# -ge 2 ]] || { echo "Error: --backup-dir requires a path" >&2; exit 2; }
      BACKUP_DIR="$2"; shift 2 ;;
    --schedule)
      [[ $# -ge 2 ]] || { echo "Error: --schedule requires hourly|daily|weekly" >&2; exit 2; }
      SCHEDULE="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

case "${SCHEDULE}" in
  hourly|daily|weekly) ;;
  *) echo "Error: --schedule must be hourly, daily, or weekly (got '${SCHEDULE}')" >&2; exit 2 ;;
esac

# These paths are written verbatim into systemd units (ExecStart=, ReadWritePaths=): keep them to
# absolute paths without whitespace, quotes or specifier characters.
for _pair in "--repo-dir:${REPO_ROOT}" "--config:${CONFIG_PATH}" "--backup-dir:${BACKUP_DIR}"; do
  _name="${_pair%%:*}"
  _value="${_pair#*:}"
  [[ "${_name}" == "--backup-dir" && -z "${_value}" ]] && continue
  if [[ ! "${_value}" =~ ^/[A-Za-z0-9._@+/-]+$ || "/${_value}/" == *"/../"* ]]; then
    echo "Error: ${_name} must be an absolute path of letters, digits and ._@+-/ only (got '${_value}')." >&2
    exit 2
  fi
done

if [[ "${MODE}" == "system" ]]; then
  if [[ -z "${USER_ACCOUNT}" ]]; then
    echo "Error: --system mode requires a non-root --user-account <username>" >&2
    exit 2
  fi
  if [[ "${USER_ACCOUNT}" == "root" || "${USER_ACCOUNT}" == "0" ]]; then
    echo "Error: refusing to install PhoneCluster auto-update service as root." >&2
    exit 2
  fi
  if ! [[ "${USER_ACCOUNT}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
    echo "Error: invalid Unix username: '${USER_ACCOUNT}'" >&2
    exit 2
  fi
  TARGET_HOME="$(getent passwd "${USER_ACCOUNT}" 2>/dev/null | cut -d: -f6 || true)"
  [[ -n "${TARGET_HOME}" ]] || TARGET_HOME="/home/${USER_ACCOUNT}"
  UNIT_DIR="/etc/systemd/system"
else
  if [[ "$(id -u)" -eq 0 && "${DRY_RUN}" -eq 0 ]]; then
    echo "Error: run --user mode as your normal non-root user, or pass --system --user-account <user>." >&2
    exit 2
  fi
  TARGET_HOME="${HOME}"
  UNIT_DIR="${HOME}/.config/systemd/user"
fi

STATE_DIR="${TARGET_HOME}/.phonecluster"
if [[ -z "${BACKUP_DIR}" ]]; then
  BACKUP_DIR="${STATE_DIR}/backups"
fi
CFG_DIR="$(dirname "${CONFIG_PATH}")"

SERVICE_NAME="phonecluster-autoupdate.service"
TIMER_NAME="phonecluster-autoupdate.timer"

if [[ "${UNINSTALL}" -eq 1 ]]; then
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[dry-run] Would disable and remove ${UNIT_DIR}/${TIMER_NAME} and ${UNIT_DIR}/${SERVICE_NAME}"
    exit 0
  fi
  if command -v systemctl >/dev/null 2>&1; then
    if [[ "${MODE}" == "system" ]]; then
      systemctl disable --now "${TIMER_NAME}" >/dev/null 2>&1 || true
    else
      systemctl --user disable --now "${TIMER_NAME}" >/dev/null 2>&1 || true
    fi
  fi
  rm -f -- "${UNIT_DIR}/${TIMER_NAME}" "${UNIT_DIR}/${SERVICE_NAME}"
  if command -v systemctl >/dev/null 2>&1; then
    if [[ "${MODE}" == "system" ]]; then
      systemctl daemon-reload >/dev/null 2>&1 || true
    else
      systemctl --user daemon-reload >/dev/null 2>&1 || true
    fi
  fi
  echo "Removed ${SERVICE_NAME} and ${TIMER_NAME} from ${UNIT_DIR}."
  exit 0
fi

PYTHON_BIN="$(command -v python3 || echo /usr/bin/python3)"
# systemd refuses to start a service when a folder in this list is missing, except one marked with "-". The backup
# folder does not exist before the first backup, and its drive may be unplugged.
RW_PATHS="${REPO_ROOT} ${STATE_DIR} -${BACKUP_DIR} ${CFG_DIR}"

if [[ "${MODE}" == "system" ]]; then
  SERVICE_CONTENT="[Unit]
Description=PhoneCluster Zero-Trust Canary Auto-Update
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
User=${USER_ACCOUNT}
WorkingDirectory=${REPO_ROOT}
ExecStart=${PYTHON_BIN} ${REPO_ROOT}/phonecluster_cli.py --config ${CONFIG_PATH} auto-update run --trigger timer
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=${RW_PATHS}
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
SystemCallFilter=@system-service
UMask=0077
"
  WANTED_BY="timers.target"
else
  SERVICE_CONTENT="[Unit]
Description=PhoneCluster Zero-Trust Canary Auto-Update (User)
After=network-online.target

[Service]
Type=oneshot
WorkingDirectory=${REPO_ROOT}
ExecStart=${PYTHON_BIN} ${REPO_ROOT}/phonecluster_cli.py --config ${CONFIG_PATH} auto-update run --trigger timer
NoNewPrivileges=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
UMask=0077
"
  WANTED_BY="timers.target"
fi

TIMER_CONTENT="[Unit]
Description=Schedule PhoneCluster Zero-Trust Canary Auto-Update (${SCHEDULE})

[Timer]
OnCalendar=${SCHEDULE}
RandomizedDelaySec=15m
Persistent=true
Unit=${SERVICE_NAME}

[Install]
WantedBy=${WANTED_BY}
"

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "=== ${UNIT_DIR}/${SERVICE_NAME} ==="
  printf '%s\n' "${SERVICE_CONTENT}"
  echo "=== ${UNIT_DIR}/${TIMER_NAME} ==="
  printf '%s\n' "${TIMER_CONTENT}"
  exit 0
fi

if [[ "${MODE}" == "system" ]]; then
  # As the user: the folder is theirs, and root must not follow links in it.
  runuser -u "${USER_ACCOUNT}" -- mkdir -p -m 700 "${STATE_DIR}"
fi
mkdir -p "${UNIT_DIR}"
printf '%s' "${SERVICE_CONTENT}" > "${UNIT_DIR}/${SERVICE_NAME}"
printf '%s' "${TIMER_CONTENT}" > "${UNIT_DIR}/${TIMER_NAME}"
chmod 644 "${UNIT_DIR}/${SERVICE_NAME}" "${UNIT_DIR}/${TIMER_NAME}"

if command -v systemctl >/dev/null 2>&1; then
  if [[ "${MODE}" == "system" ]]; then
    systemctl daemon-reload
    systemctl enable --now "${TIMER_NAME}"
  else
    systemctl --user daemon-reload
    systemctl --user enable --now "${TIMER_NAME}"
  fi
  echo "Installed and enabled ${TIMER_NAME} (${MODE} mode, schedule=${SCHEDULE})."
  if [[ "${MODE}" == "user" ]] && command -v loginctl >/dev/null 2>&1 \
    && [[ "$(loginctl show-user "$(id -un)" -p Linger --value 2>/dev/null || true)" != "yes" ]]; then
    echo "Note: user timers stop when you log out. On a headless Master run: loginctl enable-linger $(id -un)"
  fi
else
  echo "Wrote ${UNIT_DIR}/${SERVICE_NAME} and ${UNIT_DIR}/${TIMER_NAME} (systemctl not found; enable manually)."
fi
