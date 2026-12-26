#!/bin/sh
# ==============================================================================
# 09_postmarketos_node_setup.sh — postmarketOS / Nura / Alpine OpenRC (Tier 3p)
# ==============================================================================
# Strict POSIX sh script (BusyBox ash compatible — zero GNU bash dependencies).
# Configures a mainline Linux phone running postmarketOS / Nura / Alpine Linux
# with OpenRC as a Tier 3p (`tier3p_postmarketos`) PhoneCluster node:
#   1. Installs python3, openssl, openssh, iproute2, ca-certificates, and
#      native (non-Snap) docker + docker-cli via `apk add --no-cache`.
#   2. Configures OpenRC (`rc-update add docker default`, `rc-service docker start`)
#      and an unprivileged OpenRC init script for `phonecluster-worker`.
#   3. Inspects `/etc/rc.conf` (or `--rc-conf`) for `rc_cgroup_mode="unified"`
#      for cgroup v2 Docker support on mainline Linux 6.x phones
#      (e.g. xiaomi-miatoll, OnePlus 6/6T).
#
# Usage:
#   sh scripts/09_postmarketos_node_setup.sh --check
#   sh scripts/09_postmarketos_node_setup.sh --dry-run --with-docker --node-id pmos1
#   doas sh scripts/09_postmarketos_node_setup.sh --with-docker --node-id pmos1 --user user
# ==============================================================================
set -eu

NODE_ID="node1"
WORKER_PORT="8765"
WITH_DOCKER=1
DRY_RUN=0
CHECK_ONLY=0
RC_CONF="/etc/rc.conf"
REPO_DIR="${HOME}/phonecluster"
RUN_USER=""

usage() {
  cat <<'EOF'
Usage: sh scripts/09_postmarketos_node_setup.sh [options]

Configures postmarketOS / Nura / Alpine Linux (OpenRC, Tier 3p) for PhoneCluster
with native non-Snap Docker and unprivileged OpenRC worker management.

Options:
  --dry-run           Preview apk, OpenRC, cgroup v2, and init script without modifying the host
  --check             Run read-only preflight, rc_cgroup_mode, and non-Snap Docker inspection
  --with-docker       Install and enable native Docker + docker-cli via apk & OpenRC (default)
  --no-docker         Skip Docker installation (lightweight Python worker only)
  --node-id <id>      Node ID in config/cluster.json (default: node1)
  --rc-conf <path>    Path to OpenRC rc.conf to inspect (default: /etc/rc.conf)
  --repo-dir <path>   Path to PhoneCluster checkout (default: ~/phonecluster)
  --user <name>       Unprivileged Linux user for OpenRC worker service (never root)
  --port <port>       Worker TCP port (default: 8765)
  -h, --help          Show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --check)
      CHECK_ONLY=1
      shift
      ;;
    --with-docker)
      WITH_DOCKER=1
      shift
      ;;
    --no-docker)
      WITH_DOCKER=0
      shift
      ;;
    --node-id)
      if [ "$#" -lt 2 ]; then
        printf 'Error: --node-id requires a value\n' >&2
        usage
        exit 2
      fi
      NODE_ID="$2"
      shift 2
      ;;
    --rc-conf)
      if [ "$#" -lt 2 ]; then
        printf 'Error: --rc-conf requires a file path\n' >&2
        usage
        exit 2
      fi
      RC_CONF="$2"
      shift 2
      ;;
    --repo-dir)
      if [ "$#" -lt 2 ]; then
        printf 'Error: --repo-dir requires a path\n' >&2
        usage
        exit 2
      fi
      REPO_DIR="$2"
      shift 2
      ;;
    --user)
      if [ "$#" -lt 2 ]; then
        printf 'Error: --user requires a username\n' >&2
        usage
        exit 2
      fi
      RUN_USER="$2"
      shift 2
      ;;
    --port)
      if [ "$#" -lt 2 ]; then
        printf 'Error: --port requires a TCP port number (1-65535)\n' >&2
        usage
        exit 2
      fi
      WORKER_PORT="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'Unknown option: %s\n' "$1" >&2
      usage
      exit 2
      ;;
  esac
done

# ------------------------------------------------------------------------------
# Strict POSIX validation helpers
# ------------------------------------------------------------------------------

validate_node_id() {
  _nid="$1"
  if [ -z "${_nid}" ] || [ "${#_nid}" -gt 40 ]; then
    return 1
  fi
  case "${_nid}" in
    [A-Za-z0-9]*) ;;
    *) return 1 ;;
  esac
  case "${_nid}" in
    *[!A-Za-z0-9._-]*) return 1 ;;
  esac
  return 0
}

validate_username() {
  _u="$1"
  if [ -z "${_u}" ] || [ "${#_u}" -gt 32 ]; then
    return 1
  fi
  case "${_u}" in
    [A-Za-z_]*) ;;
    *) return 1 ;;
  esac
  case "${_u}" in
    *[!A-Za-z0-9._-]*) return 1 ;;
  esac
  return 0
}

validate_port() {
  _p="$1"
  case "${_p}" in
    ''|*[!0-9]*) return 1 ;;
  esac
  if [ "${_p}" -lt 1 ] || [ "${_p}" -gt 65535 ]; then
    return 1
  fi
  return 0
}

validate_safe_path() {
  _path="$1"
  _nl="$(printf '\n.')"
  _nl="${_nl%.}"
  if [ -z "${_path}" ]; then
    return 1
  fi
  case "${_path}" in
    *"${_nl}"*|*'"'*|*'$'*|*'`'*|*'\'*|*'%'*|*'}'*)
      return 1
      ;;
  esac
  return 0
}

trim_ws() {
  _s="$1"
  _tab="$(printf '\t')"
  while :; do
    case "${_s}" in
      ' '*|"${_tab}"*) _s="${_s#?}" ;;
      *) break ;;
    esac
  done
  while :; do
    case "${_s}" in
      *' '|*"${_tab}") _s="${_s%?}" ;;
      *) break ;;
    esac
  done
  TRIMMED="${_s}"
}

if ! validate_node_id "${NODE_ID}"; then
  printf "Error: Invalid --node-id '%s' (must start with alphanumeric, only A-Za-z0-9._-, max 40 chars).\n" "${NODE_ID}" >&2
  exit 2
fi

if ! validate_port "${WORKER_PORT}"; then
  printf "Error: Invalid --port '%s' (expected integer 1..65535).\n" "${WORKER_PORT}" >&2
  exit 2
fi

case "${REPO_DIR}" in
  '~') REPO_DIR="${HOME}" ;;
  '~/'*) REPO_DIR="${HOME}/${REPO_DIR#??}" ;;
  /*) ;;
  *) REPO_DIR="${PWD}/${REPO_DIR#./}" ;;
esac

if ! validate_safe_path "${REPO_DIR}"; then
  printf "Error: Unsupported special characters in --repo-dir '%s'.\n" "${REPO_DIR}" >&2
  exit 2
fi

if ! validate_safe_path "${RC_CONF}"; then
  printf "Error: Unsupported special characters in --rc-conf '%s'.\n" "${RC_CONF}" >&2
  exit 2
fi

# Resolve non-root runtime user (NEVER run phonecluster-worker as root!)
if [ -z "${RUN_USER}" ]; then
  if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
    RUN_USER="${SUDO_USER}"
  elif [ -n "${DOAS_USER:-}" ] && [ "${DOAS_USER}" != "root" ]; then
    RUN_USER="${DOAS_USER}"
  else
    _detected_user="$(id -un 2>/dev/null || printf 'user')"
    if [ "${_detected_user}" = "root" ]; then
      RUN_USER="user"
    else
      RUN_USER="${_detected_user}"
    fi
  fi
fi

if [ "${RUN_USER}" = "root" ] || ! validate_username "${RUN_USER}"; then
  printf "Error: Invalid or privileged --user '%s' (worker service must run as a valid non-root user).\n" "${RUN_USER}" >&2
  exit 2
fi

RUN_GROUP="$(id -gn "${RUN_USER}" 2>/dev/null || printf '%s' "${RUN_USER}")"

# Build package list cleanly using POSIX whitespace-separated string
APK_PKGS="python3 openssl openssh iproute2 ca-certificates"
if [ "${WITH_DOCKER}" -eq 1 ]; then
  APK_PKGS="${APK_PKGS} docker docker-cli"
fi

# ------------------------------------------------------------------------------
# Inspection helpers
# ------------------------------------------------------------------------------

inspect_rc_cgroup_mode() {
  _rc_file="$1"
  RC_CGROUP_MODE=""
  RC_CONF_READABLE=0
  if [ ! -r "${_rc_file}" ]; then
    return 0
  fi
  RC_CONF_READABLE=1
  while IFS= read -r _raw_line || [ -n "${_raw_line}" ]; do
    trim_ws "${_raw_line}"
    _line="${TRIMMED}"
    case "${_line}" in
      ''|'#'*) continue ;;
      rc_cgroup_mode=*)
        _val="${_line#rc_cgroup_mode=}"
        _val="${_val%%#*}"
        trim_ws "${_val}"
        _val="${TRIMMED}"
        case "${_val}" in
          \"*\")
            _val="${_val#\"}"
            _val="${_val%\"}"
            ;;
          \'*\')
            _val="${_val#\'}"
            _val="${_val%\'}"
            ;;
        esac
        trim_ws "${_val}"
        if [ -n "${TRIMMED}" ]; then
          RC_CGROUP_MODE="${TRIMMED}"
        fi
        ;;
    esac
  done < "${_rc_file}"
}

check_cgroup_v2_status() {
  inspect_rc_cgroup_mode "${RC_CONF}"
  printf '[3/4] Inspecting OpenRC cgroup v2 setting in %s...\n' "${RC_CONF}"
  if [ "${RC_CONF_READABLE}" -eq 0 ]; then
    printf '  [WARN] %s is not present or not readable.\n' "${RC_CONF}"
    printf '         On postmarketOS / Alpine, ensure rc_cgroup_mode="unified" is set in /etc/rc.conf\n'
    printf '         for full cgroup v2 Docker support on mainline Linux 6.x phones (xiaomi-miatoll, OnePlus 6/6T).\n'
    return 0
  fi

  case "${RC_CGROUP_MODE}" in
    unified)
      printf '  [OK] rc_cgroup_mode="unified" detected in %s (cgroup v2 ready for mainline Linux 6.x phones).\n' "${RC_CONF}"
      ;;
    hybrid)
      printf '  [WARN] rc_cgroup_mode="hybrid" detected in %s.\n' "${RC_CONF}"
      printf '         Recommended: set rc_cgroup_mode="unified" in /etc/rc.conf and reboot for modern cgroup v2\n'
      printf '         Docker resource limits on mainline Linux 6.x phones (xiaomi-miatoll, OnePlus 6/6T).\n'
      ;;
    '')
      printf '  [WARN] rc_cgroup_mode is unset (or commented out) in %s.\n' "${RC_CONF}"
      printf '         Add rc_cgroup_mode="unified" to /etc/rc.conf and reboot for full cgroup v2 Docker support\n'
      printf '         on mainline Linux 6.x phones (xiaomi-miatoll, OnePlus 6/6T).\n'
      ;;
    *)
      printf '  [WARN] rc_cgroup_mode="%s" detected in %s (not unified cgroup v2).\n' "${RC_CGROUP_MODE}" "${RC_CONF}"
      printf '         Change to rc_cgroup_mode="unified" in /etc/rc.conf and reboot for mainline Linux 6.x phones\n'
      printf '         (xiaomi-miatoll, OnePlus 6/6T).\n'
      ;;
  esac

  if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
    printf '  [OK] Live kernel cgroup v2 hierarchy mounted at /sys/fs/cgroup.\n'
  else
    printf '  [INFO] /sys/fs/cgroup/cgroup.controllers not detected on current host.\n'
  fi
}

# Whether every package is installed and was asked for by name, so that apk keeps it. `apk add` would download the
# package lists even then.
apk_has_packages() {
  _count=0
  for _pkg in ${APK_PKGS}; do
    grep -qxF "${_pkg}" /etc/apk/world 2>/dev/null || return 1
    _count=$((_count + 1))
  done
  # shellcheck disable=SC2086
  [ "$(apk info -e ${APK_PKGS} 2>/dev/null | grep -c .)" -eq "${_count}" ]
}

check_native_docker_status() {
  printf '[Docker Flavor] Verifying standard non-Snap Docker detection...\n'
  _docker_path="$(command -v docker 2>/dev/null || true)"
  if [ -n "${_docker_path}" ]; then
    case "${_docker_path}" in
      /snap/*|/var/snap/*)
        printf '  [WARN] Snap Docker detected at %s; postmarketOS Tier 3p expects standard native /usr/bin/docker via apk.\n' "${_docker_path}"
        ;;
      *)
        printf '  [OK] Standard native (non-Snap) Docker binary found at %s (no Snap $HOME confinement).\n' "${_docker_path}"
        ;;
    esac
  else
    if [ "${WITH_DOCKER}" -eq 1 ]; then
      printf '  [INFO] Docker not installed yet (will install native non-Snap docker + docker-cli via apk).\n'
    else
      printf '  [INFO] Docker skipped (--no-docker specified).\n'
    fi
  fi
}

render_openrc_init_script() {
  if [ "${WITH_DOCKER}" -eq 1 ]; then
    _after_line='    after docker'
  else
    _after_line='    after sshd'
  fi
  cat <<EOF
#!/sbin/openrc-run
# PhoneCluster Worker OpenRC Service (Unprivileged — never runs as root)

name="phonecluster-worker"
description="PhoneCluster Worker Daemon (postmarketOS Tier 3p - ${NODE_ID})"
command="/usr/bin/python3"
command_args="${REPO_DIR}/phonecluster_cli.py --config ${REPO_DIR}/config/cluster.json worker --node-id ${NODE_ID} --bind 0.0.0.0 --port ${WORKER_PORT}"
command_user="${RUN_USER}:${RUN_GROUP}"
command_background="yes"
pidfile="/run/\${RC_SVCNAME}.pid"
directory="${REPO_DIR}"
output_log="${REPO_DIR}/logs/worker.log"
error_log="${REPO_DIR}/logs/worker.err"
export PHONECLUSTER_POSTMARKETOS="1"
export PHONECLUSTER_CONFIG="${REPO_DIR}/config/cluster.json"

depend() {
    need net
${_after_line}
}

start_pre() {
    checkpath --directory --owner "${RUN_USER}:${RUN_GROUP}" --mode 0750 "${REPO_DIR}/logs"
}
EOF
}

# ------------------------------------------------------------------------------
# Main Execution Flow
# ------------------------------------------------------------------------------

OS_DESC="unknown"
if [ -r /etc/os-release ]; then
  _pretty="$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | head -n 1 | tr -d '"' || true)"
  if [ -n "${_pretty}" ]; then
    OS_DESC="${_pretty}"
  fi
fi

printf '============================================================\n'
printf '  PhoneCluster — postmarketOS / Nura OpenRC Setup (Tier 3p)\n'
printf '============================================================\n'
printf '  Node ID    : %s\n' "${NODE_ID}"
printf '  Worker Port: %s/tcp\n' "${WORKER_PORT}"
printf '  Run User   : %s:%s (unprivileged)\n' "${RUN_USER}" "${RUN_GROUP}"
printf '  Repo Dir   : %s\n' "${REPO_DIR}"
printf '  rc.conf    : %s\n' "${RC_CONF}"
printf '  Arch       : %s\n' "$(uname -m)"
printf '  Host OS    : %s\n' "${OS_DESC}"
if [ "${WITH_DOCKER}" -eq 1 ]; then
  printf '  Docker     : YES (native non-Snap docker + docker-cli via apk)\n'
else
  printf '  Docker     : NO (--no-docker)\n'
fi
if [ "${DRY_RUN}" -eq 1 ]; then
  printf '  Mode       : DRY-RUN (no packages installed, no host files modified)\n'
elif [ "${CHECK_ONLY}" -eq 1 ]; then
  printf '  Mode       : CHECK-ONLY (read-only preflight)\n'
else
  printf '  Mode       : APPLY\n'
fi
printf '============================================================\n\n'

# Step 1: Alpine / postmarketOS apk packages
printf '[1/4] Alpine / postmarketOS apk packages...\n'
printf '  Package set: %s\n' "${APK_PKGS}"
if [ "${DRY_RUN}" -eq 1 ]; then
  printf '  [DRY-RUN] Would run: apk add --no-cache %s\n' "${APK_PKGS}"
elif [ "${CHECK_ONLY}" -eq 1 ]; then
  for _bin in python3 openssl sshd ip docker rc-update rc-service; do
    _found="$(command -v "${_bin}" 2>/dev/null || true)"
    if [ -n "${_found}" ]; then
      printf '  [OK] %s -> %s\n' "${_bin}" "${_found}"
    else
      printf '  [MISSING] %s\n' "${_bin}"
    fi
  done
else
  if [ "$(id -u)" -ne 0 ]; then
    printf 'Error: Root privileges are required to install apk packages and OpenRC services (use doas or sudo).\n' >&2
    exit 1
  fi
  if ! command -v apk >/dev/null 2>&1; then
    printf 'Error: apk package manager not found. Run this script on postmarketOS / Nura / Alpine Linux.\n' >&2
    exit 1
  fi
  if apk_has_packages; then
    printf '  [OK] All packages are already installed.\n'
  # Intentional word splitting of validated static package list
  # shellcheck disable=SC2086
  elif ! apk add --no-cache ${APK_PKGS}; then
    printf 'Error: the packages could not be installed. Check the internet connection and the free storage, then run this again.\n' >&2
    exit 1
  fi
fi
printf '\n'

# Step 2: OpenRC Docker & SSH service setup
printf '[2/4] OpenRC service configuration...\n'
if [ "${DRY_RUN}" -eq 1 ]; then
  if [ "${WITH_DOCKER}" -eq 1 ]; then
    printf '  [DRY-RUN] Would run: rc-update add docker default\n'
    printf '  [DRY-RUN] Would run: rc-service docker start\n'
    printf '  [DRY-RUN] Would run: addgroup %s docker\n' "${RUN_USER}"
  fi
  printf '  [DRY-RUN] Would run: rc-update add sshd default\n'
  printf '  [DRY-RUN] Would run: rc-service sshd start\n'
elif [ "${CHECK_ONLY}" -eq 1 ]; then
  if [ -d /run/openrc ]; then
    printf '  [OK] OpenRC runtime detected (/run/openrc).\n'
  else
    printf '  [INFO] /run/openrc not present on current host.\n'
  fi
  if [ "${WITH_DOCKER}" -eq 1 ]; then
    printf '  [INFO] Expected OpenRC Docker enablement: rc-update add docker default && rc-service docker start\n'
  fi
else
  if command -v rc-update >/dev/null 2>&1 && command -v rc-service >/dev/null 2>&1; then
    if [ -x /etc/init.d/sshd ]; then
      rc-update add sshd default || true
      rc-service sshd start || true
    fi
    if [ "${WITH_DOCKER}" -eq 1 ]; then
      rc-update add docker default
      rc-service docker start || printf '  [WARN] docker service did not start yet — verify rc_cgroup_mode="unified" and reboot if needed.\n' >&2
      addgroup "${RUN_USER}" docker 2>/dev/null || true
    fi
  else
    printf 'Error: OpenRC commands (rc-update / rc-service) not found.\n' >&2
    exit 1
  fi
fi
printf '\n'

# Step 3: cgroup v2 & native non-Snap Docker check
check_cgroup_v2_status
printf '\n'
check_native_docker_status
printf '\n'

# Step 4: Unprivileged OpenRC init script for phonecluster-worker
INIT_PATH="/etc/init.d/phonecluster-worker"
printf '[4/4] Unprivileged OpenRC init script (%s)...\n' "${INIT_PATH}"
if [ "${DRY_RUN}" -eq 1 ] || [ "${CHECK_ONLY}" -eq 1 ]; then
  printf '  [PREVIEW] Unprivileged OpenRC service template (runs as %s:%s, never root):\n' "${RUN_USER}" "${RUN_GROUP}"
  printf -- '--- begin /etc/init.d/phonecluster-worker ---\n'
  render_openrc_init_script
  printf -- '--- end /etc/init.d/phonecluster-worker ---\n'
  if [ "${DRY_RUN}" -eq 1 ]; then
    printf '  [DRY-RUN] Would write %s (chmod 0755) and run: rc-update add phonecluster-worker default\n' "${INIT_PATH}"
  fi
else
  if ! id -u "${RUN_USER}" >/dev/null 2>&1; then
    printf "Error: Unprivileged user '%s' does not exist on this system.\n" "${RUN_USER}" >&2
    exit 1
  fi
  render_openrc_init_script > "${INIT_PATH}"
  chmod 0755 "${INIT_PATH}"
  rc-update add phonecluster-worker default
  if [ -f "${REPO_DIR}/config/cluster.json" ]; then
    # `pc join` already started a worker in the background; stop it so the service can take the port.
    _pidf="${REPO_DIR}/logs/worker-${NODE_ID}.pid"
    if [ -f "${_pidf}" ]; then
      _old_pid="$(cat "${_pidf}" 2>/dev/null || true)"
      case "${_old_pid}" in
        ''|*[!0-9]*) ;;
        *)
          if [ -r "/proc/${_old_pid}/cmdline" ] && tr '\000' ' ' < "/proc/${_old_pid}/cmdline" | grep -q phonecluster; then
            kill "${_old_pid}" 2>/dev/null || true
            # Usually gone at once; a busy phone may need longer than the 2 seconds this once waited.
            _waited=0
            while [ "${_waited}" -lt 10 ] && kill -0 "${_old_pid}" 2>/dev/null; do
              sleep 1
              _waited=$((_waited + 1))
            done
          fi
          ;;
      esac
      rm -f "${_pidf}"
    fi
    rc-service phonecluster-worker restart || rc-service phonecluster-worker start
  else
    printf '  Installed %s. After creating %s/config/cluster.json, start with:\n' "${INIT_PATH}" "${REPO_DIR}"
    printf '    rc-service phonecluster-worker start\n'
  fi
fi

printf '\n=== postmarketOS / Nura (Tier 3p) Setup Summary ===\n'
printf '  Tier Variant : tier3p_postmarketos (OpenRC + native non-Snap Docker)\n'
printf '  Run User     : %s:%s (unprivileged)\n' "${RUN_USER}" "${RUN_GROUP}"
printf '  Init Script  : %s\n' "${INIT_PATH}"
printf '  Cgroup Check : %s (recommended: rc_cgroup_mode="unified")\n' "${RC_CONF}"
