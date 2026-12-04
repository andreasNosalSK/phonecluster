#!/usr/bin/env bash
# install_apt_hook.sh — Install a privilege-dropping APT Post-Invoke hook that triggers
# `pc auto-update run --trigger apt` asynchronously as the non-root PhoneCluster user.
# NEVER executes git or network code as root and ALWAYS exits 0 so `apt upgrade` never fails.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
USER_ACCOUNT=""
CONFIG_PATH=""
DRY_RUN=0
UNINSTALL=0

HOOK_SCRIPT="/usr/local/libexec/phonecluster-apt-hook.sh"
APT_CONF="/etc/apt/apt.conf.d/99phonecluster-sync"

usage() {
  cat <<'EOF'
Usage: sudo ./scripts/install_apt_hook.sh --user-account <non-root-user> [options]

Options:
  --user-account <name>   Non-root user owning the PhoneCluster installation (required; root refused)
  --repo-dir <path>       PhoneCluster repository path (default: current repo)
  --config <path>         Path to Master cluster.json (default: <repo-dir>/config/cluster.json)
  --dry-run               Preview generated APT hook and config without installing
  --uninstall             Remove APT hook and config file
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --user-account)
      [[ $# -ge 2 ]] || { echo "Error: --user-account requires a username" >&2; exit 2; }
      USER_ACCOUNT="$2"; shift 2 ;;
    --repo-dir)
      [[ $# -ge 2 ]] || { echo "Error: --repo-dir requires a path" >&2; exit 2; }
      REPO_ROOT="$2"; shift 2 ;;
    --config)
      [[ $# -ge 2 ]] || { echo "Error: --config requires a path" >&2; exit 2; }
      CONFIG_PATH="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ "${UNINSTALL}" -eq 1 ]]; then
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[dry-run] Would remove ${APT_CONF} and ${HOOK_SCRIPT}"
    exit 0
  fi
  rm -f -- "${APT_CONF}" "${HOOK_SCRIPT}"
  echo "Removed PhoneCluster APT hook (${APT_CONF} and ${HOOK_SCRIPT})."
  exit 0
fi

if [[ -z "${USER_ACCOUNT}" ]]; then
  echo "Error: --user-account <non-root-user> is required." >&2
  exit 2
fi
if [[ "${USER_ACCOUNT}" == "root" || "${USER_ACCOUNT}" == "0" ]]; then
  echo "Error: refusing to run PhoneCluster APT hook as root." >&2
  exit 2
fi
if ! [[ "${USER_ACCOUNT}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
  echo "Error: invalid Unix username: '${USER_ACCOUNT}'" >&2
  exit 2
fi

if [[ -z "${CONFIG_PATH}" ]]; then
  CONFIG_PATH="${REPO_ROOT}/config/cluster.json"
fi

# Both paths are written verbatim into a hook that runs as root on every dpkg call: keep them to
# absolute paths without whitespace, quotes or shell metacharacters.
for _pair in "--repo-dir:${REPO_ROOT}" "--config:${CONFIG_PATH}"; do
  _name="${_pair%%:*}"
  _value="${_pair#*:}"
  if [[ ! "${_value}" =~ ^/[A-Za-z0-9._@+/-]+$ || "/${_value}/" == *"/../"* ]]; then
    echo "Error: ${_name} must be an absolute path of letters, digits and ._@+-/ only (got '${_value}')." >&2
    exit 2
  fi
done

TARGET_HOME="$(getent passwd "${USER_ACCOUNT}" 2>/dev/null | cut -d: -f6 || true)"
[[ -n "${TARGET_HOME}" ]] || TARGET_HOME="/home/${USER_ACCOUNT}"

HOOK_CONTENT="#!/usr/bin/env bash
# PhoneCluster APT Post-Invoke Hook (privilege-dropping, non-blocking, always exits 0)
set -u

PC_USER='${USER_ACCOUNT}'
PC_HOME='${TARGET_HOME}'
PC_REPO='${REPO_ROOT}'
PC_CFG='${CONFIG_PATH}'
PC_LOG=\"\${PC_HOME}/.phonecluster/logs/apt-hook.log\"

# Safety guard: refuse to execute as root
if [[ \"\${PC_USER}\" == \"root\" || \"\${PC_USER}\" == \"0\" ]]; then
  exit 0
fi
if [[ ! -f \"\${PC_REPO}/phonecluster_cli.py\" || ! -f \"\${PC_CFG}\" ]]; then
  exit 0
fi

# Launch asynchronously with dropped privileges so apt upgrade is never blocked or broken
if command -v systemd-run >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemd-run --quiet --no-block --uid=\"\${PC_USER}\" --property=NoNewPrivileges=yes \
    --working-directory=\"\${PC_REPO}\" \
    /usr/bin/python3 \"\${PC_REPO}/phonecluster_cli.py\" --config \"\${PC_CFG}\" auto-update run --trigger apt \
    >/dev/null 2>&1 || true
elif command -v runuser >/dev/null 2>&1; then
  runuser -u \"\${PC_USER}\" -- /bin/sh -c \
    'mkdir -p \"\$1\" && nohup python3 \"\$2/phonecluster_cli.py\" --config \"\$3\" auto-update run --trigger apt >>\"\$4\" 2>&1 </dev/null &' \
    _ \"\${PC_HOME}/.phonecluster/logs\" \"\${PC_REPO}\" \"\${PC_CFG}\" \"\${PC_LOG}\" \
    >/dev/null 2>&1 || true
fi
exit 0
"

APT_CONF_CONTENT='// PhoneCluster Zero-Trust Auto-Update Post-Invoke Hook (drops privileges, non-blocking)
DPkg::Post-Invoke { "if [ -x /usr/local/libexec/phonecluster-apt-hook.sh ]; then /usr/local/libexec/phonecluster-apt-hook.sh || true; fi"; };
'

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "=== ${HOOK_SCRIPT} (root:root 0755) ==="
  printf '%s\n' "${HOOK_CONTENT}"
  echo "=== ${APT_CONF} (root:root 0644) ==="
  printf '%s\n' "${APT_CONF_CONTENT}"
  exit 0
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Error: installing into /etc/apt/apt.conf.d requires root (run with sudo)." >&2
  exit 1
fi

install -d -m 0755 -o root -g root "$(dirname "${HOOK_SCRIPT}")"
printf '%s' "${HOOK_CONTENT}" > "${HOOK_SCRIPT}"
chown root:root "${HOOK_SCRIPT}"
chmod 0755 "${HOOK_SCRIPT}"

install -d -m 0755 -o root -g root "$(dirname "${APT_CONF}")"
printf '%s' "${APT_CONF_CONTENT}" > "${APT_CONF}"
chown root:root "${APT_CONF}"
chmod 0644 "${APT_CONF}"

echo "Installed PhoneCluster APT hook:"
echo "  ${HOOK_SCRIPT} (root:root 0755)"
echo "  ${APT_CONF} (root:root 0644)"
echo "Triggers asynchronously as '${USER_ACCOUNT}' after APT upgrades and always exits 0."
