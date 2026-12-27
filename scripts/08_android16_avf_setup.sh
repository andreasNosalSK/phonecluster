#!/usr/bin/env bash
# ==============================================================================
# 08_android16_avf_setup.sh — Android 16 Linux Terminal (AVF Tier 2b) Node Setup
# ==============================================================================
# Configures an unrooted stock Android 16 phone running the built-in Debian
# Linux Terminal VM (`com.android.virtualization.terminal` / `crosvm`) as a
# native Tier 2b (`tier2b_avf`) PhoneCluster worker supporting `tier2_debian`
# app profiles out of the box.
#
# Usage:
#   bash scripts/08_android16_avf_setup.sh --check
#   bash scripts/08_android16_avf_setup.sh --dry-run --node-id avf1 --port 8765
#   bash scripts/08_android16_avf_setup.sh --node-id avf1 --port 8765
# ==============================================================================
set -euo pipefail

NODE_ID="node1"
WORKER_PORT="8765"
REPO_DIR="${HOME}/phonecluster"
DRY_RUN=0
CHECK_ONLY=0

REQUIRED_PKGS=(
  python3
  openssh-server
  openssl
  ca-certificates
  iproute2
  procps
)

usage() {
  cat <<'EOF'
Usage: bash scripts/08_android16_avf_setup.sh [options]

Configures Android 16's built-in Linux Terminal (AVF / crosvm Debian VM, Tier 2b)
for unrooted PhoneCluster `tier2_debian` workloads.

Options:
  --dry-run           Preview packages, NAT checks, and systemd --user unit without modifying the host
  --check             Run read-only preflight, AVF NAT reachability, and kernel/Docker capability checks
  --port <port>       Worker TCP port (default: 8765)
  --node-id <id>      Node ID in config/cluster.json (default: node1)
  --repo-dir <path>   Path to PhoneCluster checkout (default: ~/phonecluster)
  -h, --help          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --check) CHECK_ONLY=1; shift ;;
    --port)
      [[ $# -ge 2 ]] || { echo "Error: --port requires a TCP port number (1-65535)" >&2; usage; exit 2; }
      WORKER_PORT="$2"; shift 2 ;;
    --node-id)
      [[ $# -ge 2 ]] || { echo "Error: --node-id requires a value" >&2; usage; exit 2; }
      NODE_ID="$2"; shift 2 ;;
    --repo-dir)
      [[ $# -ge 2 ]] || { echo "Error: --repo-dir requires a path" >&2; usage; exit 2; }
      REPO_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ ! "${NODE_ID}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$ ]]; then
  echo "Error: Invalid --node-id '${NODE_ID}' (must start with alphanumeric and contain only A-Za-z0-9._-, max 40 chars)." >&2
  exit 2
fi

if [[ ! "${WORKER_PORT}" =~ ^[0-9]{1,5}$ ]] || (( WORKER_PORT < 1 || WORKER_PORT > 65535 )); then
  echo "Error: Invalid --port '${WORKER_PORT}' (expected integer 1..65535)." >&2
  exit 2
fi

case "${REPO_DIR}" in
  '~') REPO_DIR="${HOME}" ;;
  '~/'*) REPO_DIR="${HOME}/${REPO_DIR#??}" ;;
  /*) ;;
  *) REPO_DIR="${PWD}/${REPO_DIR#./}" ;;
esac

if [[ "${REPO_DIR}" == *$'\n'* || "${REPO_DIR}" == *'"'* || "${REPO_DIR}" == *'$'* || "${REPO_DIR}" == *'`'* || "${REPO_DIR}" == *'\'* || "${REPO_DIR}" == *'}'* || "${REPO_DIR}" == *'%'* ]]; then
  echo "Error: Unsupported special characters in --repo-dir '${REPO_DIR}'." >&2
  exit 2
fi

CURRENT_USER="${USER:-$(id -un 2>/dev/null || echo droid)}"
UNIT_DIR="${HOME}/.config/systemd/user"
UNIT_PATH="${UNIT_DIR}/phonecluster-worker.service"
TLS_DIR="${REPO_DIR}/config/tls"

# ------------------------------------------------------------------------------
# Helpers: AVF detection, NAT probe, kernel/Docker probe, unit rendering
# ------------------------------------------------------------------------------

has_packages() {
  local installed
  installed="$(dpkg-query -W -f='${db:Status-Status}\n' "$@" 2>/dev/null | grep -cx installed || true)"
  [[ "${installed}" -eq $# ]]
}

detect_avf_status() {
  local cmdline=""
  if [[ -r /proc/cmdline ]]; then
    cmdline="$(cat /proc/cmdline 2>/dev/null || true)"
  fi
  if [[ "${PHONECLUSTER_AVF:-}" == "1" || "${cmdline}" == *crosvm* || "${cmdline}" == *ferrochrome* || "${cmdline}" == *androidboot* ]]; then
    echo "DETECTED (crosvm / Android Virtualization Framework)"
  else
    echo "NOT DETECTED on this host (script still works for dry-run / preview or manual AVF setup)"
  fi
}

probe_nat_and_reachability() {
  echo "[NAT / Reachability] Inspecting AVF network interface & inbound TCP :${WORKER_PORT}..."
  local default_gw="unknown"
  local primary_ip="unknown"
  local behind_avf_nat=0

  if command -v ip >/dev/null 2>&1; then
    default_gw="$(ip route show default 2>/dev/null | awk '/default/ {print $3; exit}' || true)"
    primary_ip="$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4; exit}' || true)"
    default_gw="${default_gw:-unknown}"
    primary_ip="${primary_ip:-unknown}"
  fi

  echo "  Primary IPv4    : ${primary_ip}"
  echo "  Default Gateway : ${default_gw}"

  case "${primary_ip}" in
    192.168.*|10.0.2.*|10.0.*|10.*|100.64.*)
      behind_avf_nat=1
      ;;
  esac
  case "${default_gw}" in
    192.168.*|10.0.2.*|10.0.*)
      behind_avf_nat=1
      ;;
  esac

  if [[ "${behind_avf_nat}" -eq 1 ]]; then
    echo "  WARNING: VM interface (${primary_ip}, gw ${default_gw}) appears to be behind crosvm/Android NAT."
    echo "           Other phones or a LAN Master CANNOT reach :${WORKER_PORT} until inbound access is opened."
  else
    echo "  Note: On Android 16 Linux Terminal, crosvm typically places Debian behind a virtual NAT subnet (192.168.x / 10.0.2.x)."
  fi

  if command -v ss >/dev/null 2>&1; then
    if ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${WORKER_PORT}$"; then
      echo "  Local Listener  : ACTIVE on TCP :${WORKER_PORT}"
    else
      echo "  Local Listener  : not listening on TCP :${WORKER_PORT} yet (starts after worker service is enabled)"
    fi
  else
    echo "  Local Listener  : ss not installed yet (will install iproute2)"
  fi

  cat <<EOF

  Inbound :${WORKER_PORT} Reachability through Android 16 AVF NAT:
    Option 1 (Android 16 Terminal Port Control + LAN Forwarding):
      - Open Android 16 Terminal app -> Settings -> Port Control
      - Allow inbound TCP port ${WORKER_PORT} (PhoneCluster Worker API) and TCP port 22 (SSH)
      - Forward/expose port ${WORKER_PORT} from the Android host to your LAN if pairing with an external Master.
    Option 2 (Tailscale / WireGuard Overlay — Recommended for Zero NAT Friction):
      - Install Tailscale (via signed Debian APT repository) or WireGuard inside the AVF Debian VM
      - Register this node's Tailscale/WireGuard mesh IP in config/cluster.json so the Master
        connects directly to :${WORKER_PORT} over the encrypted overlay regardless of crosvm NAT.
EOF
}

check_custom_kernel_docker_path() {
  echo "[Tier 2b vs Tier 3 Docker-in-AVF] Checking container runtime & guest kernel..."
  if command -v docker >/dev/null 2>&1; then
    echo "  Docker binary   : $(command -v docker) (native Docker present — tier3_docker may be usable if kernel supports namespaces/overlayfs)"
  else
    echo "  Docker binary   : not installed (defaulting safely to unrooted Tier 2b 'tier2_debian' profiles)"
  fi

  if [[ -r /proc/config.gz ]] && command -v zcat >/dev/null 2>&1; then
    local kcfg
    kcfg="$(zcat /proc/config.gz 2>/dev/null || true)"
    if [[ "${kcfg}" == *"CONFIG_OVERLAY_FS=y"* && "${kcfg}" == *"CONFIG_PID_NS=y"* && "${kcfg}" == *"CONFIG_NET_NS=y"* ]]; then
      echo "  Guest Kernel    : Container namespaces + OverlayFS appear enabled."
    else
      echo "  Guest Kernel    : Stock AVF guest kernel (missing full Docker overlayfs/netfilter flags)."
    fi
  else
    echo "  Guest Kernel    : /proc/config.gz not exposed (standard for stock Android 16 AVF Debian guest)."
  fi

  cat <<'EOF'
  Optional Docker-in-AVF Path (Custom Guest Kernel):
    - Default mode (`tier2b_avf`) runs native Debian `tier2_debian` app profiles with ZERO root
      and ZERO kernel modifications.
    - To enable `tier3_docker` inside Android 16 AVF, build/provide a custom AVF guest kernel
      with CONFIG_NAMESPACES, CONFIG_CGROUPS (cgroup v2), CONFIG_OVERLAY_FS, CONFIG_VETH, and
      CONFIG_BRIDGE_NETFILTER enabled, then install Debian's signed `docker.io` package via apt-get.
EOF
}

render_systemd_user_unit() {
  cat <<EOF
[Unit]
Description=PhoneCluster Worker Daemon (Android 16 AVF Tier 2b - ${NODE_ID})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${REPO_DIR}
Environment="PHONECLUSTER_AVF=1"
Environment="PHONECLUSTER_CONFIG=${REPO_DIR}/config/cluster.json"
Environment="PHONECLUSTER_TLS_DIR=${TLS_DIR}"
ExecStart=/usr/bin/env python3 "${REPO_DIR}/phonecluster_cli.py" --config "${REPO_DIR}/config/cluster.json" worker --node-id ${NODE_ID} --bind 0.0.0.0 --port ${WORKER_PORT}
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=${REPO_DIR}
PrivateTmp=yes
CapabilityBoundingSet=
RestrictSUIDSGID=yes

[Install]
WantedBy=default.target
EOF
}

# ------------------------------------------------------------------------------
# Main Execution Flow
# ------------------------------------------------------------------------------

echo "============================================================"
echo "  PhoneCluster — Android 16 AVF Linux Terminal Setup (Tier 2b)"
echo "============================================================"
echo "  Node ID   : ${NODE_ID}"
echo "  Port      : ${WORKER_PORT}/tcp"
echo "  User      : ${CURRENT_USER}"
echo "  Repo Dir  : ${REPO_DIR}"
echo "  Arch      : $(uname -m)"
echo "  AVF VM    : $(detect_avf_status)"
if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "  Mode      : DRY-RUN (no packages installed, no host files modified)"
elif [[ "${CHECK_ONLY}" -eq 1 ]]; then
  echo "  Mode      : CHECK-ONLY (read-only preflight)"
else
  echo "  Mode      : APPLY"
fi
echo "============================================================"
echo

echo "[1/4] Signed Debian APT package verification..."
missing_tools=()
for tool in python3 sshd openssl ip ps; do
  if command -v "${tool}" >/dev/null 2>&1; then
    echo "  [OK] ${tool}: $(command -v "${tool}")"
  else
    echo "  [MISSING] ${tool}"
    missing_tools+=("${tool}")
  fi
done
echo "  APT package set : ${REQUIRED_PKGS[*]}"

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "  [DRY-RUN] Would run: sudo apt-get update && sudo apt-get install -y --no-install-recommends ${REQUIRED_PKGS[*]}"
elif [[ "${CHECK_ONLY}" -eq 0 ]]; then
  if ! command -v apt-get >/dev/null 2>&1; then
    echo "Error: apt-get not found. Run this script inside Android 16's Debian Linux Terminal VM." >&2
    exit 1
  fi
  AS_ROOT=()
  if [[ "$(id -u)" -ne 0 ]]; then AS_ROOT=(sudo); fi
  if has_packages "${REQUIRED_PKGS[@]}"; then
    echo "  [OK] All packages are already installed."
  elif [[ "$(id -u)" -ne 0 ]] && ! command -v sudo >/dev/null 2>&1; then
    echo "Error: Need root or sudo to install signed APT packages (${REQUIRED_PKGS[*]})." >&2
    exit 1
  else
    # If the phone went off during an installation, apt refuses all work until dpkg has finished it.
    ${AS_ROOT[@]+"${AS_ROOT[@]}"} dpkg --configure -a || true
    if ! { ${AS_ROOT[@]+"${AS_ROOT[@]}"} apt-get update \
        && ${AS_ROOT[@]+"${AS_ROOT[@]}"} apt-get install -y --fix-broken --no-install-recommends "${REQUIRED_PKGS[@]}"; }; then
      echo "Error: the packages could not be installed. Check the internet connection and run this again: it continues where it stopped." >&2
      exit 1
    fi
  fi
fi
echo

echo "[2/4] AVF NAT & inbound port :${WORKER_PORT} check..."
probe_nat_and_reachability
echo

echo "[3/4] Optional custom guest kernel / Docker-in-AVF check..."
check_custom_kernel_docker_path
echo

echo "[4/4] Hardened non-root systemd --user service unit (${UNIT_PATH})..."
if [[ "${DRY_RUN}" -eq 1 || "${CHECK_ONLY}" -eq 1 ]]; then
  echo "  [PREVIEW] Would write non-root hardened systemd --user unit to ${UNIT_PATH}:"
  echo "--- begin phonecluster-worker.service ---"
  render_systemd_user_unit
  echo "--- end phonecluster-worker.service ---"
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "  [DRY-RUN] Would run: mkdir -p \"${REPO_DIR}/logs\" \"${TLS_DIR}\" \"${UNIT_DIR}\""
    echo "  [DRY-RUN] Would run: systemctl --user daemon-reload && systemctl --user enable phonecluster-worker.service"
  fi
else
  if [[ "$(id -u)" -eq 0 ]]; then
    echo "Error: Refusing to install a systemd --user unit as root. Re-run as your normal unprivileged Debian user." >&2
    exit 1
  fi
  mkdir -p "${REPO_DIR}/logs" "${TLS_DIR}" "${UNIT_DIR}"
  chmod 0700 "${TLS_DIR}"
  render_systemd_user_unit > "${UNIT_PATH}"
  chmod 0644 "${UNIT_PATH}"
  export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
  if command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
    systemctl --user daemon-reload
    systemctl --user enable phonecluster-worker.service
    if [[ -f "${REPO_DIR}/config/cluster.json" ]]; then
      systemctl --user restart phonecluster-worker.service
    else
      echo "  Unit enabled. After creating ${REPO_DIR}/config/cluster.json (e.g. via 'pc join'), run:"
      echo "    systemctl --user start phonecluster-worker.service"
    fi
  else
    echo "  Unit written to ${UNIT_PATH} (systemd --user bus not active in this shell)."
  fi
  if command -v loginctl >/dev/null 2>&1; then
    loginctl enable-linger "${CURRENT_USER}" 2>/dev/null || sudo loginctl enable-linger "${CURRENT_USER}" 2>/dev/null || true
  fi
fi

echo
echo "=== Android 16 AVF (Tier 2b) Setup Summary ==="
echo "  Tier Variant : tier2b_avf (defaults to tier2_debian profiles)"
echo "  Worker Port  : ${WORKER_PORT}/tcp (remember Android 16 Terminal Port Control or Tailscale!)"
echo "  Service Unit : ${UNIT_PATH}"
