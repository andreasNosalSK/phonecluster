#!/usr/bin/env bash
# ==============================================================================
# PhoneCluster — Raspberry Pi / Pi Zero 2 W / Debian 13 Hardened Master Setup
# ==============================================================================
# Turns a Raspberry Pi Zero 2 W (~€15, 512 MB RAM, 1-2 W) or any Debian 13 host
# into a 24/7 battery-free PhoneCluster Master + optional Native AdGuard Home
# (single ~12 MB Go binary — NO Docker required!) + optional nftables firewall.
#
# Usage:
#   sudo bash scripts/setup_pi_master.sh
#   sudo bash scripts/setup_pi_master.sh --with-adguard
#   sudo bash scripts/setup_pi_master.sh --with-adguard --with-firewall --lan-subnet 192.168.1.0/24
# ==============================================================================
set -euo pipefail

WITH_ADGUARD=0
WITH_FIREWALL=0
ENABLE_GATEWAY=0
LAN_SUBNET=""
LAN_SUBNET_EXPLICIT=0
RUN_USER="${SUDO_USER:-$(whoami)}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --with-adguard) WITH_ADGUARD=1; shift ;;
    --with-firewall) WITH_FIREWALL=1; shift ;;
    --enable-gateway) ENABLE_GATEWAY=1; shift ;;
    --lan-subnet)
      [[ $# -ge 2 ]] || { echo "Error: --lan-subnet requires a CIDR value (e.g. 192.168.1.0/24)" >&2; exit 2; }
      LAN_SUBNET="$2"; LAN_SUBNET_EXPLICIT=1; shift 2 ;;
    --user)
      [[ $# -ge 2 ]] || { echo "Error: --user requires a username" >&2; exit 2; }
      RUN_USER="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,15p' "$0"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ ! "${RUN_USER}" =~ ^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$ ]]; then
  echo "Error: Invalid --user '${RUN_USER}'." >&2
  exit 2
fi

if [[ "${REPO_DIR}" == *$'\n'* || "${REPO_DIR}" == *'"'* || "${REPO_DIR}" == *'$'* || "${REPO_DIR}" == *'`'* || "${REPO_DIR}" == *'\'* || "${REPO_DIR}" == *'%'* || "${REPO_DIR}" == *'}'* ]]; then
  echo "Error: Unsupported special characters in repo directory '${REPO_DIR}'." >&2
  exit 2
fi

if [[ -n "${LAN_SUBNET}" ]]; then
  if command -v python3 >/dev/null 2>&1; then
    if ! python3 -c 'import ipaddress, sys; ipaddress.ip_network(sys.argv[1], strict=False)' "${LAN_SUBNET}" 2>/dev/null; then
      echo "Error: Invalid --lan-subnet CIDR '${LAN_SUBNET}' (example: 192.168.1.0/24)." >&2
      exit 2
    fi
  elif [[ ! "${LAN_SUBNET}" =~ ^[0-9A-Fa-f.:]+/[0-9]{1,3}$ ]]; then
    echo "Error: Invalid --lan-subnet CIDR '${LAN_SUBNET}' (example: 192.168.1.0/24)." >&2
    exit 2
  fi
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run with sudo: sudo bash $0 $*" >&2
  exit 1
fi

if ! id -u "${RUN_USER}" >/dev/null 2>&1; then
  echo "Error: System user '${RUN_USER}' does not exist." >&2
  exit 2
fi

USER_HOME="$(getent passwd "${RUN_USER}" | cut -d: -f6 || echo "/home/${RUN_USER}")"
MASTER_IP="$(hostname -I 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && $i !~ /^127\./) {print $i; exit}}' || true)"
MASTER_IP="${MASTER_IP:-192.168.1.200}"
if [[ -z "${LAN_SUBNET}" ]]; then
  LAN_SUBNET="$(echo "${MASTER_IP}" | awk -F. '{print $1"."$2"."$3".0/24"}')"
fi

BOARD="Debian / Linux"
if [[ -r /proc/device-tree/model ]]; then
  BOARD="$(tr -d '\0' </proc/device-tree/model)"
fi

echo "============================================================"
echo "  PhoneCluster Master Setup — ${BOARD}"
echo "============================================================"
echo "  User        : ${RUN_USER} (${USER_HOME})"
echo "  Repo Dir    : ${REPO_DIR}"
echo "  Master IP   : ${MASTER_IP} (LAN: ${LAN_SUBNET})"
echo "  AdGuard     : $([[ "${WITH_ADGUARD}" -eq 1 ]] && echo "YES (Native binary, NO Docker)" || echo "Skip (pass --with-adguard to add)")"
echo "  Firewall    : $([[ "${WITH_FIREWALL}" -eq 1 ]] && echo "YES (nftables LAN-only)" || echo "Skip (pass --with-firewall to add)")"
echo "============================================================"

# 1. Core packages (lightweight, zero Docker bloat). Nothing is fetched when they are all there.
PKGS=(python3 openssh-client curl ca-certificates openssl)  # openssl: the local worker's pinned TLS certificate
if [[ "${WITH_FIREWALL}" -eq 1 ]]; then
  PKGS+=(nftables)
fi
has_packages() {
  local installed
  installed="$(dpkg-query -W -f='${db:Status-Status}\n' "$@" 2>/dev/null | grep -cx installed || true)"
  [[ "${installed}" -eq $# ]]
}
if has_packages "${PKGS[@]}"; then
  echo "[OK] Packages are already installed: ${PKGS[*]}"
else
  echo "Installing packages (${PKGS[*]}). On a Raspberry Pi this can take a few minutes..."
  export DEBIAN_FRONTEND=noninteractive
  dpkg --configure -a < /dev/null || true  # after a power cut during an installation, apt refuses all work until this has run
  if ! { apt-get update -qq && apt-get install -y -qq --fix-broken "${PKGS[@]}"; }; then
    echo "Error: the packages could not be installed. Check the internet connection and run this again: it continues where it stopped." >&2
    exit 1
  fi
fi

# 2. Global `pc` & `phonecluster` CLI wrapper
cat > /usr/local/bin/phonecluster <<EOF
#!/usr/bin/env bash
export PHONECLUSTER_CONFIG="\${PHONECLUSTER_CONFIG:-${REPO_DIR}/config/cluster.json}"
exec python3 "${REPO_DIR}/phonecluster_cli.py" "\$@"
EOF
chmod 0755 /usr/local/bin/phonecluster
ln -sf /usr/local/bin/phonecluster /usr/local/bin/pc

run_as_user() {
  if [[ "${RUN_USER}" == "root" ]]; then
    "$@"
  elif command -v runuser >/dev/null 2>&1; then
    runuser -u "${RUN_USER}" -- "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo -u "${RUN_USER}" -- "$@"
  else
    su -s /bin/sh "${RUN_USER}" -c 'exec "$@"' _ "$@"
  fi
}

# Re-validate --lan-subnet now that python3 is guaranteed installed (before passing it to CLI!)
if ! python3 -c 'import ipaddress, sys; ipaddress.ip_network(sys.argv[1], strict=False)' "${LAN_SUBNET}" 2>/dev/null; then
  echo "Error: Invalid --lan-subnet CIDR '${LAN_SUBNET}' (example: 192.168.1.0/24)." >&2
  exit 2
fi

# 3. Ensure cluster.json exists (owned by RUN_USER, 0600, with Linux SSH port 22!)
CFG_PATH="${REPO_DIR}/config/cluster.json"
CONFIG_CREATED=0
if [[ ! -f "${CFG_PATH}" ]]; then
  run_as_user python3 "${REPO_DIR}/phonecluster_cli.py" init-config \
    --name "pi-phonecluster" \
    --master-host "${MASTER_IP}" \
    --workers "" \
    --ssh-user "${RUN_USER}" \
    --ssh-port 22 \
    --output "${CFG_PATH}"
  CONFIG_CREATED=1
fi

# Persist chosen LAN subnet on first creation or when explicitly passed via --lan-subnet
if [[ "${CONFIG_CREATED}" -eq 1 || "${LAN_SUBNET_EXPLICIT}" -eq 1 ]]; then
  run_as_user python3 "${REPO_DIR}/phonecluster_cli.py" \
    --config "${CFG_PATH}" net-audit --lan-subnet "${LAN_SUBNET}" --json >/dev/null
fi

if [[ "${ENABLE_GATEWAY}" -eq 1 ]]; then
  run_as_user python3 "${REPO_DIR}/phonecluster_cli.py" \
    --config "${CFG_PATH}" gateway --enable --mode allowlist
fi

# Read the Master's node ID (it may have been changed) and the ports from cluster.json
read -r MASTER_NODE_ID DASH_PORT GW_ENABLED_CFG GW_PORT_CFG <<< "$(python3 - "${CFG_PATH}" <<'PY' 2>/dev/null || echo "node0 8080 0 8888"
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    cfg = json.load(fh)
node = next((n for n in cfg["nodes"] if n.get("role") == "master"), cfg["nodes"][0])
gateway = cfg.get("gateway") or {}
print(node["id"], int(cfg.get("dashboard_port", 8080)), 1 if gateway.get("enabled") else 0, int(gateway.get("port", 8888)))
PY
)"
if [[ ! "${MASTER_NODE_ID}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$ ]]; then
  MASTER_NODE_ID="node0"
fi

# 4. Install systemd services for Master Dashboard (+ optional Network Guard) AND local Master Worker
cat > /etc/systemd/system/phonecluster-worker.service <<EOF
[Unit]
Description=PhoneCluster Master Local Worker Agent (${MASTER_NODE_ID})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
WorkingDirectory=${REPO_DIR}
ExecStart=/usr/bin/python3 "${REPO_DIR}/phonecluster_cli.py" --config "${CFG_PATH}" worker --node-id ${MASTER_NODE_ID} --bind 0.0.0.0
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/phonecluster-master.service <<EOF
[Unit]
Description=PhoneCluster Master Control Center & Optional Network Guard
After=network-online.target phonecluster-worker.service
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
WorkingDirectory=${REPO_DIR}
ExecStart=/usr/bin/python3 "${REPO_DIR}/phonecluster_cli.py" --config "${CFG_PATH}" dashboard --bind 0.0.0.0
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable phonecluster-worker.service phonecluster-master.service
systemctl restart phonecluster-worker.service phonecluster-master.service

# Wait cleanly for Dashboard (:8080) and optional Network Guard (:8888) sockets to accept connections
wait_tcp_port() {
  local _port="$1"
  local _label="$2"
  local _max_sec="${3:-60}"  # the first start on a small Pi compiles all code
  local _end=$((SECONDS + _max_sec))
  echo "Waiting for the ${_label} to start (up to ${_max_sec} s)..."
  while [[ "${SECONDS}" -lt "${_end}" ]]; do
    if (exec 3<> "/dev/tcp/127.0.0.1/${_port}") 2>/dev/null; then
      echo "[OK] ${_label} listening on 127.0.0.1:${_port}"
      return 0
    fi
    sleep 0.2
  done
  echo "[WARN] ${_label} did not answer on 127.0.0.1:${_port} within ${_max_sec} s (check: journalctl -u phonecluster-master -n 30)" >&2
  return 1
}

wait_tcp_port "${DASH_PORT}" "Master Dashboard" || true
if [[ "${ENABLE_GATEWAY}" -eq 1 || "${GW_ENABLED_CFG}" == "1" ]]; then
  wait_tcp_port "${GW_PORT_CFG}" "Master Network Guard" || true
fi
echo "[OK] Installed & restarted phonecluster-worker.service + phonecluster-master.service (http://${MASTER_IP}:${DASH_PORT})"

# 5. Optional: Native AdGuard Home (NO Docker required — single ~12 MB Go binary!)
if [[ "${WITH_ADGUARD}" -eq 1 ]]; then
  if [[ -x /opt/AdGuardHome/AdGuardHome ]] && [[ -e /etc/systemd/system/AdGuardHome.service || -e /etc/init.d/AdGuardHome ]]; then
    echo "[OK] Native AdGuard Home already installed at /opt/AdGuardHome/AdGuardHome"
  elif [[ -x /opt/AdGuardHome/AdGuardHome ]]; then
    echo "AdGuard Home is there but not set up as a service (an earlier start was cut off?). Finishing that..."
    /opt/AdGuardHome/AdGuardHome -s install
  else
    echo "Installing native AdGuard Home (pinned release with SHA-256 verification)..."
    AGH_VERSION="${ADGUARD_VERSION:-v0.107.56}"
    case "$(uname -m)" in
      aarch64|arm64) AGH_ARCH="arm64" ;;
      armv7l|armv7*) AGH_ARCH="armv7" ;;
      x86_64|amd64)  AGH_ARCH="amd64" ;;
      *) echo "Error: Unsupported architecture '$(uname -m)' for native AdGuard Home." >&2; exit 1 ;;
    esac
    AGH_ASSET="AdGuardHome_linux_${AGH_ARCH}.tar.gz"
    AGH_BASE="https://github.com/AdguardTeam/AdGuardHome/releases/download/${AGH_VERSION}"
    mkdir -p /opt
    AGH_TMP="$(mktemp -d /opt/.pc-adguard.XXXXXX)"  # next to its destination, so the finished program is moved there whole
    AGH_GET=(curl -fsSL --retry 5 --retry-delay 3 --connect-timeout 20 --speed-limit 1 --speed-time 30)
    set +e  # for `$?` below; `( ... ) || ...` would switch `set -e` off inside, and with it the checksum's verdict
    (
      set -e
      trap 'rm -rf -- "${AGH_TMP}"' EXIT
      "${AGH_GET[@]}" -o "${AGH_TMP}/${AGH_ASSET}" "${AGH_BASE}/${AGH_ASSET}"
      if [[ -n "${ADGUARD_SHA256:-}" ]]; then
        AGH_SHA="${ADGUARD_SHA256}"
      else
        "${AGH_GET[@]}" -o "${AGH_TMP}/checksums.txt" "${AGH_BASE}/checksums.txt"
        AGH_SHA="$(awk -v f="./${AGH_ASSET}" -v f2="${AGH_ASSET}" '$2 == f || $2 == f2 || $2 == ("*" f2) { print $1; exit }' "${AGH_TMP}/checksums.txt")"
      fi
      if [[ ! "${AGH_SHA:-}" =~ ^[0-9a-fA-F]{64}$ ]]; then
        echo "Error: Could not verify SHA-256 checksum for ${AGH_ASSET}; refusing unverified binary." >&2
        exit 1
      fi
      printf '%s  %s\n' "${AGH_SHA}" "${AGH_TMP}/${AGH_ASSET}" | sha256sum -c - >/dev/null
      tar -xzf "${AGH_TMP}/${AGH_ASSET}" -C "${AGH_TMP}"
      sync
      mkdir -p /opt/AdGuardHome
      mv -f "${AGH_TMP}/AdGuardHome"/* /opt/AdGuardHome/
      /opt/AdGuardHome/AdGuardHome -s install
    )
    AGH_RC=$?
    set -e
    if [[ "${AGH_RC}" -ne 0 ]]; then
      echo "Error: AdGuard Home was not installed (see above). The Master itself is ready; run this again to add AdGuard Home." >&2
      exit 1
    fi
  fi
  echo "[OK] Open AdGuard Home setup wizard at: http://${MASTER_IP}:3000"
  echo "     Then paste DNS rewrites from: pc net-audit --adguard"
fi

# 6. Optional: Hardened LAN-only nftables firewall (persisted to /etc/nftables.conf so rules survive reboot)
if [[ "${WITH_FIREWALL}" -eq 1 ]]; then
  echo "Applying hardened LAN-only nftables rules (${LAN_SUBNET})..."
  run_as_user python3 "${REPO_DIR}/phonecluster_cli.py" \
    --config "${CFG_PATH}" net-audit --firewall > /etc/nftables.phonecluster.conf
  if ! nft -c -f /etc/nftables.phonecluster.conf; then
    echo "Error: Generated nftables rules failed syntax check; leaving existing /etc/nftables.conf untouched." >&2
    exit 1
  fi
  if [[ -f /etc/nftables.conf && ! -f /etc/nftables.conf.pre-phonecluster.bak ]]; then
    cp /etc/nftables.conf /etc/nftables.conf.pre-phonecluster.bak
  fi
  cp /etc/nftables.phonecluster.conf /etc/nftables.conf
  nft -f /etc/nftables.conf
  systemctl enable nftables || true
  echo "[OK] Hardened nftables rules active & persisted in /etc/nftables.conf (backup: /etc/nftables.conf.pre-phonecluster.bak)."
fi

echo
echo "============================================================"
echo "  Raspberry Pi / Debian Master Ready!"
echo "============================================================"
echo "  Web Control Center : http://${MASTER_IP}:${DASH_PORT}"
echo "  Show Unlock Token  : pc token"
echo "  Pair Phone Workers : pc pair   (then run 'pc join' on each phone)"
echo "  Network Audit      : pc net-audit"
echo "============================================================"
