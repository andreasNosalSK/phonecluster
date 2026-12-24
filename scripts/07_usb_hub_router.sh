#!/usr/bin/env bash
# 07_usb_hub_router.sh — Zero-Wi-Fi USB 3.0 Hub Router for 2–6+ Phones
# Connects multiple phones plugged into one POWERED USB 3.0 hub attached to a
# Master Host (Raspberry Pi / Linux PC / SBC) so phones communicate with Master
# and directly with EACH OTHER with Wi-Fi completely turned OFF.
#
# Supports:
#   - Mode 1 (`setup-adb`):   Zero-root ADB hub forwarding + phone-to-phone peer mesh
#   - Mode 2 (`setup-rndis`): True Layer-3 IP-over-USB `/30` subnets (`10.77.<k>.0/30`),
#                             eliminating Ubuntu Touch `10.15.19.82` & Android `192.168.42.x`
#                             subnet collisions (ideal for Ubuntu Touch + Snap Docker Swarm!)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CMD="${1:-help}"
shift || true

PREFIX="10.77"
CONFIG_PATH="${PHONECLUSTER_CONFIG:-${REPO_ROOT}/config/cluster.json}"
DRY_RUN=0
NAT_WAN=0
WAN_IFACE=""
PEER_MESH=1
GW_PORT="8888"
PHONE_IFACE="auto"
DUAL_PLANE=0
PERSIST_PHONE=0

usage() {
  cat <<'EOF'
PhoneCluster USB 3.0 Hub Router (Zero-Wi-Fi & Dual-Plane Multi-Phone Mode)

Usage:
  bash scripts/07_usb_hub_router.sh scan
  bash scripts/07_usb_hub_router.sh status
  bash scripts/07_usb_hub_router.sh setup-adb [--config <path>] [--no-peer-mesh] [--gateway-port 8888]
  sudo bash scripts/07_usb_hub_router.sh setup-rndis [--prefix 10.77] [--gateway-port 8888] [--dual-plane] [--nat-wan --wan-iface <if>] [--dry-run]
  sudo bash scripts/07_usb_hub_router.sh phone-setup <index 1..62> [--prefix 10.77] [--iface auto|rndis0|usb0] [--dual-plane] [--persist] [--dry-run]
  sudo bash scripts/07_usb_hub_router.sh teardown [--prefix 10.77]

Dual-Plane Mode (--dual-plane):
  Keeps USB RNDIS (/30 subnets: 10.77.<k>.0/30) strictly scoped as the Control Plane
  while preserving each phone's Wi-Fi (wlan0) default route & high-speed LAN Data Plane
  with loose rp_filter=2 for clean dual-homed Ubuntu Touch / Linux routing.

Hardware Note:
  USB is Host-Device (not peer-to-peer). Plug your 2-6 phones into a POWERED
  USB 3.0 hub (12V/3A-5A PSU), and connect the hub's upstream cable to your
  Master Host (Raspberry Pi 4/5 / Pi Zero 2 W / Linux PC).
EOF
}

validate_prefix() {
  local p="$1"
  if [[ ! "${p}" =~ ^(10\.([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])|172\.(1[6-9]|2[0-9]|3[0-1])|192\.168)$ ]]; then
    echo "Error: Invalid RFC1918 /16 prefix '${p}' (use e.g. 10.77, 172.30, or 192.168)." >&2
    exit 2
  fi
}

validate_iface() {
  local ifc="$1"
  if [[ -z "${ifc}" || "${ifc}" == -* || ! "${ifc}" =~ ^[A-Za-z0-9_.:-]{1,32}$ ]]; then
    echo "Error: Invalid network interface name '${ifc}'." >&2
    exit 2
  fi
}

run_cmd() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

run_cmd_best_effort() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@" >/dev/null 2>&1 || true
  fi
}

case "${CMD}" in
  scan)
    exec python3 "${REPO_ROOT}/phonecluster_cli.py" --config "${CONFIG_PATH}" usb-hub scan
    ;;

  status)
    echo "=== USB 3.0 Hub Router Live Status ==="
    echo "IPv4 forwarding : $(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo unknown)"
    python3 "${REPO_ROOT}/phonecluster_cli.py" --config "${CONFIG_PATH}" usb-hub scan || true
    if command -v nft >/dev/null 2>&1; then
      if nft list table inet phonecluster_usb >/dev/null 2>&1; then
        echo
        echo "nftables table inet phonecluster_usb (IPv4+IPv6): ACTIVE"
      else
        echo
        echo "nftables table inet phonecluster_usb (IPv4+IPv6): not installed (run: pc usb-hub isolate --apply)"
      fi
    fi
    if [[ -f /etc/phonecluster/usb_isolation.nft ]]; then
      echo "Persisted nftables ruleset : /etc/phonecluster/usb_isolation.nft (present)"
    fi
    if command -v iptables >/dev/null 2>&1; then
      if iptables -S PHONECLUSTER_USB_FWD >/dev/null 2>&1; then
        echo
        echo "Firewall chain PHONECLUSTER_USB_FWD: ACTIVE"
      else
        echo
        echo "Firewall chain PHONECLUSTER_USB_FWD: not installed (run setup-rndis)"
      fi
      if iptables -S PHONECLUSTER_USB_IN >/dev/null 2>&1; then
        echo "Firewall chain PHONECLUSTER_USB_IN : ACTIVE"
      fi
    fi
    if command -v ip >/dev/null 2>&1; then
      echo
      echo "Active IPv4 default & USB routes (Dual-Plane check):"
      ip -4 route show default 2>/dev/null || true
      ip -4 route show "${PREFIX}.0.0/16" 2>/dev/null || true
    fi
    ;;

  setup-adb)
    while [[ $# -gt 0 ]]; do
      case "$1" in
        -c|--config)
          [[ $# -ge 2 ]] || { echo "Error: $1 requires a path" >&2; exit 2; }
          CONFIG_PATH="$2"; shift 2 ;;
        --no-peer-mesh) PEER_MESH=0; shift ;;
        --peer-mesh) PEER_MESH=1; shift ;;
        --gateway-port)
          [[ $# -ge 2 ]] || { echo "Error: --gateway-port requires a port" >&2; exit 2; }
          GW_PORT="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
      esac
    done
    ARGS=(--config "${CONFIG_PATH}" usb-hub setup --mode adb --auto-detect --gateway-port "${GW_PORT}" --write-config)
    [[ "${PEER_MESH}" -eq 0 ]] && ARGS+=(--no-peer-mesh)
    exec python3 "${REPO_ROOT}/phonecluster_cli.py" "${ARGS[@]}"
    ;;

  setup-rndis)
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --prefix)
          [[ $# -ge 2 ]] || { echo "Error: --prefix requires a value (e.g. 10.77)" >&2; exit 2; }
          PREFIX="$2"; shift 2 ;;
        --nat-wan) NAT_WAN=1; shift ;;
        --wan-iface)
          [[ $# -ge 2 ]] || { echo "Error: --wan-iface requires an interface name" >&2; exit 2; }
          WAN_IFACE="$2"; shift 2 ;;
        --gateway-port)
          [[ $# -ge 2 ]] || { echo "Error: --gateway-port requires a port" >&2; exit 2; }
          GW_PORT="$2"; shift 2 ;;
        --dual-plane) DUAL_PLANE=1; shift ;;
        --persist) PERSIST_PHONE=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
      esac
    done
    validate_prefix "${PREFIX}"
    if [[ -n "${WAN_IFACE}" ]]; then
      validate_iface "${WAN_IFACE}"
    fi
    if [[ "${DRY_RUN}" -eq 0 && "$(id -u)" -ne 0 ]]; then
      echo "Error: setup-rndis requires root privileges (run with sudo, or pass --dry-run)." >&2
      exit 1
    fi

    # Discover USB-Ethernet interfaces sorted stably by MAC address
    IFACE_ROWS="$(python3 - "${REPO_ROOT}" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from phonecluster.usbhub import list_usb_net_interfaces
for idx, it in enumerate(list_usb_net_interfaces(include_ips=False), start=1):
    print(f"{idx}|{it['iface']}|{it['mac'] or 'unknown'}|{it['driver']}")
PY
)"
    if [[ -z "${IFACE_ROWS}" ]]; then
      echo "No USB-Ethernet / RNDIS phone interfaces found." >&2
      echo "Tip: Connect your phones to a powered USB 3.0 hub and enable USB Tethering (Android) or plug in Ubuntu Touch (usb0/rndis0 is enabled by default)." >&2
      exit 1
    fi

    CLUSTER_CIDR="${PREFIX}.0.0/16"
    if [[ ! "${GW_PORT}" =~ ^[0-9]+$ ]] || (( GW_PORT < 1 || GW_PORT > 65535 )); then
      echo "Error: Invalid --gateway-port '${GW_PORT}' (expected 1..65535)." >&2
      exit 2
    fi
    if [[ "${DRY_RUN}" -eq 0 ]] && ! command -v iptables >/dev/null 2>&1; then
      echo "Error: iptables is required to enforce USB hub air-gap isolation before enabling net.ipv4.ip_forward=1." >&2
      exit 1
    fi
    echo "=== Configuring Layer-3 USB 3.0 Hub Router (${CLUSTER_CIDR}) ==="
    run_cmd sysctl -w net.ipv4.ip_forward=1 >/dev/null

    # Create/flush dedicated firewall chains BEFORE bringing USB phone interfaces up
    if [[ "${DRY_RUN}" -eq 1 ]]; then
      echo "[dry-run] iptables -N PHONECLUSTER_USB_FWD / PHONECLUSTER_USB_IN (flush + jump from FORWARD & INPUT)"
    else
      iptables -N PHONECLUSTER_USB_FWD 2>/dev/null || true
      iptables -F PHONECLUSTER_USB_FWD
      iptables -C FORWARD -j PHONECLUSTER_USB_FWD 2>/dev/null || iptables -I FORWARD 1 -j PHONECLUSTER_USB_FWD
      iptables -N PHONECLUSTER_USB_IN 2>/dev/null || true
      iptables -F PHONECLUSTER_USB_IN
      iptables -C INPUT -j PHONECLUSTER_USB_IN 2>/dev/null || iptables -I INPUT 1 -j PHONECLUSTER_USB_IN
    fi

    while IFS='|' read -r IDX IFACE MAC DRV; do
      [[ -z "${IFACE}" ]] && continue
      validate_iface "${IFACE}"
      HOST_IP="${PREFIX}.${IDX}.1"
      PHONE_IP="${PREFIX}.${IDX}.2"
      echo "  [usb${IDX}] ${IFACE} (mac=${MAC}, driver=${DRV}) -> Host ${HOST_IP}/30 <-> Phone ${PHONE_IP}/30"
      if command -v nmcli >/dev/null 2>&1; then
        run_cmd nmcli dev set "${IFACE}" managed no 2>/dev/null || true
      fi
      # Disable IPv6 + Router Advertisements (blocks rogue RAs & fe80:: SSH) and configure rp_filter
      # (rp_filter=2 loose mode in --dual-plane avoids asymmetric drop alongside Wi-Fi data plane)
      RP_MODE=1
      [[ "${DUAL_PLANE}" -eq 1 ]] && RP_MODE=2
      run_cmd_best_effort sysctl -w "net.ipv6.conf.${IFACE}.disable_ipv6=1" "net.ipv6.conf.${IFACE}.accept_ra=0" "net.ipv4.conf.${IFACE}.rp_filter=${RP_MODE}"
      run_cmd ip addr flush dev "${IFACE}"
      run_cmd ip addr add "${HOST_IP}/30" dev "${IFACE}"
      run_cmd ip link set "${IFACE}" up

      # Per-interface anti-spoofing + host INPUT isolation (allow ESTABLISHED, ICMP, and Network Guard port only)
      if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "[dry-run] iptables -A PHONECLUSTER_USB_FWD -i ${IFACE} ! -s ${PHONE_IP}/32 -j DROP"
        echo "[dry-run] iptables -A PHONECLUSTER_USB_IN -i ${IFACE} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
        echo "[dry-run] iptables -A PHONECLUSTER_USB_IN -i ${IFACE} -s ${PHONE_IP}/32 -d ${HOST_IP}/32 -p tcp --dport ${GW_PORT} -j ACCEPT"
        echo "[dry-run] iptables -A PHONECLUSTER_USB_IN -i ${IFACE} -s ${PHONE_IP}/32 -d ${HOST_IP}/32 -p icmp -j ACCEPT"
        echo "[dry-run] iptables -A PHONECLUSTER_USB_IN -i ${IFACE} -j DROP"
      else
        iptables -A PHONECLUSTER_USB_FWD -i "${IFACE}" ! -s "${PHONE_IP}/32" -j DROP
        iptables -A PHONECLUSTER_USB_IN -i "${IFACE}" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        iptables -A PHONECLUSTER_USB_IN -i "${IFACE}" -s "${PHONE_IP}/32" -d "${HOST_IP}/32" -p tcp --dport "${GW_PORT}" -j ACCEPT
        iptables -A PHONECLUSTER_USB_IN -i "${IFACE}" -s "${PHONE_IP}/32" -d "${HOST_IP}/32" -p icmp -j ACCEPT
        iptables -A PHONECLUSTER_USB_IN -i "${IFACE}" -j DROP
      fi
    done <<< "${IFACE_ROWS}"

    if [[ "${DRY_RUN}" -eq 1 ]]; then
      echo "[dry-run] iptables -A PHONECLUSTER_USB_FWD -s ${CLUSTER_CIDR} -d ${CLUSTER_CIDR} -j ACCEPT"
    else
      iptables -A PHONECLUSTER_USB_FWD -s "${CLUSTER_CIDR}" -d "${CLUSTER_CIDR}" -j ACCEPT
    fi
    if [[ "${NAT_WAN}" -eq 1 ]]; then
      if [[ -z "${WAN_IFACE}" ]]; then
        WAN_IFACE="$(ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)"
      fi
      if [[ -n "${WAN_IFACE}" ]]; then
        validate_iface "${WAN_IFACE}"
        echo "  Enabling optional WAN NAT via ${WAN_IFACE} for ${CLUSTER_CIDR} (private RFC1918/LAN targets still blocked)..."
        if [[ "${DRY_RUN}" -eq 1 ]]; then
          echo "[dry-run] iptables -t nat -A POSTROUTING -s ${CLUSTER_CIDR} -o ${WAN_IFACE} -j MASQUERADE"
          for PRIV_NET in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10; do
            echo "[dry-run] iptables -A PHONECLUSTER_USB_FWD -s ${CLUSTER_CIDR} -d ${PRIV_NET} -o ${WAN_IFACE} -j DROP"
          done
          echo "[dry-run] iptables -A PHONECLUSTER_USB_FWD -s ${CLUSTER_CIDR} -o ${WAN_IFACE} -j ACCEPT"
          echo "[dry-run] iptables -A PHONECLUSTER_USB_FWD -i ${WAN_IFACE} -d ${CLUSTER_CIDR} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
          echo "[dry-run] iptables -A PHONECLUSTER_USB_FWD -s ${CLUSTER_CIDR} ! -d ${CLUSTER_CIDR} -j DROP"
        else
          iptables -t nat -C POSTROUTING -s "${CLUSTER_CIDR}" -o "${WAN_IFACE}" -j MASQUERADE 2>/dev/null \
            || iptables -t nat -A POSTROUTING -s "${CLUSTER_CIDR}" -o "${WAN_IFACE}" -j MASQUERADE
          for PRIV_NET in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10; do
            iptables -A PHONECLUSTER_USB_FWD -s "${CLUSTER_CIDR}" -d "${PRIV_NET}" -o "${WAN_IFACE}" -j DROP
          done
          iptables -A PHONECLUSTER_USB_FWD -s "${CLUSTER_CIDR}" -o "${WAN_IFACE}" -j ACCEPT
          iptables -A PHONECLUSTER_USB_FWD -i "${WAN_IFACE}" -d "${CLUSTER_CIDR}" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
          iptables -A PHONECLUSTER_USB_FWD -s "${CLUSTER_CIDR}" ! -d "${CLUSTER_CIDR}" -j DROP
        fi
      else
        echo "Warning: Could not detect default WAN interface; keeping strict air-gap (pass --wan-iface <if>)." >&2
        if [[ "${DRY_RUN}" -eq 0 ]]; then
          iptables -A PHONECLUSTER_USB_FWD -s "${CLUSTER_CIDR}" ! -d "${CLUSTER_CIDR}" -j DROP
        fi
      fi
    else
      if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "[dry-run] iptables -A PHONECLUSTER_USB_FWD -s ${CLUSTER_CIDR} ! -d ${CLUSTER_CIDR} -j DROP"
      else
        iptables -A PHONECLUSTER_USB_FWD -s "${CLUSTER_CIDR}" ! -d "${CLUSTER_CIDR}" -j DROP
      fi
      echo "  WAN & LAN isolation enforced: Phones can talk to each other (${CLUSTER_CIDR}) and Master Gateway (:${GW_PORT}) ONLY."
    fi

    # Reapply persisted dedicated nftables isolation table if present
    if command -v nft >/dev/null 2>&1 && [[ -f /etc/phonecluster/usb_isolation.nft ]]; then
      run_cmd_best_effort nft -f /etc/phonecluster/usb_isolation.nft
    fi

    echo
    echo "Next: Run the matching phone-side command on each Ubuntu Touch / Linux phone:"
    DP_FLAG=""
    [[ "${DUAL_PLANE}" -eq 1 ]] && DP_FLAG=" --dual-plane"
    while IFS='|' read -r IDX IFACE MAC DRV; do
      [[ -z "${IFACE}" ]] && continue
      echo "  Phone ${IDX} (${IFACE}, mac=${MAC}):  sudo bash ~/phonecluster/scripts/07_usb_hub_router.sh phone-setup ${IDX} --prefix ${PREFIX}${DP_FLAG}"
    done <<< "${IFACE_ROWS}"
    echo
    echo "Then save all USB phones into config/cluster.json with:"
    if [[ "${DUAL_PLANE}" -eq 1 ]]; then
      echo "  pc usb-hub setup --mode rndis --subnet-prefix ${PREFIX} --write-config"
      echo "  pc transport mode dual_plane"
      echo "  # Pair each phone's Wi-Fi data IP with its USB control IP:"
      echo "  pc transport set-node usb1 --usb-host ${PREFIX}.1.2 --wifi-host <PHONE_WIFI_IP>"
    else
      echo "  pc usb-hub setup --mode rndis --subnet-prefix ${PREFIX} --write-config"
    fi
    ;;

  phone-setup)
    [[ $# -ge 1 ]] || { echo "Error: phone-setup requires a phone index (1..62)" >&2; usage; exit 2; }
    IDX="$1"; shift
    if [[ ! "${IDX}" =~ ^[0-9]+$ ]] || (( IDX < 1 || IDX > 62 )); then
      echo "Error: phone index must be an integer between 1 and 62 (got '${IDX}')." >&2
      exit 2
    fi
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --prefix)
          [[ $# -ge 2 ]] || { echo "Error: --prefix requires a value" >&2; exit 2; }
          PREFIX="$2"; shift 2 ;;
        --iface)
          [[ $# -ge 2 ]] || { echo "Error: --iface requires an interface name" >&2; exit 2; }
          PHONE_IFACE="$2"; shift 2 ;;
        --dual-plane) DUAL_PLANE=1; shift ;;
        --persist) PERSIST_PHONE=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
      esac
    done
    validate_prefix "${PREFIX}"
    if [[ "${DRY_RUN}" -eq 0 && "$(id -u)" -ne 0 ]]; then
      echo "Error: phone-setup requires root privileges (run with sudo, or pass --dry-run)." >&2
      exit 1
    fi

    if [[ "${PHONE_IFACE}" == "auto" ]]; then
      for CAND in rndis0 usb0 ncm0; do
        if [[ -d "/sys/class/net/${CAND}" ]]; then
          PHONE_IFACE="${CAND}"
          break
        fi
      done
    fi
    if [[ "${PHONE_IFACE}" == "auto" ]]; then
      echo "Error: Could not find rndis0/usb0/ncm0 gadget interface on this phone (pass --iface <name>)." >&2
      exit 1
    fi
    validate_iface "${PHONE_IFACE}"

    HOST_IP="${PREFIX}.${IDX}.1"
    PHONE_IP="${PREFIX}.${IDX}.2"
    CLUSTER_CIDR="${PREFIX}.0.0/16"

    echo "=== Configuring Phone #${IDX} on ${PHONE_IFACE} (${PHONE_IP}/30 -> Hub ${HOST_IP}) ==="
    if command -v nmcli >/dev/null 2>&1; then
      run_cmd nmcli dev set "${PHONE_IFACE}" managed no 2>/dev/null || true
    fi
    run_cmd ip addr flush dev "${PHONE_IFACE}"
    run_cmd ip addr add "${PHONE_IP}/30" dev "${PHONE_IFACE}"
    run_cmd ip link set "${PHONE_IFACE}" up
    if [[ "${DUAL_PLANE}" -eq 1 ]]; then
      # Dual-Plane Split: strictly scope USB (${PHONE_IFACE}) to ${CLUSTER_CIDR} ONLY.
      # NEVER add or replace a default (0.0.0.0/0) route on rndis0/usb0/ncm0, and strip any
      # stale DHCP/netd default route bound to ${PHONE_IFACE} so wlan0 stays the default gateway.
      run_cmd_best_effort sysctl -w "net.ipv4.conf.all.rp_filter=2" "net.ipv4.conf.${PHONE_IFACE}.rp_filter=2"
      run_cmd_best_effort ip route del default dev "${PHONE_IFACE}"
      run_cmd ip route replace "${CLUSTER_CIDR}" via "${HOST_IP}" dev "${PHONE_IFACE}" src "${PHONE_IP}" metric 200
      if [[ -d /data/adb || -x /system/bin/svc ]]; then
        run_cmd_best_effort ip rule del to "${CLUSTER_CIDR}"
        run_cmd_best_effort ip rule add to "${CLUSTER_CIDR}" lookup main pref 5000
      fi
      WIFI_IP="$(ip -4 -o addr show 2>/dev/null | awk '$2 ~ /^wl/ {sub(/\/.*/, "", $4); print $4; exit}' || true)"
      echo "Ready (Dual-Plane Split)!"
      echo "  USB Control Plane : ${PHONE_IP}/30 on ${PHONE_IFACE} (strictly scoped route ${CLUSTER_CIDR} via ${HOST_IP} src ${PHONE_IP})"
      echo "  Wi-Fi Data Plane  : ${WIFI_IP:-<not connected yet>} (wlan0 0.0.0.0/0 default gateway preserved)"
      if [[ -n "${WIFI_IP}" ]]; then
        echo "  Register on Master: pc transport set-node usb${IDX} --usb-host ${PHONE_IP} --wifi-host ${WIFI_IP}"
      fi
    else
      run_cmd ip route replace "${CLUSTER_CIDR}" via "${HOST_IP}" dev "${PHONE_IFACE}" src "${PHONE_IP}"
      if [[ -d /data/adb || -x /system/bin/svc ]]; then
        run_cmd_best_effort ip rule del to "${CLUSTER_CIDR}"
        run_cmd_best_effort ip rule add to "${CLUSTER_CIDR}" lookup main pref 5000
      fi
      echo "Ready! This phone is ${PHONE_IP} and can reach Master (${HOST_IP}) and all sibling USB phones (${CLUSTER_CIDR}) with Wi-Fi OFF."
    fi

    if [[ "${PERSIST_PHONE}" -eq 1 ]]; then
      RECON_PATH="/usr/local/libexec/phonecluster-usb-phone-reconcile.sh"
      [[ -d "/data/adb/service.d" ]] && RECON_PATH="/data/local/phonecluster-usb-phone-reconcile.sh"
      ROUTE_METRIC=""
      RP_VAL="1"
      STRIP_USB_DEFAULT=""
      if [[ "${DUAL_PLANE}" -eq 1 ]]; then
        ROUTE_METRIC=" metric 200"
        RP_VAL="2"
        STRIP_USB_DEFAULT='      ip route del default dev "${c}" 2>/dev/null || true'
      fi
      RECON_BODY="#!/bin/sh
set -eu
PHONE_IP='${PHONE_IP}'
HOST_IP='${HOST_IP}'
CLUSTER_CIDR='${CLUSTER_CIDR}'
apply_once() {
  for c in rndis0 usb0 ncm0; do
    if [ -d \"/sys/class/net/\${c}\" ]; then
      case \"\$(ip -4 -o addr show dev \"\${c}\" 2>/dev/null)\" in
        *\"\${PHONE_IP}/30\"*) ;;
        *)
          command -v nmcli >/dev/null 2>&1 && nmcli dev set \"\${c}\" managed no >/dev/null 2>&1 || true
          ip addr flush dev \"\${c}\" 2>/dev/null || true
          ip addr add \"\${PHONE_IP}/30\" dev \"\${c}\" 2>/dev/null || true
          ip link set \"\${c}\" up 2>/dev/null || true
          ;;
      esac
      V=''; read -r V 2>/dev/null < \"/proc/sys/net/ipv4/conf/\${c}/rp_filter\" || true
      [ \"\$V\" = '${RP_VAL}' ] || sysctl -w \"net.ipv4.conf.\${c}.rp_filter=${RP_VAL}\" >/dev/null 2>&1 || true
${STRIP_USB_DEFAULT}
      ip route replace \"\${CLUSTER_CIDR}\" via \"\${HOST_IP}\" dev \"\${c}\" src \"\${PHONE_IP}\"${ROUTE_METRIC} 2>/dev/null || true
      if [ -d /data/adb ] || [ -x /system/bin/svc ]; then
        ip rule del to \"\${CLUSTER_CIDR}\" 2>/dev/null || true
        ip rule add to \"\${CLUSTER_CIDR}\" lookup main pref 5000 2>/dev/null || true
      fi
      break
    fi
  done
}
if [ \"\${1:-}\" = '--watch' ]; then
  while true; do apply_once; sleep 5; done
elif [ \"\${1:-}\" = '--now' ]; then
  apply_once
else
  apply_once
fi
"
      if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "[dry-run] Would install persistent phone-side /30 reconciler at ${RECON_PATH}"
      else
        mkdir -p "$(dirname "${RECON_PATH}")"
        printf '%s' "${RECON_BODY}" > "${RECON_PATH}"
        chmod 0755 "${RECON_PATH}"
        if [[ -d "/data/adb/service.d" ]]; then
          MAGISK_STRIP_DEFAULT=""
          if [[ "${DUAL_PLANE}" -eq 1 ]]; then
            MAGISK_STRIP_DEFAULT="  /system/bin/ip route del default dev rndis0 2>/dev/null || true"
          fi
          cat > /data/adb/service.d/99-phonecluster-usb.sh <<MAGISK_EOF
#!/system/bin/sh
# /data/adb/service.d/99-phonecluster-usb.sh
export PATH=/system/bin:/system/xbin:/vendor/bin:\$PATH
LOG_FILE="/data/local/tmp/pc-usb-boot.log"
log_step() {
  ts="\$(date '+%Y-%m-%dT%H:%M:%S' 2>/dev/null || echo 'boot')"
  printf '%s [pc-usb] %s\n' "\$ts" "\$1" >> "\$LOG_FILE" 2>/dev/null || true
}
apply_usb_net() {
  if [ ! -d /sys/class/net/rndis0 ]; then
    /system/bin/svc usb setFunctions rndis >> "\$LOG_FILE" 2>&1 || true
    tries=0
    while [ ! -d /sys/class/net/rndis0 ] && [ "\$tries" -lt 15 ]; do
      sleep 1
      tries=\$((tries + 1))
    done
  fi
  [ -d /sys/class/net/rndis0 ] || return 1
  /system/bin/ip addr flush dev rndis0 2>/dev/null || true
  /system/bin/ip addr add ${PHONE_IP}/30 dev rndis0 2>/dev/null || true
  /system/bin/ip link set rndis0 up 2>/dev/null || true
  sysctl -w net.ipv4.conf.rndis0.rp_filter=${RP_VAL} >/dev/null 2>&1 || true
${MAGISK_STRIP_DEFAULT}
  /system/bin/ip route replace ${CLUSTER_CIDR} via ${HOST_IP} dev rndis0 src ${PHONE_IP}${ROUTE_METRIC} 2>/dev/null || true
  /system/bin/ip rule del to ${CLUSTER_CIDR} 2>/dev/null || true
  /system/bin/ip rule add to ${CLUSTER_CIDR} lookup main pref 5000 2>/dev/null || true
  log_step "Configured rndis0=${PHONE_IP}/30 route=${CLUSTER_CIDR} via ${HOST_IP}${ROUTE_METRIC} (pref 5000, rp_filter=${RP_VAL})"
}
if [ "\${1:-}" = "--now" ]; then
  apply_usb_net
  exit \$?
fi
(
  log_step "Boot script started; waiting for sys.boot_completed=1"
  w=0
  while [ "\$(getprop sys.boot_completed 2>/dev/null)" != "1" ] && [ "\$w" -lt 120 ]; do
    sleep 2
    w=\$((w + 2))
  done
  sleep 10
  apply_usb_net || true
  sleep 20
  apply_usb_net || true
) >/dev/null 2>&1 &
MAGISK_EOF
          chmod 0755 /data/adb/service.d/99-phonecluster-usb.sh
          echo "Installed Tier 2 Magisk boot reconciler: /data/adb/service.d/99-phonecluster-usb.sh"
        elif [[ -d "/etc/udev/rules.d" ]]; then
          {
            printf 'ACTION=="add", SUBSYSTEM=="net", KERNEL=="rndis0|usb0|ncm0", RUN+="%s"\n' "${RECON_PATH}"
            printf 'ACTION=="change", SUBSYSTEM=="net", KERNEL=="rndis0|usb0|ncm0", RUN+="%s"\n' "${RECON_PATH}"
            printf 'ACTION=="move", SUBSYSTEM=="net", KERNEL=="rndis0|usb0|ncm0", RUN+="%s"\n' "${RECON_PATH}"
          } > /etc/udev/rules.d/85-phonecluster-phone-usb.rules
          udevadm control --reload-rules >/dev/null 2>&1 || true
          echo "Installed Ubuntu Touch / Linux persistent USB /30 udev hook: /etc/udev/rules.d/85-phonecluster-phone-usb.rules"
        fi
      fi
    fi
    ;;

  teardown)
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --prefix)
          [[ $# -ge 2 ]] || { echo "Error: --prefix requires a value" >&2; exit 2; }
          PREFIX="$2"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
      esac
    done
    validate_prefix "${PREFIX}"
    if [[ "${DRY_RUN}" -eq 0 && "$(id -u)" -ne 0 ]]; then
      echo "Error: teardown requires root privileges (run with sudo, or pass --dry-run)." >&2
      exit 1
    fi
    CLUSTER_CIDR="${PREFIX}.0.0/16"
    if command -v nft >/dev/null 2>&1; then
      if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "[dry-run] nft delete table inet phonecluster_usb"
      else
        nft delete table inet phonecluster_usb 2>/dev/null || true
      fi
    fi
    if command -v iptables >/dev/null 2>&1; then
      if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "[dry-run] iptables -D FORWARD -j PHONECLUSTER_USB_FWD; iptables -F/X PHONECLUSTER_USB_FWD"
        echo "[dry-run] iptables -D INPUT -j PHONECLUSTER_USB_IN; iptables -F/X PHONECLUSTER_USB_IN"
        echo "[dry-run] iptables -t nat -D POSTROUTING -s ${CLUSTER_CIDR} -j MASQUERADE (all matching)"
      else
        iptables -D FORWARD -j PHONECLUSTER_USB_FWD 2>/dev/null || true
        iptables -F PHONECLUSTER_USB_FWD 2>/dev/null || true
        iptables -X PHONECLUSTER_USB_FWD 2>/dev/null || true
        iptables -D INPUT -j PHONECLUSTER_USB_IN 2>/dev/null || true
        iptables -F PHONECLUSTER_USB_IN 2>/dev/null || true
        iptables -X PHONECLUSTER_USB_IN 2>/dev/null || true
        iptables -D FORWARD -s "${CLUSTER_CIDR}" -d "${CLUSTER_CIDR}" -j ACCEPT 2>/dev/null || true
        iptables -D FORWARD -s "${CLUSTER_CIDR}" ! -d "${CLUSTER_CIDR}" -j DROP 2>/dev/null || true
        while iptables -t nat -S POSTROUTING 2>/dev/null | grep -Fq -- "-s ${CLUSTER_CIDR} "; do
          RULE="$(iptables -t nat -S POSTROUTING | grep -Fm 1 -- "-s ${CLUSTER_CIDR} " | sed 's/^-A /-D /')"
          [[ -n "${RULE}" ]] || break
          # shellcheck disable=SC2086
          iptables -t nat ${RULE} 2>/dev/null || break
        done
      fi
    fi
    echo "Removed USB hub forwarding, input, and NAT rules for ${CLUSTER_CIDR}."
    ;;

  help|-h|--help)
    usage
    ;;

  *)
    echo "Error: Unknown subcommand '${CMD}'." >&2
    usage >&2
    exit 2
    ;;
esac
