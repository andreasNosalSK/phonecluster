#!/usr/bin/env bash
# install_tier2_boot_hook.sh — Idempotent Magisk boot hook generator for rooted LineageOS/Android Tier 2 nodes.
# Writes /data/adb/service.d/99-phonecluster-supervisor.sh so the Debian 13 chroot mounts
# and the PhoneCluster Worker + Service Supervisor auto-start cleanly on reboot.
set -euo pipefail

HOOK_PATH="/data/adb/service.d/99-phonecluster-supervisor.sh"
CHROOT_DIR="/data/local/linux/debian13"
NODE_ID="node1"
CONFIG_PATH="/root/phonecluster/config/cluster.json"
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: su -c "bash scripts/install_tier2_boot_hook.sh [options]"

Options:
  --hook-path <path>    Destination boot hook path (default: /data/adb/service.d/99-phonecluster-supervisor.sh)
  --chroot-dir <path>   Debian 13 chroot root directory (default: /data/local/linux/debian13)
  --node-id <id>        Worker node ID (default: node1)
  --config <path>       Config path inside chroot (default: /root/phonecluster/config/cluster.json)
  --dry-run             Print generated boot hook without writing
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --hook-path)
      [[ $# -ge 2 ]] || { echo "Error: --hook-path requires a value" >&2; exit 2; }
      HOOK_PATH="$2"; shift 2 ;;
    --chroot-dir)
      [[ $# -ge 2 ]] || { echo "Error: --chroot-dir requires a value" >&2; exit 2; }
      CHROOT_DIR="$2"; shift 2 ;;
    --node-id)
      [[ $# -ge 2 ]] || { echo "Error: --node-id requires a value" >&2; exit 2; }
      NODE_ID="$2"; shift 2 ;;
    --config)
      [[ $# -ge 2 ]] || { echo "Error: --config requires a value" >&2; exit 2; }
      CONFIG_PATH="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

for P in "${HOOK_PATH}" "${CHROOT_DIR}" "${CONFIG_PATH}"; do
  if [[ -z "${P}" || "${P}" == "/" || "${P}" != /* || "${P}" == *".."* || "${P}" == *$'\n'* || "${P}" == *'"'* || "${P}" == *'$'* || "${P}" == *'`'* ]]; then
    echo "Error: Unsafe path '${P}'" >&2
    exit 2
  fi
done
if [[ ! "${NODE_ID}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$ ]]; then
  echo "Error: Invalid --node-id '${NODE_ID}'" >&2
  exit 2
fi

HOOK_CONTENT="$(cat <<EOF
#!/system/bin/sh
# PhoneCluster Tier 2 Debian 13 Boot Hook (auto-starts worker + supervised services)
# Managed by PhoneCluster scripts/install_tier2_boot_hook.sh

until [ "\$(getprop sys.boot_completed)" = "1" ]; do
  sleep 2
done
sleep 5

CHROOT="${CHROOT_DIR}"
[ -d "\${CHROOT}/etc" ] || exit 0

mkdir -p "\${CHROOT}/proc" "\${CHROOT}/sys" "\${CHROOT}/dev"
mountpoint -q "\${CHROOT}/proc" 2>/dev/null || mount -t proc proc "\${CHROOT}/proc"
mountpoint -q "\${CHROOT}/sys"  2>/dev/null || mount -t sysfs sysfs "\${CHROOT}/sys"
mountpoint -q "\${CHROOT}/dev"  2>/dev/null || mount -o bind /dev "\${CHROOT}/dev"
mkdir -p "\${CHROOT}/dev/pts" "\${CHROOT}/dev/shm"
mountpoint -q "\${CHROOT}/dev/pts" 2>/dev/null || mount -t devpts devpts "\${CHROOT}/dev/pts"
mountpoint -q "\${CHROOT}/dev/shm" 2>/dev/null || mount -t tmpfs -o size=256M tmpfs "\${CHROOT}/dev/shm" 2>/dev/null || true

chroot "\${CHROOT}" /usr/bin/env -i \\
  HOME=/root \\
  PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \\
  /bin/bash -lc "nohup python3 -m phonecluster.cli --config '${CONFIG_PATH}' worker --node-id '${NODE_ID}' >> /root/.phonecluster/worker-boot.log 2>&1 &"
EOF
)"

if [[ "${DRY_RUN}" -eq 1 ]]; then
  printf '%s\n' "${HOOK_CONTENT}"
  exit 0
fi

mkdir -p "$(dirname "${HOOK_PATH}")"
TMP_FILE="${HOOK_PATH}.tmp.$$"
trap 'rm -f "${TMP_FILE}"' EXIT
printf '%s\n' "${HOOK_CONTENT}" > "${TMP_FILE}"
chmod 0755 "${TMP_FILE}"
mv -f "${TMP_FILE}" "${HOOK_PATH}"
trap - EXIT
echo "Installed idempotent Tier 2 Magisk boot hook at ${HOOK_PATH}."
