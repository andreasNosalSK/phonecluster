#!/usr/bin/env bash
# 04_debian13_chroot_setup.sh — Tier 2 Upgrade Path (Rooted Phone -> Native Debian 13 ARM64 chroot).
#
# Why Debian 13 chroot instead of Termux proot-distro?
#   - Full standard glibc Debian 13 (Trixie) ARM64 (`apt`, Python wheels, Home Assistant Core venv,
#     Nomad, Slurm, distcc, OpenMPI, AdGuard Home on port 53, Tailscale/WireGuard)
#   - Native Linux syscall speed (no ptrace() overhead)
#   - Runs on the stock Android 4.14 kernel (NO custom kernel compilation needed)
#
# Note on Native Docker / Home Assistant Container:
#   - Stock Android 4.14 MediaTek kernels omit Linux namespaces/cgroups/OverlayFS required by Docker.
#   - For native Docker, upgrade to Tier 3 (custom-compiled 4.14 kernel + Droidspaces using sparse
#     ext4 rootfs images with Debian 13 or Alpine OpenRC — see README.md).
set -euo pipefail

CHROOT_DIR="/data/local/linux/debian13"
CHECK_ONLY=0
ROOTFS_URL=""

usage() {
  cat <<'EOF'
Usage: su -mm -c "bash scripts/04_debian13_chroot_setup.sh [options]"

Options:
  --check-only        Check root, kernel, ACC battery limiter, and Docker/namespace support without modifying anything
  --dir <path>        Chroot destination directory (default: /data/local/linux/debian13)
  --rootfs-url <url>  Direct URL to a Debian 13 (trixie) arm64 rootfs.tar.xz tarball
                      (if omitted, fetches latest index from images.linuxcontainers.org)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check-only) CHECK_ONLY=1; shift ;;
    --dir)
      [[ $# -ge 2 ]] || { echo "Error: --dir requires a path" >&2; usage; exit 2; }
      CHROOT_DIR="$2"; shift 2 ;;
    --rootfs-url)
      [[ $# -ge 2 ]] || { echo "Error: --rootfs-url requires an https:// URL" >&2; usage; exit 2; }
      ROOTFS_URL="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ -z "${CHROOT_DIR}" || "${CHROOT_DIR}" == "/" || "${CHROOT_DIR}" != /* || "${CHROOT_DIR}" == *$'\n'* || "${CHROOT_DIR}" == *'"'* || "${CHROOT_DIR}" == *'$'* || "${CHROOT_DIR}" == *'`'* || "${CHROOT_DIR}" == *'\'* ]]; then
  echo "Error: Invalid --dir '${CHROOT_DIR}' (must be a safe absolute path and not '/')." >&2
  exit 2
fi

if [[ -n "${ROOTFS_URL}" && ! "${ROOTFS_URL}" =~ ^https?:// ]]; then
  echo "Error: --rootfs-url must start with https:// or http://" >&2
  exit 2
fi

echo "=== Debian 13 (Trixie) ARM64 Chroot Pre-Flight Check ==="
echo "Kernel  : $(uname -a)"
echo "Arch    : $(uname -m)"
echo "UID     : $(id -u)"

if command -v acc >/dev/null 2>&1; then
  echo "ACC     : INSTALLED (recommended 24/7 limit: acc -s pc=60 rc=55 mcv=3900 mcc=500)"
else
  echo "ACC     : NOT FOUND — WARNING: Install vr-25/acc Magisk module before running rooted 24/7!"
fi

if [[ -f /proc/config.gz ]]; then
  echo -n "Namespaces (Docker Tier 3 check): "
  KCFG="$(zcat /proc/config.gz 2>/dev/null || true)"
  if [[ "${KCFG}" == *"CONFIG_PID_NS=y"* && "${KCFG}" == *"CONFIG_NET_NS=y"* ]]; then
    echo "ENABLED (kernel supports Droidspaces/Docker!)"
  else
    echo "DISABLED (stock kernel — Tier 2 Debian 13 chroot works great; Docker requires Tier 3 custom kernel)"
  fi
fi

if [[ "${CHECK_ONLY}" -eq 1 ]]; then
  exit 0
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Error: Root access is required for native chroot. Run inside: su -mm" >&2
  exit 1
fi

if [[ "$(uname -m)" != "aarch64" ]]; then
  echo "Error: Expected aarch64 (ARM64) device, found '$(uname -m)'." >&2
  exit 1
fi

mkdir -p "${CHROOT_DIR}" /data/local/linux

# The download keeps its place when Wi-Fi drops or the phone goes off, and is deleted once Debian is unpacked.
ROOTFS="/data/local/linux/debian13-rootfs.tar.xz"
ROOTFS_PART="${ROOTFS}.part"
ROOTFS_FROM="${ROOTFS}.url"  # the address the two files above belong to

# When the computer that started this script gives up waiting, the script itself may still be at work.
SETUP_PID="/data/local/linux/debian13-setup.pid"
OTHER="$(cat "${SETUP_PID}" 2>/dev/null || true)"
if [[ "${OTHER}" =~ ^[0-9]+$ && "${OTHER}" != "$$" ]] \
    && { tr '\0' ' ' < "/proc/${OTHER}/cmdline"; } 2>/dev/null | grep -q "04_debian13_chroot_setup"; then
  echo "Error: an earlier start of this setup is still working (process ${OTHER}). Wait a few minutes, then run it again." >&2
  exit 1
fi
echo "$$" > "${SETUP_PID}"
trap 'rm -f "${SETUP_PID}"' EXIT

# Sets ROOTFS_URL to the newest Debian image, or to the one whose download has begun if it is still offered.
choose_rootfs() {
  local base="https://images.linuxcontainers.org/images/debian/trixie/arm64/default/" builds begun build
  echo "Resolving latest Debian 13 (trixie) arm64 rootfs from images.linuxcontainers.org..."
  builds="$(curl -fsSL --connect-timeout 20 --max-time 60 "${base}" | grep -oE '[0-9]{8}_[0-9]{2}:[0-9]{2}/' | sort -u || true)"
  if [[ -z "${builds}" ]]; then
    echo "Error: could not read the list of Debian images. Check the internet connection and run this again," >&2
    echo "  or pass --rootfs-url <address of a rootfs.tar.xz>." >&2
    exit 1
  fi
  begun="$(cat "${ROOTFS_FROM}" 2>/dev/null || true)"
  build="$(tail -n 1 <<<"${builds}")"
  if [[ "${begun}" == "${base}"*"rootfs.tar.xz" ]] && grep -qxF "$(basename "$(dirname "${begun}")")/" <<<"${builds}"; then
    build="$(basename "$(dirname "${begun}")")/"
  fi
  ROOTFS_URL="${base}${build}rootfs.tar.xz"
  ROOTFS_SHA="$(curl -fsSL --connect-timeout 20 --max-time 60 "${base}${build}SHA256SUMS" | awk '$2 == "rootfs.tar.xz" {print $1; exit}' || true)"
  if [[ ! "${ROOTFS_SHA}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Error: could not read the checksum of the Debian image. Check the internet connection and run this again." >&2
    exit 1
  fi
}

download_rootfs() {
  local rc=0 try had_part show=(-sS)
  if [[ "$(cat "${ROOTFS_FROM}" 2>/dev/null || true)" != "${ROOTFS_URL}" ]]; then
    rm -f "${ROOTFS}" "${ROOTFS_PART}"
    printf '%s\n' "${ROOTFS_URL}" > "${ROOTFS_FROM}"
  fi
  if [[ -s "${ROOTFS}" ]]; then
    echo "Using the Debian image that is already downloaded."
    return 0
  fi
  if [[ -s "${ROOTFS_PART}" ]]; then
    echo "Continuing the download of ${ROOTFS_URL} ($(( $(wc -c < "${ROOTFS_PART}") / 1000000 )) MB are already here)..."
  else
    echo "Downloading ${ROOTFS_URL} (usually about 90 MB, which can take some minutes)..."
  fi
  if [[ -t 2 ]]; then show=(--progress-bar); fi
  for try in 1 2 3 4 5; do
    rc=0 had_part=0
    [[ ! -s "${ROOTFS_PART}" ]] || had_part=1
    # Gives up a connection on which nothing arrives for 30 seconds; the next one goes on from there.
    curl -fL "${show[@]}" --connect-timeout 20 --speed-limit 1 --speed-time 30 -C - -o "${ROOTFS_PART}" -- "${ROOTFS_URL}" || rc=$?
    case "${rc}" in
      0) sync; mv -f "${ROOTFS_PART}" "${ROOTFS}"; return 0 ;;
      22|33|36)  # refused: there is no such file, or this server cannot continue a download, so start anew
        rm -f "${ROOTFS_PART}"
        [[ "${had_part}" -eq 1 ]] || break ;;
    esac
    if [[ "${try}" -lt 5 ]]; then
      echo "  The download stopped (curl error ${rc}). Trying again in 5 seconds..."
      sleep 5
    fi
  done
  echo "Error: the Debian image could not be downloaded. Check the internet connection and run this again:" >&2
  echo "  it continues where it stopped." >&2
  exit 1
}

# Exists while Debian is being unpacked. If that was cut off, "etc" is there but the rest may be missing.
UNPACKING="${CHROOT_DIR}/.phonecluster-unpacking"
if [[ ! -d "${CHROOT_DIR}/etc" || -e "${UNPACKING}" ]]; then
  ROOTFS_SHA=""
  for TOOL in curl tar xz sha256sum; do
    command -v "${TOOL}" >/dev/null 2>&1 || {
      echo "Error: '${TOOL}' is missing. In Termux, run: pkg install curl tar xz-utils coreutils   then run this again." >&2
      exit 1
    }
  done
  [[ -n "${ROOTFS_URL}" ]] || choose_rootfs
  download_rootfs
  if [[ -n "${ROOTFS_SHA}" ]]; then
    echo "Checking the download..."
    if [[ "$(sha256sum < "${ROOTFS}" | cut -d' ' -f1)" != "${ROOTFS_SHA}" ]]; then
      rm -f "${ROOTFS}"
      echo "Error: the downloaded Debian image is damaged and was deleted. Run this again to download it anew." >&2
      exit 1
    fi
  fi
  echo "Extracting Debian 13 rootfs into ${CHROOT_DIR} (some minutes on an older phone)..."
  touch "${UNPACKING}"
  if ! tar --numeric-owner -xJf "${ROOTFS}" -C "${CHROOT_DIR}"; then
    if xz -t "${ROOTFS}" 2>/dev/null; then
      echo "Error: Debian could not be unpacked. Free some storage and run this again; the download is kept." >&2
    else
      rm -f "${ROOTFS}"
      echo "Error: the downloaded Debian image is damaged and was deleted. Run this again to download it anew." >&2
    fi
    exit 1
  fi
  # Every phone that uses this image would get the same ones, and could then pose as the others.
  rm -f "${CHROOT_DIR}"/etc/ssh/ssh_host_* "${CHROOT_DIR}/etc/machine-id"
  sync
  rm -f "${UNPACKING}" "${ROOTFS}" "${ROOTFS_FROM}"
fi

if [[ ! -s "${CHROOT_DIR}/etc/machine-id" ]]; then
  tr -d '-' < /proc/sys/kernel/random/uuid > "${CHROOT_DIR}/etc/.machine-id.new"
  chmod 444 "${CHROOT_DIR}/etc/.machine-id.new"
  mv -f "${CHROOT_DIR}/etc/.machine-id.new" "${CHROOT_DIR}/etc/machine-id"
fi

# Basic DNS & Android group compatibility inside Debian chroot (unlink symlinked resolv.conf first!)
rm -f "${CHROOT_DIR}/etc/resolv.conf"
printf "nameserver 1.1.1.1\nnameserver 8.8.8.8\n" > "${CHROOT_DIR}/etc/resolv.conf"
grep -q "^aid_inet:" "${CHROOT_DIR}/etc/group" || echo "aid_inet:x:3003:root,_apt" >> "${CHROOT_DIR}/etc/group"
grep -q "^aid_net_raw:" "${CHROOT_DIR}/etc/group" || echo "aid_net_raw:x:3004:root,_apt" >> "${CHROOT_DIR}/etc/group"
mkdir -p "${CHROOT_DIR}/etc/apt/apt.conf.d"
printf 'APT::Sandbox::User "root";\n' > "${CHROOT_DIR}/etc/apt/apt.conf.d/99-android-net"

# Create mount + enter helper scripts (create dev/pts & dev/shm AFTER bind-mounting /dev since Android /dev lacks /dev/shm!)
cat > /data/local/linux/mount_debian13.sh <<EOF
#!/system/bin/sh
set -e
CHROOT="${CHROOT_DIR}"
mkdir -p "\${CHROOT}/proc" "\${CHROOT}/sys" "\${CHROOT}/dev"
mountpoint -q "\${CHROOT}/proc"    || mount -t proc proc "\${CHROOT}/proc"
mountpoint -q "\${CHROOT}/sys"     || mount -t sysfs sysfs "\${CHROOT}/sys"
mountpoint -q "\${CHROOT}/dev"     || mount -o bind /dev "\${CHROOT}/dev"
mkdir -p "\${CHROOT}/dev/pts" "\${CHROOT}/dev/shm"
mountpoint -q "\${CHROOT}/dev/pts" || mount -t devpts devpts "\${CHROOT}/dev/pts"
mountpoint -q "\${CHROOT}/dev/shm" || mount -t tmpfs -o size=256M tmpfs "\${CHROOT}/dev/shm"
# An image that came with an SSH server: this phone's own keys, before anybody can start it (does nothing if they exist).
[ ! -x "\${CHROOT}/usr/sbin/sshd" ] || PATH=/usr/sbin:/usr/bin:/sbin:/bin:\$PATH chroot "\${CHROOT}" /usr/bin/ssh-keygen -A
EOF
chmod +x /data/local/linux/mount_debian13.sh

cat > /data/local/linux/enter_debian13.sh <<EOF
#!/system/bin/sh
set -e
/data/local/linux/mount_debian13.sh
exec chroot "${CHROOT_DIR}" /usr/bin/env -i \\
  HOME=/root \\
  TERM="\${TERM:-xterm-256color}" \\
  PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \\
  /bin/bash --login "\$@"
EOF
chmod +x /data/local/linux/enter_debian13.sh

echo
echo "=== Debian 13 ARM64 Chroot Installed ==="
echo "Enter Debian 13 with:"
echo "  su -mm -c /data/local/linux/enter_debian13.sh"
echo
echo "Inside Debian 13, install what the worker and the apps need:"
echo "  apt update && apt install -y openssh-server python3 python3-venv git openssl"
echo "  # Only for compiling and MPI jobs, a much larger download: apt install -y clang cmake distcc openmpi-bin"
echo "  # PhoneCluster auto-detects Debian 13 and reads /sys/class/power_supply/* directly!"
echo "  # Remember to configure SSH on port 22 or 8022 and apply ACC battery limits on Android:"
echo "  #   acc -s pc=60 rc=55 mcv=3900 mcc=500"
