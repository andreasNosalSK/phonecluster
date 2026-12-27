#!/usr/bin/env bash
# 10_tier2_podman_setup.sh — let a rooted Tier 2 phone run container apps with Podman (optional).
#
# Usage (on the phone, as root):
#   su -mm -c "bash scripts/10_tier2_podman_setup.sh --check-only"   # what does this kernel support?
#   su -mm -c "bash scripts/10_tier2_podman_setup.sh"                # install Podman and test it
#   bash scripts/10_tier2_podman_setup.sh --dir /                    # when the worker runs inside Debian
#
# Tier 3 phones (Ubuntu Touch, postmarketOS, Linux) remain the first choice for container apps: the
# Master only places one here when no Tier 3 phone fits, and only for apps without a native Debian
# version. Podman needs kernel features (namespaces, cgroups, veth/bridge, NAT) that many Android
# kernels leave out, so this script installs Podman inside the Debian 13 chroot and then runs a real
# test container: it must start with a memory and process limit and serve a published port. Only
# then does it write etc/phonecluster/podman-ready.json, the marker the worker reports to the Master.
# A kernel update makes the marker stale until this script runs again.
set -euo pipefail

CHROOT_DIR="/data/local/linux/debian13"
CHECK_ONLY=0
TEST_IMAGE="docker.io/library/busybox:1.37.0"
TEST_PORT=47391

usage() {
  sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check-only) CHECK_ONLY=1; shift ;;
    --dir)
      [[ $# -ge 2 ]] || { echo "Error: --dir requires a path" >&2; exit 2; }
      CHROOT_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

case "${CHROOT_DIR}" in
  /*) ;;
  *) echo "Error: --dir must be an absolute path" >&2; exit 2 ;;
esac
case "${CHROOT_DIR}" in
  *[!A-Za-z0-9/._-]*) echo "Error: --dir may contain only letters, digits, '/', '.', '_' and '-'" >&2; exit 2 ;;
esac
CHROOT_DIR="${CHROOT_DIR%/}"
INSIDE=0
[[ -z "${CHROOT_DIR}" ]] && INSIDE=1

echo "=== Tier 2 Podman check ==="
echo "Kernel : $(uname -r) ($(uname -m))"

# --- 1. Kernel features -------------------------------------------------------------------------------
config_text=""
if [[ -r /proc/config.gz ]]; then
  config_text="$( (zcat /proc/config.gz 2>/dev/null || gzip -dc /proc/config.gz 2>/dev/null) || true)"
elif [[ -r "/boot/config-$(uname -r)" ]]; then
  config_text="$(cat "/boot/config-$(uname -r)")"
fi
missing=()
if [[ -n "${config_text}" ]]; then
  for opt in CONFIG_NAMESPACES CONFIG_PID_NS CONFIG_NET_NS CONFIG_IPC_NS CONFIG_UTS_NS CONFIG_CGROUPS \
             CONFIG_MEMCG CONFIG_CGROUP_PIDS CONFIG_VETH CONFIG_BRIDGE CONFIG_NF_NAT CONFIG_SECCOMP; do
    if ! grep -Eq "^${opt}=(y|m)$" <<<"${config_text}"; then
      missing+=("${opt}")
    fi
  done
  if [[ ${#missing[@]} -eq 0 ]]; then
    echo "Kernel : has every option Podman needs"
  else
    echo "Kernel : MISSING ${missing[*]}"
  fi
else
  echo "Kernel : configuration not readable (/proc/config.gz); the test container will tell"
fi
STORAGE="vfs"
if grep -qw overlay /proc/filesystems 2>/dev/null; then
  STORAGE="overlay"
  echo "Storage: OverlayFS available"
else
  echo "Storage: no OverlayFS: images will use several times more disk space (vfs)"
fi

if [[ ${CHECK_ONLY} -eq 1 ]]; then
  if [[ ${#missing[@]} -gt 0 ]]; then
    echo "Result : this phone cannot run Podman containers; keep it on native Debian apps (Tier 3 phones run the container apps)."
    exit 1
  fi
  echo "Result : worth trying; run this script without --check-only to install and test Podman."
  exit 0
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Error: run as root: su -mm -c \"bash $0\"" >&2
  exit 1
fi
if [[ ${#missing[@]} -gt 0 ]]; then
  echo "Error: the kernel lacks ${missing[*]}; Podman cannot run containers on this phone." >&2
  exit 1
fi

# --- 2. Enter the Debian chroot --------------------------------------------------------------------------
in_debian() {
  if [[ ${INSIDE} -eq 1 ]]; then
    env -i HOME=/root PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin /bin/bash -c "$1"
  else
    chroot "${CHROOT_DIR}" /usr/bin/env -i HOME=/root PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
      /bin/bash -c "$1"
  fi
}
if [[ ${INSIDE} -eq 0 ]]; then
  R="${CHROOT_DIR}"
  [[ -x "${R}/bin/bash" ]] || { echo "Error: no Debian chroot at ${R} (run scripts/04_debian13_chroot_setup.sh first)" >&2; exit 1; }
  mkdir -p "$R/proc" "$R/sys" "$R/dev" "$R/dev/pts" "$R/dev/shm" "$R/run"
  mountpoint -q "$R/proc" 2>/dev/null || mount -t proc proc "$R/proc"
  mountpoint -q "$R/sys" 2>/dev/null || mount -t sysfs sysfs "$R/sys"
  mountpoint -q "$R/dev" 2>/dev/null || mount -o bind /dev "$R/dev"
  mountpoint -q "$R/dev/pts" 2>/dev/null || mount -t devpts devpts "$R/dev/pts"
  mountpoint -q "$R/dev/shm" 2>/dev/null || mount -t tmpfs -o size=256M tmpfs "$R/dev/shm" 2>/dev/null || true
  mkdir -p "$R/sys/fs/cgroup"
  mountpoint -q "$R/sys/fs/cgroup" 2>/dev/null || mount -t cgroup2 none "$R/sys/fs/cgroup" 2>/dev/null || true
  MARKER="${R}/etc/phonecluster/podman-ready.json"
else
  MARKER="/etc/phonecluster/podman-ready.json"
fi
mkdir -p "$(dirname "${MARKER}")"
rm -f "${MARKER}"

write_marker() {  # ok error
  local tmp="${MARKER}.tmp"
  printf '{"ok": %s, "kernel": "%s", "storage_driver": "%s", "checked_at": %s, "error": "%s"}\n' \
    "$1" "$(uname -r)" "${STORAGE}" "$(date +%s)" "$(printf '%s' "$2" | tr -d '"\\\n' | cut -c1-200)" > "${tmp}"
  mv "${tmp}" "${MARKER}"
}

# --- 3. Install and configure Podman -----------------------------------------------------------------
echo "=== Installing Podman in Debian ==="
PACKAGES="podman crun netavark aardvark-dns catatonit iptables nftables ca-certificates fuse-overlayfs"
# After a kernel update this script runs again only for the test below: then nothing is fetched.
# If the phone went off during an installation, apt refuses all work until dpkg has finished it.
in_debian "export DEBIAN_FRONTEND=noninteractive; set -- ${PACKAGES}
if [ \"\$(dpkg-query -W -f='\${db:Status-Status}\\n' \"\$@\" 2>/dev/null | grep -cx installed)\" = \$# ]; then
  echo 'All packages are already installed.'
else
  dpkg --configure -a || true
  apt-get update -q && apt-get install -y -q --fix-broken --no-install-recommends \"\$@\"
fi" || {
  echo "Error: Podman could not be installed. Check the internet connection and run this again: it continues where it stopped." >&2
  exit 1
}

in_debian "mkdir -p /etc/containers/containers.conf.d /etc/containers/registries.conf.d && \
cat > /etc/containers/containers.conf.d/phonecluster.conf <<'EOF'
# PhoneCluster Tier 2: no systemd (or journal) inside the chroot
[containers]
log_driver = \"k8s-file\"

[engine]
cgroup_manager = \"cgroupfs\"
events_logger = \"file\"
runtime = \"crun\"
EOF
cat > /etc/containers/registries.conf.d/phonecluster.conf <<'EOF'
# App profiles name Docker Hub images without the registry (e.g. itzg/minecraft-server:...)
unqualified-search-registries = [\"docker.io\"]
short-name-mode = \"permissive\"
EOF
cat > /etc/containers/storage.conf <<'EOF'
[storage]
driver = \"${STORAGE}\"
runroot = \"/run/containers/storage\"
graphroot = \"/var/lib/containers/storage\"
EOF"

# --- 4. Test container: limits, namespaces, networking, published port ---------------------------------
echo "=== Testing a container (memory + process limit, published port) ==="
echo "The first time, a small test image (2 MB) is downloaded..."
in_debian "podman rm -f pc-podman-test >/dev/null 2>&1 || true"
if ! out=$(in_debian "podman run -d --name pc-podman-test --memory 64m --pids-limit 64 --cap-drop ALL \
    --cap-add NET_BIND_SERVICE --security-opt no-new-privileges -p 127.0.0.1:${TEST_PORT}:8080 \
    ${TEST_IMAGE} sh -c 'mkdir -p /tmp/www && echo phonecluster-ok > /tmp/www/index.html && exec httpd -f -p 8080 -h /tmp/www'" 2>&1); then
  echo "${out}" >&2
  write_marker false "podman run failed: $(printf '%s\n' "${out}" | grep -E '^Error' | tail -n 1)"
  echo "Result : Podman cannot start containers on this phone. Docker-only apps stay on Tier 3 phones." >&2
  exit 1
fi
ok=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if in_debian "exec 3<>/dev/tcp/127.0.0.1/${TEST_PORT} && printf 'GET / HTTP/1.0\r\n\r\n' >&3 && grep -q phonecluster-ok <&3" 2>/dev/null; then
    ok=1
    break
  fi
  sleep 1
done
limits=$(in_debian "podman inspect --format '{{.HostConfig.Memory}} {{.HostConfig.PidsLimit}}' pc-podman-test" 2>/dev/null || true)
in_debian "podman rm -f pc-podman-test >/dev/null 2>&1 || true"
if [[ ${ok} -ne 1 ]]; then
  write_marker false "the test container started but its published port did not answer"
  echo "Result : containers start but port publishing does not work on this kernel." >&2
  exit 1
fi
if [[ "${limits}" != "67108864 64" ]]; then
  write_marker false "memory/process limits not applied (${limits})"
  echo "Result : containers run, but memory and process limits are not applied (${limits}); not enabling." >&2
  exit 1
fi

write_marker true ""
echo "Result : Podman works (${STORAGE} storage). The worker now reports this phone as able to run container"
echo "         apps; the Master uses it only when no Tier 3 phone fits. Check with: pc doctor"
