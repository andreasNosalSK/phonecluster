#!/usr/bin/env bash
# 03_sync_cluster.sh — Run from the Master phone (or PC) to sync PhoneCluster code +
# config/cluster.json to every node over SSH and restart the worker daemon.
set -euo pipefail

CONFIG_PATH="${PHONECLUSTER_CONFIG:-config/cluster.json}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODULE_ROOT="${PHONECLUSTER_MODULE_ROOT:-${REPO_ROOT}}"
REMOTE_DIR="~/phonecluster"
REMOTE_DIR_EXPLICIT=0
SETUP_KEYS=0
SKIP_LOCAL=""
DRY_RUN=0
SELECTED_NODES=()

usage() {
  cat <<'EOF'
Usage: ./scripts/03_sync_cluster.sh [options]

Options:
  -c, --config <path>   Path to cluster.json (default: config/cluster.json)
  --setup-keys          Run ssh-copy-id for each node before syncing
  --skip-node <id>      Skip syncing a specific node (e.g. node0 if running on Master)
  --node-id <id>        Sync only this node (repeat for multiple nodes)
  --dry-run             Preview the selected nodes without SSH or key setup
  --remote-dir <path>   Destination folder on remote nodes (default: ~/phonecluster)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -c|--config)
      [[ $# -ge 2 ]] || { echo "Error: $1 requires a path" >&2; exit 2; }
      CONFIG_PATH="$2"; shift 2 ;;
    --setup-keys) SETUP_KEYS=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --node-id)
      [[ $# -ge 2 ]] || { echo "Error: --node-id requires a node id" >&2; exit 2; }
      SELECTED_NODES+=("$2"); shift 2 ;;
    --skip-node)
      [[ $# -ge 2 ]] || { echo "Error: --skip-node requires a node id" >&2; exit 2; }
      SKIP_LOCAL="$2"; shift 2 ;;
    --remote-dir)
      [[ $# -ge 2 ]] || { echo "Error: --remote-dir requires a path" >&2; exit 2; }
      REMOTE_DIR="$2"; REMOTE_DIR_EXPLICIT=1; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ ! -f "${CONFIG_PATH}" ]]; then
  echo "Error: Config not found at '${CONFIG_PATH}'. Run: python3 phonecluster_cli.py init-config" >&2
  exit 1
fi

ABS_CONFIG_PATH="$(python3 -c 'import os, sys; print(os.path.abspath(sys.argv[1]))' "${CONFIG_PATH}")"

# Extract & strictly validate node list via phonecluster.config (blocks SSH option injection & normalizes role casing)
NODES_PSV="$(python3 - "${CONFIG_PATH}" "${MODULE_ROOT}" "${SKIP_LOCAL}" ${SELECTED_NODES[@]+"${SELECTED_NODES[@]}"} <<'PY'
import ipaddress, shutil, socket, subprocess, sys
sys.path.insert(0, sys.argv[2])
from phonecluster.config import is_loopback_or_unspecified_host, load_config, normalize_host
from phonecluster.discovery import detect_local_ip

def _collect_local_ips() -> set:
    ips = set()
    try:
        lip = normalize_host(detect_local_ip())
        if lip:
            ips.add(lip)
    except Exception:
        pass
    for name in {socket.gethostname(), socket.getfqdn()}:
        if not name:
            continue
        try:
            for _f, _t, _p, _c, sa in socket.getaddrinfo(name, None):
                addr = normalize_host(str(sa[0]).split("%", 1)[0])
                if addr:
                    ips.add(addr)
        except OSError:
            pass
    ip_bin = shutil.which("ip")
    if ip_bin:
        try:
            res = subprocess.run([ip_bin, "-o", "addr", "show"], capture_output=True, text=True, timeout=3.0, check=False)
            for line in (res.stdout or "").splitlines():
                parts = line.split()
                for i, tok in enumerate(parts):
                    if tok in {"inet", "inet6"} and i + 1 < len(parts):
                        addr = normalize_host(parts[i + 1].split("/", 1)[0].split("%", 1)[0])
                        if addr:
                            ips.add(addr)
        except (OSError, subprocess.SubprocessError):
            pass
    return ips

local_names = {n.lower() for n in (socket.gethostname(), socket.getfqdn()) if n}
local_ips = _collect_local_ips()

def _is_local_master(node) -> bool:
    if node.role != "master":
        return False
    host = normalize_host(node.host)
    if is_loopback_or_unspecified_host(host):
        return True
    if host.lower() in local_names or host in local_ips:
        return True
    try:
        addr = ipaddress.ip_address(host)
        fam = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
        sock = socket.socket(fam, socket.SOCK_DGRAM)
        try:
            sock.connect((host, 9))
            if normalize_host(sock.getsockname()[0]) == host:
                return True
        finally:
            sock.close()
    except (ValueError, OSError):
        pass
    return False

cfg = load_config(sys.argv[1])
skip_id, *requested = sys.argv[3:]
known = {n.id for n in cfg.nodes}
missing = set(requested) - known
if missing:
    raise SystemExit("Unknown sync node ID(s): " + ", ".join(sorted(missing)))
if skip_id and skip_id not in known:
    raise SystemExit(f"Unknown --skip-node ID: {skip_id}")
if skip_id in requested:
    raise SystemExit(f"Node {skip_id} was both selected and skipped.")
nodes = [n for n in cfg.nodes if n.id != skip_id and (not requested or n.id in requested)]
# Master-role nodes receive the full config: sync them last so it carries every TLS pin recorded below.
nodes.sort(key=lambda n: n.role == "master")
selected_ids = {n.id for n in nodes}
repairs = [n for n in cfg.workers_needing_tokens() if n.id in selected_ids]
if repairs:
    node_ids = ", ".join(n.id for n in repairs)
    raise SystemExit(f"Workers need individual credentials: {node_ids}. On the Master, run pc token --rotate with this config, then retry sync.")
legacy_adb = [n.id for n in nodes if "usb-mode:adb" in n.tags and n.adb is None]
if legacy_adb:
    raise SystemExit("Run pc usb-hub setup --mode adb --write-config to record the device listener ports for: " + ", ".join(legacy_adb))
for n in nodes:
    fields = [
        n.id,
        n.host,
        str(n.ssh_port),
        n.ssh_user,
        n.role,
        "1" if _is_local_master(n) else "0",
    ]
    if any("|" in f or "\n" in f or "\r" in f for f in fields):
        raise SystemExit(f"Invalid control/delimiter character in node entry: {n.id}")
    print("|".join(fields))
PY
)"

if [[ -z "${NODES_PSV}" ]]; then
  echo "No nodes selected for sync."
  exit 0
fi

# Ends the shared SSH connection of the current node, if there is one.
close_ssh() {
  if [[ -n "${SSH_SOCKET}" && -S "${SSH_SOCKET}" ]]; then
    ssh -o ControlPath="${SSH_SOCKET}" -O exit -- phone < /dev/null > /dev/null 2>&1 || true
  fi
  SSH_SOCKET=""
}

# Phones are synced side by side, at most this many at once. The output still appears phone by phone, in the
# order of the list. Jobs JOB_FIRST to JOB_NEXT-1 have been started and not reported yet.
SYNC_JOBS=4
JOB_FIRST=0
JOB_NEXT=0
JOB_PIDS=()
JOB_NODES=()
SYNC_RC=0
FAILED_NODES=""

# Ends the jobs that still run when the sync itself is interrupted. Each one closes its own SSH connection.
stop_jobs() {
  local i
  for (( i = JOB_FIRST; i < JOB_NEXT; i++ )); do kill "${JOB_PIDS[i]}" 2>/dev/null || true; done
  for (( i = JOB_FIRST; i < JOB_NEXT; i++ )); do wait "${JOB_PIDS[i]}" 2>/dev/null || true; done
}

# Messages from a phone are shown, but must not control this terminal: no escape sequences or other controls.
PRINTABLE_CODE='import codecs, os, re, signal
signal.signal(signal.SIGINT, signal.SIG_IGN)  # Ctrl+C ends the sync, and that ends the input
control = re.compile("[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f-\\x9f\\u202a-\\u202e\\u2066-\\u2069]")
decoder = codecs.getincrementaldecoder("utf-8")("replace")
data = b"-"
while data:
    data = os.read(0, 65536)
    out = control.sub("?", decoder.decode(data, not data)).encode()
    while out:
        out = out[os.write(1, out):]'
printable() { python3 -c "${PRINTABLE_CODE}"; }

# Syncs the current node in a subshell, so a failure ends that node only. The status goes to SYNC_RC.
# ssh asks its questions on the terminal itself, so they are not held back by the filter.
sync_node_here() {
  {
    {
      set +e
      ( set -e; trap close_ssh EXIT; sync_remote_node )
      echo "$?" > "${SSH_DIR}/rc"
    } 2>&1 >&4 | printable >&2
  } 4>&1 | printable
  SYNC_RC="$(cat "${SSH_DIR}/rc")"
}

# Syncs the current node in the background. Nobody can answer a question there, so ssh must not ask one.
start_job() {
  JOB_NODES[JOB_NEXT]="${NODE_ID}|${HOST}|${SSH_PORT}|${SSH_USER}|${ROLE}"
  (
    ulimit -f 10240 2>/dev/null || true  # a phone that never stops sending must not fill this disk
    trap close_ssh EXIT
    SSH_ASK=(-o BatchMode=yes)
    sync_remote_node
  ) > "${SSH_DIR}/${JOB_NEXT}.out" 2> "${SSH_DIR}/${JOB_NEXT}.err" < /dev/null 3<&- &
  JOB_PIDS[JOB_NEXT]=$!
  JOB_NEXT=$((JOB_NEXT + 1))
}

# Waits for the oldest job and prints what it did.
report_oldest_job() {
  local job="${JOB_FIRST}" rc=0 NODE_ID HOST SSH_PORT SSH_USER ROLE TARGET
  local SOCKET_NAME="again${JOB_FIRST}"  # never the socket of a job that still runs: that is another phone
  IFS='|' read -r NODE_ID HOST SSH_PORT SSH_USER ROLE <<< "${JOB_NODES[job]}"
  TARGET="${SSH_USER:+${SSH_USER}@}${HOST}"
  echo "=== Syncing '${NODE_ID}' (${ROLE}) -> ${TARGET}:${SSH_PORT} ==="
  wait "${JOB_PIDS[job]}" || rc=$?
  JOB_FIRST=$((job + 1))
  # 255 is ssh's own error: it needs a password or a yes to a new host key, or cannot reach the phone.
  # Do this phone again where ssh can ask, unless another phone already failed.
  if [[ "${rc}" -eq 255 && "${SYNC_RC}" -eq 0 ]]; then
    sync_node_here
    rc="${SYNC_RC}"
  else
    printable < "${SSH_DIR}/${job}.out"
    printable < "${SSH_DIR}/${job}.err" >&2
  fi
  if [[ "${rc}" -ne 0 ]]; then
    FAILED_NODES+=" ${NODE_ID}"
    if [[ "${SYNC_RC}" -eq 0 ]]; then SYNC_RC="${rc}"; fi
  fi
}

# Reports jobs until at most $1 are left. After a failure, waits for every started job and ends the sync.
report_jobs() {
  while (( JOB_NEXT - JOB_FIRST > $1 )); do
    report_oldest_job
    if [[ "${SYNC_RC}" -ne 0 ]]; then
      while (( JOB_NEXT > JOB_FIRST )); do report_oldest_job; done
      echo "Error: sync failed for:${FAILED_NODES} (see the messages above). Phones not listed above were not synced." >&2
      exit "${SYNC_RC}"
    fi
  done
}

ARCHIVE_HASH_CODE='import hashlib, sys
digest = hashlib.sha256()
with open(sys.argv[1], "rb") as archive:
    for chunk in iter(lambda: archive.read(65536), b""):
        digest.update(chunk)
print(digest.hexdigest())'
if [[ "${DRY_RUN}" -eq 0 ]]; then
  SYNC_ARCHIVE="$(mktemp "${TMPDIR:-/tmp}/phonecluster-sync.XXXXXX")"
  # The steps of one node share a single SSH connection. The names are short because socket paths may
  # have at most about 100 characters, and Termux uses a long temporary directory.
  SSH_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pcs.XXXXXX")"
  SSH_SOCKET=""
  trap 'stop_jobs; close_ssh; rm -f -- "${SYNC_ARCHIVE}"; rm -rf -- "${SSH_DIR}"' EXIT
  # Debian packages carry the code-only payload. Checkouts and wheels also ship examples.
  RESOURCE_PATHS=(phonecluster_cli.py scripts)
  if [[ -d "${REPO_ROOT}/examples" ]]; then
    RESOURCE_PATHS+=(examples)
  fi
  if [[ -d "${REPO_ROOT}/apps" ]]; then
    RESOURCE_PATHS+=(apps)
  fi
  tar \
    --exclude='logs' --exclude='logs/*' \
    --exclude='.git' --exclude='.git/*' \
    --exclude='.phonecluster' --exclude='.phonecluster/*' \
    --exclude='config' --exclude='config/*' \
    --exclude='__pycache__' --exclude='*.pyc' \
    --exclude='apps/custom' --exclude='apps/custom/*' \
    -czf "${SYNC_ARCHIVE}" -C "${MODULE_ROOT}" phonecluster \
    -C "${REPO_ROOT}" "${RESOURCE_PATHS[@]}"
  ARCHIVE_SHA="$(python3 -c "${ARCHIVE_HASH_CODE}" "${SYNC_ARCHIVE}")"
fi

HAS_REMOTE_NODES=0
if printf '%s\n' "${NODES_PSV}" | grep -q '|0$'; then
  HAS_REMOTE_NODES=1
fi

if [[ "${DRY_RUN}" -eq 0 && "${SETUP_KEYS}" -eq 1 && "${HAS_REMOTE_NODES}" -eq 1 && ! -f "${HOME}/.ssh/id_ed25519" ]]; then
  echo "Generating SSH key (~/.ssh/id_ed25519)..."
  mkdir -p -m 700 "${HOME}/.ssh"
  chmod 700 "${HOME}/.ssh"
  ssh-keygen -t ed25519 -N "" -f "${HOME}/.ssh/id_ed25519"
fi

# The SSH keys of the phones whose keys are known from their verified connection (see phonecluster/ssh_host_keys.py):
# the value for ssh, then one node ID per line. The other phones are checked by ssh itself, as with any other host.
KNOWN_HOST_KEYS=""
if [[ "${DRY_RUN}" -eq 0 && "${HAS_REMOTE_NODES}" -eq 1 ]]; then
  REMOTE_IDS=()
  while IFS='|' read -r NODE_ID _ _ _ _ IS_LOCAL_MASTER; do
    [[ "${IS_LOCAL_MASTER}" == "1" ]] || REMOTE_IDS+=("${NODE_ID}")
  done <<< "${NODES_PSV}"
  # The options go first: before Python 3.13, argparse refuses node IDs that follow an option.
  KNOWN_HOST_KEYS="$(PYTHONPATH="${MODULE_ROOT}${PYTHONPATH:+:${PYTHONPATH}}" \
    python3 -m phonecluster.ssh_host_keys --config "${CONFIG_PATH}" -- sync-list "${REMOTE_IDS[@]}" || true)"
fi

# Sets SSH_KEY_CHECK to the ssh options that accept only the known keys of the current node.
set_ssh_key_check() {
  SSH_KEY_CHECK=()
  if [[ $'\n'"${KNOWN_HOST_KEYS#*$'\n'}"$'\n' == *$'\n'"${NODE_ID}"$'\n'* ]]; then
    SSH_KEY_CHECK=(-o "HostKeyAlias=${NODE_ID}.phonecluster" -o "UserKnownHostsFile=${KNOWN_HOST_KEYS%%$'\n'*}"
      -o StrictHostKeyChecking=yes -o UpdateHostKeys=no)
  fi
}

pin_node_tls_from_json() {
  local node_id="$1"
  local raw_json="$2"
  python3 - "${CONFIG_PATH}" "${MODULE_ROOT}" "${node_id}" "${raw_json}" "${SSH_DIR}/pin.lock" <<'PY'
import json, sys
from pathlib import Path
cfg_path, module_root, node_id, raw, lock_path = sys.argv[1:]
sys.path.insert(0, module_root)
from phonecluster.config import exclusive_file_lock
from phonecluster.workertls import format_fingerprint, pin_node_fingerprint, short_fingerprint

lines = [ln.strip() for ln in raw.splitlines() if ln.strip().startswith("{")]
try:
    info = json.loads(lines[-1]) if lines else {}
except ValueError:
    info = {}
if not isinstance(info, dict) or not info.get("available") or not info.get("fingerprint"):
    reason = (info.get("error") if isinstance(info, dict) else "") or "no reply from the node"
    print(f"  TLS: WARNING: '{node_id}' has no TLS certificate ({reason})", file=sys.stderr)
    print(f"       The Master refuses it unless you allow legacy HTTP: pc tls allow-http {node_id}", file=sys.stderr)
    raise SystemExit(0)
try:
    with exclusive_file_lock(Path(lock_path)):  # several phones may be pinned at the same moment
        res = pin_node_fingerprint(cfg_path, node_id, info["fingerprint"])
except Exception as exc:
    print(f"  TLS: ERROR: could not persist certificate pin for '{node_id}': {exc}", file=sys.stderr)
    raise SystemExit(1)
if res["status"] == "changed":
    print(f"  TLS: '{node_id}' has a NEW certificate; re-pinned "
          f"(was {short_fingerprint(res['previous'])}..., now {format_fingerprint(res['fingerprint'])})")
elif res["status"] == "pinned":
    print(f"  TLS: pinned '{node_id}' certificate SHA-256 {format_fingerprint(res['fingerprint'])}")
else:
    print(f"  TLS: '{node_id}' certificate unchanged ({short_fingerprint(res['fingerprint'])}...)")
PY
}

# With a third argument, also writes the names of the files there that are missing or different in the destination.
ARCHIVE_SAFE_CHECK='import os, pathlib, sys, tarfile
archive, dest = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]).resolve()
changed = []
def differs(tf, m):
    try:
        with open(dest / m.name, "rb") as fh:
            st = os.fstat(fh.fileno())
            return st.st_size != m.size or bool((st.st_mode ^ m.mode) & 0o100) or fh.read() != tf.extractfile(m).read()
    except OSError:
        return True
if dest.is_symlink():
    raise SystemExit("Sync destination cannot be a symlink.")
with tarfile.open(archive, "r") as tf:
    for m in tf:
        if m.issym() or m.islnk() or not (m.isfile() or m.isdir()):
            raise SystemExit(f"Unsafe tar member type rejected: {m.name}")
        p = pathlib.PurePosixPath(m.name)
        if p.is_absolute() or ".." in p.parts:
            raise SystemExit(f"Unsafe tar member path rejected: {m.name}")
        norm = p.as_posix().lstrip("./")
        if norm == "apps/custom" or norm.startswith("apps/custom/") or norm == "config" or norm.startswith("config/"):
            raise SystemExit(f"Protected user state path rejected in sync archive: {m.name}")
        cur = dest
        for part in p.parts:
            cur = cur / part
            if cur.is_symlink():
                raise SystemExit(f"Refusing to extract through symlink: {cur}")
        if len(sys.argv) > 3 and m.isfile() and differs(tf, m):
            changed.append(m.name + "\n")
if len(sys.argv) > 3:
    with open(sys.argv[3], "w") as fh:
        fh.writelines(changed)'

# Moves unpacked files over the installed ones. This needs no more disk space and replaces each file whole.
ARCHIVE_MOVE='import os, sys
stage, dest = sys.argv[1:]
for folder, _, names in os.walk(stage):
    target = os.path.join(dest, os.path.relpath(folder, stage))
    os.makedirs(target, exist_ok=True)
    for name in names:
        os.replace(os.path.join(folder, name), os.path.join(target, name))'

# Ends a Master worker that was started by hand or by an earlier sync, so the new one gets the port.
stop_plain_local_worker() {
  local OLD_PID OLD_CMDLINE SHOULD_KILL NODE_ID_RE
  if [[ -f "${LOCAL_PID_FILE}" ]]; then
    OLD_PID="$(cat "${LOCAL_PID_FILE}" 2>/dev/null || true)"
    if [[ "${OLD_PID}" =~ ^[0-9]+$ ]] && (( OLD_PID > 1 )) && kill -0 "${OLD_PID}" 2>/dev/null; then
      SHOULD_KILL=1
      if [[ -d /proc ]]; then
        if [[ -r "/proc/${OLD_PID}/cmdline" ]]; then
          OLD_CMDLINE="$(tr '\0' ' ' < "/proc/${OLD_PID}/cmdline" 2>/dev/null || true)"
          [[ "${OLD_CMDLINE}" == *"phonecluster"* ]] || SHOULD_KILL=0
        else
          SHOULD_KILL=0
        fi
      fi
      if [[ "${SHOULD_KILL}" -eq 1 ]]; then
        kill "${OLD_PID}" 2>/dev/null || true
        for _ in 1 2 3 4 5 6 7 8 9 10; do
          kill -0 "${OLD_PID}" 2>/dev/null || break
          sleep 0.3
        done
        if kill -0 "${OLD_PID}" 2>/dev/null; then
          kill -9 "${OLD_PID}" 2>/dev/null || true
          sleep 0.2
        fi
      fi
    fi
  fi
  rm -f -- "${LOCAL_PID_FILE}"
  if command -v pkill >/dev/null 2>&1; then
    NODE_ID_RE="${NODE_ID//./\\.}"
    pkill -f "phonecluster_cli\.py.*worker --node-id ${NODE_ID_RE}(\$| )" 2>/dev/null && sleep 0.2 || true
  fi
}

system_worker_pid() {
  systemctl show phonecluster-worker.service --property=MainPID --value 2>/dev/null || echo 0
}

# The worker service from scripts/setup_pi_master.sh runs as this user but belongs to root. Without root, ending
# the worker is enough: systemd starts it again with the new code (Restart=always).
restart_system_worker() {
  local old new
  old="$(system_worker_pid)"
  if [[ "$(id -u)" -eq 0 ]]; then
    systemctl restart phonecluster-worker.service
  elif [[ "${old}" =~ ^[0-9]+$ ]] && (( old > 1 )); then
    kill "${old}" 2>/dev/null || return 1
  fi
  for _ in $(seq 40); do
    new="$(system_worker_pid)"
    [[ "${new}" =~ ^[0-9]+$ ]] && (( new > 1 )) && [[ "${new}" != "${old}" ]] && return 0
    sleep 0.3
  done
  return 1
}

# Transfers code and config to the current remote node, pins its certificate and restarts its worker.
sync_remote_node() {
  SSH_SOCKET="${SSH_DIR}/${SOCKET_NAME}"
  SSH_SHARED=(-o ControlMaster=auto -o ControlPath="${SSH_SOCKET}" -o ControlPersist=60)
  # ssh refuses a socket path that is too long (it adds 17 characters): use separate connections then.
  if (( ${#SSH_SOCKET} > 80 )); then SSH_SHARED=(-o ControlPath=none); fi
  # Without a limit, a phone that is off can hold up the sync for two minutes, and one that goes off during the
  # sync holds it up forever. Questions may still take longer.
  SSH_SHARED+=(-o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 ${SSH_ASK[@]+"${SSH_ASK[@]}"})
  set_ssh_key_check
  SSH_SHARED+=(${SSH_KEY_CHECK[@]+"${SSH_KEY_CHECK[@]}"})

  local SQ_NID="'${NODE_ID}'"  # load_config allows only letters, digits, dot, dash and underscore

  # Use POSIX shell syntax for the remote command, including Termux and Ubuntu Touch shells.
  REMOTE_PATH="set -eu; RDIR=${SQ_RDIR}; case \"\$RDIR\" in '~') RDIR=\"\$HOME\" ;; '~/'*) RDIR=\"\$HOME/\${RDIR#??}\" ;; esac"
  REMOTE_UNPACK="${REMOTE_PATH}
mkdir -p \"\$RDIR/config\" \"\$RDIR/logs\"
ARCHIVE=\$(mktemp \"\$RDIR/.phonecluster-sync.XXXXXX\")
STAGE=\$(mktemp -d \"\$RDIR/.phonecluster-sync.XXXXXX\")
trap 'rm -rf -- \"\$ARCHIVE\" \"\$ARCHIVE.new\" \"\$STAGE\"' 0
cat > \"\$ARCHIVE\"
CHECKSUM=\$(python3 -c '${ARCHIVE_HASH_CODE}' \"\$ARCHIVE\")
if [ \"\$CHECKSUM\" != '${ARCHIVE_SHA}' ]; then
    echo 'Sync archive checksum mismatch. Code was not extracted.' >&2
    exit 1
fi
python3 -c '${ARCHIVE_SAFE_CHECK}' \"\$ARCHIVE\" \"\$RDIR\" \"\$ARCHIVE.new\"
# Most syncs change a few files or only the config: what is the same already is not written to the phone's storage again.
if [ -s \"\$ARCHIVE.new\" ]; then
    TAR_EXTRA=''
    if tar --help 2>&1 | grep -q -- '--warning'; then
        TAR_EXTRA='--warning=no-timestamp'
    fi
    # The names go on the command line, since not every BusyBox tar can read a list. Many changed files: unpack all.
    (
        set -f
        IFS='
'
        set --
        [ \"\$(wc -l < \"\$ARCHIVE.new\")\" -gt 300 ] || set -- \$(cat \"\$ARCHIVE.new\")
        tar -xf \"\$ARCHIVE\" -C \"\$STAGE\" \$TAR_EXTRA \"\$@\"
    )
    python3 -c '${ARCHIVE_MOVE}' \"\$STAGE\" \"\$RDIR\"
fi
cd \"\$RDIR\"
python3 -m phonecluster.config_transfer config/cluster.json"
  REMOTE_REVISION="$(
    ssh -p "${SSH_PORT}" "${SSH_SHARED[@]}" -- "${TARGET}" "${REMOTE_UNPACK}" < "${SYNC_ARCHIVE}" | head -c 4096
  )"
  if [[ -n "${REMOTE_REVISION}" && ! "${REMOTE_REVISION}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Error: Invalid config revision returned by '${NODE_ID}'." >&2
    exit 1
  fi

  # Create (or read) the worker's TLS certificate over SSH and pin its SHA-256 fingerprint in the Master's
  # cluster.json. SSH host-key checking authenticates this channel; the worker restarted below serves that
  # certificate on its port. A phone without openssl keeps working only as an explicit legacy HTTP node.
  TLS_JSON="$(
    ssh -p "${SSH_PORT}" "${SSH_SHARED[@]}" -- "${TARGET}" \
      "${REMOTE_PATH}; cd \"\$RDIR\"; python3 -m phonecluster.workertls ensure --node-id ${SQ_NID}" < /dev/null | head -c 65536 || true
  )"
  pin_node_tls_from_json "${NODE_ID}" "${TLS_JSON}"

  # Build scoped config locally FIRST so a Python failure NEVER truncates remote config/cluster.json to 0 bytes
  SCOPED_CFG="$(python3 - "${CONFIG_PATH}" "${MODULE_ROOT}" "${NODE_ID}" "${ROLE}" "${HOST}" "${SSH_PORT}" "${SSH_USER}" <<'PY'
import json, socket, sys
cfg_path, module_root, node_id, role, host, ssh_port, ssh_user = sys.argv[1:]
sys.path.insert(0, module_root)
from phonecluster.config import ClusterConfig

with open(cfg_path, "r", encoding="utf-8") as fh:
    cfg = json.load(fh)
cluster = ClusterConfig.from_dict(cfg)
target = cluster.get_node(node_id)
if (target.role, target.host, str(target.ssh_port), target.ssh_user) != (role, host, ssh_port, ssh_user):
    raise SystemExit(f"Destination for {node_id} changed during sync. Retry with the updated config.")
if role == "master":
    out = cfg
else:
    if target in cluster.workers_needing_tokens():
        raise SystemExit(f"Worker {node_id} needs an individual token. On the Master, run pc token --rotate with this config, then retry sync.")
    node = next(n for n in cfg["nodes"] if n["id"].strip() == node_id)
    master = next((n for n in cfg["nodes"] if str(n.get("role") or "").strip().lower() == "master"), cfg["nodes"][0])
    tok = target.auth_token
    scoped_node = dict(node)
    scoped_node["auth_token"] = tok
    if target.adb is not None:
        scoped_node["worker_port"] = target.adb.remote_worker_port
        scoped_node["ssh_port"] = target.adb.remote_ssh_port
        scoped_node.pop("adb", None)
        scoped_node["tags"] = [
            tag for tag in target.tags if tag != "usb-mode:adb" and not tag.startswith("usb-serial:")
        ]
    net_cfg = dict(cfg.get("network") or {})
    allowed_masters = [str(x).strip() for x in (net_cfg.get("allowed_master_ips") or []) if str(x).strip()]
    m_host = str(master.get("host") or "").strip()
    if m_host and m_host not in allowed_masters:
        allowed_masters.append(m_host)
    # Also include the local source IP that routes to this worker (handles loopback master_host or multi-homed Pi)
    w_host = str(node.get("host") or "").strip().strip("[]")
    if w_host:
        try:
            fam = socket.AF_INET6 if ":" in w_host else socket.AF_INET
            s = socket.socket(fam, socket.SOCK_DGRAM)
            try:
                s.connect((w_host, 80))
                src_ip = s.getsockname()[0]
                if src_ip and src_ip not in allowed_masters:
                    allowed_masters.append(src_ip)
            finally:
                s.close()
        except OSError:
            pass
    # Master-only sections (auto_update, gateway, ingress, other nodes' tokens) are intentionally excluded
    out = {
        "cluster_name": cfg.get("cluster_name", "phonecluster"),
        "auth_token": tok,
        "safety": cfg.get("safety", {}),
        "network": {
            "enforce_worker_source_ip": bool(net_cfg.get("enforce_worker_source_ip", False)),
            "require_signed_requests": bool(net_cfg.get("require_signed_requests", False)),
            "require_worker_tls": bool(net_cfg.get("require_worker_tls", False)),
            "allowed_master_ips": allowed_masters,
        },
        "nodes": [scoped_node],
    }
print(json.dumps(out, indent=2))
PY
)"
  if [[ -z "${SCOPED_CFG}" ]]; then
    echo "Error: Failed to build scoped config for '${NODE_ID}'." >&2
    exit 1
  fi
  printf '%s\n' "${SCOPED_CFG}" \
    | ssh -p "${SSH_PORT}" "${SSH_SHARED[@]}" -- "${TARGET}" \
      "${REMOTE_PATH}; cd \"\$RDIR\"; python3 -m phonecluster.config_transfer config/cluster.json --expect '${REMOTE_REVISION}'
# Compile the new code while the old worker still runs: on a phone that takes seconds.
python3 -c '${WARM_UP_CODE}' >/dev/null 2>&1 || true"

  # Restart worker daemon cleanly on remote node (arguments pre-quoted via shlex.quote so spaces/metachars stay literal)
  ssh -p "${SSH_PORT}" "${SSH_SHARED[@]}" -- "${TARGET}" "bash -s -- ${SQ_NID} ${SQ_RDIR}" <<'REMOTE'
set -euo pipefail
NODE_ID="$1"
case "$2" in
  '~') REMOTE_DIR="$HOME" ;;
  '~/'*) REMOTE_DIR="$HOME/${2#??}" ;;
  *) REMOTE_DIR="$2" ;;
esac
if [[ -d "/snap/bin" ]]; then
  export PATH="/snap/bin:${HOME}/.local/bin:${PATH}"
fi
LOG_DIR="${REMOTE_DIR}/logs"
PID_FILE="${LOG_DIR}/worker-${NODE_ID}.pid"
mkdir -p "${LOG_DIR}"

# Prefer systemd --user unit on Ubuntu Touch / systemd nodes if already enabled so systemd never fights nohup
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
UT_UNIT="${HOME}/.config/systemd/user/phonecluster-worker.service"
if [[ -f "${UT_UNIT}" ]] && command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
  if ! grep -Fq -- "--node-id ${NODE_ID}" "${UT_UNIT}" 2>/dev/null; then
    if [[ -f "${REMOTE_DIR}/scripts/06_ubuntu_touch_node_setup.sh" ]]; then
      bash "${REMOTE_DIR}/scripts/06_ubuntu_touch_node_setup.sh" --boot-only --node-id "${NODE_ID}" --repo-dir "${REMOTE_DIR}" >/dev/null 2>&1 || true
    fi
  fi
  if grep -Fq -- "--node-id ${NODE_ID}" "${UT_UNIT}" 2>/dev/null; then
    systemctl --user daemon-reload >/dev/null 2>&1 || true
    systemctl --user restart phonecluster-worker.service
    echo "Restarted systemd --user phonecluster-worker.service for '${NODE_ID}'"
    exit 0
  fi
fi

if [[ -f "${PID_FILE}" ]]; then
  OLD_PID="$(cat "${PID_FILE}" 2>/dev/null || true)"
  if [[ "${OLD_PID}" =~ ^[0-9]+$ ]] && (( OLD_PID > 1 )) && kill -0 "${OLD_PID}" 2>/dev/null; then
    SHOULD_KILL=1
    if [[ -d /proc ]]; then
      if [[ -r "/proc/${OLD_PID}/cmdline" ]]; then
        OLD_CMDLINE="$(tr '\0' ' ' < "/proc/${OLD_PID}/cmdline" 2>/dev/null || true)"
        [[ "${OLD_CMDLINE}" == *"phonecluster"* ]] || SHOULD_KILL=0
      else
        SHOULD_KILL=0
      fi
    fi
    if [[ "${SHOULD_KILL}" -eq 1 ]]; then
      kill "${OLD_PID}" 2>/dev/null || true
      for _ in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "${OLD_PID}" 2>/dev/null || break
        sleep 0.3
      done
      if kill -0 "${OLD_PID}" 2>/dev/null; then
        kill -9 "${OLD_PID}" 2>/dev/null || true
        sleep 0.2
      fi
    fi
  fi
fi

# Also clean up any orphaned worker for the same node_id started outside PID file
if command -v pkill >/dev/null 2>&1; then
  NODE_ID_RE="${NODE_ID//./\\.}"
  pkill -f "phonecluster_cli\.py.*worker --node-id ${NODE_ID_RE}(\$| )" 2>/dev/null && sleep 0.2 || true
fi

cd "${REMOTE_DIR}"
nohup python3 "${REMOTE_DIR}/phonecluster_cli.py" \
  --config "${REMOTE_DIR}/config/cluster.json" \
  worker --node-id "${NODE_ID}" \
  >> "${LOG_DIR}/worker-${NODE_ID}.log" 2>&1 < /dev/null &
NEW_PID=$!
echo "${NEW_PID}" > "${PID_FILE}"
sleep 0.4
if ! kill -0 "${NEW_PID}" 2>/dev/null; then
  echo "ERROR: Worker '${NODE_ID}' exited immediately! Recent log:" >&2
  tail -n 12 "${LOG_DIR}/worker-${NODE_ID}.log" >&2 || true
  exit 1
fi
echo "Started worker '${NODE_ID}' (PID ${NEW_PID})"
REMOTE
}

# Python code that makes Python load, and therefore compile and save, all the code a worker starts with.
WARM_UP_CODE='import phonecluster.cli, phonecluster.worker'
if [[ "${DRY_RUN}" -eq 0 ]]; then
  # POSIX-safe single-quote escaping via Python shlex.quote (immune to spaces/metacharacters/quotes)
  SQ_RDIR="$(python3 -c 'import shlex, sys; print(shlex.quote(sys.argv[1]))' "${REMOTE_DIR}")"
fi

PARALLEL=0
if [[ "${SETUP_KEYS}" -eq 0 ]] && (( $(printf '%s\n' "${NODES_PSV}" | grep -vcE '\|master\|[01]$') > 1 )); then
  PARALLEL=1
fi

NODE_COUNT=0
while IFS='|' read -r NODE_ID HOST SSH_PORT SSH_USER ROLE IS_LOCAL_MASTER <&3; do
  [[ -z "${NODE_ID}" ]] && continue
  TARGET="${HOST}"
  [[ -n "${SSH_USER}" ]] && TARGET="${SSH_USER}@${HOST}"
  NODE_COUNT=$((NODE_COUNT + 1))
  SOCKET_NAME="${NODE_COUNT}"

  if [[ "${IS_LOCAL_MASTER}" == "1" ]]; then
    if [[ "${DRY_RUN}" -eq 1 ]]; then
      echo "Would ensure/pin local TLS certificate and restart local Master worker '${NODE_ID}' (${ROLE}) directly (no SSH)"
      continue
    fi

    report_jobs 0
    echo "=== Syncing local Master '${NODE_ID}' (${ROLE}) locally (no SSH) ==="
    LOCAL_RUN_DIR="${REPO_ROOT}"
    if [[ "${REMOTE_DIR_EXPLICIT}" -eq 1 ]]; then
      case "${REMOTE_DIR}" in
        '~') EXPANDED_RDIR="${HOME}" ;;
        '~/'*) EXPANDED_RDIR="${HOME}/${REMOTE_DIR#??}" ;;
        *) EXPANDED_RDIR="${REMOTE_DIR}" ;;
      esac
      SAME_AS_REPO="$(python3 -c 'import os, sys; print("1" if os.path.realpath(sys.argv[1]) == os.path.realpath(sys.argv[2]) else "0")' "${EXPANDED_RDIR}" "${REPO_ROOT}")"
      if [[ "${SAME_AS_REPO}" != "1" ]]; then
        LOCAL_RUN_DIR="${EXPANDED_RDIR}"
        mkdir -p "${LOCAL_RUN_DIR}/config" "${LOCAL_RUN_DIR}/logs"
        python3 -c "${ARCHIVE_SAFE_CHECK}" "${SYNC_ARCHIVE}" "${LOCAL_RUN_DIR}"
        if tar --help 2>&1 | grep -q -- '--warning'; then
          tar --warning=no-timestamp -xf "${SYNC_ARCHIVE}" -C "${LOCAL_RUN_DIR}"
        else
          tar -xf "${SYNC_ARCHIVE}" -C "${LOCAL_RUN_DIR}"
        fi
      fi
    fi

    TLS_JSON="$(
      PYTHONPATH="${MODULE_ROOT}${PYTHONPATH:+:${PYTHONPATH}}" \
        python3 -m phonecluster.workertls ensure --node-id "${NODE_ID}" || true
    )"
    pin_node_tls_from_json "${NODE_ID}" "${TLS_JSON}"

    (cd "${LOCAL_RUN_DIR}" && python3 -c "${WARM_UP_CODE}") > /dev/null 2>&1 || true  # compile before the restart

    LOCAL_LOG_DIR="${LOCAL_RUN_DIR}/logs"
    LOCAL_PID_FILE="${LOCAL_LOG_DIR}/worker-${NODE_ID}.pid"
    mkdir -p "${LOCAL_LOG_DIR}"
    export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
    LOCAL_UT_UNIT="${HOME}/.config/systemd/user/phonecluster-worker.service"
    LOCAL_RESTARTED_SYSTEMD=0
    if [[ -f "${LOCAL_UT_UNIT}" ]] && command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
      if grep -Fq -- "--node-id ${NODE_ID}" "${LOCAL_UT_UNIT}" 2>/dev/null; then
        if systemctl --user is-active --quiet phonecluster-worker.service 2>/dev/null || systemctl --user is-enabled --quiet phonecluster-worker.service 2>/dev/null; then
          systemctl --user daemon-reload >/dev/null 2>&1 || true
          systemctl --user restart phonecluster-worker.service
          echo "Restarted local systemd --user phonecluster-worker.service for '${NODE_ID}'"
          PYTHONPATH="${MODULE_ROOT}${PYTHONPATH:+:${PYTHONPATH}}" python3 -m phonecluster.autostart linger || true
          LOCAL_RESTARTED_SYSTEMD=1
        fi
      fi
    fi
    if [[ "${LOCAL_RESTARTED_SYSTEMD}" -eq 0 ]] && command -v systemctl >/dev/null 2>&1 \
        && systemctl is-enabled --quiet phonecluster-worker.service 2>/dev/null \
        && systemctl cat phonecluster-worker.service 2>/dev/null | grep -Eq -- "--node-id ${NODE_ID//./\\.}( |\$)"; then
      if ! restart_system_worker; then
        echo "ERROR: could not restart the Master worker service. Run: sudo systemctl restart phonecluster-worker" >&2
        exit 1
      fi
      echo "Restarted the system service phonecluster-worker for '${NODE_ID}'"
      LOCAL_RESTARTED_SYSTEMD=1
    fi
    if [[ "${LOCAL_RESTARTED_SYSTEMD}" -eq 0 ]]; then
      stop_plain_local_worker
      # A plain background process would be gone after a reboot: let systemd run the worker where it can.
      if PYTHONPATH="${MODULE_ROOT}${PYTHONPATH:+:${PYTHONPATH}}" python3 -m phonecluster.autostart ensure \
          --node-id "${NODE_ID}" --repo-dir "${LOCAL_RUN_DIR}" --config "${ABS_CONFIG_PATH}"; then
        echo "Started local Master worker '${NODE_ID}' as a service (phonecluster-worker)"
        LOCAL_RESTARTED_SYSTEMD=1
      fi
    fi
    if [[ "${LOCAL_RESTARTED_SYSTEMD}" -eq 0 ]]; then
      (
        cd "${LOCAL_RUN_DIR}"
        nohup python3 "${LOCAL_RUN_DIR}/phonecluster_cli.py" \
          --config "${ABS_CONFIG_PATH}" \
          worker --node-id "${NODE_ID}" \
          >> "${LOCAL_LOG_DIR}/worker-${NODE_ID}.log" 2>&1 < /dev/null &
        echo "$!" > "${LOCAL_PID_FILE}"
      )
      NEW_PID="$(cat "${LOCAL_PID_FILE}" 2>/dev/null || true)"
      sleep 0.4
      if [[ -z "${NEW_PID}" ]] || ! kill -0 "${NEW_PID}" 2>/dev/null; then
        echo "ERROR: Local Master worker '${NODE_ID}' exited immediately! Recent log:" >&2
        tail -n 12 "${LOCAL_LOG_DIR}/worker-${NODE_ID}.log" >&2 || true
        exit 1
      fi
      echo "Started local Master worker '${NODE_ID}' (PID ${NEW_PID})"
    fi
    continue
  fi

  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "Would transfer code and config, pin the TLS certificate, then restart '${NODE_ID}' (${ROLE}) at ${TARGET}:${SSH_PORT}"
    continue
  fi

  if [[ "${PARALLEL}" -eq 1 && "${ROLE}" != "master" ]]; then
    start_job
    report_jobs $((SYNC_JOBS - 1))
    continue
  fi
  report_jobs 0
  echo "=== Syncing '${NODE_ID}' (${ROLE}) -> ${TARGET}:${SSH_PORT} ==="
  if [[ "${SETUP_KEYS}" -eq 1 ]]; then
    set_ssh_key_check
    ssh-copy-id -o ConnectTimeout=10 ${SSH_KEY_CHECK[@]+"${SSH_KEY_CHECK[@]}"} -p "${SSH_PORT}" -- "${TARGET}"
  fi
  sync_node_here
  [[ "${SYNC_RC}" -eq 0 ]] || exit "${SYNC_RC}"
done 3<<< "${NODES_PSV}"
report_jobs 0

if [[ "${DRY_RUN}" -eq 1 ]]; then
  exit 0
fi

echo
echo "Sync complete! Verify the whole cluster and its encryption with:"
echo "  python3 phonecluster_cli.py --config ${CONFIG_PATH} status"
echo "  python3 phonecluster_cli.py --config ${CONFIG_PATH} tls status --probe"
echo "(A running dashboard picks up new certificate pins after 'Reload Config from Disk'.)"

# A dashboard service keeps the code it was started with, and failover and scheduled backups run in there.
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet phonecluster-dashboard 2>/dev/null; then
  DASHBOARD_SINCE="$(TZ=UTC systemctl show phonecluster-dashboard -p ActiveEnterTimestamp --value 2>/dev/null || true)"
  if [[ -n "${DASHBOARD_SINCE}" && -n "$(find "${MODULE_ROOT}/phonecluster" -name '*.py' -newermt "${DASHBOARD_SINCE}" -print -quit 2>/dev/null)" ]]; then
    echo
    echo "The dashboard still runs the code from before the update, also for failover and backups. Restart it:"
    echo "  sudo systemctl restart phonecluster-dashboard"
  fi
fi
