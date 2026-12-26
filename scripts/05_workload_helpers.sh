#!/usr/bin/env bash
# 05_workload_helpers.sh — Start/stop distributed compute & Docker cluster daemons on cluster phones
# (Compiler farm via distccd, Distributed AI via llama.cpp rpc-server, Docker / Snap Docker Swarm).
set -euo pipefail

if [[ -d "/snap/bin" ]]; then
  export PATH="/snap/bin:${HOME}/.local/bin:${PATH}"
fi

CMD="${1:-help}"
shift || true

case "${CMD}" in
  distcc-start)
    ALLOW_CIDR="${1:-192.168.1.0/24}"
    JOBS="${2:-$(nproc 2>/dev/null || echo 4)}"
    if [[ "${ALLOW_CIDR}" == -* || "${ALLOW_CIDR}" =~ [[:space:]] ]]; then
      echo "Error: Invalid allow CIDR '${ALLOW_CIDR}'." >&2
      exit 2
    fi
    ALLOW_CIDR="$(python3 - "${ALLOW_CIDR}" <<'PY_CIDR'
import ipaddress, sys
try:
    net = ipaddress.ip_network(sys.argv[1], strict=False)
except ValueError:
    raise SystemExit(f"Error: Invalid allow CIDR {sys.argv[1]!r}.")
min_prefix = 8 if isinstance(net, ipaddress.IPv4Network) else 48
if net.prefixlen < min_prefix:
    raise SystemExit(f"Error: CIDR {sys.argv[1]!r} is too broad for unauthenticated distccd (prefix must be >= /{min_prefix}).")
print(str(net))
PY_CIDR
)" || exit 2
    if [[ ! "${JOBS}" =~ ^[0-9]+$ ]] || (( JOBS < 1 || JOBS > 128 )); then
      echo "Error: Invalid jobs count '${JOBS}' (expected 1..128)." >&2
      exit 2
    fi
    if ! command -v distccd >/dev/null 2>&1; then
      echo "Error: distccd not installed. Run: pkg install distcc (Termux) or apt install distcc (Debian 13)" >&2
      exit 1
    fi
    pkill -x distccd 2>/dev/null || true
    sleep 0.2
    EXTRA_USER_ARGS=()
    if [[ "$(id -u)" -eq 0 ]]; then
      if id distccd >/dev/null 2>&1; then
        EXTRA_USER_ARGS=(--user distccd)
      else
        EXTRA_USER_ARGS=(--user nobody)
      fi
    fi
    LISTEN_ADDR="0.0.0.0"
    [[ "${ALLOW_CIDR}" == *:* ]] && LISTEN_ADDR="::"
    distccd --daemon --allow "${ALLOW_CIDR}" --jobs "${JOBS}" --listen "${LISTEN_ADDR}" --port 3632 ${EXTRA_USER_ARGS[@]+"${EXTRA_USER_ARGS[@]}"} </dev/null >/dev/null 2>&1
    echo "Started distccd (allow=${ALLOW_CIDR}, jobs=${JOBS}, listen=${LISTEN_ADDR}, port=3632)"
    ;;

  distcc-stop)
    pkill -x distccd 2>/dev/null && echo "Stopped distccd" || echo "distccd was not running"
    ;;

  llama-rpc-start|llama-rpc-stop)
    exec python3 - "$CMD" "$@" <<'PY_RPC'
import fcntl
import ipaddress
import os
from pathlib import Path
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

BINARIES = ("ggml-rpc-server", "rpc-server")
LOG_DIR = Path.home() / "phonecluster" / "logs"
GUARD_MARKER = "phonecluster-llama-rpc-guard"
# Injected by the Master (`PHONECLUSTER_RPC_ALLOW` = every cluster node + network.llama_rpc_clients).
ALLOW_ENV_KEYS = ("PHONECLUSTER_RPC_ALLOW", "PHONECLUSTER_MASTER_HOST", "PHONECLUSTER_DATA_HOST", "PHONECLUSTER_CONTROL_HOST")

# llama.cpp's RPC protocol has no authentication, and upstream warns never to expose rpc-server on an
# open network. rpc-server therefore binds 127.0.0.1 on a private port, and this guard owns the public
# port: it forwards only connections from loopback and the allowlisted cluster hosts, and exits when
# the rpc-server it fronts goes away.
GUARD_SRC = r'''
import ipaddress
import select
import signal
import socket
import sys
import threading
import time

_marker, LISTEN_HOST, PORT, BACKEND_PORT, RPC_PID, RPC_STARTED, ALLOW, RPC_PIPE = sys.argv[1:9]
PORT, BACKEND_PORT, RPC_PID, RPC_PIPE = int(PORT), int(BACKEND_PORT), int(RPC_PID), int(RPC_PIPE)
MAX_CLIENTS = 64
MAX_CLIENTS_PER_IP = 16
# No idle timeout: a llama.cpp client keeps one RPC connection open across prompts and aborts
# (GGML_ABORT) if it is cut, and one compute step can run for minutes on a phone. TCP keepalive
# instead drops peers that vanished (about 2 minutes: 60 s idle + 4 probes 15 s apart).
KEEPALIVE = (("TCP_KEEPIDLE", 60), ("TCP_KEEPINTVL", 15), ("TCP_KEEPCNT", 4))
CHUNK = 256 * 1024


def log(msg):
    print(f"llama-rpc-guard[{PORT}]: {msg}", flush=True)


def _normalize_net(item):
    net = ipaddress.ip_network(item, strict=False)
    if net.version == 6 and net.prefixlen == 128 and net.network_address.ipv4_mapped is not None:
        return ipaddress.ip_network(f"{net.network_address.ipv4_mapped}/32")
    return net


def build_allowlist(raw):
    nets = [ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128")]
    for item in raw.split(","):
        item = item.strip().strip("[]")
        if not item:
            continue
        try:
            nets.append(_normalize_net(item))
            continue
        except ValueError:
            pass
        try:
            for info in socket.getaddrinfo(item, None, type=socket.SOCK_STREAM):
                nets.append(_normalize_net(info[4][0].split("%")[0]))
        except (OSError, ValueError, UnicodeError):
            log(f"ignoring unresolvable allow entry {item!r}")
    return nets


NETS = build_allowlist(ALLOW)


def allowed(peer):
    try:
        addr = ipaddress.ip_address(peer.split("%")[0])
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return any(addr.version == net.version and addr in net for net in NETS)


def backend_alive():
    try:
        with open(f"/proc/{RPC_PID}/stat", encoding="utf-8", errors="replace") as fh:
            fields = fh.read().rsplit(") ", 1)[1].split()
        return fields[0] != "Z" and fields[19] == RPC_STARTED
    except (OSError, IndexError):
        return False


def pump(src, dst):
    try:
        while True:
            data = src.recv(CHUNK)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for sock in (src, dst):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle(client, slots, peer_counts, peer_lock, peer_key):
    backend = None
    try:
        backend = socket.create_connection(("127.0.0.1", BACKEND_PORT), timeout=5.0)
        for sock in (client, backend):
            sock.settimeout(None)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            for opt, value in KEEPALIVE:
                if hasattr(socket, opt):
                    try:
                        sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, opt), value)
                    except OSError:
                        pass
        upstream = threading.Thread(target=pump, args=(backend, client), daemon=True)
        upstream.start()
        pump(client, backend)
        upstream.join()
    except (OSError, RuntimeError):
        pass
    finally:
        for sock in (client, backend):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        with peer_lock:
            rem = peer_counts.get(peer_key, 1) - 1
            if rem <= 0:
                peer_counts.pop(peer_key, None)
            else:
                peer_counts[peer_key] = rem
        slots.release()


def main():
    family = socket.AF_INET6 if ":" in LISTEN_HOST else socket.AF_INET
    server = socket.socket(family, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        try:
            server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        except (AttributeError, OSError):
            pass
    server.bind((LISTEN_HOST, PORT))
    server.listen(64)
    server.setblocking(False)
    # rpc-server holds the other end of this pipe, so its end wakes the guard. Looking for it every second
    # would wake the phone all day.
    events = select.poll()
    events.register(server, select.POLLIN)
    events.register(RPC_PIPE, select.POLLIN)
    wait_ms = None
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    slots = threading.BoundedSemaphore(MAX_CLIENTS)
    peer_counts = {}
    peer_lock = threading.Lock()
    rejected = {}
    log(f"listening on {LISTEN_HOST}:{PORT} -> 127.0.0.1:{BACKEND_PORT}; allowed: loopback,{ALLOW}")
    while backend_alive():
        if any(fd == RPC_PIPE for fd, _ in events.poll(wait_ms)):
            events.unregister(RPC_PIPE)
            wait_ms = 1000  # it is just ending
            continue
        try:
            client, addr = server.accept()
        except BlockingIOError:
            continue
        except OSError:
            time.sleep(0.1)
            continue
        peer = str(addr[0])
        if not allowed(peer):
            now = time.monotonic()
            if now - rejected.get(peer, -3600.0) >= 60.0:
                if len(rejected) >= 1024:
                    cutoff = now - 60.0
                    rejected = {k: v for k, v in rejected.items() if v > cutoff}
                    if len(rejected) >= 1024:
                        # Drop oldest half rather than wiping all rate-limit entries
                        for old_k in sorted(rejected, key=rejected.get)[:512]:
                            rejected.pop(old_k, None)
                rejected[peer] = now
                log(f"rejected {peer}: not a cluster node (add it to network.llama_rpc_clients on the Master)")
            client.close()
            continue
        if not slots.acquire(blocking=False):
            client.close()
            continue
        with peer_lock:
            cur_p = peer_counts.get(peer, 0)
            if cur_p >= MAX_CLIENTS_PER_IP:
                slots.release()
                client.close()
                continue
            peer_counts[peer] = cur_p + 1
        try:
            threading.Thread(target=handle, args=(client, slots, peer_counts, peer_lock, peer), daemon=True).start()
        except RuntimeError:
            with peer_lock:
                rem = peer_counts.get(peer, 1) - 1
                if rem <= 0:
                    peer_counts.pop(peer, None)
                else:
                    peer_counts[peer] = rem
            slots.release()
            client.close()
    log("rpc-server exited; stopping guard")


main()
'''


def parse_port(value):
    if not value.isascii() or not value.isdecimal() or len(value) > 5 or not 1 <= int(value) <= 65535:
        raise ValueError(f"Invalid port {value!r} (expected 1..65535).")
    return int(value)


def parse_bind_host(value):
    clean = str(value or "0.0.0.0").strip().strip("[]")
    try:
        return str(ipaddress.ip_address(clean))
    except ValueError as exc:
        raise ValueError(f"Invalid RPC bind host IP {value!r}.") from exc


def parse_allow(values):
    """Validate comma-separated IPs, CIDRs (no broader than /8 or /48), or hostnames for the guard."""
    out = []
    for raw in values:
        for item in str(raw or "").split(","):
            item = item.strip()
            if not item:
                continue
            if len(item) > 253 or item.startswith("-") or not all(c.isascii() and (c.isalnum() or c in ".:-/[]_") for c in item):
                raise ValueError(f"Invalid RPC allow entry {item!r}.")
            clean = item.strip("[]")
            try:
                net = ipaddress.ip_network(clean, strict=False)
            except ValueError:
                if "/" in clean:
                    raise ValueError(f"Invalid RPC allow entry {item!r}.") from None
            else:
                if net.prefixlen < (8 if net.version == 4 else 48):
                    raise ValueError(f"RPC allow entry {item!r} is too broad for an unauthenticated service.")
                clean = str(net) if "/" in clean else str(net.network_address)
            if clean not in out:
                out.append(clean)
    return out


def proc_info(pid):
    proc = Path("/proc") / str(pid)
    executable = Path(os.readlink(proc / "exe").removesuffix(" (deleted)"))
    args = (proc / "cmdline").read_bytes().rstrip(b"\x00").split(b"\x00")
    fields = (proc / "stat").read_text(encoding="utf-8", errors="replace").rsplit(") ", 1)[1].split()
    return executable, args, fields


def process_start(pid, port):
    """Start time of the rpc-server listening on `port` with this PID, else None (guards against PID reuse)."""
    if pid <= 1:
        return None
    try:
        executable, args, fields = proc_info(pid)
        if executable.name in BINARIES and args[-2:] == [b"-p", str(port).encode()] and fields[0] != "Z":
            return fields[19]
    except (OSError, IndexError):
        pass
    return None


def guard_start(pid, port):
    """Start time of the PhoneCluster RPC guard for public `port` with this PID, else None."""
    if pid <= 1:
        return None
    try:
        _executable, args, fields = proc_info(pid)
        if args[3:4] == [GUARD_MARKER.encode()] and args[5:6] == [str(port).encode()] and fields[0] != "Z":
            return fields[19]
    except (OSError, IndexError):
        pass
    return None


def identity(kind, pid, port):
    return guard_start(pid, port) if kind == "guard" else process_start(pid, port)


def read_session(file, port):
    """Return verified `(kind, pid, start, port)` entries recorded for public `port`, or [] if none run."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(file, flags)
    except OSError:
        return []
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            return []
        raw = os.read(fd, 256).decode("ascii", errors="strict")
    except (OSError, UnicodeDecodeError):
        return []
    finally:
        os.close(fd)
    fields = raw.split()
    try:
        pid = int(fields[0])
    except (IndexError, ValueError):
        return []
    owned = []
    if len(fields) <= 2:
        # Legacy / loopback-only session: "<pid>" or "<pid> <start>", rpc-server on the public port.
        started = process_start(pid, port)
        if started and (len(fields) == 1 or fields[1] == started):
            owned.append(("rpc", pid, started, port))
    elif len(fields) == 5:
        # Guarded session: "<rpc pid> <rpc start> <loopback port> <guard pid> <guard start>".
        try:
            backend = parse_port(fields[2])
            guard_pid = int(fields[3])
        except ValueError:
            return []
        if guard_pid and guard_start(guard_pid, port) == fields[4]:
            owned.append(("guard", guard_pid, fields[4], port))
        if process_start(pid, backend) == fields[1]:
            owned.append(("rpc", pid, fields[1], backend))
    return owned


def listening(port, bind_host="0.0.0.0"):
    probe_host = "127.0.0.1"
    if bind_host in ("::", "[::]"):
        probe_host = "::1"
    elif bind_host not in ("", "0.0.0.0"):
        probe_host = bind_host.strip("[]")
    try:
        with socket.create_connection((probe_host, port), timeout=0.2):
            return True
    except OSError:
        return False


def write_session(session, text):
    with tempfile.NamedTemporaryFile(mode="w", dir=LOG_DIR, delete=False, encoding="ascii") as stream:
        temp = Path(stream.name)
        stream.write(text)
    try:
        temp.replace(session)
    finally:
        temp.unlink(missing_ok=True)


def free_loopback_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait_ready(process, ready):
    for _ in range(50):
        if process.poll() is not None:
            return False
        if ready():
            return True
        time.sleep(0.1)
    return False


def terminate(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def start_rpc(directory, port, bind_host="0.0.0.0", allow=()):
    session = LOG_DIR / f"llama-rpc-{port}.pid"
    if read_session(session, port):
        if not listening(port, bind_host):
            raise RuntimeError(f"Managed RPC process exists on port {port}, but its listener is unavailable.")
        print(f"Managed RPC server already running on port {port}.")
        return

    for name in BINARIES:
        candidates = [directory / "build" / "bin" / name, directory / name, shutil.which(name)]
        binary = next((path for path in candidates if path and Path(path).is_file() and os.access(path, os.X_OK)), None)
        if binary is not None:
            break
    else:
        raise RuntimeError(f"Neither ggml-rpc-server nor rpc-server was found under {directory} or on PATH.")

    if listening(port, bind_host):
        raise RuntimeError(f"Port {port} is already in use.")
    guarded = not ipaddress.ip_address(bind_host).is_loopback
    rpc_host, rpc_port = ("127.0.0.1", free_loopback_port()) if guarded else (bind_host, port)
    log_path = LOG_DIR / f"llama-rpc-{port}.log"
    rpc_proc = guard_proc = None
    written = False
    alive_read, alive_write = os.pipe()  # closes when rpc-server ends, which wakes the guard
    try:
        with log_path.open("ab") as log:
            rpc_proc = subprocess.Popen(
                [str(Path(binary).resolve()), "-H", rpc_host, "-p", str(rpc_port)],
                stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True, pass_fds=(alive_write,),
            )
        os.close(alive_write)
        alive_write = -1
        rpc_started = None

        def rpc_ready():
            nonlocal rpc_started, written
            rpc_started = rpc_started or process_start(rpc_proc.pid, rpc_port)
            if rpc_started and not written:
                # Record the PID before anything else so `llama-rpc-stop` can always clean up.
                write_session(session, f"{rpc_proc.pid} {rpc_started} {rpc_port} 0 0\n" if guarded else f"{rpc_proc.pid} {rpc_started}\n")
                written = True
            return written and listening(rpc_port, rpc_host)

        if not wait_ready(rpc_proc, rpc_ready):
            raise RuntimeError(f"RPC listener on port {rpc_port} did not become ready. See {log_path}.")
        if not guarded:
            print(f"Started {Path(binary).name} on {rpc_host}:{port} (loopback only).")
            return

        with log_path.open("ab") as log:
            guard_proc = subprocess.Popen(
                [sys.executable or "python3", "-c", GUARD_SRC, GUARD_MARKER, bind_host, str(port), str(rpc_port),
                 str(rpc_proc.pid), rpc_started, ",".join(allow), str(alive_read)],
                stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True, pass_fds=(alive_read,),
            )
        guard_started = None

        def guard_ready():
            nonlocal guard_started
            guard_started = guard_started or guard_start(guard_proc.pid, port)
            return bool(guard_started) and listening(port, bind_host)

        if not wait_ready(guard_proc, guard_ready):
            raise RuntimeError(f"RPC guard on port {port} did not become ready. See {log_path}.")
        write_session(session, f"{rpc_proc.pid} {rpc_started} {rpc_port} {guard_proc.pid} {guard_started}\n")
        clients = ", ".join(allow) if allow else "only this phone (pass allowed client IPs to open it to the cluster)"
        print(f"Started {Path(binary).name} on {bind_host}:{port} behind the PhoneCluster RPC guard (allowed: {clients}).")
    except BaseException:
        terminate(guard_proc)
        terminate(rpc_proc)
        if written:
            session.unlink(missing_ok=True)
        raise
    finally:
        for fd in (alive_read, alive_write):
            if fd >= 0:
                os.close(fd)


def stop_rpc():
    stopped = []
    errors = []
    directories = dict.fromkeys((LOG_DIR, Path(tempfile.gettempdir())))
    for directory in directories:
        for file in directory.glob("llama-rpc-*.pid"):
            if file.is_symlink() or not file.is_file() or file.stat().st_uid != os.getuid():
                continue
            try:
                port = parse_port(file.stem.removeprefix("llama-rpc-"))
            except ValueError:
                continue
            owned = read_session(file, port)
            if not owned:
                file.unlink(missing_ok=True)
                continue
            for _kind, pid, _started, _check_port in owned:
                try:
                    os.kill(pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            stopped.append((file, port, owned))

    deadline = time.monotonic() + 3
    for file, port, owned in stopped:
        survivors = False
        for kind, pid, started, check_port in owned:
            while identity(kind, pid, check_port) == started and time.monotonic() < deadline:
                time.sleep(0.05)
            if identity(kind, pid, check_port) == started:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
                kill_deadline = time.monotonic() + 1.0
                while identity(kind, pid, check_port) == started and time.monotonic() < kill_deadline:
                    time.sleep(0.05)
            if identity(kind, pid, check_port) == started:
                survivors = True
        if survivors:
            errors.append(str(port))
        else:
            file.unlink(missing_ok=True)
    if errors:
        raise RuntimeError("RPC shutdown unconfirmed on ports " + ", ".join(errors) + ".")
    print(f"Stopped {len(stopped)} managed RPC server(s)." if stopped else "No managed RPC servers were running.")


try:
    command, *args = sys.argv[1:]
    if command == "llama-rpc-start":
        directory = Path(args[0]).expanduser() if args else Path.home() / "llama.cpp"
        port = parse_port(args[1] if len(args) > 1 else "50052")
        bind_host = parse_bind_host(args[2] if len(args) > 2 else "0.0.0.0")
        allow = parse_allow([os.environ.get(key, "") for key in ALLOW_ENV_KEYS] + args[3:4])
    LOG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(LOG_DIR, 0o700)
    except OSError:
        pass
    with (LOG_DIR / "llama-rpc.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if command == "llama-rpc-start":
            start_rpc(directory, port, bind_host=bind_host, allow=allow)
        else:
            stop_rpc()
except (OSError, RuntimeError, ValueError) as exc:
    print(f"Error: {exc}", file=sys.stderr)
    sys.exit(2 if isinstance(exc, ValueError) else 1)
PY_RPC
    ;;

  docker-status)
    DK_BIN="$(command -v docker 2>/dev/null || true)"
    [[ -z "${DK_BIN}" && -x "/snap/bin/docker" ]] && DK_BIN="/snap/bin/docker"
    if [[ -z "${DK_BIN}" ]]; then
      echo "Error: docker binary not found (checked PATH and /snap/bin/docker)." >&2
      exit 1
    fi
    IS_SNAP="no"
    [[ "${DK_BIN}" == /snap/* || -d "/var/snap/docker" ]] && IS_SNAP="yes"
    echo "Docker binary : ${DK_BIN} (snap=${IS_SNAP})"
    echo "Volume root   : ${HOME}/phonecluster/docker-data"
    "${DK_BIN}" info --format 'Server: {{.ServerVersion}} | Swarm: {{.Swarm.LocalNodeState}} (manager={{.Swarm.ControlAvailable}}, nodes={{.Swarm.Nodes}}) | Running: {{.ContainersRunning}}/{{.Containers}}'
    "${DK_BIN}" ps --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'
    ;;

  docker-swarm-init)
    ADV_ADDR="${1:-}"
    if [[ -n "${ADV_ADDR}" ]] && [[ "${ADV_ADDR}" == -* || "${ADV_ADDR}" =~ [[:space:]] ]]; then
      echo "Error: Invalid advertise address '${ADV_ADDR}'." >&2
      exit 2
    fi
    DK_BIN="$(command -v docker 2>/dev/null || true)"
    [[ -z "${DK_BIN}" && -x "/snap/bin/docker" ]] && DK_BIN="/snap/bin/docker"
    if [[ -z "${DK_BIN}" ]]; then
      echo "Error: docker binary not found (install via: sudo snap install docker)." >&2
      exit 1
    fi
    SW_STATE="$("${DK_BIN}" info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null || echo inactive)"
    if [[ "${SW_STATE}" == "active" ]]; then
      echo "Docker Swarm is already active on this node."
    else
      if [[ -n "${ADV_ADDR}" ]]; then
        "${DK_BIN}" swarm init --advertise-addr "${ADV_ADDR}"
      else
        "${DK_BIN}" swarm init
      fi
    fi
    ;;

  docker-swarm-join)
    MGR_ADDR="${1:-}"
    if [[ -z "${MGR_ADDR}" || "${MGR_ADDR}" == -* || "${MGR_ADDR}" =~ [[:space:]] ]]; then
      echo "Error: Usage: docker-swarm-join <manager_ip:2377> (pass token in PHONECLUSTER_SWARM_TOKEN env var)" >&2
      exit 2
    fi
    if [[ -z "${PHONECLUSTER_SWARM_TOKEN:-}" ]]; then
      echo "Error: PHONECLUSTER_SWARM_TOKEN environment variable is required (never pass secrets in CLI args)." >&2
      exit 2
    fi
    DK_BIN="$(command -v docker 2>/dev/null || true)"
    [[ -z "${DK_BIN}" && -x "/snap/bin/docker" ]] && DK_BIN="/snap/bin/docker"
    if [[ -z "${DK_BIN}" ]]; then
      echo "Error: docker binary not found." >&2
      exit 1
    fi
    SW_STATE="$("${DK_BIN}" info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null || echo inactive)"
    if [[ "${SW_STATE}" == "active" ]]; then
      echo "Already part of an active Docker Swarm."
    else
      if ! JOIN_OUT="$("${DK_BIN}" swarm join --token "${PHONECLUSTER_SWARM_TOKEN}" "${MGR_ADDR}" 2>&1)"; then
        echo "${JOIN_OUT//"${PHONECLUSTER_SWARM_TOKEN}"/[redacted]}" >&2
        exit 1
      fi
      echo "${JOIN_OUT//"${PHONECLUSTER_SWARM_TOKEN}"/[redacted]}"
    fi
    ;;

  docker-swarm-leave)
    DK_BIN="$(command -v docker 2>/dev/null || true)"
    [[ -z "${DK_BIN}" && -x "/snap/bin/docker" ]] && DK_BIN="/snap/bin/docker"
    if [[ -z "${DK_BIN}" ]]; then
      echo "Error: docker binary not found." >&2
      exit 1
    fi
    "${DK_BIN}" swarm leave --force
    ;;

  help|-h|--help)
    cat <<'EOF'
Usage: bash scripts/05_workload_helpers.sh <subcommand> [args]

Subcommands:
  distcc-start [cidr] [jobs]       Start distccd compiler worker (default: 192.168.1.0/24)
  distcc-stop                      Stop distccd
  llama-rpc-start [dir] [port] [bind_ip] [allow]
                                   Start ggml-rpc-server or rpc-server (default: ~/llama.cpp, port 50052).
                                   rpc-server binds 127.0.0.1; a guard on bind_ip:port (default 0.0.0.0)
                                   admits only loopback, the Master, $PHONECLUSTER_RPC_ALLOW and the
                                   comma-separated IPs/CIDRs in [allow]. bind_ip 127.0.0.1 = loopback only.
  llama-rpc-stop                   Stop PhoneCluster-managed llama.cpp RPC processes
  docker-status                    Show Docker / Snap Docker version, Swarm state, and running containers
  docker-swarm-init [adv_ip]       Initialize Docker Swarm manager on this phone
  docker-swarm-join <mgr:2377>     Join Docker Swarm (reads token from PHONECLUSTER_SWARM_TOKEN env var)
  docker-swarm-leave               Leave Docker Swarm on this phone

Tip: Run across all phones from your Master phone in one command:
  python3 phonecluster_cli.py run --target all "bash ~/phonecluster/scripts/05_workload_helpers.sh distcc-start 192.168.1.0/24"
  python3 phonecluster_cli.py docker status
  python3 phonecluster_cli.py docker swarm-init
EOF
    ;;

  *)
    echo "Error: Unknown subcommand '${CMD}'. Run with --help for usage." >&2
    exit 2
    ;;
esac
