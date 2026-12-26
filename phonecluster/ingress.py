"""Zero-pip Master Dynamic TCP & UDP Ingress Router (`pc expose` / `pc unexpose` / `pc ingress`).

Exposes apps hosted on private USB `/30` subnets (`10.77.x.2`) or Dual-Plane nodes via
`<Master-IP>:<port>` using pure Python stdlib (`socket`, `selectors`, `ssl`, `threading`) with:
- Strict SSRF guard: forwards ONLY to registered cluster nodes in `config/cluster.json`.
- Reserved port guard: blocks overriding Dashboard, Worker, Discovery, Pairing, or Gateway ports.
- DoS / FD exhaustion guards: bounded TCP `max_connections` (default 128), bounded UDP
  `max_sessions` (default 256), bounded TLS handshake timeout, and automatic idle timeout eviction.
- Optional Local Cluster CA TLS termination on TCP routes (`route.tls=True`).
- Optional per-route source allowlist (`route.allow_from`): peers outside it are dropped on
  `accept()` / `recvfrom()`, before any connection slot, TLS handshake, or upstream socket is used.
- Dual-Plane aware: resolves live target IP dynamically through `MasterController.transport`.
"""

from __future__ import annotations

import dataclasses
import errno
import ipaddress
import logging
import os
import selectors
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable

try:
    import ssl
except ImportError:  # pragma: no cover - every supported Python build ships ssl
    ssl = None  # type: ignore[assignment]

from .allowfrom import SourceAllowlist
from .auth import _is_webhook_ip_disallowed
from .config import (
    ClusterConfig,
    IngressRouteConfig,
    NodeConfig,
    is_loopback_or_unspecified_host,
    normalize_host,
)
from .tls_ca import (
    LocalCAError,
    build_ingress_server_ssl_context,
    init_local_cluster_ca,
    server_cert_needs_care,
)
from .workertls import is_same_host_endpoint

LOG = logging.getLogger("phonecluster.ingress")

RELAY_CHUNK_BYTES = 64 * 1024
RELAY_MAX_BUF_BYTES = 64 * 1024
_RELAY_MAX_BURST_READS = 4
_TLS_RECORD_BYTES = 16 * 1024  # the most one TLS record can carry
# Read buffer of a new connection. It grows to RELAY_CHUNK_BYTES once a read fills it, so idle
# websockets stay small.
_RELAY_FIRST_CHUNK_BYTES = 8 * 1024
# Bulk transfers between two plain sockets go through a kernel pipe (splice), without copying the
# bytes into Python. Small and idle connections never take this path. On Android a forbidden system
# call can kill the process instead of failing, so there it stays off until _AndroidSplice tried it.
_SPLICE_AFTER_BYTES = 1024 * 1024
_SPLICE_PIPE_BYTES = 1024 * 1024
_ON_ANDROID = hasattr(sys, "getandroidapilevel")
_HAS_SPLICE = hasattr(os, "splice") and sys.platform == "linux" and not _ON_ANDROID
_SPLICE_UNSUPPORTED = frozenset({errno.EINVAL, errno.ENOSYS, errno.EPERM, errno.EACCES, errno.EOPNOTSUPP})
_SPLICE_SLOTS = threading.BoundedSemaphore(32)  # each slot holds two file descriptors
# Linux wakes accept() and select() when another thread shuts the socket down, so idle listeners need
# no polling there. Elsewhere they check for stop() twice a second.
_LISTEN_POLL_SEC = None if sys.platform in ("linux", "android") else 0.5
_ACCEPT_RETRY_SEC = 0.1
# A relay watches two sockets. poll() does that as fast as epoll, without a file descriptor of its own for
# every connection.
RelaySelector: type[selectors.BaseSelector] = getattr(selectors, "PollSelector", selectors.DefaultSelector)
_UDP_SWEEP_SEC = 2.0
_UDP_TARGET_TTL_SEC = 0.25  # an open UDP session looks its target up again after this long
UDP_MAX_DATAGRAM = 65507
DEFAULT_TLS_HANDSHAKE_TIMEOUT_SEC = 10.0
_DENIED_LOG_INTERVAL_SEC = 30.0


def _route_allowlist(route: IngressRouteConfig) -> SourceAllowlist | None:
    """Compiled `route.allow_from`, or None when the route admits every peer."""
    return SourceAllowlist(route.allow_from, field_name="ingress.allow_from") if route.allow_from else None


def _open_listen_socket(bind_host: str, kind: int, *, dual_stack: bool) -> socket.socket:
    """Create a listening/bound socket; `dual_stack` also accepts IPv4 peers on an IPv6 wildcard bind."""
    bind_h = normalize_host(bind_host) or "0.0.0.0"
    fam = socket.AF_INET6 if ":" in bind_h else socket.AF_INET
    sock = socket.socket(fam, kind)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if fam == socket.AF_INET6 and dual_stack and hasattr(socket, "IPV6_V6ONLY"):
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    except OSError:
        sock.close()
        raise
    return sock


def _listener_is_gone(exc: OSError) -> bool:
    """False for an error of one connection, or when files or memory ran out: the next accept() may work again."""
    return exc.errno in (errno.EBADF, errno.EINVAL, errno.ENOTSOCK)


def _shutdown(sock: Any, how: int) -> None:
    """Shut down the TCP connection only. SSLSocket.shutdown() would also drop the TLS state, and
    everything read afterwards would be ciphertext."""
    try:
        if isinstance(sock, socket.socket):
            socket.socket.shutdown(sock, how)
        else:
            sock.shutdown(how)
    except OSError:
        pass


_SPLICE_PROBE_DATA = bytes(range(256)) * 32
_SPLICE_PROBE_TIMEOUT_SEC = 20.0  # an old phone under load needs a few seconds to start Python
# Moves the test data the way the relay does (same flags, non-blocking sockets), then prints what arrived.
_SPLICE_PROBE_CODE = """
import fcntl, os, select, socket, sys
def pair():
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        a = socket.create_connection(srv.getsockname())
        b = srv.accept()[0]
    a.setblocking(False)
    b.setblocking(False)
    return a, b
data = bytes(range(256)) * 32
source, relay_in = pair()
relay_out, sink = pair()
r, w = os.pipe()
try:
    fcntl.fcntl(w, getattr(fcntl, "F_SETPIPE_SZ", 1031), 1048576)
except OSError:
    pass
flags = os.SPLICE_F_MOVE | os.SPLICE_F_NONBLOCK
source.sendall(data)
got = b""
while len(got) < len(data):
    select.select([relay_in], [], [])
    n = os.splice(relay_in.fileno(), w, 1048576, flags=flags)
    if not n:
        sys.exit(1)
    while n:
        select.select([], [relay_out], [])
        n -= os.splice(r, relay_out.fileno(), n, flags=flags)
    select.select([sink], [], [])
    got += sink.recv(65536)
sys.stdout.buffer.write(got)
"""


def _splice_works_in_child() -> bool:
    """Try splice in a separate Python process, which a system call filter may kill without harm."""
    if not sys.executable:
        return False
    try:
        done = subprocess.run([sys.executable, "-I", "-S", "-c", _SPLICE_PROBE_CODE], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=_SPLICE_PROBE_TIMEOUT_SEC)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    return done.returncode == 0 and done.stdout == _SPLICE_PROBE_DATA


class _AndroidSplice:
    """Turns splice on for later transfers once a child process proved that it works on this phone.

    Asked at most once per process, by the first transfer that is large enough. That transfer does not
    wait for the answer and is copied as before.
    """

    def __init__(self, possible: bool) -> None:
        self.unasked = possible
        self._lock = threading.Lock()

    def ask(self) -> None:
        with self._lock:
            if not self.unasked:
                return
            self.unasked = False
        try:
            threading.Thread(target=self._run, name="splice-probe", daemon=True).start()
        except RuntimeError:
            pass  # no thread to spare: keep copying

    @staticmethod
    def _run() -> None:
        global _HAS_SPLICE
        works = _splice_works_in_child()
        LOG.info("Kernel relaying (splice) %s on this phone", "works" if works else "is not available")
        if works:
            _HAS_SPLICE = True


_ANDROID_SPLICE = _AndroidSplice(_ON_ANDROID and hasattr(os, "splice"))


def _open_splice_pipe() -> tuple[int, int] | None:
    """A pipe for one bulk direction, or None when splice is unavailable or too many are open."""
    if not _HAS_SPLICE:
        _ANDROID_SPLICE.ask()
        return None
    if not _SPLICE_SLOTS.acquire(blocking=False):
        return None
    try:
        r_fd, w_fd = os.pipe()
    except OSError:
        _SPLICE_SLOTS.release()
        return None
    try:
        import fcntl

        fcntl.fcntl(w_fd, getattr(fcntl, "F_SETPIPE_SZ", 1031), _SPLICE_PIPE_BYTES)
    except (ImportError, OSError):
        pass  # the default size works too, with more system calls
    return r_fd, w_fd


def _close_splice_pipe(pipe: tuple[int, int]) -> None:
    for fd in pipe:
        os.close(fd)
    _SPLICE_SLOTS.release()


class _DeniedPeers:
    """Counts peers refused by `allow_from` and logs them at most every 30 s (scans must not flood logs)."""

    def __init__(self, label: str) -> None:
        self._label = label
        self.count = 0
        self.last_peer = ""
        self._last_log = 0.0

    def note(self, peer: Any) -> None:
        """Record one refusal; caller holds the proxy lock."""
        host = str(peer[0] if isinstance(peer, tuple) and peer else peer or "")
        self.count += 1
        self.last_peer = normalize_host(host.split("%", 1)[0]) or host
        now = time.monotonic()
        if now - self._last_log >= _DENIED_LOG_INTERVAL_SEC:
            self._last_log = now
            LOG.warning("%s: refused %s (not in allow_from; %d refused so far)", self._label, self.last_peer, self.count)


def _is_target_ip_unsafe(host: str) -> bool:
    """Reject link-local/metadata/multicast/unspecified targets even if misconfigured."""
    clean = normalize_host(host)
    if not clean or "%" in clean:
        return True
    try:
        addr = ipaddress.ip_address(clean)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if addr.is_loopback:
            # Loopback is allowed for registered local/ADB-forwarded nodes
            return False
        if addr.is_link_local or addr.is_multicast or addr.is_unspecified:
            return True
        if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.IPv4Network("169.254.0.0/16"):
            return True
        return False
    except ValueError:
        return _is_webhook_ip_disallowed(ipaddress.IPv4Address("0.0.0.0"))


def reserved_cluster_ports(
    config: ClusterConfig,
    *,
    extra_reserved: set[int] | None = None,
) -> set[int]:
    """Return the set of PhoneCluster control ports that Ingress must NEVER bind over."""
    ports: set[int] = {8080, 8765, 8766, 8767, 8888, 9443}
    if config.dashboard_port > 0:
        ports.add(int(config.dashboard_port))
    if config.gateway.port > 0:
        ports.add(int(config.gateway.port))
    h_port = int(getattr(config, "hostname_https_port", 9443) or 0)
    if h_port > 0:
        ports.add(h_port)
    for n in config.nodes:
        is_local = (
            is_loopback_or_unspecified_host(n.host)
            or n.role == "master"
        )
        if is_local:
            if n.worker_port > 0:
                ports.add(int(n.worker_port))
            if n.ssh_port > 0:
                ports.add(int(n.ssh_port))
        if n.usb_host and is_loopback_or_unspecified_host(n.usb_host):
            if n.usb_worker_port > 0:
                ports.add(int(n.usb_worker_port))
            if n.usb_ssh_port > 0:
                ports.add(int(n.usb_ssh_port))
        if n.adb is not None:
            if n.worker_port > 0:
                ports.add(int(n.worker_port))
            if n.ssh_port > 0:
                ports.add(int(n.ssh_port))
            if n.adb.remote_worker_port > 0:
                ports.add(int(n.adb.remote_worker_port))
            if n.adb.remote_ssh_port > 0:
                ports.add(int(n.adb.remote_ssh_port))
    if extra_reserved:
        ports.update(int(p) for p in extra_reserved if int(p) > 0)
    return ports


def resolve_registered_target(
    controller: Any,
    node_id: str,
) -> tuple[NodeConfig, str]:
    """Resolve a registered node and its active live IP (SSRF-enforced to `config.nodes`)."""
    lock = getattr(controller, "config_lock", None)
    if lock is not None:
        with lock:
            node = controller.config.get_node(node_id)
    else:
        node = controller.config.get_node(node_id)

    allowed_hosts = set(node.all_hosts())
    transport = getattr(controller, "transport", None)
    host = ""
    if transport is not None:
        d_host = normalize_host(transport.data_host(node))
        if d_host and d_host in allowed_hosts and not is_loopback_or_unspecified_host(d_host):
            host = d_host
        else:
            c_host, _, _ = transport.control_endpoint(node)
            c_norm = normalize_host(c_host)
            if c_norm and c_norm in allowed_hosts:
                host = c_norm
    if not host:
        host = normalize_host(node.host)
    if not host or host not in allowed_hosts or _is_target_ip_unsafe(host):
        raise ValueError(f"Ingress target host '{host}' for node '{node_id}' is invalid or disallowed")
    return node, host


class TcpIngressProxy:
    """Bounded, non-blocking stdlib TCP port forwarder with optional TLS termination & live byte stats."""

    _MIN_IDLE_TIMEOUT_SEC = 5.0

    def __init__(
        self,
        route: IngressRouteConfig,
        target_resolver: Callable[[], tuple[str, int]],
        *,
        ssl_context: "ssl.SSLContext | None" = None,
        tls_handshake_timeout: float = DEFAULT_TLS_HANDSHAKE_TIMEOUT_SEC,
        dual_stack: bool = False,
        label: str = "",
    ) -> None:
        self.route = route
        self._target_resolver = target_resolver
        self._ssl_context = ssl_context
        self._tls_handshake_timeout = max(0.5, float(tls_handshake_timeout))
        self._dual_stack = bool(dual_stack)
        self._allowlist = _route_allowlist(route)
        self._stop = threading.Event()
        self._sem = threading.BoundedSemaphore(max(1, int(route.max_connections)))
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._relay_threads: set[threading.Thread] = set()
        self._relay_socks: dict[int, tuple[socket.socket, socket.socket]] = {}
        self._conn_counters: dict[int, list[int]] = {}
        self._next_conn_id = 0
        self.bound_port: int = int(route.listen_port)
        self.active_connections = 0
        self.total_connections = 0
        self.rejected_connections = 0
        self._denied = _DeniedPeers(label or f"ingress TCP :{route.listen_port}")
        self.bytes_in = 0
        self.bytes_out = 0
        self.last_error = ""

    @property
    def is_running(self) -> bool:
        return self._sock is not None and not self._stop.is_set()

    def use_ssl_context(self, ctx: "ssl.SSLContext") -> None:
        """Use a renewed certificate for new connections."""
        self._ssl_context = ctx

    def start(self) -> None:
        bind_h = normalize_host(self.route.bind_host) or "0.0.0.0"
        sock = _open_listen_socket(bind_h, socket.SOCK_STREAM, dual_stack=self._dual_stack)
        try:
            sock.bind((bind_h, int(self.route.listen_port)))
            sock.listen(min(128, max(16, int(self.route.max_connections))))
            sock.settimeout(_LISTEN_POLL_SEC)
        except OSError:
            sock.close()
            raise
        self._sock = sock
        self.bound_port = int(sock.getsockname()[1])
        self._stop.clear()
        self._accept_thread = threading.Thread(
            target=self._accept_loop,
            name=f"ingress-tcp-{self.bound_port}",
            daemon=True,
        )
        self._accept_thread.start()

    def stop(self) -> None:
        self._stop.set()
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        t = self._accept_thread
        if t is not None and t.is_alive():
            t.join(timeout=2.0)
        with self._lock:
            relays = list(self._relay_threads)
            relay_socks = [s for pair in self._relay_socks.values() for s in pair]
        for s in relay_socks:
            _shutdown(s, socket.SHUT_RDWR)  # wakes the relay, which waits without polling
        deadline = time.monotonic() + 1.0
        for rt in relays:
            if not rt.is_alive():
                continue
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                break
            rt.join(timeout=rem)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            sock = self._sock
            if sock is None:
                return
            try:
                client, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError as exc:
                if self._stop.is_set() or _listener_is_gone(exc):
                    return
                with self._lock:
                    self.last_error = str(exc)[:180]
                self._stop.wait(_ACCEPT_RETRY_SEC)
                continue
            # Source allowlist first: a refused peer never takes a connection slot, a TLS
            # handshake, or an upstream socket.
            if self._allowlist is not None and not self._allowlist.allows(addr):
                with self._lock:
                    self._denied.note(addr)
                try:
                    client.close()
                except OSError:
                    pass
                continue
            if not self._sem.acquire(blocking=False):
                with self._lock:
                    self.rejected_connections += 1
                try:
                    client.close()
                except OSError:
                    pass
                continue
            with self._lock:
                self.active_connections += 1
                self.total_connections += 1
            t: threading.Thread | None = None
            try:
                t = threading.Thread(target=self._relay_conn, args=(client,), daemon=True)
                with self._lock:
                    self._relay_threads.add(t)
                t.start()
            except RuntimeError as exc:
                with self._lock:
                    if t is not None:
                        self._relay_threads.discard(t)
                    self.active_connections = max(0, self.active_connections - 1)
                    self.rejected_connections += 1
                    self.last_error = str(exc)[:180]
                try:
                    client.close()
                except OSError:
                    pass
                self._sem.release()

    def _relay_conn(self, client: socket.socket) -> None:
        active_client: socket.socket = client
        upstream: socket.socket | None = None
        sel = RelaySelector()
        ssl_want_read = (ssl.SSLWantReadError,) if ssl is not None else ()
        ssl_want_write = (ssl.SSLWantWriteError,) if ssl is not None else ()
        ssl_eof_err = (ssl.SSLEOFError,) if ssl is not None else ()
        conn_id: int | None = None
        conn_bytes = [0, 0]  # [bytes_in (upstream->client), bytes_out (client->upstream)]
        scratch_mv: memoryview | None = None
        pipes: dict[socket.socket, tuple[int, int]] = {}
        try:
            # Perform TLS handshake inside the per-connection worker thread with a bounded timeout
            # so slowloris TLS handshakes can never starve the accept loop or open backend sockets.
            if self._ssl_context is not None:
                if ssl is None:
                    raise LocalCAError("This Python build has no ssl module; TLS ingress is unavailable.")
                active_client.settimeout(self._tls_handshake_timeout)
                try:
                    active_client = self._ssl_context.wrap_socket(active_client, server_side=True)
                except (ssl.SSLError, OSError, ValueError) as exc:
                    with self._lock:
                        self.last_error = f"TLS handshake failed: {exc}"[:180]
                    return

            t_host, t_port = self._target_resolver()
            upstream = socket.create_connection((t_host, t_port), timeout=5.0)
            active_client.setblocking(False)
            upstream.setblocking(False)
            for s in (active_client, upstream):
                try:
                    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass

            with self._lock:
                self._next_conn_id += 1
                conn_id = self._next_conn_id
                self._conn_counters[conn_id] = conn_bytes
                self._relay_socks[conn_id] = (active_client, upstream)

            is_tls_client = ssl is not None and isinstance(active_client, ssl.SSLSocket)
            chunk_size = max(1, int(RELAY_CHUNK_BYTES))
            max_buf = max(1, int(RELAY_MAX_BUF_BYTES))
            peer = {active_client: upstream, upstream: active_client}
            out_buf = {active_client: bytearray(), upstream: bytearray()}
            out_off = {active_client: 0, upstream: 0}
            eof_from = {active_client: False, upstream: False}
            shut_wr = {active_client: False, upstream: False}
            ssl_read_needs_write = {active_client: False, upstream: False}
            ssl_write_needs_read = {active_client: False, upstream: False}
            reg_mask = {active_client: 0, upstream: 0}
            can_recv_into = {
                active_client: (not is_tls_client) and hasattr(active_client, "recv_into"),
                upstream: hasattr(upstream, "recv_into"),
            }
            scratch_max = min(chunk_size, max_buf)
            scratch_mv = memoryview(bytearray(min(scratch_max, _RELAY_FIRST_CHUNK_BYTES)))
            can_splice = (
                (_HAS_SPLICE or _ANDROID_SPLICE.unasked)
                and type(active_client) is socket.socket
                and type(upstream) is socket.socket
            )
            piped = {active_client: 0, upstream: 0}  # bytes waiting in the pipe towards each socket
            idle_to = max(self._MIN_IDLE_TIMEOUT_SEC, float(self.route.idle_timeout_sec))
            last_act = time.monotonic()

            def _queued(sock: socket.socket) -> int:
                return len(out_buf[sock]) - out_off[sock] + piped[sock]

            def _free(sock: socket.socket) -> int:
                # Bytes still in a pipe must leave first, or later data would overtake them.
                return 0 if piped[sock] else max_buf - _queued(sock)

            def _count(dst: socket.socket, sent: int) -> None:
                conn_bytes[1 if dst is upstream else 0] += sent

            def _append_out(dst: socket.socket, data: bytes | memoryview) -> None:
                buf = out_buf[dst]
                off = out_off[dst]
                if off:
                    if off >= len(buf):
                        buf.clear()
                        out_off[dst] = 0
                    elif len(buf) + len(data) > max_buf:
                        del buf[:off]
                        out_off[dst] = 0
                buf.extend(data)

            def _mark_eof(src: socket.socket) -> None:
                eof_from[src] = True
                other_s = peer[src]
                if _queued(other_s) == 0 and not shut_wr[other_s]:
                    shut_wr[other_s] = True
                    _shutdown(other_s, socket.SHUT_WR)

            def _stop_splicing(dst: socket.socket) -> None:
                """Splice does not work here: continue with normal copies, keeping what is in the pipe."""
                nonlocal can_splice
                can_splice = False
                while piped[dst]:
                    data = os.read(pipes[dst][0], piped[dst])
                    piped[dst] -= len(data)
                    out_buf[dst].extend(data)

            def _flush_pipe(dst: socket.socket) -> bool:
                """Send what is in the pipe. Returns True when the connection must end."""
                while piped[dst]:
                    try:
                        sent = os.splice(pipes[dst][0], dst.fileno(), piped[dst],
                                         flags=os.SPLICE_F_MOVE | os.SPLICE_F_NONBLOCK)
                    except (BlockingIOError, InterruptedError):
                        return False
                    except OSError as exc:
                        if exc.errno not in _SPLICE_UNSUPPORTED:
                            return True
                        _stop_splicing(dst)
                        return False
                    piped[dst] -= sent
                    _count(dst, sent)
                return False

            def _splice_from(src: socket.socket, dst: socket.socket) -> tuple[bool, bool]:
                """Move one batch through the pipe. Returns (ready for more, connection must end)."""
                try:
                    n = os.splice(src.fileno(), pipes[dst][1], _SPLICE_PIPE_BYTES,
                                  flags=os.SPLICE_F_MOVE | os.SPLICE_F_NONBLOCK)
                except (BlockingIOError, InterruptedError):
                    return False, False
                except OSError as exc:
                    if exc.errno not in _SPLICE_UNSUPPORTED:
                        return False, True
                    _stop_splicing(dst)
                    return True, False
                if n == 0:
                    _mark_eof(src)
                    return False, False
                piped[dst] = n
                abort_now = _flush_pipe(dst)
                return _queued(dst) == 0, abort_now

            def _flush_out(dst: socket.socket) -> tuple[int, bool]:
                if piped[dst]:
                    return 0, _flush_pipe(dst)
                buf = out_buf[dst]
                off = out_off[dst]
                if off >= len(buf):
                    if buf:
                        buf.clear()
                        out_off[dst] = 0
                    return 0, False
                base_mv = memoryview(buf)
                view = base_mv[off:]
                try:
                    sent = dst.send(view)
                except ssl_want_write:
                    ssl_write_needs_read[dst] = False
                    return 0, False
                except ssl_want_read:
                    ssl_write_needs_read[dst] = True
                    return 0, False
                except (BlockingIOError, InterruptedError):
                    return 0, False
                except OSError:
                    return 0, True
                finally:
                    view.release()
                    base_mv.release()
                if sent > 0:
                    ssl_write_needs_read[dst] = False
                    new_off = off + sent
                    if new_off >= len(buf):
                        buf.clear()
                        out_off[dst] = 0
                    else:
                        out_off[dst] = new_off
                    _count(dst, sent)
                return sent, False

            def _forward_or_buffer(dst: socket.socket, data: bytes | memoryview) -> tuple[bool, bool]:
                """Opportunistically send directly when dst has no queued bytes; buffer any remainder."""
                if out_off[dst] >= len(out_buf[dst]) and not ssl_write_needs_read[dst]:
                    if out_buf[dst]:
                        out_buf[dst].clear()
                        out_off[dst] = 0
                    try:
                        sent = dst.send(data)
                    except ssl_want_write:
                        ssl_write_needs_read[dst] = False
                        _append_out(dst, data)
                        return False, False
                    except ssl_want_read:
                        ssl_write_needs_read[dst] = True
                        _append_out(dst, data)
                        return False, False
                    except (BlockingIOError, InterruptedError):
                        _append_out(dst, data)
                        return False, False
                    except OSError:
                        return False, True
                    if sent > 0:
                        ssl_write_needs_read[dst] = False
                        _count(dst, sent)
                        if sent >= len(data):
                            return True, False
                        _append_out(dst, data[sent:])
                        return False, False
                    _append_out(dst, data)
                    return False, False
                _append_out(dst, data)
                return False, False

            def _drain_tls_pending(last_read: int = 0) -> bool:
                """Drain already-decrypted TLS bytes strictly bounded by free buffer space.

                After a full record (`last_read` bytes) the next one of an upload is usually there too, so up to
                `_RELAY_MAX_BURST_READS` are read before asking the selector again.
                """
                nonlocal last_act
                burst = 1
                while (
                    not self._stop.is_set()
                    and not eof_from[active_client]
                    and (
                        active_client.pending() > 0  # type: ignore[attr-defined]
                        or (last_read >= _TLS_RECORD_BYTES and burst < _RELAY_MAX_BURST_READS)
                    )
                ):
                    burst += 1
                    free = max_buf - _queued(upstream)
                    if free <= 0:
                        break
                    to_read = min(chunk_size, free)
                    try:
                        chunk = active_client.recv(to_read)
                    except ssl_want_read:
                        ssl_read_needs_write[active_client] = False
                        break
                    except ssl_want_write:
                        ssl_read_needs_write[active_client] = True
                        break
                    except ssl_eof_err:
                        _mark_eof(active_client)
                        break
                    except (BlockingIOError, InterruptedError):
                        break
                    except OSError:
                        return True
                    if not chunk:
                        _mark_eof(active_client)
                        break
                    ssl_read_needs_write[active_client] = False
                    last_act = time.monotonic()
                    last_read = len(chunk)
                    fully_sent, abort_now = _forward_or_buffer(upstream, chunk)
                    if abort_now:
                        return True
                    if not fully_sent and _queued(upstream) >= max_buf:
                        break
                return False

            while not self._stop.is_set():
                if (
                    eof_from[active_client]
                    and _queued(upstream) == 0
                    and eof_from[upstream]
                    and _queued(active_client) == 0
                ):
                    break

                # Drain any already-decrypted TLS bytes sitting inside OpenSSL's internal buffer
                # before waiting on OS socket readiness via selector.
                if (
                    is_tls_client
                    and not eof_from[active_client]
                    and _queued(upstream) < max_buf
                    and active_client.pending() > 0  # type: ignore[attr-defined]
                ):
                    if _drain_tls_pending():
                        break
                    if (
                        eof_from[active_client]
                        and _queued(upstream) == 0
                        and eof_from[upstream]
                        and _queued(active_client) == 0
                    ):
                        break

                for s in (active_client, upstream):
                    other_s = peer[s]
                    mask = 0
                    if not eof_from[s] and _free(other_s) > 0:
                        mask |= selectors.EVENT_WRITE if ssl_read_needs_write[s] else selectors.EVENT_READ
                    if _queued(s) > 0:
                        mask |= selectors.EVENT_READ if ssl_write_needs_read[s] else selectors.EVENT_WRITE
                    prev_mask = reg_mask[s]
                    if mask != prev_mask:
                        if mask == 0:
                            sel.unregister(s)
                        elif prev_mask == 0:
                            sel.register(s, mask)
                        else:
                            sel.modify(s, mask)
                        reg_mask[s] = mask
                if reg_mask[active_client] == 0 and reg_mask[upstream] == 0:
                    break
                rem_idle = idle_to - (time.monotonic() - last_act)
                if rem_idle <= 0.0:
                    break
                events = sel.select(timeout=rem_idle)
                if not events:
                    if time.monotonic() - last_act >= idle_to:
                        break
                    continue
                last_act = time.monotonic()
                abort = False
                for key, mask in events:
                    s: socket.socket = key.fileobj  # type: ignore[assignment]
                    other = peer[s]
                    write_ready = _queued(s) > 0 and (
                        bool(mask & selectors.EVENT_READ)
                        if ssl_write_needs_read[s]
                        else bool(mask & selectors.EVENT_WRITE)
                    )
                    if write_ready:
                        _, abort_w = _flush_out(s)
                        if abort_w:
                            abort = True
                            break
                        if _queued(s) == 0 and eof_from[other] and not shut_wr[s]:
                            shut_wr[s] = True
                            _shutdown(s, socket.SHUT_WR)
                    read_ready = (
                        not eof_from[s]
                        and _free(other) > 0
                        and (
                            bool(mask & selectors.EVENT_WRITE)
                            if ssl_read_needs_write[s]
                            else bool(mask & selectors.EVENT_READ)
                        )
                    )
                    if read_ready:
                        if s is active_client and is_tls_client:
                            free = max_buf - _queued(other)
                            if free > 0:
                                to_read = min(chunk_size, free)
                                try:
                                    chunk = s.recv(to_read)
                                except ssl_want_read:
                                    ssl_read_needs_write[s] = False
                                    continue
                                except ssl_want_write:
                                    ssl_read_needs_write[s] = True
                                    continue
                                except ssl_eof_err:
                                    _mark_eof(s)
                                    continue
                                except (BlockingIOError, InterruptedError):
                                    continue
                                except OSError:
                                    abort = True
                                    break
                                if not chunk:
                                    _mark_eof(s)
                                else:
                                    ssl_read_needs_write[s] = False
                                    _, abort_f = _forward_or_buffer(other, chunk)
                                    if abort_f:
                                        abort = True
                                        break
                                    if _drain_tls_pending(len(chunk)):
                                        abort = True
                                        break
                        else:
                            for _ in range(_RELAY_MAX_BURST_READS):
                                if self._stop.is_set() or eof_from[s]:
                                    break
                                free = _free(other)
                                if free <= 0:
                                    break
                                if can_splice and other in pipes and _queued(other) == 0:
                                    more, abort_f = _splice_from(s, other)
                                    if abort_f:
                                        abort = True
                                    if abort_f or not more:
                                        break
                                    continue
                                to_read = min(chunk_size, free)
                                if can_recv_into[s]:
                                    to_read = min(to_read, len(scratch_mv))
                                    try:
                                        n = s.recv_into(scratch_mv, to_read)
                                    except (BlockingIOError, InterruptedError):
                                        break
                                    except OSError:
                                        abort = True
                                        break
                                    if n == 0:
                                        _mark_eof(s)
                                        break
                                    view = scratch_mv[:n]
                                    try:
                                        fully_sent, abort_f = _forward_or_buffer(other, view)
                                    finally:
                                        view.release()
                                else:
                                    try:
                                        chunk = s.recv(to_read)
                                    except (BlockingIOError, InterruptedError):
                                        break
                                    except OSError:
                                        abort = True
                                        break
                                    if not chunk:
                                        _mark_eof(s)
                                        break
                                    n = len(chunk)
                                    fully_sent, abort_f = _forward_or_buffer(other, chunk)
                                if abort_f:
                                    abort = True
                                    break
                                if n == len(scratch_mv):
                                    if n < scratch_max:
                                        scratch_mv.release()
                                        scratch_mv = memoryview(bytearray(scratch_max))
                                    elif (can_splice and other not in pipes
                                          and conn_bytes[1 if other is upstream else 0] >= _SPLICE_AFTER_BYTES):
                                        pipe = _open_splice_pipe()
                                        if pipe is None:
                                            can_splice = False
                                        else:
                                            pipes[other] = pipe
                                if not fully_sent or n < to_read:
                                    break
                            if abort:
                                break
                if abort:
                    break
        except (OSError, ValueError, LocalCAError) as exc:
            with self._lock:
                self.last_error = str(exc)[:180]
        finally:
            if scratch_mv is not None:
                scratch_mv.release()
            sel.close()
            for pipe in pipes.values():
                _close_splice_pipe(pipe)
            try:
                active_client.close()
            except OSError:
                pass
            if active_client is not client:
                try:
                    client.close()
                except OSError:
                    pass
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass
            with self._lock:
                if conn_id is not None:
                    self.bytes_in += conn_bytes[0]
                    self.bytes_out += conn_bytes[1]
                    self._conn_counters.pop(conn_id, None)
                    self._relay_socks.pop(conn_id, None)
                self._relay_threads.discard(threading.current_thread())
                self.active_connections = max(0, self.active_connections - 1)
            self._sem.release()

    def stats(self) -> dict[str, Any]:
        with self._lock:
            live_in = sum(c[0] for c in self._conn_counters.values())
            live_out = sum(c[1] for c in self._conn_counters.values())
            return {
                "running": self.is_running,
                "bound_port": self.bound_port,
                "tls": bool(self.route.tls),
                "active_connections": self.active_connections,
                "total_connections": self.total_connections,
                "rejected_connections": self.rejected_connections,
                "denied_connections": self._denied.count,
                "last_denied_from": self._denied.last_peer,
                "active_sessions": 0,
                "bytes_in": self.bytes_in + live_in,
                "bytes_out": self.bytes_out + live_out,
                "last_error": self.last_error,
            }


@dataclass
class _UdpSession:
    client_addr: tuple[Any, ...]
    upstream_sock: socket.socket
    target_addr: tuple[str, int]
    last_active: float
    route: IngressRouteConfig
    resolved_at: float


class UdpIngressProxy:
    """Bounded, selector-based stdlib UDP NAT proxy with session cap & idle eviction."""

    def __init__(
        self,
        route: IngressRouteConfig,
        target_resolver: Callable[[], tuple[str, int]],
        *,
        dual_stack: bool = False,
        label: str = "",
    ) -> None:
        self.route = route
        self._target_resolver = target_resolver
        self._dual_stack = bool(dual_stack)
        self._allowlist = _route_allowlist(route)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self.bound_port: int = int(route.listen_port)
        self.active_sessions = 0
        self.total_sessions = 0
        self.dropped_packets = 0
        self._denied = _DeniedPeers(label or f"ingress UDP :{route.listen_port}")
        self.bytes_in = 0
        self.bytes_out = 0
        self.last_error = ""

    @property
    def is_running(self) -> bool:
        return self._sock is not None and not self._stop.is_set()

    def start(self) -> None:
        bind_h = normalize_host(self.route.bind_host) or "0.0.0.0"
        sock = _open_listen_socket(bind_h, socket.SOCK_DGRAM, dual_stack=self._dual_stack)
        try:
            sock.bind((bind_h, int(self.route.listen_port)))
            sock.setblocking(False)
        except OSError:
            sock.close()
            raise
        self._sock = sock
        self.bound_port = int(sock.getsockname()[1])
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._loop,
            name=f"ingress-udp-{self.bound_port}",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)  # wakes the loop; "not connected" is expected
            except OSError:
                pass
        t = self._thread
        if t is not None and t.is_alive():
            t.join(timeout=2.0)
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _loop(self) -> None:
        listen_sock = self._sock
        if listen_sock is None:
            return
        sel = selectors.DefaultSelector()
        sessions: dict[tuple[Any, ...], _UdpSession] = {}
        by_sock: dict[socket.socket, _UdpSession] = {}
        max_sess = max(1, int(self.route.max_sessions))
        idle_to = max(5.0, float(self.route.idle_timeout_sec))

        def _forget(sess: _UdpSession) -> None:
            sessions.pop(sess.client_addr, None)
            by_sock.pop(sess.upstream_sock, None)
            sel.unregister(sess.upstream_sock)
            sess.upstream_sock.close()
            with self._lock:
                self.active_sessions = len(sessions)

        def _evict_expired(now_mono: float) -> None:
            for sess in list(sessions.values()):
                if now_mono - sess.last_active >= idle_to:
                    _forget(sess)

        try:
            sel.register(listen_sock, selectors.EVENT_READ, data="listen")
            last_sweep = time.monotonic()
            while not self._stop.is_set():
                try:
                    # Without sessions there is nothing to expire.
                    events = sel.select(timeout=_UDP_SWEEP_SEC if sessions else _LISTEN_POLL_SEC)
                except (OSError, ValueError):
                    break
                now = time.monotonic()
                if (now - last_sweep) >= _UDP_SWEEP_SEC:
                    _evict_expired(now)
                    last_sweep = now

                for key, _mask in events:
                    if key.data == "listen":
                        try:
                            data, client_addr = listen_sock.recvfrom(UDP_MAX_DATAGRAM)
                        except OSError:
                            continue
                        # Source allowlist: a refused sender gets no session, no upstream socket,
                        # and no reply. (UDP senders can be forged; see docs/SECURITY.md.)
                        # An open session means this address already passed: the list never changes.
                        sess = sessions.get(client_addr)
                        if sess is None and self._allowlist is not None and not self._allowlist.allows(client_addr):
                            with self._lock:
                                self._denied.note(client_addr)
                            continue
                        route = self.route
                        if sess is not None and sess.route is route and now - sess.resolved_at < _UDP_TARGET_TTL_SEC:
                            target = sess.target_addr
                        else:
                            try:
                                target = self._target_resolver()
                            except (OSError, KeyError, ValueError) as exc:
                                with self._lock:
                                    self.last_error = str(exc)[:180]
                                continue
                            if sess is not None:
                                sess.route, sess.resolved_at = route, now
                        family = socket.AF_INET6 if ":" in target[0] else socket.AF_INET
                        if sess is not None and sess.upstream_sock.family != family:
                            _forget(sess)
                            sess = None
                        if sess is None:
                            if len(sessions) >= max_sess:
                                _evict_expired(now)
                            if len(sessions) >= max_sess:
                                with self._lock:
                                    self.dropped_packets += 1
                                continue
                            u_sock = None
                            try:
                                u_sock = socket.socket(family, socket.SOCK_DGRAM)
                                u_sock.setblocking(False)
                                sel.register(u_sock, selectors.EVENT_READ, data="upstream")
                            except (OSError, ValueError) as exc:
                                if u_sock is not None:
                                    try:
                                        u_sock.close()
                                    except OSError:
                                        pass
                                with self._lock:
                                    self.last_error = str(exc)[:180]
                                continue
                            sess = _UdpSession(
                                client_addr=client_addr,
                                upstream_sock=u_sock,
                                target_addr=target,
                                last_active=now,
                                route=route,
                                resolved_at=now,
                            )
                            sessions[client_addr] = sess
                            by_sock[u_sock] = sess
                            with self._lock:
                                self.active_sessions = len(sessions)
                                self.total_sessions += 1
                        else:
                            sess.target_addr = target
                        try:
                            sent = sess.upstream_sock.sendto(data, sess.target_addr)
                            sess.last_active = now
                            with self._lock:
                                self.bytes_out += sent
                        except OSError as exc:
                            with self._lock:
                                self.last_error = str(exc)[:180]
                    else:
                        u_sock = key.fileobj  # type: ignore[assignment]
                        sess = by_sock.get(u_sock)
                        if sess is None:
                            continue
                        try:
                            resp_data, src = u_sock.recvfrom(UDP_MAX_DATAGRAM)
                        except OSError:
                            continue
                        # Anti-spoofing guard: only accept responses from the session's actual target IP:port
                        src_ip = str(src[0]).split("%", 1)[0]
                        if (src_ip, int(src[1])) != (sess.target_addr[0], int(sess.target_addr[1])):
                            with self._lock:
                                self.dropped_packets += 1
                            continue
                        sess.last_active = now
                        try:
                            sent = listen_sock.sendto(resp_data, sess.client_addr)
                            with self._lock:
                                self.bytes_in += sent
                        except OSError:
                            pass
        finally:
            for sess in list(sessions.values()):
                try:
                    sel.unregister(sess.upstream_sock)
                except (KeyError, ValueError):
                    pass
                try:
                    sess.upstream_sock.close()
                except OSError:
                    pass
            try:
                sel.unregister(listen_sock)
            except (KeyError, ValueError):
                pass
            sel.close()
            with self._lock:
                self.active_sessions = 0

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self.is_running,
                "bound_port": self.bound_port,
                "tls": False,
                "active_connections": 0,
                "total_connections": self.total_sessions,
                "rejected_connections": self.dropped_packets,
                "denied_connections": self._denied.count,
                "last_denied_from": self._denied.last_peer,
                "active_sessions": self.active_sessions,
                "bytes_in": self.bytes_in,
                "bytes_out": self.bytes_out,
                "last_error": self.last_error,
            }


class IngressManager:
    """Thread-safe manager for dynamic Master TCP & UDP Ingress routes."""

    def __init__(
        self,
        controller: Any,
        *,
        extra_reserved_ports: set[int] | None = None,
        ca_dir: Path | str | None = None,
        tls_handshake_timeout: float = DEFAULT_TLS_HANDSHAKE_TIMEOUT_SEC,
    ) -> None:
        self.controller = controller
        self._extra_reserved = set(extra_reserved_ports or ())
        self._ca_dir: Path | None = Path(ca_dir) if ca_dir is not None else None
        self._tls_handshake_timeout = max(0.5, float(tls_handshake_timeout))
        self._lock = threading.RLock()
        self._proxies: dict[tuple[str, int], TcpIngressProxy | UdpIngressProxy] = {}
        self._errors: dict[tuple[str, int], str] = {}
        self._hostname_router: Any | None = None
        self._hostname_server: Any | None = None
        self._hostname_token = ""  # the cluster token its login page checks
        self._certificates_checked_at: float | None = None

    @property
    def ca_dir(self) -> Path | None:
        return self._ca_dir

    @ca_dir.setter
    def ca_dir(self, value: Path | str | None) -> None:
        self._ca_dir = Path(value) if value is not None else None

    def _reserved_ports(self) -> set[int]:
        extra = set(self._extra_reserved)
        gw_ov = getattr(self.controller, "gateway_port_override", None)
        if gw_ov and int(gw_ov) > 0:
            extra.add(int(gw_ov))
        with self.controller.config_lock:
            return reserved_cluster_ports(self.controller.config, extra_reserved=extra)

    def _validate_route_against_cluster(self, route: IngressRouteConfig) -> str:
        reserved = self._reserved_ports()
        if route.listen_port in reserved:
            raise ValueError(
                f"Port {route.listen_port} is reserved by PhoneCluster control services (reserved: {sorted(reserved)})"
            )
        if route.tls and route.proto != "tcp":
            raise ValueError("TLS termination is supported only for TCP ingress routes")
        node, target_ip = resolve_registered_target(self.controller, route.target_node)
        # Prevent control-plane SSRF pivot: never forward LAN Ingress directly onto a node's Worker API or SSH port
        node_control_ports = {
            p
            for p in (
                int(node.worker_port),
                int(node.usb_worker_port),
                int(node.wifi_worker_port),
                int(node.ssh_port),
                int(node.usb_ssh_port),
                int(node.adb.remote_worker_port) if node.adb is not None else 0,
                int(node.adb.remote_ssh_port) if node.adb is not None else 0,
            )
            if p > 0
        }
        if int(route.target_port) in node_control_ports:
            raise ValueError(
                f"Ingress target_port {route.target_port} on node '{node.id}' targets a protected PhoneCluster control/SSH port"
            )
        return target_ip

    def _ensure_tls_context(self, route: IngressRouteConfig) -> "ssl.SSLContext | None":
        if not route.tls:
            return None
        if route.proto != "tcp":
            raise ValueError("TLS termination is supported only for TCP ingress routes")
        if server_cert_needs_care(ca_dir=self._ca_dir):
            lock = getattr(self.controller, "config_lock", None)
            if lock is not None:
                with lock:
                    cfg = self.controller.config
            else:
                cfg = self.controller.config
            init_local_cluster_ca(config=cfg, ca_dir=self._ca_dir)
        return build_ingress_server_ssl_context(ca_dir=self._ca_dir)

    def served_directly(self, route: IngressRouteConfig) -> bool:
        """True when the app already answers on this very port of this computer, because it runs here.

        A listener would then compete with the app for the port: whichever starts first after a reboot
        wins, and the listener would relay to itself.
        """
        if route.tls or int(route.listen_port) != int(route.target_port):
            return False
        try:
            node, ip = resolve_registered_target(self.controller, route.target_node)
        except (KeyError, ValueError):
            return False
        if node.adb is not None or "usb-mode:adb" in (node.tags or []):
            return False  # 127.0.0.1 is a tunnel to a phone here
        return is_same_host_endpoint(ip)

    def release_app_ports(self, app_name: str) -> int:
        """Stop this app's plain listeners, so its container can take the same ports on this computer."""
        with self._lock:
            keys = [k for k, p in self._proxies.items() if p.route.app_name == app_name and not p.route.tls]
            for key in keys:
                self._proxies.pop(key).stop()
            return len(keys)

    def _start_proxy_locked(
        self,
        route: IngressRouteConfig,
        *,
        ssl_context: "ssl.SSLContext | None" = None,
    ) -> TcpIngressProxy | UdpIngressProxy | None:
        key = (route.proto, int(route.listen_port))
        if self.served_directly(route):
            old = self._proxies.pop(key, None)
            if old is not None:
                old.stop()
            self._errors.pop(key, None)
            return None
        # Build or auto-initialize TLS context before tearing down any existing listener.
        ctx = ssl_context if ssl_context is not None else self._ensure_tls_context(route)
        old = self._proxies.pop(key, None)
        if old is not None:
            old.stop()

        def _resolve() -> tuple[str, int]:
            current = proxy.route
            _, ip = resolve_registered_target(self.controller, current.target_node)
            return ip, int(current.target_port)

        proxy: TcpIngressProxy | UdpIngressProxy = (
            TcpIngressProxy(
                route,
                _resolve,
                ssl_context=ctx,
                tls_handshake_timeout=self._tls_handshake_timeout,
            )
            if route.proto == "tcp"
            else UdpIngressProxy(route, _resolve)
        )
        proxy.start()
        self._proxies[key] = proxy
        self._errors.pop(key, None)
        return proxy

    def start_configured_routes(self) -> None:
        """Start all enabled persisted routes in `controller.config.ingress_routes` (and HTTPS hostname listener if ready)."""
        with self.controller.config_lock:
            routes = list(self.controller.config.ingress_routes)
            raw_h_routes = list(getattr(self.controller.config, "hostname_routes", []) or [])
        with self._lock:
            for route in routes:
                if not route.enabled:
                    continue
                key = (route.proto, int(route.listen_port))
                try:
                    self._validate_route_against_cluster(route)
                    self._start_proxy_locked(route)
                    LOG.info(
                        "Ingress %s%s :%d -> %s:%d ready",
                        route.proto.upper(),
                        "+TLS" if route.tls else "",
                        route.listen_port,
                        route.target_node,
                        route.target_port,
                    )
                except Exception as exc:
                    self._errors[key] = str(exc)[:200]
                    LOG.warning("Failed starting ingress %s:%d -> %s: %s", route.proto, route.listen_port, route.target_node, exc)
        has_enabled_hostname_routes = any(isinstance(r, dict) and r.get("enabled", True) for r in raw_h_routes)
        if has_enabled_hostname_routes:
            self._start_hostname_listener_if_ready()

    def _start_hostname_listener_if_ready(self) -> None:
        """Serve (or refresh) the HTTPS hostname routes once the Local Cluster CA exists."""
        from .tls_ca import is_ca_initialized

        if not is_ca_initialized(ca_dir=self._ca_dir):
            return
        with self.controller.config_lock:
            h_port = int(getattr(self.controller.config, "hostname_https_port", 9443) or 9443)
        try:
            self.start_hostname_listener()
            LOG.info("Shared HTTPS hostname ingress listener ready on :%d", h_port)
        except Exception as exc:
            with self._lock:
                self._errors[("https_hostname", h_port)] = str(exc)[:200]
            LOG.warning("Failed starting HTTPS hostname listener on :%d: %s", h_port, exc)

    def sync_with_config(self) -> None:
        """Make the running listeners match the config after another process (the `pc` CLI) changed it.

        Unchanged routes keep their listener and open connections, and a route that only moved to another
        phone keeps its listener too.
        """
        with self._lock:
            with self.controller.config_lock:
                routes = list(self.controller.config.ingress_routes)
                hostnames = {
                    str(r.get("hostname") or "").lower()
                    for r in (getattr(self.controller.config, "hostname_routes", []) or [])
                    if isinstance(r, dict) and r.get("enabled", True)
                }
            wanted = {(r.proto, int(r.listen_port)): r for r in routes if r.enabled}
            for key in [k for k in self._proxies if k not in wanted]:
                self._proxies.pop(key).stop()
                LOG.info("Ingress %s :%d closed (route removed)", key[0].upper(), key[1])
            for key in [k for k in self._errors if k not in wanted and k[0] in {"tcp", "udp"}]:
                self._errors.pop(key)
            for key, route in wanted.items():
                proxy = self._proxies.get(key)
                try:
                    self._validate_route_against_cluster(route)
                    if proxy is None and self.served_directly(route):
                        self._errors.pop(key, None)
                        continue
                    if proxy is not None and proxy.is_running and not self.served_directly(route):
                        if proxy.route == route:
                            continue
                        moved = replace(proxy.route, target_node=route.target_node,
                                        target_port=route.target_port, app_name=route.app_name)
                        if moved == route:
                            proxy.route = route  # the target is looked up again for every connection
                            continue
                    self._start_proxy_locked(route)
                    LOG.info("Ingress %s :%d -> %s:%d ready", route.proto.upper(), route.listen_port,
                             route.target_node, route.target_port)
                except Exception as exc:
                    stale = self._proxies.pop(key, None)
                    if stale is not None:
                        stale.stop()
                    self._errors[key] = str(exc)[:200]
                    LOG.warning("Failed starting ingress %s:%d -> %s: %s", route.proto, route.listen_port,
                                route.target_node, exc)
            router = self._hostname_router
        if router is not None:
            for hostname in router.hostnames():
                if hostname not in hostnames:
                    self._drop_hostname_route(hostname)
        self._refresh_hostname_login()  # also when a certificate or the CA folder has a problem
        if hostnames:
            self._start_hostname_listener_if_ready()

    def stop_all(self) -> None:
        with self._lock:
            proxies = list(self._proxies.values())
            self._proxies.clear()
            h_srv = self._hostname_server
            self._hostname_server = None
        for p in proxies:
            p.stop()
        if h_srv is not None:
            try:
                h_srv.stop()
            except Exception as exc:
                LOG.warning("Error stopping hostname HTTPS server: %s", exc)

    def reload_tls_contexts(self) -> int:
        """Reload the Local Cluster CA server cert/key into all running TLS-enabled TCP routes."""
        reloaded = 0
        with self._lock:
            tls_items = [
                (key, proxy.route)
                for key, proxy in list(self._proxies.items())
                if isinstance(proxy, TcpIngressProxy) and proxy.route.tls
            ]
            if not tls_items:
                return 0
            ctx = build_ingress_server_ssl_context(ca_dir=self._ca_dir)
            for _key, route in tls_items:
                self._start_proxy_locked(route, ssl_context=ctx)
                reloaded += 1
        return reloaded

    def check_certificates_daily(self) -> None:
        """Called in every health round: once a day, look in the background for certificates that end soon."""
        now = time.monotonic()
        with self._lock:
            if self._certificates_checked_at is not None and now - self._certificates_checked_at < 86400.0:
                return
            self._certificates_checked_at = now
        threading.Thread(target=self.renew_certificates, name="certificate-renewal", daemon=True).start()

    def renew_certificates(self) -> int:
        """Renew certificates in their last 30 days while everything keeps running. Returns how many.

        Starting a listener does the same, but a Master can run for longer than that without a restart.
        Open connections carry on; new ones get the new certificate.
        """
        renewed = 0
        with self._lock:
            proxies = [p for p in self._proxies.values() if isinstance(p, TcpIngressProxy) and p.route.tls]
            router = self._hostname_router
        try:
            if proxies and server_cert_needs_care(ca_dir=self._ca_dir):
                ctx = self._ensure_tls_context(proxies[0].route)
                for proxy in proxies:
                    proxy.use_ssl_context(ctx)
                renewed += 1
        except (LocalCAError, OSError, ValueError, subprocess.SubprocessError) as exc:
            LOG.warning("Could not renew the Ingress server certificate: %s", exc)
        for hostname in router.hostnames() if router is not None else ():
            try:
                renewed += router.renew_certificate(hostname)
            except (LocalCAError, OSError, ValueError, subprocess.SubprocessError) as exc:
                LOG.warning("Could not renew the certificate of %s: %s", hostname, exc)
        return renewed

    def expose(
        self,
        route: IngressRouteConfig,
        *,
        start_listener: bool = True,
        save_fn: Callable[[], None] | None = None,
        replace_for_app: bool = False,
    ) -> dict[str, Any]:
        """Validate, start, and register a dynamic TCP or UDP ingress route."""
        target_ip = self._validate_route_against_cluster(route)
        key = (route.proto, int(route.listen_port))
        with self._lock:
            existing_proxy = self._proxies.get(key)
            with self.controller.config_lock:
                existing_cfg = [r for r in self.controller.config.ingress_routes if (r.proto, r.listen_port) == key]
                can_replace = (
                    replace_for_app
                    and bool(route.app_name)
                    and all(r.app_name == route.app_name for r in existing_cfg)
                )
                if (existing_proxy is not None or existing_cfg) and not can_replace:
                    raise ValueError(f"Ingress route {route.proto.upper()}:{route.listen_port} is already exposed")
                if not existing_cfg and len(self.controller.config.ingress_routes) >= 64:
                    raise ValueError("Maximum number of ingress routes (64) reached")
            # Prepare TLS context before stopping any replaced listener so CA failures stay non-destructive.
            ssl_ctx = (
                self._ensure_tls_context(route)
                if (start_listener and route.enabled and route.tls)
                else None
            )
            old_proxy = self._proxies.pop(key, None) if existing_proxy is not None else None
            if old_proxy is not None:
                old_proxy.stop()
            proxy: TcpIngressProxy | UdpIngressProxy | None = None
            if start_listener and route.enabled:
                proxy = self._start_proxy_locked(route, ssl_context=ssl_ctx)
            try:
                with self.controller.config_lock:
                    prev_routes = list(self.controller.config.ingress_routes)
                    self.controller.config.ingress_routes = [
                        r for r in prev_routes if (r.proto, r.listen_port) != key
                    ] + [route]
                    try:
                        if save_fn is not None:
                            save_fn()
                    except Exception:
                        self.controller.config.ingress_routes = prev_routes
                        raise
            except Exception:
                if proxy is not None:
                    self._proxies.pop(key, None)
                    proxy.stop()
                raise
            return self._route_dict_locked(route, target_ip_hint=target_ip)

    def set_route_tls(
        self,
        listen_port: int,
        *,
        enabled: bool,
        proto: str = "tcp",
        start_listener: bool | None = None,
        save_fn: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        """Toggle stdlib TLS termination on an existing TCP ingress route and restart its listener."""
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be a boolean")
        clean_proto = str(proto or "tcp").strip().lower()
        if clean_proto not in {"tcp", "udp"}:
            raise ValueError(f"ingress.proto must be 'tcp' or 'udp' (got '{clean_proto}')")
        if enabled and clean_proto != "tcp":
            raise ValueError("TLS termination is supported only for TCP ingress routes")
        key = (clean_proto, int(listen_port))

        with self._lock:
            with self.controller.config_lock:
                prev_routes = list(self.controller.config.ingress_routes)
                existing = next((r for r in prev_routes if (r.proto, int(r.listen_port)) == key), None)
            if existing is None:
                raise KeyError(f"Ingress route {clean_proto.upper()}:{listen_port} not found")

            # replace() keeps every other field (allow_from included) exactly as configured.
            updated = dataclasses.replace(existing, tls=enabled)
            target_ip = self._validate_route_against_cluster(updated)
            had_running_proxy = key in self._proxies
            should_run = (had_running_proxy if start_listener is None else bool(start_listener)) and updated.enabled

            ssl_ctx = self._ensure_tls_context(updated) if (should_run and updated.tls) else None
            old_proxy = self._proxies.pop(key, None)
            if old_proxy is not None:
                old_proxy.stop()

            new_proxy: TcpIngressProxy | UdpIngressProxy | None = None
            try:
                if should_run:
                    new_proxy = self._start_proxy_locked(updated, ssl_context=ssl_ctx)
                with self.controller.config_lock:
                    cur_routes = list(self.controller.config.ingress_routes)
                    self.controller.config.ingress_routes = [
                        updated if (r.proto, int(r.listen_port)) == key else r
                        for r in cur_routes
                    ]
                    try:
                        if save_fn is not None:
                            save_fn()
                    except Exception:
                        self.controller.config.ingress_routes = cur_routes
                        raise
            except Exception:
                if new_proxy is not None:
                    self._proxies.pop(key, None)
                    new_proxy.stop()
                if had_running_proxy:
                    try:
                        self._start_proxy_locked(existing)
                    except Exception:
                        pass
                raise
            return self._route_dict_locked(updated, target_ip_hint=target_ip)

    def unexpose(
        self,
        listen_port: int,
        proto: str = "tcp",
        *,
        save_fn: Callable[[], None] | None = None,
    ) -> bool:
        """Stop and remove an ingress route by `(proto, listen_port)`."""
        clean_proto = str(proto or "tcp").strip().lower()
        key = (clean_proto, int(listen_port))
        with self._lock:
            with self.controller.config_lock:
                prev_routes = list(self.controller.config.ingress_routes)
                remaining = [r for r in prev_routes if (r.proto, int(r.listen_port)) != key]
                if len(remaining) == len(prev_routes) and key not in self._proxies:
                    return False
                self.controller.config.ingress_routes = remaining
                try:
                    if save_fn is not None:
                        save_fn()
                except Exception:
                    self.controller.config.ingress_routes = prev_routes
                    raise
            proxy = self._proxies.pop(key, None)
            self._errors.pop(key, None)
            if proxy is not None:
                proxy.stop()
            return True

    def retarget_app(
        self, app_name: str, source: str, destination: str,
        port_map: dict[tuple[str, int], int], *, save_fn: Callable[[], None] | None = None,
    ) -> list[int]:
        """Check each enabled TCP upstream and switch the app's routes. Return ports needing an operator check."""
        with self.controller.config_lock:
            previous = list(self.controller.config.ingress_routes)
        updated = list(previous)
        targets = []
        upstreams = set()
        for index, route in enumerate(previous):
            if route.app_name != app_name or route.target_node not in (source, destination):
                continue
            if route.target_node == source:
                port = port_map.get((route.proto, route.target_port), route.target_port)
                route = replace(route, target_node=destination, target_port=port)
                updated[index] = route
            host = self._validate_route_against_cluster(route)
            targets.append(route)
            if route.enabled and route.proto == "tcp":
                upstreams.add((host, route.target_port))
        for host, port in sorted(upstreams):
            if not self.controller.probe_tcp_endpoint(host, port, timeout_sec=1.5).get("reachable"):
                raise ValueError(f"Destination TCP ingress target {destination}:{port} is unreachable. Retry --finish")
        with self._lock, self.controller.config_lock:
            if self.controller.config.ingress_routes != previous:
                raise ValueError("Ingress configuration changed during the move. Retry --finish")
            self.controller.config.ingress_routes = updated
            try:
                # The config writer checks its revision even when this process sees no routes to change.
                if save_fn is not None:
                    save_fn()
            except Exception:
                self.controller.config.ingress_routes = previous
                raise
            # An untagged manual route can still be carrying traffic for the source.
            offline = [r.listen_port for r in previous if r.enabled and not r.app_name
                       and r.target_node == source and (r.proto, r.target_port) in port_map]
            for route in targets:
                if self.served_directly(route):
                    old = self._proxies.pop((route.proto, route.listen_port), None)
                    if old is not None:
                        old.stop()
                    continue
                proxy = self._proxies.get((route.proto, route.listen_port))
                if proxy is not None and proxy.is_running:
                    intended = replace(proxy.route, target_node=route.target_node, target_port=route.target_port)
                    if intended == route:
                        proxy.route = route
                    else:
                        offline.append(route.listen_port)
                elif route.enabled:
                    offline.append(route.listen_port)
            return sorted(set(offline))

    def unexpose_for_app(
        self,
        app_name: str,
        *,
        target_node: str | None = None,
        save_fn: Callable[[], None] | None = None,
    ) -> int:
        """Remove routes for this app on the worker whose service was removed."""
        with self._lock:
            with self.controller.config_lock:
                matching = [(r.proto, r.listen_port) for r in self.controller.config.ingress_routes
                            if r.app_name == app_name and (target_node is None or r.target_node == target_node)]
            return sum(self.unexpose(port, proto=proto, save_fn=save_fn) for proto, port in matching)

    def _route_dict_locked(self, route: IngressRouteConfig, *, target_ip_hint: str = "") -> dict[str, Any]:
        key = (route.proto, int(route.listen_port))
        proxy = self._proxies.get(key)
        t_ip = target_ip_hint
        if not t_ip:
            try:
                _, t_ip = resolve_registered_target(self.controller, route.target_node)
            except (KeyError, ValueError):
                t_ip = ""
        direct = proxy is None and route.enabled and self.served_directly(route)
        st = proxy.stats() if proxy is not None else {
            "running": direct,
            "bound_port": route.listen_port,
            "tls": bool(route.tls),
            "active_connections": 0,
            "total_connections": 0,
            "rejected_connections": 0,
            "denied_connections": 0,
            "last_denied_from": "",
            "active_sessions": 0,
            "bytes_in": 0,
            "bytes_out": 0,
            "last_error": self._errors.get(key, ""),
        }
        return {
            "listen_port": route.listen_port,
            "proto": route.proto,
            "bind_host": route.bind_host,
            "target_node": route.target_node,
            "target_host": t_ip,
            "target_port": route.target_port,
            "app_name": route.app_name,
            "max_connections": route.max_connections,
            "max_sessions": route.max_sessions,
            "idle_timeout_sec": route.idle_timeout_sec,
            "enabled": route.enabled,
            "tls": bool(route.tls),
            "allow_from": list(route.allow_from),
            "direct": direct,
            **st,
        }

    def list_routes(self) -> list[dict[str, Any]]:
        with self.controller.config_lock:
            routes = list(self.controller.config.ingress_routes)
        with self._lock:
            return [self._route_dict_locked(r) for r in routes]

    def _ensure_hostname_router(self) -> Any:
        from .ingress_hostname import HostnameHTTPSRouter

        with self._lock:
            if self._hostname_router is None:
                self._hostname_router = HostnameHTTPSRouter(ca_dir=self._ca_dir)
            return self._hostname_router

    def _validate_hostname_route_target(self, route: Any) -> None:
        """Enforce SSRF guard on hostname routes: target must be an enrolled node and never a control/SSH port."""
        target_host = normalize_host(route.target_host)
        if not target_host or _is_target_ip_unsafe(target_host):
            raise ValueError(f"Unsafe target_host for hostname route '{route.hostname}': {route.target_host}")

        transport = getattr(self.controller, "transport", None)
        matching_nodes: list[NodeConfig] = []
        with self.controller.config_lock:
            cfg = self.controller.config
            nodes = list(cfg.nodes)
            global_control_ports = {22, 8022, 8765, 8766, 8767, 8888}
            for p in (
                int(getattr(cfg, "dashboard_port", 0) or 0),
                int(getattr(getattr(cfg, "gateway", None), "port", 0) or 0),
                int(getattr(cfg, "hostname_https_port", 9443) or 0),
            ):
                if p > 0:
                    global_control_ports.add(p)

        for node in nodes:
            node_hosts = {normalize_host(h) for h in node.all_hosts() if normalize_host(h)}
            if transport is not None:
                d_host = normalize_host(transport.data_host(node))
                if d_host:
                    node_hosts.add(d_host)
            if target_host in node_hosts:
                matching_nodes.append(node)

        if not matching_nodes:
            raise ValueError(
                f"Hostname route '{route.hostname}' target_host '{route.target_host}' does not match any enrolled cluster node"
            )

        target_port = int(route.target_port)
        control_ports = set(global_control_ports)
        for node in matching_nodes:
            for p in (
                int(node.worker_port),
                int(node.usb_worker_port),
                int(node.wifi_worker_port),
                int(node.ssh_port),
                int(node.usb_ssh_port),
                int(node.adb.remote_worker_port) if node.adb is not None else 0,
                int(node.adb.remote_ssh_port) if node.adb is not None else 0,
            ):
                if p > 0:
                    control_ports.add(p)
        if target_port in control_ports:
            raise ValueError(
                f"Hostname route '{route.hostname}' target_port {target_port} targets a protected PhoneCluster control/SSH port"
            )

    def _apply_hostname_route(self, route: Any) -> None:
        """Serve `route`. Websockets opened under other settings of the same name are closed."""
        router = self._ensure_hostname_router()
        before = router.get_route(route.hostname)
        router.register_route(route)
        if before is not None and before[0] != route and self._hostname_server is not None:
            self._hostname_server.close_websockets(route.hostname)

    def _drop_hostname_route(self, hostname: str) -> None:
        router = self._hostname_router
        if router is None or hostname not in router.hostnames():
            return
        router.unregister_route(hostname)
        if self._hostname_server is not None:
            self._hostname_server.close_websockets(hostname)

    def _refresh_hostname_login(self) -> None:
        """After the cluster token was replaced, the old one and every login made with it must stop working."""
        from .forward_auth import ForwardAuthManager

        with self._lock, self.controller.config_lock:
            token = str(self.controller.config.auth_token)
            server = self._hostname_server
            if server is None or token == self._hostname_token:
                return
            server.set_forward_auth(ForwardAuthManager(token))
            self._hostname_token = token
        for hostname in server.router.hostnames():
            entry = server.router.get_route(hostname)
            if entry is None or entry[0].require_cluster_login:
                server.close_websockets(hostname)

    def register_hostname_route(
        self,
        route_dict: dict[str, Any],
        *,
        mint_cert: bool = True,
        save_fn: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        """Validate & persist a friendly HTTPS hostname route (and mint its exact SAN leaf cert when CA ready)."""
        from .forward_auth import forward_auth_warning_for_app
        from .ingress_hostname import HostnameRoute

        route = HostnameRoute.from_dict(route_dict)
        self._validate_hostname_route_target(route)
        router = self._ensure_hostname_router()
        before = router.get_route(route.hostname)
        if mint_cert:
            from .tls_ca import is_ca_initialized

            if is_ca_initialized(ca_dir=self._ca_dir):
                self._apply_hostname_route(route)
        with self._lock, self.controller.config_lock:
            prev = list(getattr(self.controller.config, "hostname_routes", []) or [])
            updated = [r for r in prev if str(r.get("hostname") or "").lower() != route.hostname] + [route.to_dict()]
            self.controller.config.hostname_routes = updated
            try:
                if save_fn is not None:
                    save_fn()
            except Exception:
                self.controller.config.hostname_routes = prev
                if before is not None:
                    self._apply_hostname_route(before[0])
                else:
                    self._drop_hostname_route(route.hostname)
                raise
        out = route.to_dict()
        warn = forward_auth_warning_for_app(route.app_name) if route.require_cluster_login else None
        if warn:
            out["warning"] = warn
        return out

    def unregister_hostname_route(
        self,
        hostname: str,
        *,
        save_fn: Callable[[], None] | None = None,
    ) -> bool:
        from .ingress_hostname import validate_route_hostname

        clean_host = validate_route_hostname(hostname)
        with self._lock:
            self._drop_hostname_route(clean_host)
            with self.controller.config_lock:
                prev = list(getattr(self.controller.config, "hostname_routes", []) or [])
                remaining = [r for r in prev if str(r.get("hostname") or "").lower() != clean_host]
                if len(remaining) == len(prev):
                    return False
                self.controller.config.hostname_routes = remaining
                try:
                    if save_fn is not None:
                        save_fn()
                except Exception:
                    self.controller.config.hostname_routes = prev
                    raise
                return True

    def list_hostname_routes(self) -> list[dict[str, Any]]:
        with self.controller.config_lock:
            raw = list(getattr(self.controller.config, "hostname_routes", []) or [])
            port = int(getattr(self.controller.config, "hostname_https_port", 9443) or 9443)
        out: list[dict[str, Any]] = []
        for item in raw:
            if isinstance(item, dict):
                entry = dict(item)
                h = str(entry.get("hostname") or "")
                entry["url"] = f"https://{h}:{port}" if h else ""
                out.append(entry)
        return out

    def start_hostname_listener(self, *, bind_host: str = "0.0.0.0", listen_port: int | None = None) -> dict[str, Any]:
        """Start the shared SNI-strict HTTPS hostname listener (default unprivileged port 9443)."""
        from .forward_auth import ForwardAuthManager
        from .ingress_hostname import DEFAULT_HOSTNAME_HTTPS_PORT, HostnameHTTPSServer, HostnameRoute

        with self.controller.config_lock:
            port = int(listen_port if listen_port is not None else getattr(self.controller.config, "hostname_https_port", DEFAULT_HOSTNAME_HTTPS_PORT))
            token = str(self.controller.config.auth_token)
            raw_routes = list(getattr(self.controller.config, "hostname_routes", []) or [])
        router = self._ensure_hostname_router()
        registered = 0
        self._refresh_hostname_login()
        for item in raw_routes:
            if isinstance(item, dict) and item.get("enabled", True):
                try:
                    hroute = HostnameRoute.from_dict(item)
                    self._validate_hostname_route_target(hroute)
                    self._apply_hostname_route(hroute)
                    registered += 1
                except (ValueError, LocalCAError, OSError, subprocess.SubprocessError) as exc:
                    # One bad route must not take the other names down, nor stay served as it was before.
                    self._drop_hostname_route(str(item.get("hostname") or "").lower())
                    LOG.warning("Not serving hostname route %r: %s", item.get("hostname"), exc)
        with self._lock:
            if self._hostname_server is not None:
                return {"running": True, "port": self._hostname_server.listen_port, "routes": registered}
            fwd_auth = ForwardAuthManager(token)
            srv = HostnameHTTPSServer(router, bind_host=bind_host, listen_port=port, forward_auth=fwd_auth)
            srv.start()
            self._hostname_server = srv
            self._hostname_token = token
            return {"running": True, "port": srv.listen_port, "routes": registered}
