"""Zero-pip Master Dynamic TCP & UDP Ingress Router (`pc expose` / `pc unexpose` / `pc ingress`).

Exposes apps hosted on private USB `/30` subnets (`10.77.x.2`) or Dual-Plane nodes via
`<Master-IP>:<port>` using pure Python stdlib (`socket`, `selectors`, `threading`) with:
- Strict SSRF guard: forwards ONLY to registered cluster nodes in `config/cluster.json`.
- Reserved port guard: blocks overriding Dashboard, Worker, Discovery, Pairing, or Gateway ports.
- DoS / FD exhaustion guards: bounded TCP `max_connections` (default 128), bounded UDP
  `max_sessions` (default 256), and automatic idle timeout eviction (default 60s).
- Dual-Plane aware: resolves live target IP dynamically through `MasterController.transport`.
"""

from __future__ import annotations

import ipaddress
import logging
import selectors
import socket
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

from .auth import _is_webhook_ip_disallowed
from .config import (
    ClusterConfig,
    IngressRouteConfig,
    NodeConfig,
    is_loopback_or_unspecified_host,
    normalize_host,
)

LOG = logging.getLogger("phonecluster.ingress")

RELAY_CHUNK_BYTES = 16 * 1024
UDP_MAX_DATAGRAM = 65507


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
    ports: set[int] = {8080, 8765, 8766, 8767, 8888}
    if config.dashboard_port > 0:
        ports.add(int(config.dashboard_port))
    if config.gateway.port > 0:
        ports.add(int(config.gateway.port))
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
    """Bounded, non-blocking stdlib TCP port forwarder with idle timeout & live byte stats."""

    def __init__(
        self,
        route: IngressRouteConfig,
        target_resolver: Callable[[], tuple[str, int]],
    ) -> None:
        self.route = route
        self._target_resolver = target_resolver
        self._stop = threading.Event()
        self._sem = threading.BoundedSemaphore(max(1, int(route.max_connections)))
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self.bound_port: int = int(route.listen_port)
        self.active_connections = 0
        self.total_connections = 0
        self.rejected_connections = 0
        self.bytes_in = 0
        self.bytes_out = 0
        self.last_error = ""

    @property
    def is_running(self) -> bool:
        return self._sock is not None and not self._stop.is_set()

    def start(self) -> None:
        bind_h = normalize_host(self.route.bind_host) or "0.0.0.0"
        fam = socket.AF_INET6 if ":" in bind_h else socket.AF_INET
        sock = socket.socket(fam, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((bind_h, int(self.route.listen_port)))
            sock.listen(min(128, max(16, int(self.route.max_connections))))
            sock.settimeout(0.5)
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
        t = self._accept_thread
        if t is not None and t.is_alive():
            t.join(timeout=2.0)
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            sock = self._sock
            if sock is None:
                return
            try:
                client, _addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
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
            try:
                t = threading.Thread(target=self._relay_conn, args=(client,), daemon=True)
                t.start()
            except RuntimeError as exc:
                with self._lock:
                    self.active_connections = max(0, self.active_connections - 1)
                    self.rejected_connections += 1
                    self.last_error = str(exc)[:180]
                try:
                    client.close()
                except OSError:
                    pass
                self._sem.release()

    def _relay_conn(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        sel = selectors.DefaultSelector()
        try:
            t_host, t_port = self._target_resolver()
            upstream = socket.create_connection((t_host, t_port), timeout=5.0)
            client.setblocking(False)
            upstream.setblocking(False)
            peer = {client: upstream, upstream: client}
            out_buf = {client: bytearray(), upstream: bytearray()}
            eof_from = {client: False, upstream: False}
            shut_wr = {client: False, upstream: False}
            max_buf = 64 * 1024
            idle_to = max(5.0, float(self.route.idle_timeout_sec))
            last_act = time.monotonic()

            while not self._stop.is_set():
                if (eof_from[client] and not out_buf[upstream]) and (eof_from[upstream] and not out_buf[client]):
                    break
                for s in (client, upstream):
                    mask = 0
                    if not eof_from[s] and len(out_buf[peer[s]]) < max_buf:
                        mask |= selectors.EVENT_READ
                    if out_buf[s]:
                        mask |= selectors.EVENT_WRITE
                    try:
                        existing = sel.get_key(s)
                    except KeyError:
                        existing = None
                    if mask == 0:
                        if existing is not None:
                            sel.unregister(s)
                    elif existing is None:
                        sel.register(s, mask)
                    elif existing.events != mask:
                        sel.modify(s, mask)
                if not sel.get_map():
                    break
                events = sel.select(timeout=0.5)
                if not events:
                    if time.monotonic() - last_act >= idle_to:
                        break
                    continue
                last_act = time.monotonic()
                abort = False
                for key, mask in events:
                    s: socket.socket = key.fileobj  # type: ignore[assignment]
                    other = peer[s]
                    if (mask & selectors.EVENT_WRITE) and out_buf[s]:
                        try:
                            sent = s.send(out_buf[s])
                        except (BlockingIOError, InterruptedError):
                            sent = 0
                        except OSError:
                            abort = True
                            break
                        if sent > 0:
                            del out_buf[s][:sent]
                            with self._lock:
                                if s is upstream:
                                    self.bytes_out += sent
                                else:
                                    self.bytes_in += sent
                        if not out_buf[s] and eof_from[other] and not shut_wr[s]:
                            shut_wr[s] = True
                            try:
                                s.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                    if (mask & selectors.EVENT_READ) and not eof_from[s]:
                        try:
                            chunk = s.recv(RELAY_CHUNK_BYTES)
                        except (BlockingIOError, InterruptedError):
                            continue
                        except OSError:
                            abort = True
                            break
                        if not chunk:
                            eof_from[s] = True
                            if not out_buf[other] and not shut_wr[other]:
                                shut_wr[other] = True
                                try:
                                    other.shutdown(socket.SHUT_WR)
                                except OSError:
                                    pass
                        else:
                            out_buf[other].extend(chunk)
                if abort:
                    break
        except (OSError, ValueError) as exc:
            with self._lock:
                self.last_error = str(exc)[:180]
        finally:
            sel.close()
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
                self.active_connections = max(0, self.active_connections - 1)
            self._sem.release()

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self.is_running,
                "bound_port": self.bound_port,
                "active_connections": self.active_connections,
                "total_connections": self.total_connections,
                "rejected_connections": self.rejected_connections,
                "active_sessions": 0,
                "bytes_in": self.bytes_in,
                "bytes_out": self.bytes_out,
                "last_error": self.last_error,
            }


@dataclass
class _UdpSession:
    client_addr: tuple[Any, ...]
    upstream_sock: socket.socket
    target_addr: tuple[str, int]
    last_active: float


class UdpIngressProxy:
    """Bounded, selector-based stdlib UDP NAT proxy with session cap & idle eviction."""

    def __init__(
        self,
        route: IngressRouteConfig,
        target_resolver: Callable[[], tuple[str, int]],
    ) -> None:
        self.route = route
        self._target_resolver = target_resolver
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self.bound_port: int = int(route.listen_port)
        self.active_sessions = 0
        self.total_sessions = 0
        self.dropped_packets = 0
        self.bytes_in = 0
        self.bytes_out = 0
        self.last_error = ""

    @property
    def is_running(self) -> bool:
        return self._sock is not None and not self._stop.is_set()

    def start(self) -> None:
        bind_h = normalize_host(self.route.bind_host) or "0.0.0.0"
        fam = socket.AF_INET6 if ":" in bind_h else socket.AF_INET
        sock = socket.socket(fam, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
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
        t = self._thread
        if t is not None and t.is_alive():
            t.join(timeout=2.0)
        sock = self._sock
        self._sock = None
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

        def _evict_expired(now_mono: float) -> None:
            expired = [k for k, s in sessions.items() if (now_mono - s.last_active) >= idle_to]
            for k in expired:
                sess = sessions.pop(k, None)
                if sess is not None:
                    by_sock.pop(sess.upstream_sock, None)
                    try:
                        sel.unregister(sess.upstream_sock)
                    except (KeyError, ValueError):
                        pass
                    try:
                        sess.upstream_sock.close()
                    except OSError:
                        pass
            with self._lock:
                self.active_sessions = len(sessions)

        try:
            sel.register(listen_sock, selectors.EVENT_READ, data="listen")
            last_sweep = time.monotonic()
            while not self._stop.is_set():
                try:
                    events = sel.select(timeout=0.5)
                except (OSError, ValueError):
                    break
                now = time.monotonic()
                if (now - last_sweep) >= 2.0:
                    _evict_expired(now)
                    last_sweep = now

                for key, _mask in events:
                    if key.data == "listen":
                        try:
                            data, client_addr = listen_sock.recvfrom(UDP_MAX_DATAGRAM)
                        except OSError:
                            continue
                        sess = sessions.get(client_addr)
                        if sess is None:
                            if len(sessions) >= max_sess:
                                _evict_expired(now)
                            if len(sessions) >= max_sess:
                                with self._lock:
                                    self.dropped_packets += 1
                                continue
                            u_sock = None
                            try:
                                t_host, t_port = self._target_resolver()
                                u_fam = socket.AF_INET6 if ":" in t_host else socket.AF_INET
                                u_sock = socket.socket(u_fam, socket.SOCK_DGRAM)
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
                                target_addr=(t_host, t_port),
                                last_active=now,
                            )
                            sessions[client_addr] = sess
                            by_sock[u_sock] = sess
                            with self._lock:
                                self.active_sessions = len(sessions)
                                self.total_sessions += 1
                        else:
                            # Follow Dual-Plane IP failover cleanly when active target IP changes
                            try:
                                cur_target = self._target_resolver()
                                if cur_target != sess.target_addr:
                                    same_fam = (":" in cur_target[0]) == (":" in sess.target_addr[0])
                                    if same_fam:
                                        sess.target_addr = cur_target
                            except (OSError, ValueError):
                                pass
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
                "active_connections": 0,
                "total_connections": self.total_sessions,
                "rejected_connections": self.dropped_packets,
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
    ) -> None:
        self.controller = controller
        self._extra_reserved = set(extra_reserved_ports or ())
        self._lock = threading.RLock()
        self._proxies: dict[tuple[str, int], TcpIngressProxy | UdpIngressProxy] = {}
        self._errors: dict[tuple[str, int], str] = {}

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

    def _start_proxy_locked(self, route: IngressRouteConfig) -> TcpIngressProxy | UdpIngressProxy:
        key = (route.proto, int(route.listen_port))
        old = self._proxies.pop(key, None)
        if old is not None:
            old.stop()

        def _resolve() -> tuple[str, int]:
            _, ip = resolve_registered_target(self.controller, route.target_node)
            return ip, int(route.target_port)

        proxy: TcpIngressProxy | UdpIngressProxy = (
            TcpIngressProxy(route, _resolve) if route.proto == "tcp" else UdpIngressProxy(route, _resolve)
        )
        proxy.start()
        self._proxies[key] = proxy
        self._errors.pop(key, None)
        return proxy

    def start_configured_routes(self) -> None:
        """Start all enabled persisted routes in `controller.config.ingress_routes`."""
        with self.controller.config_lock:
            routes = list(self.controller.config.ingress_routes)
        with self._lock:
            for route in routes:
                if not route.enabled:
                    continue
                key = (route.proto, int(route.listen_port))
                try:
                    self._validate_route_against_cluster(route)
                    self._start_proxy_locked(route)
                    LOG.info(
                        "Ingress %s :%d -> %s:%d ready",
                        route.proto.upper(), route.listen_port, route.target_node, route.target_port,
                    )
                except Exception as exc:
                    self._errors[key] = str(exc)[:200]
                    LOG.warning("Failed starting ingress %s:%d -> %s: %s", route.proto, route.listen_port, route.target_node, exc)

    def stop_all(self) -> None:
        with self._lock:
            proxies = list(self._proxies.values())
            self._proxies.clear()
        for p in proxies:
            p.stop()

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
            old_proxy = self._proxies.pop(key, None) if existing_proxy is not None else None
            if old_proxy is not None:
                old_proxy.stop()
            proxy: TcpIngressProxy | UdpIngressProxy | None = None
            if start_listener and route.enabled:
                proxy = self._start_proxy_locked(route)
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

    def unexpose_for_app(
        self,
        app_name: str,
        *,
        save_fn: Callable[[], None] | None = None,
    ) -> int:
        """Remove all ingress routes tagged with `app_name`."""
        with self.controller.config_lock:
            matching = [(r.proto, r.listen_port) for r in self.controller.config.ingress_routes if r.app_name == app_name]
        removed = 0
        for proto, port in matching:
            if self.unexpose(port, proto=proto, save_fn=save_fn):
                removed += 1
        return removed

    def _route_dict_locked(self, route: IngressRouteConfig, *, target_ip_hint: str = "") -> dict[str, Any]:
        key = (route.proto, int(route.listen_port))
        proxy = self._proxies.get(key)
        t_ip = target_ip_hint
        if not t_ip:
            try:
                _, t_ip = resolve_registered_target(self.controller, route.target_node)
            except (KeyError, ValueError):
                t_ip = ""
        st = proxy.stats() if proxy is not None else {
            "running": False,
            "bound_port": route.listen_port,
            "active_connections": 0,
            "total_connections": 0,
            "rejected_connections": 0,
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
            **st,
        }

    def list_routes(self) -> list[dict[str, Any]]:
        with self.controller.config_lock:
            routes = list(self.controller.config.ingress_routes)
        with self._lock:
            return [self._route_dict_locked(r) for r in routes]
