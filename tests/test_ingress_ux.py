"""Offline end-to-end tests for Friendly Hostname HTTPS Routing (`ingress_hostname.py`),
Isolated Per-Host Forward-Auth (`forward_auth.py`), and Offline Mobile PWA Assets (`pwa_assets.py`).

Zero internet calls, ephemeral loopback ports only, zero ResourceWarnings under `-W error`.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import re
import socket
import ssl
import stat
import subprocess
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path

from phonecluster.allowfrom import SourceAllowlist
from phonecluster.auth import AuthRateLimiter
from phonecluster.forward_auth import (
    AUTH_COOKIE_NAME,
    AUTH_LOGIN_PATH,
    AUTH_LOGOUT_PATH,
    NON_BROWSER_API_APPS,
    ForwardAuthManager,
    forward_auth_warning_for_app,
    render_login_page_html,
    strip_auth_cookie_from_header,
    validate_redirect_path,
)
from phonecluster.ingress_hostname import (
    DEFAULT_CLUSTER_DOMAIN,
    DEFAULT_HOSTNAME_HTTPS_PORT,
    HostnameHTTPSRouter,
    HostnameHTTPSServer,
    HostnameRoute,
    build_adguard_dns_rewrites,
    build_avahi_service_commands,
    mint_hostname_leaf_cert,
    render_portless_redirect_docs,
    suggest_route_hostname,
    validate_route_hostname,
)
from phonecluster.pwa_assets import (
    APP_ICON_SVG,
    MOBILE_PWA_CSS,
    PWA_REGISTER_JS,
    SERVICE_WORKER_JS,
    build_pwa_head_tags,
    build_web_manifest,
    get_pwa_asset,
)
from phonecluster.tls_ca import CA_CERT_FILENAME, LocalCAError, init_local_cluster_ca
from phonecluster.workertls import find_openssl


def _recv_http_response(sock: socket.socket) -> tuple[int, dict[str, list[str]], bytes]:
    """Read a complete HTTP/1.1 response (Content-Length, chunked, or EOF) over a raw/TLS socket."""
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(16384)
        if not chunk:
            break
        buf.extend(chunk)
    head_end = buf.find(b"\r\n\r\n")
    if head_end == -1:
        raise AssertionError(f"Incomplete HTTP response headers: {bytes(buf)!r}")
    head_raw = bytes(buf[:head_end]).decode("latin-1")
    rest = bytearray(buf[head_end + 4 :])
    lines = head_raw.split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers.setdefault(k.strip().lower(), []).append(v.strip())

    te = ",".join(headers.get("transfer-encoding", [])).lower()
    if "chunked" in te:
        body = bytearray()
        while True:
            while b"\r\n" not in rest:
                more = sock.recv(16384)
                if not more:
                    raise AssertionError("Unexpected EOF in chunked response")
                rest.extend(more)
            idx = rest.find(b"\r\n")
            size_hex = bytes(rest[:idx]).split(b";", 1)[0].strip()
            del rest[: idx + 2]
            c_len = int(size_hex, 16)
            if c_len == 0:
                while len(rest) < 2:
                    more = sock.recv(16384)
                    if not more:
                        break
                    rest.extend(more)
                break
            while len(rest) < c_len + 2:
                more = sock.recv(16384)
                if not more:
                    raise AssertionError("Unexpected EOF in chunk payload")
                rest.extend(more)
            body.extend(rest[:c_len])
            del rest[: c_len + 2]
        return status, headers, bytes(body)

    if "content-length" in headers:
        expected = int(headers["content-length"][0])
        while len(rest) < expected:
            more = sock.recv(16384)
            if not more:
                break
            rest.extend(more)
        return status, headers, bytes(rest[:expected])

    while True:
        more = sock.recv(16384)
        if not more:
            break
        rest.extend(more)
    return status, headers, bytes(rest)


def _tls_http_request(
    port: int,
    *,
    ca_cert_path: Path,
    sni: str,
    host_header: str,
    method: str = "GET",
    path: str = "/",
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    chunked_parts: list[bytes] | None = None,
    connect_host: str = "127.0.0.1",
) -> tuple[int, dict[str, list[str]], bytes]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=str(ca_cert_path))
    with socket.create_connection((connect_host, port), timeout=20.0) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls_s:
            tls_s.settimeout(5.0)
            req_lines = [f"{method} {path} HTTP/1.1", f"Host: {host_header}"]
            for k, v in (headers or {}).items():
                req_lines.append(f"{k}: {v}")
            if chunked_parts is not None:
                req_lines.append("Transfer-Encoding: chunked")
                tls_s.sendall(("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1"))
                for part in chunked_parts:
                    tls_s.sendall(f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n")
                tls_s.sendall(b"0\r\n\r\n")
            else:
                if body:
                    req_lines.append(f"Content-Length: {len(body)}")
                tls_s.sendall(("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1") + body)
            return _recv_http_response(tls_s)


class _LoopbackUpstreamServer:
    """Multi-purpose loopback HTTP/1.1 + Chunked + WebSocket upstream test backend."""

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.hit_count = 0
        self.last_headers: dict[str, list[str]] = {}
        self.last_body: bytes = b""
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(20.0)
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(16384)
                if not chunk:
                    return
                buf.extend(chunk)
            idx = buf.find(b"\r\n\r\n")
            head = bytes(buf[:idx]).decode("latin-1")
            rest = bytearray(buf[idx + 4 :])
            lines = head.split("\r\n")
            method, path, _ver = lines[0].split(" ", 2)
            hdrs: dict[str, list[str]] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    hdrs.setdefault(k.strip().lower(), []).append(v.strip())

            with self._lock:
                self.hit_count += 1
                self.last_headers = hdrs

            # WebSocket 101 Switching Protocols echo endpoint
            if path == "/ws" and any(v.lower() == "websocket" for v in hdrs.get("upgrade", [])):
                ws_key = (hdrs.get("sec-websocket-key") or ["testkey"])[0]
                accept = base64.b64encode(
                    hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
                ).decode("ascii")
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n"
                    "\r\n"
                ).encode("ascii")
                conn.sendall(resp)
                ws_buf = bytearray(rest)
                while not self._stop.is_set():
                    while b"\n" in ws_buf:
                        nl = ws_buf.find(b"\n")
                        frame = bytes(ws_buf[: nl + 1])
                        del ws_buf[: nl + 1]
                        conn.sendall(b"ECHO:" + frame)
                    try:
                        data = conn.recv(16384)
                    except socket.timeout:
                        continue
                    if not data:
                        break
                    ws_buf.extend(data)
                return

            # Read request body if Content-Length or chunked
            body_out = bytearray()
            if "chunked" in ",".join(hdrs.get("transfer-encoding", [])).lower():
                while True:
                    while b"\r\n" not in rest:
                        more = conn.recv(16384)
                        if not more:
                            break
                        rest.extend(more)
                    c_idx = rest.find(b"\r\n")
                    if c_idx == -1:
                        break
                    c_len = int(bytes(rest[:c_idx]).split(b";", 1)[0].strip(), 16)
                    del rest[: c_idx + 2]
                    if c_len == 0:
                        break
                    while len(rest) < c_len + 2:
                        more = conn.recv(16384)
                        if not more:
                            break
                        rest.extend(more)
                    body_out.extend(rest[:c_len])
                    del rest[: c_len + 2]
            elif "content-length" in hdrs:
                cl = int(hdrs["content-length"][0])
                while len(rest) < cl:
                    more = conn.recv(16384)
                    if not more:
                        break
                    rest.extend(more)
                body_out.extend(rest[:cl])

            with self._lock:
                self.last_body = bytes(body_out)

            if path == "/stream-chunks":
                # Stream 12 distinct 16 KiB chunks via Transfer-Encoding: chunked
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\n"
                )
                for i in range(12):
                    piece = (f"CHUNK-{i:02d}:".encode("ascii") + bytes([65 + i]) * 16375)
                    conn.sendall(f"{len(piece):x}\r\n".encode("ascii") + piece + b"\r\n")
                conn.sendall(b"0\r\n\r\n")
                return

            if path == "/stream-large":
                payload = b"0123456789abcdef" * (16 * 1024)  # 256 KiB
                conn.sendall(
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                    f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode("ascii")
                )
                for off in range(0, len(payload), 16384):
                    conn.sendall(payload[off : off + 16384])
                return

            payload_obj = {
                "method": method,
                "path": path,
                "headers": hdrs,
                "body_sha256": hashlib.sha256(bytes(body_out)).hexdigest(),
                "body_len": len(body_out),
            }
            raw_json = json.dumps(payload_obj).encode("utf-8")
            conn.sendall(
                f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(raw_json)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + raw_json
            )
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                conn.close()

    def close(self) -> None:
        self._stop.set()
        with contextlib.suppress(OSError):
            self._sock.shutdown(socket.SHUT_RDWR)  # ends the wait for the next client at once
        with contextlib.suppress(OSError):
            self._sock.close()
        self._thread.join(timeout=20.0)


class TestHostnameValidationAndHelpers(unittest.TestCase):
    def test_default_port_is_9443_never_443_or_8443(self) -> None:
        self.assertEqual(DEFAULT_HOSTNAME_HTTPS_PORT, 9443)
        self.assertNotEqual(DEFAULT_HOSTNAME_HTTPS_PORT, 443)
        self.assertNotEqual(DEFAULT_HOSTNAME_HTTPS_PORT, 8443)
        self.assertGreaterEqual(DEFAULT_HOSTNAME_HTTPS_PORT, 1024)
        self.assertEqual(DEFAULT_CLUSTER_DOMAIN, "home.arpa")

    def test_validate_route_hostname(self) -> None:
        self.assertEqual(validate_route_hostname("Grafana.Home.Arpa"), "grafana.home.arpa")
        self.assertEqual(validate_route_hostname("ha.cluster.lan."), "ha.cluster.lan")
        self.assertEqual(validate_route_hostname("printer.local"), "printer.local")
        self.assertEqual(validate_route_hostname("vault.internal"), "vault.internal")
        self.assertEqual(suggest_route_hostname("home_assistant"), "home-assistant.home.arpa")

        invalid = [
            "",
            "grafana",
            "home.arpa",
            "*.home.arpa",
            "evil.com",
            "127.0.0.1",
            "192.168.1.50",
            "::1",
            "my app.home.arpa",
            "bad\r\n.home.arpa",
            "bad\x00.home.arpa",
            "-leading.home.arpa",
            "trailing-.home.arpa",
            "app.home.arpa:9443",
            "app/path.home.arpa",
        ]
        for bad in invalid:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_route_hostname(bad)

    def test_adguard_rewrites_avahi_commands_and_portless_docs(self) -> None:
        routes = [
            HostnameRoute(hostname="grafana.home.arpa", app_name="grafana", target_host="10.77.1.2", target_port=3000),
            HostnameRoute(hostname="ha.cluster.lan", app_name="home-assistant", target_host="10.77.2.2", target_port=8123),
            HostnameRoute(hostname="printer.local", app_name="octoprint", target_host="10.77.3.2", target_port=5000),
            HostnameRoute(
                hostname="disabled.home.arpa",
                app_name="kiwix",
                target_host="10.77.4.2",
                target_port=8080,
                enabled=False,
            ),
            HostnameRoute(
                hostname="disabled.local",
                app_name="kiwix",
                target_host="10.77.4.2",
                target_port=8080,
                enabled=False,
            ),
        ]
        rewrites = build_adguard_dns_rewrites(routes, "192.168.1.10")
        self.assertEqual(
            rewrites,
            [
                {"domain": "grafana.home.arpa", "answer": "192.168.1.10"},
                {"domain": "ha.cluster.lan", "answer": "192.168.1.10"},
            ],
        )

        avahi_cmds = build_avahi_service_commands(routes, "192.168.1.10")
        self.assertEqual(avahi_cmds, [["avahi-publish-address", "-R", "printer.local", "192.168.1.10"]])

        docs = render_portless_redirect_docs(9443)
        self.assertIn("nft", docs)
        self.assertIn("tcp dport 443 redirect to :9443", docs)
        self.assertIn("net.ipv4.ip_unprivileged_port_start=443", docs)
        self.assertNotIn("sudo", docs.lower())
        with self.assertRaises(ValueError):
            render_portless_redirect_docs(443)


class TestHostnameLeafCertAndLiveProxy(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.ca_dir = Path(self._td.name) / "ingress-ca"
        init_local_cluster_ca(ca_dir=self.ca_dir)
        self.ca_cert = self.ca_dir / CA_CERT_FILENAME
        self.upstream = _LoopbackUpstreamServer()
        self.auth_mgr = ForwardAuthManager("cluster-master-super-secret-token-xyz")
        self.router = HostnameHTTPSRouter(ca_dir=self.ca_dir)
        self.server = HostnameHTTPSServer(
            self.router,
            bind_host="127.0.0.1",
            listen_port=0,
            forward_auth=self.auth_mgr,
            idle_timeout_sec=10.0,
        )
        self.server.start()

    def tearDown(self) -> None:
        self.server.stop()
        self.upstream.close()
        self._td.cleanup()

    def test_exact_hostname_leaf_cert_minting_permissions_and_symlink_safety(self) -> None:
        res1 = mint_hostname_leaf_cert("grafana.home.arpa", ca_dir=self.ca_dir)
        self.assertTrue(res1["created"])
        self.assertFalse(res1["reused"])
        self.assertEqual(res1["san_entries"], ["DNS:grafana.home.arpa"])

        cert_path = Path(res1["cert_path"])
        key_path = Path(res1["key_path"])
        self.assertEqual(cert_path, self.ca_dir / "hosts" / "grafana.home.arpa.crt")
        self.assertEqual(key_path, self.ca_dir / "hosts" / "grafana.home.arpa.key")
        self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(cert_path.parent.stat().st_mode), 0o700)

        exe = find_openssl()
        self.assertIsNotNone(exe)
        proc = subprocess.run(
            [exe, "x509", "-in", str(cert_path), "-noout", "-ext", "subjectAltName"],
            capture_output=True,
            text=True,
            check=True,
            shell=False,
        )
        self.assertIn("DNS:grafana.home.arpa", proc.stdout)
        self.assertNotIn("*.", proc.stdout)

        # Idempotent reuse
        res2 = mint_hostname_leaf_cert("grafana.home.arpa", ca_dir=self.ca_dir)
        self.assertFalse(res2["created"])
        self.assertTrue(res2["reused"])
        self.assertEqual(res2["fingerprint_sha256"], res1["fingerprint_sha256"])

        # Symlink target refused
        sym_key = self.ca_dir / "hosts" / "symlink.home.arpa.key"
        sym_key.symlink_to(key_path)
        with self.assertRaises(LocalCAError):
            mint_hostname_leaf_cert("symlink.home.arpa", ca_dir=self.ca_dir)

    def test_sni_dos_unregistered_sni_rejected_with_zero_disk_writes(self) -> None:
        self.server.register_route(
            HostnameRoute(
                hostname="app1.home.arpa",
                app_name="grafana",
                target_host="127.0.0.1",
                target_port=self.upstream.port,
            )
        )
        hosts_dir = self.ca_dir / "hosts"
        before_files = sorted(p.name for p in hosts_dir.iterdir())
        self.assertEqual(before_files, ["app1.home.arpa.crt", "app1.home.arpa.key"])

        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.load_verify_locations(cafile=str(self.ca_cert))
        for probe in ("unregistered.home.arpa", "random-probe-12345.home.arpa", "evil.lan"):
            with socket.create_connection(("127.0.0.1", self.server.bound_port), timeout=20.0) as raw:
                with self.assertRaises(ssl.SSLError):
                    with client_ctx.wrap_socket(raw, server_hostname=probe):
                        pass

        after_files = sorted(p.name for p in hosts_dir.iterdir())
        self.assertEqual(after_files, before_files)
        self.assertGreaterEqual(self.server.stats()["unrecognized_sni_count"], 3)
        self.assertEqual(self.upstream.hit_count, 0)

    def test_host_sni_mismatch_returns_421_misdirected_request(self) -> None:
        self.server.register_route(
            HostnameRoute(
                hostname="app1.home.arpa",
                app_name="grafana",
                target_host="127.0.0.1",
                target_port=self.upstream.port,
            )
        )
        self.server.register_route(
            HostnameRoute(
                hostname="app2.home.arpa",
                app_name="home-assistant",
                target_host="127.0.0.1",
                target_port=self.upstream.port,
            )
        )
        status, _hdrs, body = _tls_http_request(
            self.server.bound_port,
            ca_cert_path=self.ca_cert,
            sni="app1.home.arpa",
            host_header="app2.home.arpa",
            path="/",
        )
        self.assertEqual(status, 421)
        self.assertIn(b"SNI", body)
        self.assertEqual(self.upstream.hit_count, 0)
        self.assertGreaterEqual(self.server.stats()["misdirected_requests"], 1)

    def test_spoofed_proxy_headers_stripped_and_overwritten(self) -> None:
        self.server.register_route(
            HostnameRoute(
                hostname="headers.home.arpa",
                app_name="grafana",
                target_host="127.0.0.1",
                target_port=self.upstream.port,
            )
        )
        status, _hdrs, body = _tls_http_request(
            self.server.bound_port,
            ca_cert_path=self.ca_cert,
            sni="headers.home.arpa",
            host_header="headers.home.arpa:9443",
            path="/inspect",
            headers={
                "X-Forwarded-For": "8.8.8.8, 1.1.1.1",
                "X-Forwarded-Proto": "http",
                "X-Forwarded-Host": "evil.example.com",
                "X-Real-IP": "9.9.9.9",
                "Forwarded": "for=8.8.8.8;proto=http;host=evil.example.com",
                "X-Custom-Ok": "preserve-me",
            },
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        up_hdrs = data["headers"]
        self.assertEqual(up_hdrs.get("x-forwarded-for"), ["127.0.0.1"])
        self.assertEqual(up_hdrs.get("x-forwarded-proto"), ["https"])
        self.assertEqual(up_hdrs.get("x-forwarded-host"), ["headers.home.arpa:9443"])
        self.assertEqual(up_hdrs.get("x-real-ip"), ["127.0.0.1"])
        self.assertNotIn("forwarded", up_hdrs)
        self.assertEqual(up_hdrs.get("x-custom-ok"), ["preserve-me"])

    def test_allow_from_enforcement_and_ipv4_mapped_ipv6_canonicalization(self) -> None:
        # 1. Loopback denied when not in allow_from
        self.server.register_route(
            HostnameRoute(
                hostname="restricted.home.arpa",
                app_name="kiwix",
                target_host="127.0.0.1",
                target_port=self.upstream.port,
                allow_from=["10.99.0.1"],
            )
        )
        status, _hdrs, _body = _tls_http_request(
            self.server.bound_port,
            ca_cert_path=self.ca_cert,
            sni="restricted.home.arpa",
            host_header="restricted.home.arpa",
            path="/",
        )
        self.assertEqual(status, 403)
        self.assertEqual(self.upstream.hit_count, 0)
        self.assertGreaterEqual(self.server.stats()["denied_connections"], 1)

        # 2. IPv4-mapped IPv6 `::ffff:127.0.0.1` allowlist canonicalization (unit + live dual-stack if supported)
        al_v4 = SourceAllowlist(["127.0.0.1"])
        self.assertTrue(al_v4.allows(("::ffff:127.0.0.1", 55123, 0, 0)))
        al_mapped = SourceAllowlist(["::ffff:127.0.0.1"])
        self.assertTrue(al_mapped.allows(("127.0.0.1", 55123)))
        al_other = SourceAllowlist(["10.77.1.0/30"])
        self.assertFalse(al_other.allows(("::ffff:127.0.0.1", 55123, 0, 0)))

        # Test route configured with `::ffff:127.0.0.1` on live IPv4 loopback server
        self.server.register_route(
            HostnameRoute(
                hostname="mapped.home.arpa",
                app_name="kiwix",
                target_host="127.0.0.1",
                target_port=self.upstream.port,
                allow_from=["::ffff:127.0.0.1"],
            )
        )
        status2, _hdrs2, body2 = _tls_http_request(
            self.server.bound_port,
            ca_cert_path=self.ca_cert,
            sni="mapped.home.arpa",
            host_header="mapped.home.arpa",
            path="/ok",
        )
        self.assertEqual(status2, 200)
        self.assertEqual(json.loads(body2.decode("utf-8"))["path"], "/ok")

        # Also exercise a real dual-stack `::` listener accepting an IPv4 connection (`::ffff:127.0.0.1`)
        if socket.has_ipv6:
            ds_server = HostnameHTTPSServer(
                self.router,
                bind_host="::",
                listen_port=0,
                dual_stack=True,
                idle_timeout_sec=5.0,
            )
            try:
                ds_server.start()
            except OSError:
                ds_server = None
            if ds_server is not None:
                try:
                    st_ok, _, _ = _tls_http_request(
                        ds_server.bound_port,
                        ca_cert_path=self.ca_cert,
                        sni="mapped.home.arpa",
                        host_header="mapped.home.arpa",
                        path="/ds",
                        connect_host="127.0.0.1",
                    )
                    self.assertEqual(st_ok, 200)
                    st_deny, _, _ = _tls_http_request(
                        ds_server.bound_port,
                        ca_cert_path=self.ca_cert,
                        sni="restricted.home.arpa",
                        host_header="restricted.home.arpa",
                        path="/ds",
                        connect_host="127.0.0.1",
                    )
                    self.assertEqual(st_deny, 403)
                finally:
                    ds_server.stop()

    def test_streaming_multi_chunk_response_and_chunked_request(self) -> None:
        self.server.register_route(
            HostnameRoute(
                hostname="stream.home.arpa",
                app_name="jellyfin",
                target_host="127.0.0.1",
                target_port=self.upstream.port,
            )
        )
        # 1. Multi-chunk Transfer-Encoding: chunked response (12 x 16 KiB)
        status, hdrs, body = _tls_http_request(
            self.server.bound_port,
            ca_cert_path=self.ca_cert,
            sni="stream.home.arpa",
            host_header="stream.home.arpa",
            path="/stream-chunks",
        )
        self.assertEqual(status, 200)
        self.assertIn("chunked", ",".join(hdrs.get("transfer-encoding", [])).lower())
        expected = b"".join(f"CHUNK-{i:02d}:".encode("ascii") + bytes([65 + i]) * 16375 for i in range(12))
        self.assertEqual(len(body), len(expected))
        self.assertEqual(hashlib.sha256(body).hexdigest(), hashlib.sha256(expected).hexdigest())

        # 2. Large Content-Length streaming response (256 KiB)
        st2, _h2, b2 = _tls_http_request(
            self.server.bound_port,
            ca_cert_path=self.ca_cert,
            sni="stream.home.arpa",
            host_header="stream.home.arpa",
            path="/stream-large",
        )
        self.assertEqual(st2, 200)
        expected_large = b"0123456789abcdef" * (16 * 1024)
        self.assertEqual(b2, expected_large)

        # 3. Streaming chunked POST request body (client -> upstream)
        req_parts = [b"A" * 20000, b"B" * 20000, b"C" * 12345]
        st3, _h3, b3 = _tls_http_request(
            self.server.bound_port,
            ca_cert_path=self.ca_cert,
            sni="stream.home.arpa",
            host_header="stream.home.arpa",
            method="POST",
            path="/upload",
            chunked_parts=req_parts,
        )
        self.assertEqual(st3, 200)
        info = json.loads(b3.decode("utf-8"))
        joined = b"".join(req_parts)
        self.assertEqual(info["body_len"], len(joined))
        self.assertEqual(info["body_sha256"], hashlib.sha256(joined).hexdigest())

    def test_websocket_101_bidirectional_relay(self) -> None:
        self.server.register_route(
            HostnameRoute(
                hostname="ws.home.arpa",
                app_name="home-assistant",
                target_host="127.0.0.1",
                target_port=self.upstream.port,
            )
        )
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=str(self.ca_cert))
        with socket.create_connection(("127.0.0.1", self.server.bound_port), timeout=20.0) as raw:
            with ctx.wrap_socket(raw, server_hostname="ws.home.arpa") as tls_s:
                tls_s.settimeout(5.0)
                upgrade_req = (
                    "GET /ws HTTP/1.1\r\n"
                    "Host: ws.home.arpa\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    "Sec-WebSocket-Version: 13\r\n"
                    "\r\n"
                ).encode("ascii")
                tls_s.sendall(upgrade_req)

                # Read 101 Switching Protocols response head
                resp_buf = bytearray()
                while b"\r\n\r\n" not in resp_buf:
                    c = tls_s.recv(4096)
                    if not c:
                        break
                    resp_buf.extend(c)
                head_end = resp_buf.find(b"\r\n\r\n")
                self.assertNotEqual(head_end, -1)
                head_txt = bytes(resp_buf[:head_end]).decode("latin-1")
                self.assertTrue(head_txt.startswith("HTTP/1.1 101 "))
                self.assertIn("Upgrade: websocket", head_txt)

                # Bidirectional messages over upgraded raw tunnel (including multi-KiB payload > 16 KiB)
                for msg in (b"ping-one\n", b"second-frame-123\n", b"Z" * 24576 + b"\n"):
                    tls_s.sendall(msg)
                    expected = b"ECHO:" + msg
                    got = bytearray()
                    while len(got) < len(expected):
                        chunk = tls_s.recv(16384)
                        if not chunk:
                            break
                        got.extend(chunk)
                    self.assertEqual(bytes(got), expected)

        self.assertGreaterEqual(self.server.stats()["websocket_upgrades"], 1)

    def test_forward_auth_full_login_cookie_and_cross_host_isolation_live(self) -> None:
        self.server.register_route(
            HostnameRoute(
                hostname="secret.home.arpa",
                app_name="grafana",
                target_host="127.0.0.1",
                target_port=self.upstream.port,
                require_cluster_login=True,
            )
        )
        self.server.register_route(
            HostnameRoute(
                hostname="other.home.arpa",
                app_name="home-assistant",
                target_host="127.0.0.1",
                target_port=self.upstream.port,
                require_cluster_login=True,
            )
        )

        # 1. Unauthenticated request redirects to /_pc_auth/login without hitting upstream
        st1, h1, _ = _tls_http_request(
            self.server.bound_port,
            ca_cert_path=self.ca_cert,
            sni="secret.home.arpa",
            host_header="secret.home.arpa",
            path="/dash?tab=1",
        )
        self.assertEqual(st1, 302)
        self.assertEqual(self.upstream.hit_count, 0)
        loc = h1["location"][0]
        self.assertTrue(loc.startswith(AUTH_LOGIN_PATH + "?next="))

        # 2. Fetch login page and extract CSRF nonce
        st2, _h2, login_html = _tls_http_request(
            self.server.bound_port,
            ca_cert_path=self.ca_cert,
            sni="secret.home.arpa",
            host_header="secret.home.arpa",
            path=loc,
        )
        self.assertEqual(st2, 200)
        html_text = login_html.decode("utf-8")
        m_csrf = re.search(r'name="csrf_nonce" value="([^"]+)"', html_text)
        self.assertIsNotNone(m_csrf)
        csrf_nonce = m_csrf.group(1)

        # 3. Open-redirect next rejected with 400
        bad_form = urllib.parse.urlencode(
            {"csrf_nonce": csrf_nonce, "next": "//evil.com/phish", "token": "cluster-master-super-secret-token-xyz"}
        ).encode("utf-8")
        st_bad_redir, _, _ = _tls_http_request(
            self.server.bound_port,
            ca_cert_path=self.ca_cert,
            sni="secret.home.arpa",
            host_header="secret.home.arpa",
            method="POST",
            path=AUTH_LOGIN_PATH,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=bad_form,
        )
        self.assertEqual(st_bad_redir, 400)

        # 4. Valid login POST issues host-only cookie (zero Domain=) and redirects 303
        good_form = urllib.parse.urlencode(
            {"csrf_nonce": csrf_nonce, "next": "/dash?tab=1", "token": "cluster-master-super-secret-token-xyz"}
        ).encode("utf-8")
        st3, h3, _ = _tls_http_request(
            self.server.bound_port,
            ca_cert_path=self.ca_cert,
            sni="secret.home.arpa",
            host_header="secret.home.arpa",
            method="POST",
            path=AUTH_LOGIN_PATH,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=good_form,
        )
        self.assertEqual(st3, 303)
        self.assertEqual(h3["location"][0], "/dash?tab=1")
        set_cookie = h3["set-cookie"][0]
        self.assertTrue(set_cookie.startswith(f"{AUTH_COOKIE_NAME}="))
        self.assertNotIn("domain=", set_cookie.lower())
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("Secure", set_cookie)
        self.assertIn("SameSite=Lax", set_cookie)
        self.assertNotIn("cluster-master-super-secret-token-xyz", set_cookie)
        cookie_kv = set_cookie.split(";", 1)[0]

        # 5. Replaying the same CSRF nonce is rejected (403)
        st_replay, _, _ = _tls_http_request(
            self.server.bound_port,
            ca_cert_path=self.ca_cert,
            sni="secret.home.arpa",
            host_header="secret.home.arpa",
            method="POST",
            path=AUTH_LOGIN_PATH,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=good_form,
        )
        self.assertEqual(st_replay, 403)

        # 6. Authenticated request reaches upstream AND strips __Host-pc_app_auth from upstream Cookie header
        st4, _h4, b4 = _tls_http_request(
            self.server.bound_port,
            ca_cert_path=self.ca_cert,
            sni="secret.home.arpa",
            host_header="secret.home.arpa",
            path="/dash?tab=1",
            headers={"Cookie": f"{cookie_kv}; grafana_sess=keep123"},
        )
        self.assertEqual(st4, 200)
        up_data = json.loads(b4.decode("utf-8"))
        self.assertEqual(up_data["path"], "/dash?tab=1")
        up_cookie = "; ".join(up_data["headers"].get("cookie", []))
        self.assertIn("grafana_sess=keep123", up_cookie)
        self.assertNotIn(AUTH_COOKIE_NAME, up_cookie)

        # 7. Cross-host isolation: cookie for secret.home.arpa is REJECTED on other.home.arpa!
        st5, _h5, _ = _tls_http_request(
            self.server.bound_port,
            ca_cert_path=self.ca_cert,
            sni="other.home.arpa",
            host_header="other.home.arpa",
            path="/",
            headers={"Cookie": cookie_kv},
        )
        self.assertEqual(st5, 302)

        # 8. Unauthenticated WebSocket upgrade gets 401 (not 302) without touching upstream
        before_hits = self.upstream.hit_count
        st_ws, _, _ = _tls_http_request(
            self.server.bound_port,
            ca_cert_path=self.ca_cert,
            sni="secret.home.arpa",
            host_header="secret.home.arpa",
            path="/ws",
            headers={"Upgrade": "websocket", "Connection": "Upgrade"},
        )
        self.assertEqual(st_ws, 401)
        self.assertEqual(self.upstream.hit_count, before_hits)

        # 9. Logout clears host-only cookie with Max-Age=0 and zero Domain=
        st_out, h_out, _ = _tls_http_request(
            self.server.bound_port,
            ca_cert_path=self.ca_cert,
            sni="secret.home.arpa",
            host_header="secret.home.arpa",
            method="POST",
            path=AUTH_LOGOUT_PATH,
        )
        self.assertEqual(st_out, 303)
        clear_hdr = h_out["set-cookie"][0]
        self.assertIn("Max-Age=0", clear_hdr)
        self.assertNotIn("domain=", clear_hdr.lower())

    def test_header_size_cap_431_and_cl_te_smuggling_rejected_400(self) -> None:
        self.server.register_route(
            HostnameRoute(
                hostname="guard.home.arpa",
                app_name="grafana",
                target_host="127.0.0.1",
                target_port=self.upstream.port,
            )
        )
        # 1. Oversized HTTP headers (> 64 KiB) rejected with 431
        st_431, _, _ = _tls_http_request(
            self.server.bound_port,
            ca_cert_path=self.ca_cert,
            sni="guard.home.arpa",
            host_header="guard.home.arpa",
            headers={"X-Huge": "A" * 70000},
        )
        self.assertEqual(st_431, 431)
        self.assertEqual(self.upstream.hit_count, 0)

        # 2. Conflicting Content-Length + Transfer-Encoding rejected with 400
        st_400, _, _ = _tls_http_request(
            self.server.bound_port,
            ca_cert_path=self.ca_cert,
            sni="guard.home.arpa",
            host_header="guard.home.arpa",
            method="POST",
            headers={"Content-Length": "4", "Transfer-Encoding": "chunked"},
            body=b"test",
        )
        self.assertEqual(st_400, 400)
        self.assertEqual(self.upstream.hit_count, 0)


class TestForwardAuthUnit(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = "master-bearer-secret-token-99999"
        self.mgr = ForwardAuthManager(self.secret)

    def test_host_only_cookie_isolation_expiry_and_no_raw_token(self) -> None:
        tok, set_cookie = self.mgr.issue_host_cookie("app1.home.arpa", ttl_sec=300, now=1000.0)
        self.assertNotIn(self.secret, tok)
        self.assertNotIn(self.secret, set_cookie)
        self.assertTrue(set_cookie.startswith(f"{AUTH_COOKIE_NAME}="))
        self.assertNotIn("domain=", set_cookie.lower())
        self.assertIn("Path=/", set_cookie)
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("Secure", set_cookie)
        self.assertIn("SameSite=Lax", set_cookie)

        hdr = f"{AUTH_COOKIE_NAME}={tok}"
        self.assertTrue(self.mgr.verify_host_cookie("app1.home.arpa", hdr, now=1100.0))
        # Strict cross-host rejection
        self.assertFalse(self.mgr.verify_host_cookie("app2.home.arpa", hdr, now=1100.0))
        # Expiry rejection
        self.assertFalse(self.mgr.verify_host_cookie("app1.home.arpa", hdr, now=1301.0))
        # Tampered signature rejection
        bad_tok = tok[:-1] + ("0" if tok[-1] != "0" else "1")
        self.assertFalse(self.mgr.verify_host_cookie("app1.home.arpa", f"{AUTH_COOKIE_NAME}={bad_tok}", now=1100.0))

    def test_open_redirect_validation(self) -> None:
        self.assertEqual(validate_redirect_path("/"), "/")
        self.assertEqual(validate_redirect_path("/apps/grafana?orgId=1"), "/apps/grafana?orgId=1")

        for bad in (
            "",
            "relative/path",
            "//evil.com",
            "//evil.com/path",
            "https://evil.com",
            "http://evil.com/a",
            "/\\evil.com",
            "/foo\\bar",
            "/ok\r\nSet-Cookie: pwn=1",
            "/ok\nbar",
            "javascript:alert(1)",
            "/_pc_auth/login",
            "/_pc_auth/callback",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_redirect_path(bad)

    def test_csrf_nonce_and_callback_code(self) -> None:
        nonce = self.mgr.issue_csrf_nonce("app1.home.arpa", ttl_sec=60, now=5000.0)
        self.assertTrue(self.mgr.verify_csrf_nonce("app1.home.arpa", nonce, now=5030.0))
        self.assertFalse(self.mgr.verify_csrf_nonce("app2.home.arpa", nonce, now=5030.0))
        self.assertFalse(self.mgr.verify_csrf_nonce("app1.home.arpa", nonce, now=5061.0))
        self.assertTrue(self.mgr.verify_csrf_nonce("app1.home.arpa", nonce, now=5030.0, consume=True))
        self.assertFalse(self.mgr.verify_csrf_nonce("app1.home.arpa", nonce, now=5030.0, consume=True))

        # Callback flow + open-redirect protection
        code = self.mgr.issue_callback_code("app1.home.arpa", "/panel", ttl_sec=60, now=6000.0)
        resp_bad = self.mgr.handle_auth_endpoint(
            hostname="app1.home.arpa",
            method="GET",
            target=f"/_pc_auth/callback?code={code}&next=//evil.com",
            headers={},
            now=6010.0,
        )
        self.assertEqual(resp_bad.status, 400)
        resp_ok = self.mgr.handle_auth_endpoint(
            hostname="app1.home.arpa",
            method="GET",
            target=f"/_pc_auth/callback?code={code}&next=/panel",
            headers={},
            now=6010.0,
        )
        self.assertEqual(resp_ok.status, 303)
        self.assertIn(("Location", "/panel"), resp_ok.headers)
        # Single-use replay fails
        resp_replay = self.mgr.handle_auth_endpoint(
            hostname="app1.home.arpa",
            method="GET",
            target=f"/_pc_auth/callback?code={code}&next=/panel",
            headers={},
            now=6010.0,
        )
        self.assertEqual(resp_replay.status, 403)

    def test_non_browser_api_app_warnings_and_login_html_escaping(self) -> None:
        for app in ("radicale", "obsidian-livesync", "restic-rest-server", "mosquitto", "minecraft-paper"):
            self.assertIn(app, NON_BROWSER_API_APPS)
            warn = forward_auth_warning_for_app(app)
            self.assertIsNotNone(warn)
            self.assertIn("require_cluster_login", warn or "")
        self.assertIsNone(forward_auth_warning_for_app("grafana"))
        self.assertIsNone(forward_auth_warning_for_app("home-assistant"))

        html_bytes = render_login_page_html(
            "app1.home.arpa",
            "//evil.com",
            "nonce123",
            error='<script>alert("xss")</script>',
        )
        text = html_bytes.decode("utf-8")
        self.assertNotIn("<script>", text)
        self.assertIn("&lt;script&gt;", text)
        self.assertIn('name="next" value="/"', text)
        self.assertNotIn("http://", text)
        self.assertNotIn("https://", text)

        self.assertEqual(
            strip_auth_cookie_from_header(f"a=1; {AUTH_COOKIE_NAME}=secret; b=2"),
            "a=1; b=2",
        )

    def test_login_wrong_token_and_rate_limiting(self) -> None:
        mgr = ForwardAuthManager(
            self.secret,
            rate_limiter=AuthRateLimiter(max_failures=2, window_sec=60.0, block_sec=60.0),
        )
        for _ in range(2):
            nonce = mgr.issue_csrf_nonce("app1.home.arpa", now=7000.0)
            body = urllib.parse.urlencode(
                {"csrf_nonce": nonce, "next": "/", "token": "wrong-token"}
            ).encode("utf-8")
            resp = mgr.handle_auth_endpoint(
                hostname="app1.home.arpa",
                method="POST",
                target=AUTH_LOGIN_PATH,
                headers={},
                body=body,
                client_ip="192.168.1.99",
                now=7001.0,
            )
            self.assertEqual(resp.status, 401)
        nonce3 = mgr.issue_csrf_nonce("app1.home.arpa", now=7000.0)
        body3 = urllib.parse.urlencode(
            {"csrf_nonce": nonce3, "next": "/", "token": self.secret}
        ).encode("utf-8")
        resp_429 = mgr.handle_auth_endpoint(
            hostname="app1.home.arpa",
            method="POST",
            target=AUTH_LOGIN_PATH,
            headers={},
            body=body3,
            client_ip="192.168.1.99",
            now=7002.0,
        )
        self.assertEqual(resp_429.status, 429)


class TestPwaAssets(unittest.TestCase):
    def test_manifest_is_valid_json_and_offline(self) -> None:
        raw = build_web_manifest("My Home Cluster")
        text = raw.decode("utf-8")
        data = json.loads(text)
        self.assertEqual(data["name"], "My Home Cluster")
        self.assertEqual(data["display"], "standalone")
        self.assertEqual(data["start_url"], "/")
        self.assertTrue(any(ic["src"] == "/pwa/icon.svg" and ic["type"] == "image/svg+xml" for ic in data["icons"]))
        self.assertNotIn("http://", text)
        self.assertNotIn("https://", text)

    def test_inline_svg_icon_zero_external_urls(self) -> None:
        svg_text = APP_ICON_SVG.decode("utf-8")
        self.assertIn("<svg ", svg_text)
        self.assertIn("</svg>", svg_text)
        # Strip only the standard W3C SVG XML namespace before verifying zero http(s) URLs
        without_ns = svg_text.replace('xmlns="http://www.w3.org/2000/svg"', "")
        self.assertNotIn("http://", without_ns)
        self.assertNotIn("https://", without_ns)

    def test_mobile_css_themes_and_zero_cdn(self) -> None:
        self.assertIn("@media (max-width: 720px)", MOBILE_PWA_CSS)
        for token in ("var(--bg)", "var(--panel)", "var(--text)", "var(--border)", "var(--accent)"):
            self.assertIn(token, MOBILE_PWA_CSS)
        for theme in ('[data-theme="dark"]', '[data-theme="light"]', '[data-theme="contrast"]'):
            self.assertIn(theme, MOBILE_PWA_CSS)
        self.assertNotIn("http://", MOBILE_PWA_CSS)
        self.assertNotIn("https://", MOBILE_PWA_CSS)

    def test_service_worker_strictly_network_only_for_api_mutating_and_auth(self) -> None:
        sw_text = SERVICE_WORKER_JS.decode("utf-8")
        self.assertIn("req.method !== 'GET'", sw_text)
        self.assertIn("'/api/'", sw_text)
        self.assertIn("'/_pc_auth/'", sw_text)
        self.assertIn("Authorization", sw_text)
        self.assertIn("X-CSRF-Token", sw_text)
        self.assertIn("'/pwa/manifest.json'", sw_text)
        self.assertIn("'/pwa/icon.svg'", sw_text)
        self.assertIn("'/pwa/mobile.css'", sw_text)
        self.assertNotIn("innerHTML", sw_text)
        self.assertNotIn("http://", sw_text)
        self.assertNotIn("https://", sw_text)

    def test_register_js_secure_context_guard_and_zero_innerhtml(self) -> None:
        self.assertIn("window.isSecureContext", PWA_REGISTER_JS)
        self.assertIn("'serviceWorker' in navigator", PWA_REGISTER_JS)
        self.assertIn("navigator.serviceWorker.register('/pwa/sw.js', { scope: '/' })", PWA_REGISTER_JS)
        self.assertNotIn("innerHTML", PWA_REGISTER_JS)
        self.assertNotIn("http://", PWA_REGISTER_JS)
        self.assertNotIn("https://", PWA_REGISTER_JS)

    def test_pwa_asset_dispatcher_and_head_tags(self) -> None:
        manifest_res = get_pwa_asset("/pwa/manifest.json", cluster_name="Lab")
        self.assertIsNotNone(manifest_res)
        body, ctype, _hdrs = manifest_res  # type: ignore[misc]
        self.assertIn("application/manifest+json", ctype)
        self.assertEqual(json.loads(body.decode("utf-8"))["name"], "Lab")

        sw_res = get_pwa_asset("/pwa/sw.js")
        self.assertIsNotNone(sw_res)
        _sw_body, sw_ctype, sw_hdrs = sw_res  # type: ignore[misc]
        self.assertIn("application/javascript", sw_ctype)
        self.assertEqual(sw_hdrs.get("Service-Worker-Allowed"), "/")

        self.assertIsNotNone(get_pwa_asset("/pwa/icon.svg"))
        self.assertIsNotNone(get_pwa_asset("/pwa/mobile.css"))
        self.assertIsNotNone(get_pwa_asset("/pwa/register.js"))
        self.assertIsNone(get_pwa_asset("/api/status"))

        head = build_pwa_head_tags()
        self.assertIn('/pwa/manifest.json', head)
        self.assertIn('/pwa/icon.svg', head)
        self.assertIn('/pwa/mobile.css', head)
        self.assertNotIn("http://", head)
        self.assertNotIn("https://", head)


class TestWave2Integration(unittest.TestCase):
    def test_reserved_9443_ca_dir_property_dashboard_pwa_and_403_lockout(self) -> None:
        import io
        import urllib.error
        import urllib.request
        from contextlib import redirect_stdout
        from phonecluster.cli import main as cli_main
        from phonecluster.config import ClusterConfig, NodeConfig, save_config
        from phonecluster.dashboard import DashboardHTTPServer
        from phonecluster.ingress import IngressManager, reserved_cluster_ports
        from phonecluster.master import MasterController
        from phonecluster.scaffold import RESERVED_CORE_PORTS

        self.assertIn(9443, RESERVED_CORE_PORTS)
        token = "wave2-dash-secret-token-123456"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def _req(port: int, path: str, method: str = "GET", body: dict[str, Any] | None = None, auth: bool = True) -> tuple[int, dict[str, str], bytes]:
            data = json.dumps(body).encode("utf-8") if body is not None else None
            headers = {"Authorization": f"Bearer {token}"} if auth else {}
            if data is not None:
                headers["Content-Type"] = "application/json"
            req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
            try:
                with opener.open(req, timeout=20.0) as resp:
                    return int(resp.status), {k.lower(): v for k, v in resp.headers.items()}, resp.read()
            except urllib.error.HTTPError as exc:
                with exc:
                    return int(exc.code), {k.lower(): v for k, v in exc.headers.items()}, exc.read()

        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cluster.json"
            cfg = ClusterConfig(
                cluster_name="wave2-lab",
                auth_token=token,
                dashboard_require_auth=False,
                nodes=[NodeConfig(id="node0", host="127.0.0.1", role="master", worker_port=8765, auth_token=token)],
            )
            save_config(cfg, cfg_path)
            self.assertIn(9443, reserved_cluster_ports(cfg))

            ctrl = MasterController(cfg)
            im = IngressManager(ctrl, ca_dir=Path(td) / "ca")
            self.assertEqual(im.ca_dir, Path(td) / "ca")
            im.ca_dir = Path(td) / "ca2"
            self.assertEqual(im.ca_dir, Path(td) / "ca2")

            srv = DashboardHTTPServer(
                ("127.0.0.1", 0),
                ctrl,
                config_path=cfg_path,
                enable_usb_watchdog=False,
                enable_transport_prober=False,
                enable_ingress=False,
                enable_alerts=False,
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            try:
                # 1. Static offline PWA endpoints work without auth and serve proper headers
                c_man, _h_man, b_man = _req(port, "/pwa/manifest.json", auth=False)
                self.assertEqual(c_man, 200)
                self.assertEqual(json.loads(b_man.decode("utf-8"))["name"], "wave2-lab")
                c_sw, h_sw, _b_sw = _req(port, "/pwa/sw.js", auth=False)
                self.assertEqual(c_sw, 200)
                self.assertEqual(h_sw.get("service-worker-allowed"), "/")
                c_css, _, _ = _req(port, "/pwa/mobile.css", auth=False)
                self.assertEqual(c_css, 200)

                # 2. Authenticated GET metadata endpoints work
                for get_p in ("/api/secrets", "/api/cron", "/api/standby", "/api/ingress/hostnames", "/api/ingress/dns-rewrites"):
                    c_g, _, b_g = _req(port, get_p)
                    self.assertEqual(c_g, 200, f"GET {get_p} failed")
                    self.assertIsInstance(json.loads(b_g.decode("utf-8")), dict)

                # 3. Mutating Wave 2 POST routes strictly return 403 when --require-auth is disabled
                for post_p, payload in (
                    ("/api/cron/trigger", {"job_id": "backup_verify"}),
                    ("/api/cron/pause", {"job_id": "backup_verify", "paused": True}),
                    ("/api/ingress/hostname/register", {"hostname": "app.home.arpa", "app_name": "grafana", "target_host": "127.0.0.1", "target_port": 3002}),
                    ("/api/ingress/hostname/remove", {"hostname": "app.home.arpa"}),
                ):
                    c_p, _, _ = _req(port, post_p, method="POST", body=payload)
                    self.assertEqual(c_p, 403, f"Expected 403 on {post_p} when --require-auth is off")
            finally:
                srv.shutdown()
                srv.server_close()

            # 4. CLI Wave 2 smoke round-trip (chaos, secrets list, ingress portless-docs)
            for argv in (
                ["chaos", "--all", "--json"],
                ["secrets", "list", "--state-dir", td, "--json"],
                ["ingress", "portless-docs"],
            ):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_main(["--config", str(cfg_path), *argv])
                self.assertEqual(rc, 0, argv)
                if "--json" in argv:
                    self.assertIsInstance(json.loads(buf.getvalue()), dict)

    def test_verifier_regressions_forward_auth_ssrf_and_cli(self) -> None:
        import io
        from contextlib import redirect_stdout
        from phonecluster.cli import main as cli_main
        from phonecluster.config import ClusterConfig, NodeConfig, save_config
        from phonecluster.ingress import IngressManager
        from phonecluster.master import MasterController
        from phonecluster.tls_ca import init_local_cluster_ca

        token = "verifier-ingress-token-12345678"
        upstream = _LoopbackUpstreamServer()
        self.addCleanup(upstream.close)

        with tempfile.TemporaryDirectory() as td:
            ca_dir = Path(td) / "ca"
            cfg_path = Path(td) / "cluster.json"
            cfg = ClusterConfig(
                cluster_name="verifier-lab",
                auth_token=token,
                hostname_https_port=0,
                nodes=[NodeConfig(id="node0", host="127.0.0.1", role="master", worker_port=8765, ssh_port=22, auth_token=token)],
            )
            save_config(cfg, cfg_path)
            init_local_cluster_ca(config=cfg, ca_dir=ca_dir)
            ca_cert = ca_dir / CA_CERT_FILENAME

            ctrl = MasterController(cfg)
            mgr = IngressManager(ctrl, ca_dir=ca_dir)

            # 1. SSRF guard rejects unregistered target_host and protected control/SSH ports
            with self.assertRaises(ValueError):
                mgr.register_hostname_route({
                    "hostname": "evil.home.arpa",
                    "app_name": "grafana",
                    "target_host": "192.168.99.99",
                    "target_port": 3000,
                })
            for ctrl_port in (8765, 22, 8022, 8080):
                with self.assertRaises(ValueError):
                    mgr.register_hostname_route({
                        "hostname": "ctrl.home.arpa",
                        "app_name": "grafana",
                        "target_host": "127.0.0.1",
                        "target_port": ctrl_port,
                    })

            # 2. Register valid hostname route with require_cluster_login and start via start_configured_routes()
            mgr.register_hostname_route(
                {
                    "hostname": "dash.home.arpa",
                    "app_name": "grafana",
                    "target_host": "127.0.0.1",
                    "target_port": upstream.port,
                    "require_cluster_login": True,
                },
                save_fn=lambda: save_config(ctrl.config, cfg_path),
            )
            mgr.start_configured_routes()
            self.addCleanup(mgr.stop_all)
            self.assertIsNotNone(mgr._hostname_server)
            bound_port = mgr._hostname_server.bound_port

            # 3. End-to-end forward-auth login preserving multi-param query string (?a=1&b=2)
            st1, h1, _ = _tls_http_request(
                bound_port,
                ca_cert_path=ca_cert,
                sni="dash.home.arpa",
                host_header="dash.home.arpa",
                path="/view?a=1&b=2",
            )
            self.assertEqual(st1, 302)
            loc = h1["location"][0]
            self.assertIn("%26b%3D2", loc)

            st2, _h2, login_html = _tls_http_request(
                bound_port,
                ca_cert_path=ca_cert,
                sni="dash.home.arpa",
                host_header="dash.home.arpa",
                path=loc,
            )
            self.assertEqual(st2, 200)
            html_text = login_html.decode("utf-8")
            m_csrf = re.search(r'name="csrf_nonce" value="([^"]+)"', html_text)
            m_next = re.search(r'name="next" value="([^"]+)"', html_text)
            self.assertIsNotNone(m_csrf)
            self.assertIsNotNone(m_next)
            assert m_csrf is not None and m_next is not None
            self.assertEqual(m_next.group(1).replace("&amp;", "&"), "/view?a=1&b=2")

            form_body = urllib.parse.urlencode(
                {"csrf_nonce": m_csrf.group(1), "next": "/view?a=1&b=2", "token": token}
            ).encode("utf-8")
            st3, h3, _ = _tls_http_request(
                bound_port,
                ca_cert_path=ca_cert,
                sni="dash.home.arpa",
                host_header="dash.home.arpa",
                method="POST",
                path=AUTH_LOGIN_PATH,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body=form_body,
            )
            self.assertEqual(st3, 303)
            self.assertEqual(h3["location"][0], "/view?a=1&b=2")
            cookie_hdr = h3["set-cookie"][0].split(";", 1)[0]

            st4, _h4, body4 = _tls_http_request(
                bound_port,
                ca_cert_path=ca_cert,
                sni="dash.home.arpa",
                host_header="dash.home.arpa",
                path="/view?a=1&b=2",
                headers={"Cookie": cookie_hdr},
            )
            self.assertEqual(st4, 200)
            self.assertEqual(json.loads(body4.decode("utf-8"))["path"], "/view?a=1&b=2")

            # 4. CLI fixes: ingress dns-rewrites, hostname-add/rm, cron add/remove (command job), chaos human text
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["--config", str(cfg_path), "ingress", "dns-rewrites", "--json"])
            self.assertEqual(rc, 0)
            self.assertIn("adguard_rewrites", json.loads(buf.getvalue()))

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main([
                    "--config", str(cfg_path), "ingress", "hostname-add",
                    "grafana", f"node0:{upstream.port}",
                    "--hostname", "cli-app.home.arpa",
                    "--allow-from", "192.168.1.0/24",
                    "--json",
                ])
            self.assertEqual(rc, 0)
            added_h = json.loads(buf.getvalue())
            self.assertEqual(added_h["hostname"], "cli-app.home.arpa")
            self.assertEqual(added_h["allow_from"], ["192.168.1.0/24"])

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["--config", str(cfg_path), "ingress", "hostname-rm", "cli-app.home.arpa", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(buf.getvalue())["removed"])

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main([
                    "--config", str(cfg_path), "cron", "add",
                    "nightly-clean", "0 4 * * *",
                    "--kind", "command", "--command", "echo ok", "--json",
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["job"]["job_id"], "nightly-clean")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["--config", str(cfg_path), "cron", "remove", "nightly-clean", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(buf.getvalue())["removed"])

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["--config", str(cfg_path), "chaos", "--all"])
            self.assertEqual(rc, 0)
            chaos_txt = buf.getvalue()
            self.assertIn("PASS (5/5)", chaos_txt)
            self.assertIn("[OK] drop_usb:", chaos_txt)


if __name__ == "__main__":
    unittest.main()
