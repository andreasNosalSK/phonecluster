"""End-to-end tests for Local Cluster CA, Master HTTPS/TLS Ingress termination,
Caddyfile export, and the `apps/caddy-local-https.json` catalog manifest.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from phonecluster.apps import AppCatalog, analyze_profile_security, validate_profile
from phonecluster.config import ClusterConfig, IngressRouteConfig, NodeConfig
from phonecluster.ingress import IngressManager
from phonecluster.master import MasterController
from phonecluster.tls_ca import (
    CA_CERT_FILENAME,
    CA_KEY_FILENAME,
    DEFAULT_INGRESS_CA_DIR,
    SERVER_CERT_FILENAME,
    SERVER_KEY_FILENAME,
    LocalCAError,
    LocalCANotInitializedError,
    build_ingress_server_ssl_context,
    export_caddyfile,
    get_ca_trust_info,
    init_local_cluster_ca,
    validate_san,
)

sys.path.insert(0, str(Path(__file__).resolve().parent))
from free_ports import free_port  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
APPS_DIR = REPO_ROOT / "apps"


class _StreamingTcpEchoServer:
    """Loopback plaintext TCP echo backend supporting arbitrary multi-chunk streams."""

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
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
            while not self._stop.is_set():
                chunk = conn.recv(16384)
                if not chunk:
                    break
                conn.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.shutdown(socket.SHUT_RDWR)  # ends the wait for the next client at once
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=20.0)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(16384, n - len(buf)))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


class TestLocalClusterCA(unittest.TestCase):
    def test_default_ca_dir_is_outside_repo(self) -> None:
        expanded = DEFAULT_INGRESS_CA_DIR.expanduser().resolve()
        self.assertFalse(
            str(expanded).startswith(str(REPO_ROOT.resolve()) + os.sep),
            f"DEFAULT_INGRESS_CA_DIR must live outside repo (got {expanded})",
        )

    def test_init_permissions_x509_sans_reuse_renewal_and_force(self) -> None:
        cfg = ClusterConfig(
            cluster_name="tls-test",
            auth_token="tls-test-token-1234567890",
            nodes=[
                NodeConfig(
                    id="master0",
                    host="192.168.50.10",
                    wifi_host="192.168.50.10",
                    usb_host="10.77.1.1",
                    role="master",
                ),
                NodeConfig(
                    id="worker1",
                    host="10.77.2.2",
                    usb_host="10.77.2.2",
                    wifi_host="192.168.50.21",
                    role="worker",
                    tags=["usb-mode:rndis"],
                ),
            ],
        )

        with tempfile.TemporaryDirectory() as td:
            ca_dir = Path(td) / "ingress-ca"
            res = init_local_cluster_ca(
                config=cfg,
                ca_dir=ca_dir,
                extra_sans=["homelab.lan", "10.99.0.5", "fd00::42"],
            )
            self.assertTrue(res["created"])
            self.assertFalse(res["reused"])
            self.assertEqual(len(res["ca_fingerprint_sha256"]), 64)
            self.assertEqual(len(res["server_fingerprint_sha256"]), 64)
            self.assertNotEqual(res["ca_fingerprint_sha256"], res["server_fingerprint_sha256"])

            # Verify strict POSIX permissions: 0700 dir, 0600 private keys, 0644 certs
            self.assertEqual(stat.S_IMODE(ca_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((ca_dir / CA_KEY_FILENAME).stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((ca_dir / SERVER_KEY_FILENAME).stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((ca_dir / CA_CERT_FILENAME).stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE((ca_dir / SERVER_CERT_FILENAME).stat().st_mode), 0o644)

            # Verify expected SANs discovered & returned
            sans = res["sans"]
            hostname = socket.gethostname().strip().lower().rstrip(".")
            for expected_san in (
                "localhost",
                "127.0.0.1",
                "::1",
                "192.168.50.10",
                "10.77.1.1",
                "10.77.2.1",
                "homelab.lan",
                "10.99.0.5",
                "fd00::42",
            ):
                self.assertIn(expected_san, sans)
            if hostname:
                try:
                    validate_san(hostname)
                except ValueError:
                    pass
                else:
                    self.assertIn(hostname, sans)
                    if not hostname.endswith(".local"):
                        self.assertIn(f"{hostname}.local", sans)

            # Real OpenSSL chain verification
            v_proc = subprocess.run(
                ["openssl", "verify", "-CAfile", res["ca_cert_path"], res["server_cert_path"]],
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            self.assertEqual(v_proc.returncode, 0, v_proc.stderr + v_proc.stdout)

            # Inspect CA extensions via openssl x509
            ca_txt = subprocess.run(
                ["openssl", "x509", "-in", res["ca_cert_path"], "-noout", "-text"],
                capture_output=True,
                text=True,
                timeout=180,
                check=True,
            ).stdout
            self.assertIn("CA:TRUE", ca_txt)
            self.assertIn("Certificate Sign", ca_txt)

            # Inspect server leaf extensions & SANs via openssl x509
            srv_txt = subprocess.run(
                ["openssl", "x509", "-in", res["server_cert_path"], "-noout", "-text"],
                capture_output=True,
                text=True,
                timeout=180,
                check=True,
            ).stdout
            self.assertIn("CA:FALSE", srv_txt)
            self.assertIn("TLS Web Server Authentication", srv_txt)
            self.assertIn("DNS:localhost", srv_txt)
            self.assertIn("IP Address:127.0.0.1", srv_txt)
            self.assertIn("DNS:homelab.lan", srv_txt)
            self.assertIn("IP Address:10.99.0.5", srv_txt)

            # Idempotent reuse when called again without new SANs
            reused = init_local_cluster_ca(config=cfg, ca_dir=ca_dir)
            self.assertFalse(reused["created"])
            self.assertTrue(reused["reused"])
            self.assertEqual(reused["ca_fingerprint_sha256"], res["ca_fingerprint_sha256"])
            self.assertEqual(reused["server_fingerprint_sha256"], res["server_fingerprint_sha256"])

            # Adding a new SAN with force=False preserves trusted Root CA while renewing leaf cert
            renewed = init_local_cluster_ca(config=cfg, ca_dir=ca_dir, extra_sans=["extra-node.lan"])
            self.assertFalse(renewed["created"])
            self.assertTrue(renewed["reused"])
            self.assertEqual(renewed["ca_fingerprint_sha256"], res["ca_fingerprint_sha256"])
            self.assertNotEqual(renewed["server_fingerprint_sha256"], res["server_fingerprint_sha256"])
            self.assertIn("extra-node.lan", renewed["sans"])
            self.assertIn("homelab.lan", renewed["sans"])

            # force=True regenerates both Root CA and server cert
            forced = init_local_cluster_ca(config=cfg, ca_dir=ca_dir, force=True)
            self.assertTrue(forced["created"])
            self.assertFalse(forced["reused"])
            self.assertNotEqual(forced["ca_fingerprint_sha256"], res["ca_fingerprint_sha256"])

    def test_san_injection_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ca_dir = Path(td) / "ca"
            bad_sans = [
                "DNS:evil.com\n[v3_ca]",
                "evil.com,DNS:other.com",
                "evil.com;rm -rf /",
                "bad space.local",
                '"quoted.local"',
                "evil.com\r\nDNS:x",
                "URI:https://evil.com",
                "IP:not-an-ip",
                "0.0.0.0",
                "-leading-dash.local",
                "evil.com\x00.local",
            ]
            for bad in bad_sans:
                with self.assertRaises(ValueError, msg=f"Should reject malicious SAN {bad!r}"):
                    init_local_cluster_ca(ca_dir=ca_dir, extra_sans=[bad])
            self.assertFalse(ca_dir.exists(), "Failed SAN validation must not create CA directory")

            for bad_cn in ("CA\n[v3_ca]", "", "CA\x00bad", "x" * 70):
                with self.assertRaises(ValueError, msg=f"Should reject common_name {bad_cn!r}"):
                    init_local_cluster_ca(ca_dir=ca_dir, common_name=bad_cn)

            # Symlinked CA directory must be refused everywhere
            real_target = Path(td) / "real-target"
            real_target.mkdir()
            sym_dir = Path(td) / "sym-ca"
            sym_dir.symlink_to(real_target)
            with self.assertRaises(LocalCAError):
                init_local_cluster_ca(ca_dir=sym_dir)
            with self.assertRaises(LocalCAError):
                get_ca_trust_info(ca_dir=sym_dir)
            with self.assertRaises(LocalCAError):
                build_ingress_server_ssl_context(ca_dir=sym_dir)

            # Symlinked key/cert file inside a real CA dir must also be refused
            init_local_cluster_ca(ca_dir=ca_dir)
            decoy = Path(td) / "decoy.pem"
            decoy.write_text("DECOY", encoding="utf-8")
            srv_key = ca_dir / SERVER_KEY_FILENAME
            srv_key.unlink()
            srv_key.symlink_to(decoy)
            with self.assertRaises(LocalCAError):
                build_ingress_server_ssl_context(ca_dir=ca_dir)
            with self.assertRaises(LocalCAError):
                get_ca_trust_info(ca_dir=ca_dir)
            with self.assertRaises(LocalCAError):
                init_local_cluster_ca(ca_dir=ca_dir, force=True)
            self.assertEqual(decoy.read_text(encoding="utf-8"), "DECOY")

    def test_get_ca_trust_info_and_ssl_context_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ca_dir = Path(td) / "trust-ca"
            before = get_ca_trust_info(ca_dir=ca_dir)
            self.assertFalse(before["initialized"])
            self.assertEqual(before["ca_fingerprint_sha256"], "")
            for platform_key in ("linux", "macos", "windows", "android", "ios"):
                self.assertIn(platform_key, before["instructions"])

            with self.assertRaises(LocalCANotInitializedError):
                build_ingress_server_ssl_context(ca_dir=ca_dir)

            created = init_local_cluster_ca(ca_dir=ca_dir, extra_sans=["cluster.home.arpa"])
            after = get_ca_trust_info(ca_dir=ca_dir)
            self.assertTrue(after["initialized"])
            self.assertEqual(after["ca_fingerprint_sha256"], created["ca_fingerprint_sha256"])
            self.assertIn("127.0.0.1", after["sans"])
            self.assertIn("localhost", after["sans"])
            self.assertIn("cluster.home.arpa", after["sans"])
            self.assertIn("update-ca-certificates", after["instructions"]["linux"])
            self.assertIn("security add-trusted-cert", after["instructions"]["macos"])
            self.assertIn("certutil -addstore Root", after["instructions"]["windows"])
            self.assertIn("CA certificate", after["instructions"]["android"])
            self.assertIn("Certificate Trust Settings", after["instructions"]["ios"])

            ctx = build_ingress_server_ssl_context(ca_dir=ca_dir)
            self.assertIsInstance(ctx, ssl.SSLContext)
            self.assertGreaterEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
            self.assertTrue(bool(ctx.options & ssl.OP_NO_COMPRESSION))



@unittest.skipUnless(shutil.which("openssl"), "openssl command not installed")
class TestLocalCANameConstraints(unittest.TestCase):
    """Devices trust the cluster CA as a root, so it must not be usable for public sites if its key leaks."""

    def _leaf(self, ca_dir: Path, work: Path, san: str) -> Path:
        d = Path(tempfile.mkdtemp(dir=work))
        key, csr, crt, ext = d / "leaf.key", d / "leaf.csr", d / "leaf.crt", d / "ext.cnf"
        subprocess.run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-keyout", str(key), "-out", str(csr), "-subj", "/CN=leaf"],
                       check=True, capture_output=True)
        ext.write_text(f"subjectAltName = {san}\n", encoding="ascii")
        subprocess.run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_dir / CA_CERT_FILENAME),
                        "-CAkey", str(ca_dir / CA_KEY_FILENAME), "-set_serial", "7", "-days", "30",
                        "-out", str(crt), "-extfile", str(ext)], check=True, capture_output=True)
        return crt

    def _verify(self, ca_dir: Path, leaf: Path) -> subprocess.CompletedProcess:
        return subprocess.run(["openssl", "verify", "-CAfile", str(ca_dir / CA_CERT_FILENAME), str(leaf)],
                              capture_output=True, text=True)

    def test_ca_signs_only_local_names_private_ips_and_names_requested_at_creation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ca_dir = root / "ca"
            res = init_local_cluster_ca(ca_dir=ca_dir, extra_sans=["pc.example.com", "203.0.113.7"])
            self.assertIn("pc.example.com", res["name_constraints"]["dns"])
            text = subprocess.run(["openssl", "x509", "-in", str(ca_dir / CA_CERT_FILENAME), "-noout", "-text"],
                                  capture_output=True, text=True, check=True).stdout
            self.assertIn("X509v3 Name Constraints: critical", text)
            for san in ("DNS:app.lan", "DNS:printer.local", "DNS:pc.example.com", "DNS:sub.pc.example.com",
                        "IP:192.168.1.20", "IP:203.0.113.7", "IP:fd00::5"):
                out = self._verify(ca_dir, self._leaf(ca_dir, root, san))
                self.assertEqual(out.returncode, 0, (san, out.stdout + out.stderr))
            for san in ("DNS:www.google.com", "DNS:example.com", "IP:8.8.8.8", "IP:2001:4860:4860::8888"):
                out = self._verify(ca_dir, self._leaf(ca_dir, root, san))
                self.assertNotEqual(out.returncode, 0, san)
                self.assertIn("subtree violation", (out.stdout + out.stderr).lower(), san)

    def test_renewal_refuses_names_outside_the_constraints_and_keeps_the_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ca_dir = Path(td) / "ca"
            first = init_local_cluster_ca(ca_dir=ca_dir, extra_sans=["app.lan"])
            with self.assertRaisesRegex(LocalCAError, "outside the names this Local Cluster CA may sign"):
                init_local_cluster_ca(ca_dir=ca_dir, extra_sans=["portal.example.org"])
            again = init_local_cluster_ca(ca_dir=ca_dir, extra_sans=["app.lan"])
            self.assertEqual(again["server_fingerprint_sha256"], first["server_fingerprint_sha256"])
            renewed = init_local_cluster_ca(ca_dir=ca_dir, extra_sans=["new.lan"])
            self.assertEqual(renewed["ca_fingerprint_sha256"], first["ca_fingerprint_sha256"])
            self.assertIn("new.lan", renewed["sans"])

class TestLiveIngressHTTPS(unittest.TestCase):
    def test_live_tcp_tls_termination_untrusted_rejection_slowloris_and_toggling(self) -> None:
        backend = _StreamingTcpEchoServer()
        try:
            cfg = ClusterConfig(
                cluster_name="https-ing-test",
                auth_token="https-ing-token-1234567890",
                nodes=[NodeConfig(id="node1", host="127.0.0.1", role="worker")],
            )
            ctrl = MasterController(cfg)
            with tempfile.TemporaryDirectory() as td:
                ca_dir = Path(td) / "ca"
                mgr = IngressManager(ctrl, ca_dir=ca_dir, tls_handshake_timeout=0.7)
                try:
                    # 1. UDP rejects tls=True
                    with self.assertRaises(ValueError):
                        IngressRouteConfig(listen_port=free_port(), target_node="node1", target_port=backend.port, proto="udp", tls=True)

                    # 2. Exposing tls=True on an empty ca_dir auto-initializes Local Cluster CA cleanly
                    tls_port = free_port()
                    info = mgr.expose(
                        IngressRouteConfig(
                            listen_port=tls_port,
                            target_node="node1",
                            target_port=backend.port,
                            proto="tcp",
                            bind_host="127.0.0.1",
                            app_name="vaultwarden",
                            tls=True,
                        )
                    )
                    self.assertTrue(info["running"])
                    self.assertTrue(info["tls"])
                    ca_cert = ca_dir / CA_CERT_FILENAME
                    self.assertTrue(ca_cert.is_file())
                    listed = mgr.list_routes()
                    self.assertEqual(len(listed), 1)
                    self.assertTrue(listed[0]["tls"])

                    # 3. Trusted TLS client (hostname 'localhost') exchanges small + large (96 KiB) streams
                    trusted_ctx = ssl.create_default_context(cafile=str(ca_cert))
                    with socket.create_connection(("127.0.0.1", tls_port), timeout=20.0) as raw:
                        with trusted_ctx.wrap_socket(raw, server_hostname="localhost") as tls_cli:
                            msg = b"GET /alive HTTP/1.1\r\nHost: localhost\r\n\r\n"
                            tls_cli.sendall(msg)
                            self.assertEqual(_recv_exact(tls_cli, len(msg)), msg)

                            large_payload = (b"PhoneCluster-TLS-Block-0123456789abcdef" * 2500)  # ~97.5 KiB
                            tls_cli.sendall(large_payload)
                            self.assertEqual(_recv_exact(tls_cli, len(large_payload)), large_payload)

                    # 4. Trusted TLS client verifying IP SAN '127.0.0.1'
                    with socket.create_connection(("127.0.0.1", tls_port), timeout=20.0) as raw:
                        with trusted_ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls_cli:
                            tls_cli.sendall(b"IP-SAN-OK")
                            self.assertEqual(_recv_exact(tls_cli, 9), b"IP-SAN-OK")

                    # 5. Untrusted client (without ca-cert.pem) MUST reject certificate!
                    untrusted_ctx = ssl.create_default_context()
                    with socket.create_connection(("127.0.0.1", tls_port), timeout=20.0) as raw:
                        with self.assertRaises(ssl.SSLCertVerificationError):
                            with untrusted_ctx.wrap_socket(raw, server_hostname="localhost"):
                                pass

                    # 6. Slowloris stalled client MUST NOT block accept loop and must time out cleanly
                    slow_sock = socket.create_connection(("127.0.0.1", tls_port), timeout=20.0)
                    try:
                        # Immediately connect a legitimate TLS client while slow_sock holds handshake open
                        with socket.create_connection(("127.0.0.1", tls_port), timeout=20.0) as raw_fast:
                            with trusted_ctx.wrap_socket(raw_fast, server_hostname="localhost") as tls_fast:
                                tls_fast.sendall(b"FAST-PATH")
                                self.assertEqual(_recv_exact(tls_fast, 9), b"FAST-PATH")
                        # Wait for server-side handshake timeout to close slow_sock
                        slow_sock.settimeout(2.5)
                        self.assertEqual(slow_sock.recv(64), b"")
                    finally:
                        slow_sock.close()

                    # 7. Toggle TLS off with set_route_tls -> plaintext TCP works
                    plain_info = mgr.set_route_tls(tls_port, enabled=False)
                    self.assertFalse(plain_info["tls"])
                    self.assertTrue(plain_info["running"])
                    with socket.create_connection(("127.0.0.1", tls_port), timeout=20.0) as cli:
                        cli.sendall(b"PLAIN-AFTER-TOGGLE")
                        self.assertEqual(_recv_exact(cli, 18), b"PLAIN-AFTER-TOGGLE")

                    # 8. Toggle TLS back on via expose(..., replace_for_app=True) -> TLS works again
                    re_tls = mgr.expose(
                        IngressRouteConfig(
                            listen_port=tls_port,
                            target_node="node1",
                            target_port=backend.port,
                            proto="tcp",
                            bind_host="127.0.0.1",
                            app_name="vaultwarden",
                            tls=True,
                        ),
                        replace_for_app=True,
                    )
                    self.assertTrue(re_tls["tls"])
                    with socket.create_connection(("127.0.0.1", tls_port), timeout=20.0) as raw:
                        with trusted_ctx.wrap_socket(raw, server_hostname="localhost") as tls_cli:
                            tls_cli.sendall(b"RE-ENABLED-TLS")
                            self.assertEqual(_recv_exact(tls_cli, 14), b"RE-ENABLED-TLS")

                    # 9. CA rotation + reload_tls_contexts() switches live listener to new CA
                    old_ca_pem = ca_cert.read_text(encoding="ascii")
                    old_ca_copy = Path(td) / "old-ca.pem"
                    old_ca_copy.write_text(old_ca_pem, encoding="ascii")
                    init_local_cluster_ca(config=cfg, ca_dir=ca_dir, force=True)
                    self.assertEqual(mgr.reload_tls_contexts(), 1)

                    old_ctx = ssl.create_default_context(cafile=str(old_ca_copy))
                    with socket.create_connection(("127.0.0.1", tls_port), timeout=20.0) as raw:
                        with self.assertRaises(ssl.SSLCertVerificationError):
                            with old_ctx.wrap_socket(raw, server_hostname="localhost"):
                                pass
                    new_ctx = ssl.create_default_context(cafile=str(ca_cert))
                    with socket.create_connection(("127.0.0.1", tls_port), timeout=20.0) as raw:
                        with new_ctx.wrap_socket(raw, server_hostname="localhost") as tls_cli:
                            tls_cli.sendall(b"ROTATED-OK")
                            self.assertEqual(_recv_exact(tls_cli, 10), b"ROTATED-OK")

                    # 10. Separate plaintext TCP route (tls=False) still works unchanged
                    plain_port = free_port()
                    mgr.expose(
                        IngressRouteConfig(
                            listen_port=plain_port,
                            target_node="node1",
                            target_port=backend.port,
                            proto="tcp",
                            bind_host="127.0.0.1",
                            tls=False,
                        )
                    )
                    with socket.create_connection(("127.0.0.1", plain_port), timeout=20.0) as cli:
                        cli.sendall(b"STILL-PLAIN")
                        self.assertEqual(_recv_exact(cli, 11), b"STILL-PLAIN")

                    # 11. set_route_tls rejects UDP
                    with self.assertRaises(ValueError):
                        mgr.set_route_tls(plain_port, enabled=True, proto="udp")
                finally:
                    mgr.stop_all()
        finally:
            backend.close()

    def test_missing_openssl_gives_actionable_error_on_tls_auto_init(self) -> None:
        cfg = ClusterConfig(
            cluster_name="no-openssl",
            auth_token="no-openssl-token-1234567890",
            nodes=[NodeConfig(id="node1", host="127.0.0.1", role="worker")],
        )
        ctrl = MasterController(cfg)
        with tempfile.TemporaryDirectory() as td:
            mgr = IngressManager(ctrl, ca_dir=Path(td) / "empty-ca")
            try:
                with mock.patch("phonecluster.tls_ca.find_openssl", return_value=None):
                    with self.assertRaises(LocalCAError) as ctx:
                        mgr.expose(
                            IngressRouteConfig(
                                listen_port=free_port(),
                                target_node="node1",
                                target_port=9191,
                                proto="tcp",
                                bind_host="127.0.0.1",
                                tls=True,
                            )
                        )
                self.assertIn("openssl", str(ctx.exception).lower())
            finally:
                mgr.stop_all()


class TestCaddyfileAndManifest(unittest.TestCase):
    def test_export_caddyfile_validity_fallback_and_injection_safety(self) -> None:
        cfg = ClusterConfig(
            cluster_name="caddy-test",
            auth_token="caddy-test-token-1234567890",
            dashboard_port=8080,
            nodes=[
                NodeConfig(id="w1", host="10.77.1.2", wifi_host="192.168.1.201", role="worker"),
                NodeConfig(id="w2", host="10.77.2.2", role="worker"),
            ],
            ingress_routes=[
                IngressRouteConfig(listen_port=8222, target_node="w1", target_port=8222, proto="tcp", app_name="vaultwarden", tls=True),
                IngressRouteConfig(listen_port=3001, target_node="w2", target_port=3001, proto="tcp", app_name="uptime_kuma"),
                IngressRouteConfig(listen_port=3002, target_node="w2", target_port=3002, proto="tcp", app_name="uptime_kuma"),
                IngressRouteConfig(listen_port=30000, target_node="w1", target_port=30000, proto="udp", app_name="luanti"),
                IngressRouteConfig(listen_port=9100, target_node="w2", target_port=9100, proto="tcp", app_name="disabled-app", enabled=False),
            ],
        )

        with tempfile.TemporaryDirectory() as td:
            ca_dir = Path(td) / "ca"
            # Before CA init -> falls back to `tls internal`
            cf_internal = export_caddyfile(cfg, ca_dir=ca_dir, host_domain="phonecluster.local")
            self.assertIn("admin off", cf_internal)
            self.assertIn("https_port 8444", cf_internal)
            self.assertIn("http_port 8082", cf_internal)
            self.assertIn("tls internal", cf_internal)
            self.assertIn("vaultwarden.phonecluster.local {", cf_internal)
            self.assertIn("reverse_proxy 192.168.1.201:8222", cf_internal)
            self.assertIn("uptime-kuma.phonecluster.local {", cf_internal)
            self.assertIn("uptime-kuma-3002.phonecluster.local {", cf_internal)
            self.assertIn("reverse_proxy 10.77.2.2:3001", cf_internal)
            self.assertNotIn("luanti", cf_internal)
            self.assertNotIn("disabled-app", cf_internal)
            # Balanced braces
            self.assertEqual(cf_internal.count("{"), cf_internal.count("}"))

            # After CA init -> emits `tls <server-cert> <server-key>`
            ca_info = init_local_cluster_ca(config=cfg, ca_dir=ca_dir)
            cf_local_ca = export_caddyfile(cfg, ca_dir=ca_dir, host_domain="lab.local")
            self.assertIn(f"tls {Path(ca_info['server_cert_path']).resolve()} {Path(ca_info['server_key_path']).resolve()}", cf_local_ca)
            self.assertIn("vaultwarden.lab.local {", cf_local_ca)
            self.assertEqual(cf_local_ca.count("{"), cf_local_ca.count("}"))

            # Empty ingress routes -> fallback block for dashboard
            empty_cfg = ClusterConfig(
                cluster_name="empty",
                auth_token="empty-test-token-1234567890",
                dashboard_port=8080,
                nodes=[NodeConfig(id="w1", host="127.0.0.1", role="worker")],
            )
            cf_empty = export_caddyfile(empty_cfg, ca_dir=ca_dir)
            self.assertIn("phonecluster.local {", cf_empty)
            self.assertIn("reverse_proxy 127.0.0.1:8080", cf_empty)
            self.assertEqual(cf_empty.count("{"), cf_empty.count("}"))

            # Injection guards: malicious host_domain rejected
            for bad_domain in (
                "x.local {\n  file_server /\n}",
                "bad domain.local",
                "evil.local;id",
                "*.wildcard.local",
                "",
            ):
                with self.assertRaises(ValueError, msg=f"Should reject host_domain {bad_domain!r}"):
                    export_caddyfile(cfg, ca_dir=ca_dir, host_domain=bad_domain)

            # Crafted in-memory route with mutated unsafe app_name cannot inject Caddy directives
            mutated_route = IngressRouteConfig(listen_port=9111, target_node="w2", target_port=9111, proto="tcp")
            mutated_route.app_name = "evil\n} exec /bin/sh {"
            cfg_mut = ClusterConfig(
                cluster_name="mut",
                auth_token="mut-test-token-1234567890",
                nodes=[NodeConfig(id="w2", host="10.77.2.2", role="worker")],
                ingress_routes=[mutated_route],
            )
            cf_mut = export_caddyfile(cfg_mut, ca_dir=ca_dir)
            self.assertNotIn("/bin/sh", cf_mut)
            self.assertEqual(cf_mut.count("{"), cf_mut.count("}"))

    def test_caddy_local_https_manifest_validation_security_and_no_port_collisions(self) -> None:
        manifest_path = APPS_DIR / "caddy-local-https.json"
        self.assertTrue(manifest_path.is_file())
        raw_text = manifest_path.read_text(encoding="utf-8")
        raw = json.loads(raw_text)

        # Schema & security analysis pass
        clean = validate_profile(raw)
        self.assertEqual(clean["name"], "caddy-local-https")
        self.assertLessEqual(len(clean["hardware_notes"]), 240)
        sec = analyze_profile_security(raw)
        self.assertTrue(sec["valid"], sec)
        self.assertEqual(sec["errors"], [])

        # Tier 3 Docker Snap-confined & least-privilege checks
        self.assertEqual(clean["persistent_dir"], "caddy-local-https")
        dk = clean["adapters"]["tier3_docker"]
        self.assertEqual(dk["image"], "caddy:2.8.4-alpine")
        # Caddy runs as root (keeps DAC_OVERRIDE for its data folder) and its binary carries the
        # cap_net_bind_service file capability, which the kernel refuses to exec once it is dropped.
        default_caps = {"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD",
                        "NET_BIND_SERVICE", "NET_RAW", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"}
        self.assertEqual(default_caps - set(dk["cap_drop"]), {"DAC_OVERRIDE", "NET_BIND_SERVICE"})
        self.assertEqual(dk["cap_add"], [])
        self.assertTrue(dk["no_new_privileges"])
        self.assertEqual(dk["pids_limit"], 128)
        self.assertNotIn("privileged", raw["adapters"]["tier3_docker"])
        self.assertNotIn("docker.sock", raw_text)
        mount_subpaths = {m["subpath"] for m in dk["mounts"]}
        self.assertEqual(mount_subpaths, {"launcher", "config", "data", "caddyfile"})

        # Tier 2 Debian apt package & zero unverified curl | sh
        deb = clean["adapters"]["tier2_debian"]
        self.assertIn("caddy", deb["apt"])
        self.assertNotRegex(raw_text, r"curl\b[^\"'\n]*\|\s*(?:ba)?sh\b")
        self.assertNotRegex(raw_text, r"curl\b[^\"'\n]*\|\s*tar\b")

        # Ports: 8444/tcp and 8082/tcp, zero collisions across entire apps/*.json catalog
        ports = {(p["proto"], p["internal"], p["expose"]) for p in clean["ports"]}
        self.assertEqual(ports, {("tcp", 8444, 8444), ("tcp", 8082, 8082)})

        reserved_ports = {8080, 8443, 8765, 8766, 8767, 8888}
        for _, _, ex in ports:
            self.assertNotIn(ex, reserved_ports)

        seen_exposed: dict[tuple[str, int], str] = {}
        for p in sorted(APPS_DIR.glob("*.json")):
            prof = validate_profile(json.loads(p.read_text(encoding="utf-8")))
            if prof["type"] != "app":
                continue
            for ps in prof["ports"]:
                key = (ps["proto"], int(ps.get("expose") or ps["internal"]))
                self.assertNotIn(
                    key,
                    seen_exposed,
                    f"Port collision {key} between {seen_exposed.get(key)} and {p.name}",
                )
                seen_exposed[key] = prof["name"]

        # Loadable through AppCatalog
        cat = AppCatalog(apps_dir=APPS_DIR)
        loaded = cat.get_profile("caddy-local-https")
        self.assertEqual(loaded["name"], "caddy-local-https")


if __name__ == "__main__":
    unittest.main()
