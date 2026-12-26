"""The shared URL openers load the trusted certificates late, and still check every https server."""

from __future__ import annotations

import http.server
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from phonecluster.auth import build_direct_opener, build_webhook_opener
from phonecluster.power import _build_lan_opener
from phonecluster.tls_ca import build_ingress_server_ssl_context, init_local_cluster_ca
from phonecluster.workertls import build_worker_opener

_ROOT = Path(__file__).resolve().parents[1]


class _Hello(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", "5")
        self.end_headers()
        self.wfile.write(b"hello")

    def log_message(self, *_args: object) -> None:
        pass


class _QuietServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *_args: object) -> None:
        pass  # a client that refuses the certificate ends the handshake


class TestLateCertificates(unittest.TestCase):
    def test_importing_and_building_loads_no_certificates(self) -> None:
        code = (
            "import ssl\n"
            "loads = []\n"
            "real = ssl.SSLContext.load_default_certs\n"
            "ssl.SSLContext.load_default_certs = lambda self, *a, **k: (loads.append(1), real(self, *a, **k))[1]\n"
            "import phonecluster.transport, phonecluster.pairing, phonecluster.charge_loop\n"
            "from phonecluster.auth import build_direct_opener, build_webhook_opener\n"
            "from phonecluster.workertls import build_worker_opener\n"
            "build_direct_opener(); build_webhook_opener(); build_worker_opener()\n"
            "print(len(loads))\n"
        )
        with tempfile.TemporaryDirectory() as home:
            out = subprocess.run([sys.executable, "-c", code], cwd=_ROOT, env={**os.environ, "HOME": home},
                                 capture_output=True, text=True, timeout=180)
        self.assertEqual((out.stdout.strip(), out.returncode), ("0", 0), out.stderr)

    def test_servers_are_still_verified(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ca_dir = Path(td) / "ca"
            info = init_local_cluster_ca(ca_dir=ca_dir)
            server = _QuietServer(("127.0.0.1", 0), _Hello)
            self.addCleanup(server.server_close)
            server.socket = build_ingress_server_ssl_context(ca_dir=ca_dir).wrap_socket(server.socket, server_side=True)
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            self.addCleanup(server.shutdown)
            url = f"https://localhost:{server.server_address[1]}/"
            def smart_plug_opener() -> urllib.request.OpenerDirector:
                return _build_lan_opener(allow_loopback=True)

            for build in (build_direct_opener, build_webhook_opener, smart_plug_opener):
                with self.subTest(build.__name__):
                    opener = build()
                    for _ in range(2):
                        with self.assertRaises(urllib.error.URLError) as caught:
                            opener.open(url, timeout=20.0)
                        self.assertIsInstance(caught.exception.reason, ssl.SSLCertVerificationError)
                    with mock.patch.dict(os.environ, {"SSL_CERT_FILE": str(info["ca_cert_path"])}):
                        trusting = build()
                        with trusting.open(url, timeout=5.0) as resp:
                            self.assertEqual(resp.read(), b"hello")
            with self.assertRaises(Exception) as refused:  # no pinned certificate: nothing is sent
                build_worker_opener().open(url, timeout=5.0)
            self.assertNotIsInstance(refused.exception, AssertionError)


if __name__ == "__main__":
    unittest.main()
