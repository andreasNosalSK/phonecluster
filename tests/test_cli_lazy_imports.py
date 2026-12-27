"""Tests for lazy CLI imports, AST completeness, mock compatibility, and exact CLI behavior."""
from __future__ import annotations

import ast
import gc
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from phonecluster import cli


class TestCliLazyImports(unittest.TestCase):
    def test_import_and_fast_local_commands_skip_daemon_modules(self) -> None:
        code = (
            "import json, sys, tempfile\n"
            "from pathlib import Path\n"
            "import phonecluster.cli as cli\n"
            "daemon_mods = ['phonecluster.dashboard', 'phonecluster.worker', 'phonecluster.supervisor', "
            "'phonecluster.master', 'phonecluster.doctor', 'phonecluster.ingress', 'phonecluster.tui', 'phonecluster.wizard']\n"
            "after_import = [m for m in daemon_mods if m in sys.modules]\n"
            "cli.build_parser()\n"
            "after_parser = [m for m in daemon_mods if m in sys.modules]\n"
            "with tempfile.TemporaryDirectory() as td:\n"
            "    cfg = Path(td) / 'cluster.json'\n"
            "    rc1 = cli.main(['init-config', '-o', str(cfg)])\n"
            "    after_init = [m for m in daemon_mods if m in sys.modules]\n"
            "    rc2 = cli.main(['--config', str(cfg), 'tls', 'status'])\n"
            "    after_tls = [m for m in daemon_mods if m in sys.modules]\n"
            "print(json.dumps({'after_import': after_import, 'after_parser': after_parser, "
            "'after_init': after_init, 'after_tls': after_tls, 'rc1': rc1, 'rc2': rc2}))\n"
        )
        res = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            check=True,
            timeout=180,
        )
        data = json.loads(res.stdout.splitlines()[-1])
        self.assertEqual(data["rc1"], 0)
        self.assertEqual(data["rc2"], 0)
        self.assertEqual(data["after_import"], [])
        self.assertEqual(data["after_parser"], [])
        self.assertEqual(data["after_init"], [])
        self.assertEqual(data["after_tls"], [])

    def test_catalog_commands_skip_the_network_and_master_modules(self) -> None:
        code = (
            "import json, sys\n"
            "import phonecluster.cli as cli\n"
            "heavy = ['http.client', 'ssl', 'urllib.request', 'importlib.metadata', 'phonecluster.auth', "
            "'phonecluster.workertls', 'phonecluster.routing', 'phonecluster.master', 'phonecluster.ingress']\n"
            "rcs = [cli.main(a) for a in (['apps'], ['apps', 'list'], ['apps', 'search', 'mqtt'], "
            "['apps', 'info', 'mosquitto', '--no-placement'], ['secrets', 'list', '--state-dir', sys.argv[1]])]\n"
            "print(json.dumps({'rcs': rcs, 'loaded': [m for m in heavy if m in sys.modules]}))\n"
        )
        with tempfile.TemporaryDirectory() as td:
            res = subprocess.run([sys.executable, "-c", code, td], capture_output=True, text=True, check=True, timeout=180)
        self.assertEqual(json.loads(res.stdout.splitlines()[-1]), {"rcs": [0] * 5, "loaded": []})

    def test_services_do_not_load_the_package_metadata_reader(self) -> None:
        """It brings zipfile and email parsing with it, and only an installed wheel needs it to find a script."""
        code = ("import sys, phonecluster.worker, phonecluster.dashboard\n"
                "from phonecluster.bundled import bundled_script\n"
                "print(bundled_script('03_sync_cluster.sh') is not None, 'importlib.metadata' in sys.modules)\n")
        res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True, timeout=180)
        self.assertEqual(res.stdout.split(), ["True", "False"])

    def test_plain_pc_prints_the_full_help_without_a_terminal(self) -> None:
        full = io.StringIO()
        with redirect_stdout(full):
            cli.build_parser().print_help()
        out = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO()), redirect_stdout(out):
            self.assertEqual(cli.main([]), 0)
        self.assertEqual(out.getvalue(), full.getvalue())

    def test_only_the_program_itself_sets_objects_aside_at_exit(self) -> None:
        with mock.patch("atexit.register") as register, redirect_stdout(io.StringIO()):
            cli.main(["help"])
            register.assert_not_called()
            with mock.patch.object(sys, "argv", ["pc", "help"]):
                cli.main()
            register.assert_called_once_with(gc.freeze)

    def test_the_launcher_collects_garbage_again_before_the_command_runs(self) -> None:
        code = ("import gc, runpy, sys\n"
                "from phonecluster import cli\n"
                "cli._cmd_token = lambda _args: print(gc.isenabled()) or 0\n"
                "sys.argv = ['pc', 'token']\n"
                "runpy.run_path('phonecluster_cli.py', run_name='__main__')\n")
        res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=180,
                             cwd=Path(cli.__file__).resolve().parent.parent)
        self.assertEqual((res.returncode, res.stdout.strip()), (0, "True"), res.stderr)

    def test_every_cli_function_referencing_deferred_symbols_declares_needs(self) -> None:
        src = Path(cli.__file__).read_text(encoding="utf-8")
        tree = ast.parse(src)
        sym_to_mod = dict(cli._DEFERRED_SYMBOL_TO_MODULE)
        for lit in (
            "DEFAULT_PAIR_PORT",
            "DEFAULT_USB_SUBNET_PREFIX",
            "DEFAULT_ADB_WORKER_BASE_PORT",
            "DEFAULT_ADB_SSH_BASE_PORT",
        ):
            sym_to_mod.pop(lit, None)

        skip = {"_load_modules", "_needs", "__getattr__", "build_parser", "main"}
        missing: list[str] = []
        for node in tree.body:
            if not isinstance(node, ast.FunctionDef) or node.name in skip:
                continue
            used_mods = {sym_to_mod[n.id] for n in ast.walk(node) if isinstance(n, ast.Name) and n.id in sym_to_mod}
            if not used_mods:
                continue
            declared: set[str] = set()
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Name) and dec.func.id == "_needs":
                    for arg in dec.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            declared.add(arg.value)
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "_load_modules":
                    for arg in sub.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            declared.add(arg.value)
            diff = sorted(used_mods - declared)
            if diff:
                missing.append(f"{node.name}: missing @_needs({diff})")
        self.assertEqual(missing, [])

    def test_literal_parser_defaults_match_source_modules(self) -> None:
        from phonecluster import pairing, usbhub

        self.assertEqual(cli.DEFAULT_PAIR_PORT, pairing.DEFAULT_PAIR_PORT)
        self.assertEqual(cli.DEFAULT_USB_SUBNET_PREFIX, usbhub.DEFAULT_USB_SUBNET_PREFIX)
        self.assertEqual(cli.DEFAULT_ADB_WORKER_BASE_PORT, usbhub.DEFAULT_ADB_WORKER_BASE_PORT)
        self.assertEqual(cli.DEFAULT_ADB_SSH_BASE_PORT, usbhub.DEFAULT_ADB_SSH_BASE_PORT)

    def test_mock_patch_and_help_error_exit_codes_preserved(self) -> None:
        # Mock patching deferred attributes on phonecluster.cli works seamlessly via __getattr__
        with mock.patch("phonecluster.cli.serve_worker") as fake_serve:
            self.assertIs(cli.serve_worker, fake_serve)

        # Help, version, aliases, and invalid argument exit code 2 preserved
        out = io.StringIO()
        with self.assertRaises(SystemExit) as ctx_ver, redirect_stdout(out):
            cli.main(["--version"])
        self.assertEqual(ctx_ver.exception.code, 0)
        self.assertIn("phonecluster", out.getvalue())

        err = io.StringIO()
        with self.assertRaises(SystemExit) as ctx_bad, redirect_stderr(err):
            cli.main(["status", "--definitely-not-a-flag"])
        self.assertEqual(ctx_bad.exception.code, 2)
        self.assertIn("unrecognized arguments", err.getvalue())

        # Aliases (`app` -> `apps`, `--node` on `run`) preserved
        parser = cli.build_parser()
        ns_app = parser.parse_args(["app", "list"])
        self.assertEqual(ns_app.subcommand, "app")
        ns_run = parser.parse_args(["run", "--node", "usb1", "echo", "hi"])
        self.assertEqual(ns_run.target, "usb1")
