"""CPU limits never exceed the machine: Docker refuses `--cpus` above the host's CPU count."""

from __future__ import annotations

import subprocess
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from phonecluster import supervisor
from phonecluster.supervisor import ManagedService, ServiceSupervisor, host_cpu_cap


class HostCpuCapTests(unittest.TestCase):
    def test_caps_a_limit_above_the_machines_cpus(self):
        with mock.patch.object(supervisor.os, "cpu_count", return_value=4):
            self.assertEqual(host_cpu_cap(6.0), 4.0)  # a 6-CPU profile on a 4-core PC
            self.assertEqual(host_cpu_cap(8), 4.0)
            self.assertEqual(host_cpu_cap(2.5), 2.5)  # smaller limits are kept
        with mock.patch.object(supervisor.os, "cpu_count", return_value=None):
            self.assertEqual(host_cpu_cap(6.0), 6.0)  # unknown CPU count: leave the limit alone

    def test_taskset_only_names_existing_cores(self):
        with mock.patch.object(supervisor.os, "cpu_count", return_value=4):
            cmd = ServiceSupervisor._build_polite_cmd(None, "run-app", 6.0)  # type: ignore[arg-type]
            self.assertIn("taskset -c 0-3 ", cmd)
            self.assertIn("taskset -c 0-1 ", ServiceSupervisor._build_polite_cmd(None, "run-app", 1.5))  # type: ignore[arg-type]

    def test_docker_run_gets_the_capped_value(self):
        called: list[list[str]] = []

        def fake_run(argv, **_kw):
            called.append([str(a) for a in argv])
            return subprocess.CompletedProcess(argv, 0, stdout="cid123\n", stderr="")

        with tempfile.TemporaryDirectory() as td:
            sup = ServiceSupervisor(types.SimpleNamespace(node_id="pc1"), state_dir=Path(td),
                                    docker_data_root=Path(td) / "docker-data", cmd_runner=fake_run,
                                    load_persisted=False)
            sup._services["emu"] = ManagedService(
                name="emu", adapter="tier3_docker",
                manifest={"name": "emu", "adapters": {"tier3_docker": {"image": "emu:1", "ports": ["3039:3000"]}}},
                ports=[{"internal": 3000, "expose": 3039, "proto": "tcp"}], persistent_dir="emu",
                ram_mb_reserved=512, env={}, max_cpus=6.0,
            )
            with mock.patch.object(supervisor.shutil, "which", return_value="/usr/bin/docker"), \
                    mock.patch.object(supervisor.os, "cpu_count", return_value=4):
                ok, err = sup._start_docker_service("emu")
        self.assertTrue(ok, err)
        run = next(c for c in called if "run" in c)
        self.assertEqual(run[run.index("--cpus") + 1], "4")


if __name__ == "__main__":
    unittest.main()
