"""Podman on rooted Tier 2 phones: readiness, the chroot engine, and Tier-3-first placement."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from phonecluster import container_engine as ce
from phonecluster.apps import select_node_for_app, tier2_podman_ready, validate_profile
from phonecluster.config import ClusterConfig, NodeConfig
from phonecluster.master import NodeSnapshot
from phonecluster.supervisor import ServiceSupervisor, build_chroot_shell_command

REPO = Path(__file__).resolve().parents[1]
SETUP = REPO / "scripts" / "10_tier2_podman_setup.sh"

FULL_CONFIG = {k: "y" for k in ce.REQUIRED_KERNEL_OPTIONS} | {"CONFIG_OVERLAY_FS": "m", "CONFIG_USER_NS": "y"}


def _profile(name: str, adapters: dict) -> dict:
    return validate_profile({
        "name": name, "type": "app", "category": "homelab", "min_ram_mb": 256, "max_ram_mb": 512,
        "preferred_tiers": [3, 2], "ports": [{"proto": "tcp", "internal": 80, "expose": 8180}], "adapters": adapters,
    })


DOCKER_ONLY = {"tier3_docker": {"image": "nginx:1.27", "cap_drop": ["ALL"]}}
BOTH = {"tier3_docker": {"image": "nginx:1.27"}, "tier2_debian": {"start_cmd": "nginx -g 'daemon off;'"}}


class TestKernelReport(unittest.TestCase):
    def test_full_and_missing_options(self) -> None:
        ok = ce.kernel_container_report(config=dict(FULL_CONFIG), source="t", filesystems={"ext4", "overlay"})
        self.assertTrue(ok["likely_ok"])
        self.assertEqual(ok["storage_driver"], "overlay")
        bad_cfg = dict(FULL_CONFIG)
        del bad_cfg["CONFIG_MEMCG"]
        bad_cfg["CONFIG_VETH"] = "n"
        del bad_cfg["CONFIG_OVERLAY_FS"]
        bad = ce.kernel_container_report(config=bad_cfg, source="t", filesystems={"ext4"})
        self.assertEqual(bad["missing"], ["CONFIG_MEMCG", "CONFIG_VETH"])
        self.assertEqual(bad["storage_driver"], "vfs")
        self.assertFalse(bad["likely_ok"])
        lines = ce.describe_missing(bad)
        self.assertTrue(any("memory limits" in line for line in lines))
        self.assertTrue(any("OverlayFS" in line for line in lines))
        unknown = ce.kernel_container_report(config={}, filesystems=set())
        self.assertFalse(unknown["checked"])
        self.assertIn("not readable", ce.describe_missing(unknown)[0])


class TestReadiness(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name) / "debian13"
        (self.root / "usr" / "bin").mkdir(parents=True)
        ce.clear_cache()
        self.no_path = lambda name: None  # podman is only inside the chroot

    def tearDown(self) -> None:
        ce.clear_cache()
        self._td.cleanup()

    def _marker(self, **kw) -> None:
        path = self.root / ce.READY_MARKER_REL
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"ok": True, "kernel": os.uname().release, "storage_driver": "overlay", **kw}))

    def status(self) -> dict:
        return ce.tier2_podman_status(str(self.root), use_cache=False, find=self.no_path)

    def test_not_installed_installed_ready_and_stale(self) -> None:
        st = self.status()
        self.assertEqual((st["installed"], st["ready"]), (False, False))
        self.assertIn("not installed", st["reason"])
        (self.root / "usr" / "bin" / "podman").write_text("#!/bin/sh\n")
        st = self.status()
        self.assertEqual((st["installed"], st["where"], st["ready"]), (True, "chroot", False))
        self.assertIn("test container has not passed", st["reason"])
        self._marker()
        self.assertTrue(self.status()["ready"])
        self._marker(kernel="4.14.186-old")
        st = self.status()
        self.assertFalse(st["ready"])
        self.assertIn("kernel changed", st["reason"])
        self._marker(ok=False, error="crun: memory.max missing")
        st = self.status()
        self.assertFalse(st["ready"])
        self.assertIn("memory.max", st["reason"])

    def test_symlinked_marker_is_ignored(self) -> None:
        (self.root / "usr" / "bin" / "podman").write_text("#!/bin/sh\n")
        real = Path(self._td.name) / "elsewhere.json"
        real.write_text(json.dumps({"ok": True, "kernel": os.uname().release}))
        marker = self.root / ce.READY_MARKER_REL
        marker.parent.mkdir(parents=True)
        marker.symlink_to(real)
        self.assertFalse(self.status()["ready"])

    def test_engine_priority(self) -> None:
        (self.root / "usr" / "bin" / "podman").write_text("#!/bin/sh\n")
        self._marker()
        tools = {"docker": "/usr/bin/docker", "podman": "/usr/bin/podman"}
        eng = ce.resolve_container_engine(chroot_path=str(self.root), find=tools.get)
        self.assertEqual(eng.kind, "docker")
        eng = ce.resolve_container_engine(chroot_path=str(self.root), find={"podman": "/usr/bin/podman"}.get)
        self.assertEqual(eng.kind, "podman")
        ce.clear_cache()
        eng = ce.resolve_container_engine(chroot_path=str(self.root), data_root="/data/phonecluster/docker-data",
                                          find=self.no_path)
        self.assertEqual((eng.kind, eng.chroot_path), ("chroot-podman", str(self.root)))
        self.assertFalse(eng.passes_process_env)
        (self.root / ce.READY_MARKER_REL).unlink()
        ce.clear_cache()
        self.assertIsNone(ce.resolve_container_engine(chroot_path=str(self.root), find=self.no_path))


class TestChrootCommand(unittest.TestCase):
    def test_podman_runs_inside_the_chroot_with_the_data_root_bound(self) -> None:
        eng = ce.ContainerEngine("chroot-podman", "podman", "/data/local/linux/debian13",
                                 ("/data/data/com.termux/files/home/phonecluster/docker-data",))
        argv = eng.argv(["run", "-d", "--name", "pc-app-x", "-e", "A=it's", "img:1"])
        script = argv[-1]
        self.assertIn(argv[0], {"su", "sh"})
        self.assertIn("mount --bind /data/data/com.termux/files/home/phonecluster/docker-data", script)
        self.assertIn('mount -t cgroup2 none "$R/sys/fs/cgroup"', script)
        self.assertLess(script.index("mount --bind"), script.index("exec chroot"))  # bound before entering
        inner = shlex.split(script.split("/bin/bash -lc ", 1)[1])[0]
        self.assertTrue(inner.startswith("exec podman "))
        self.assertEqual(shlex.split(inner)[2:], ["run", "-d", "--name", "pc-app-x", "-e", "A=it's", "img:1"])

    def test_bad_bind_paths_are_refused(self) -> None:
        for bad in ("relative/path", "/data/../etc", "/data/x\nrm -rf /"):
            with self.subTest(bad), self.assertRaises(ValueError):
                build_chroot_shell_command("/data/local/linux/debian13", "true", bind_paths=[bad])

    def test_supervisor_starts_containers_through_the_engine(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            calls: list[list[str]] = []

            def runner(argv, **kw):
                calls.append(list(argv))
                return subprocess.CompletedProcess(argv, 0, stdout="abc123\n", stderr="")

            class _W:
                node_id = "deb"

            sup = ServiceSupervisor(_W(), state_dir=Path(td) / "s", docker_data_root=Path(td) / "data",
                                    load_persisted=False, cmd_runner=runner)
            eng = ce.ContainerEngine("chroot-podman", "podman", "/data/local/linux/debian13", (str(Path(td) / "data"),))
            prof = _profile("web", DOCKER_ONLY)
            import tests.container_apps as ca

            payload = ca.master_payload(prof, "tier3_docker", {"PASSWORD": "s3cret"})
            with mock.patch.object(ServiceSupervisor, "_container_engine", return_value=eng):
                code, resp = sup.deploy_service(payload)
            self.assertEqual(code, 200, resp)
            runs = [c for c in calls if "exec podman 'run'" in c[-1] or "exec podman run" in c[-1]]
            self.assertTrue(runs, calls)
            self.assertNotIn("s3cret", runs[-1][-1])  # the password goes through --env-file, not argv
            self.assertIn("--env-file", runs[-1][-1])


class TestPlacement(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = ClusterConfig(cluster_name="p", auth_token="tok-podman-placement-1234567890", nodes=[
            NodeConfig(id="master", host="192.168.1.10", role="master"),
            NodeConfig(id="ut", host="192.168.1.20", role="worker", tier=3),
            NodeConfig(id="deb", host="192.168.1.21", role="worker", tier=2),
        ])

    def snap(self, node_id: str, *, ram: int = 4096, temp: float = 35.0, podman: bool | None = None,
             online: bool = True) -> NodeSnapshot:
        node = self.cfg.get_node(node_id)
        health = {"tier": node.tier, "mem_available_mb": ram, "temp_c": temp, "tools": {"docker": node.tier == 3}}
        if podman is not None:
            health["tier2_podman"] = {"installed": True, "ready": podman, "reason": "ready" if podman else "kernel lacks CONFIG_VETH"}
        return NodeSnapshot(node=node, online=online, health=health)

    def test_tier3_wins_even_with_less_room(self) -> None:
        snaps = [self.snap("ut", ram=900, temp=44.0), self.snap("deb", ram=7000, temp=30.0, podman=True)]
        snap, adapter, _ = select_node_for_app(_profile("web", DOCKER_ONLY), snaps, self.cfg)
        self.assertEqual((snap.node.id, adapter), ("ut", "tier3_docker"))

    def test_tier2_podman_is_used_when_no_tier3_phone_fits(self) -> None:
        for down in (self.snap("ut", online=False), self.snap("ut", ram=100)):
            with self.subTest(down=down.online):
                snap, adapter, reason = select_node_for_app(
                    _profile("web", DOCKER_ONLY), [down, self.snap("deb", podman=True)], self.cfg)
                self.assertEqual((snap.node.id, adapter), ("deb", "tier3_docker"))
                self.assertIn("via Podman", reason)
        self.cfg.get_node("ut").cordoned = True
        snap, _, _ = select_node_for_app(_profile("web", DOCKER_ONLY), [self.snap("ut"), self.snap("deb", podman=True)], self.cfg)
        self.assertEqual(snap.node.id, "deb")

    def test_not_ready_tier2_is_refused_with_the_reason(self) -> None:
        with self.assertRaises(ValueError) as cm:
            select_node_for_app(_profile("web", DOCKER_ONLY), [self.snap("ut", online=False), self.snap("deb", podman=False)], self.cfg)
        self.assertIn("kernel lacks CONFIG_VETH", str(cm.exception))
        with self.assertRaises(ValueError):
            select_node_for_app(_profile("web", DOCKER_ONLY), [self.snap("deb")], self.cfg)  # no Podman reported

    def test_native_debian_version_is_still_preferred_on_tier2(self) -> None:
        snap, adapter, _ = select_node_for_app(_profile("web", BOTH), [self.snap("deb", podman=True)], self.cfg)
        self.assertEqual((snap.node.id, adapter), ("deb", "tier2_debian"))

    def test_explicit_tier2_request(self) -> None:
        snap, adapter, _ = select_node_for_app(_profile("web", DOCKER_ONLY), [self.snap("ut"), self.snap("deb", podman=True)],
                                               self.cfg, target_tier=2)
        self.assertEqual((snap.node.id, adapter), ("deb", "tier3_docker"))
        self.assertTrue(tier2_podman_ready({"tier2_podman": {"ready": True}}))
        self.assertFalse(tier2_podman_ready({"tier2_podman": {"ready": "yes"}}))


class TestDoctorAndScript(unittest.TestCase):
    def test_doctor_check(self) -> None:
        from phonecluster import doctor

        base = {"installed": True, "where": "chroot", "ready": True, "reason": "ready", "storage_driver": "overlay",
                "kernel": {"checked": True, "missing": [], "missing_optional": [], "overlay": True}}
        with mock.patch("phonecluster.container_engine.tier2_podman_status", return_value=base):
            self.assertEqual(doctor._tier2_podman_check("debian-13", False).status, "ok")
            self.assertIsNone(doctor._tier2_podman_check("debian-13", True))  # real Docker: a Tier 3 phone
        stale = dict(base, ready=False, reason="the kernel changed since Podman was tested")
        with mock.patch("phonecluster.container_engine.tier2_podman_status", return_value=stale):
            res = doctor._tier2_podman_check("debian-13", False)
            self.assertEqual(res.status, "warn")
            self.assertIn("kernel changed", res.detail if hasattr(res, "detail") else str(res))
        absent = dict(base, installed=False, ready=False, where="",
                      kernel={"checked": True, "missing": ["CONFIG_VETH"], "missing_optional": [], "overlay": False})
        with mock.patch("phonecluster.container_engine.tier2_podman_status", return_value=absent), \
                mock.patch("phonecluster.telemetry.is_debian_chroot_installed", return_value=True):
            res = doctor._tier2_podman_check("termux", False)
            self.assertEqual(res.status, "info")

    def test_setup_script_syntax_and_argument_checks(self) -> None:
        self.assertEqual(subprocess.run(["bash", "-n", str(SETUP)]).returncode, 0)
        res = subprocess.run(["bash", str(SETUP), "--dir", "relative"], capture_output=True, text=True, timeout=180)
        self.assertEqual(res.returncode, 2)
        res = subprocess.run(["bash", str(SETUP), "--dir", "/data/$(id)"], capture_output=True, text=True, timeout=180)
        self.assertEqual(res.returncode, 2)
        text = SETUP.read_text(encoding="utf-8")
        for needle in ("--memory 64m", "--pids-limit 64", "--cap-drop ALL", "write_marker true", 'cgroup_manager = \\"cgroupfs\\"',
                       'log_driver = \\"k8s-file\\"', "unqualified-search-registries", "nftables"):
            self.assertIn(needle, text)


if __name__ == "__main__":
    unittest.main()
