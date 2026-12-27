"""Offline-safe tests for mixed-arch platform detection and Android 16 AVF / postmarketOS setup scripts."""

from __future__ import annotations

import os
import re
import shlex
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from phonecluster.cli import build_parser
from phonecluster.platform_detect import (
    ARCH_ALIASES,
    DEFAULT_LEGACY_ARCHES,
    SUPPORTED_ARCHES,
    detect_platform_info,
    extract_node_arch,
    format_platform_summary,
    is_node_arch_compatible,
    normalize_arch,
    normalize_profile_arches,
    parse_openrc_cgroup_mode,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
AVF_SCRIPT = REPO_ROOT / "scripts" / "08_android16_avf_setup.sh"
PMOS_SCRIPT = REPO_ROOT / "scripts" / "09_postmarketos_node_setup.sh"


class ArchNormalizationTests(unittest.TestCase):
    def test_normalize_arch_aliases(self) -> None:
        self.assertEqual(SUPPORTED_ARCHES, ("arm64", "amd64", "armhf", "riscv64"))
        self.assertEqual(DEFAULT_LEGACY_ARCHES, ("arm64",))
        self.assertEqual(ARCH_ALIASES["aarch64"], "arm64")
        self.assertEqual(ARCH_ALIASES["x86_64"], "amd64")
        self.assertEqual(normalize_arch("aarch64"), "arm64")
        self.assertEqual(normalize_arch("ARM64"), "arm64")
        self.assertEqual(normalize_arch(" x86_64 "), "amd64")
        self.assertEqual(normalize_arch("amd64"), "amd64")
        self.assertEqual(normalize_arch("armv7l"), "armhf")
        self.assertEqual(normalize_arch("armv8l"), "armhf")
        self.assertEqual(normalize_arch("armhf"), "armhf")
        self.assertEqual(normalize_arch("riscv64"), "riscv64")
        self.assertEqual(normalize_arch(None), "unknown")
        self.assertEqual(normalize_arch(""), "unknown")
        self.assertEqual(normalize_arch("mips64"), "unknown")

    def test_normalize_profile_arches_legacy_and_mixed(self) -> None:
        self.assertEqual(normalize_profile_arches(None), ["arm64"])
        self.assertEqual(normalize_profile_arches(None, legacy_arch=""), ["arm64"])
        self.assertEqual(normalize_profile_arches(None, legacy_arch="aarch64"), ["arm64"])
        self.assertEqual(normalize_profile_arches(None, legacy_arch="x86_64"), ["amd64"])
        self.assertEqual(normalize_profile_arches(None, legacy_arch="any"), list(SUPPORTED_ARCHES))
        self.assertEqual(
            normalize_profile_arches(["aarch64", "x86_64", "arm64", "AMD64"]),
            ["arm64", "amd64"],
        )

        for bad in ([], "arm64", ["mips64"], [123], [True], ["arm64", "bad-arch"], ["arm64"] * 17):
            with self.assertRaises(ValueError):
                normalize_profile_arches(bad)
        with self.assertRaises(ValueError):
            normalize_profile_arches(None, legacy_arch="sparc64")

    def test_is_node_arch_compatible_mid_rollout_and_mixed(self) -> None:
        # Mid-rollout unknown/missing arch degrades gracefully when arm64 is allowed or unrestricted
        self.assertTrue(is_node_arch_compatible(["arm64"], ""))
        self.assertTrue(is_node_arch_compatible(["arm64"], None))
        self.assertTrue(is_node_arch_compatible(["arm64"], "unknown"))
        self.assertTrue(is_node_arch_compatible(["arm64", "amd64"], ""))
        self.assertTrue(is_node_arch_compatible(["arm64", "amd64"], "unknown"))
        self.assertTrue(is_node_arch_compatible([], ""))
        self.assertTrue(is_node_arch_compatible([], "unknown"))
        self.assertTrue(is_node_arch_compatible(None, "unknown"))

        # Must NOT schedule amd64-only apps onto legacy ARM64 workers missing arch
        self.assertFalse(is_node_arch_compatible(["amd64"], ""))
        self.assertFalse(is_node_arch_compatible(["amd64"], None))
        self.assertFalse(is_node_arch_compatible(["amd64"], "unknown"))

        # Explicit mixed-arch matching
        self.assertTrue(is_node_arch_compatible(["arm64", "amd64"], "aarch64"))
        self.assertTrue(is_node_arch_compatible(["arm64", "amd64"], "x86_64"))
        self.assertFalse(is_node_arch_compatible(["arm64", "amd64"], "armv7l"))
        self.assertFalse(is_node_arch_compatible(["arm64", "amd64"], "mips64"))
        self.assertFalse(is_node_arch_compatible(["arm64"], "x86_64"))
        self.assertTrue(is_node_arch_compatible(["amd64"], "x86_64"))
        self.assertFalse(is_node_arch_compatible(["amd64"], "aarch64"))
        self.assertFalse(is_node_arch_compatible(None, "amd64"))

    def test_extract_node_arch(self) -> None:
        self.assertEqual(extract_node_arch({"platform": {"arch": "amd64"}, "arch": "aarch64"}), "amd64")
        self.assertEqual(extract_node_arch({"arch": "aarch64"}), "arm64")
        snap = SimpleNamespace(health={"arch": "x86_64"})
        self.assertEqual(extract_node_arch(snap), "amd64")
        self.assertEqual(extract_node_arch({}), "unknown")


class PlatformDetectionTests(unittest.TestCase):
    def test_detect_android16_avf_tier2b(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os_rel = root / "os-release"
            os_rel.write_text('ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12"\n', encoding="utf-8")
            cmdline = root / "cmdline"
            cmdline.write_text("root=/dev/vda1 console=hvc0 androidboot.hardware=crosvm ferrochrome\n", encoding="utf-8")
            systemd_dir = root / "systemd"
            systemd_dir.mkdir()
            openrc_dir = root / "openrc-missing"
            rc_conf = root / "rc.conf-missing"

            info = detect_platform_info(
                machine="aarch64",
                os_release_path=os_rel,
                proc_cmdline_path=cmdline,
                openrc_run_dir=openrc_dir,
                systemd_run_dir=systemd_dir,
                rc_conf_path=rc_conf,
                which_fn=lambda name: None,
                env={},
            )
            self.assertEqual(info["arch"], "arm64")
            self.assertEqual(info["os_id"], "debian")
            self.assertEqual(info["os_family"], "debian")
            self.assertTrue(info["is_android16_avf"])
            self.assertFalse(info["is_postmarketos"])
            self.assertEqual(info["init_system"], "systemd")
            self.assertEqual(info["docker_flavor"], "none")
            self.assertIsNone(info["openrc_cgroup_mode"])
            self.assertEqual(info["tier_variant"], "tier2b_avf")
            self.assertEqual(info["recommended_adapters"], ["tier2_debian"])
            self.assertIn("tier2b_avf [arm64]", format_platform_summary(info))

            # With native Docker (optional custom guest kernel path), tier3_docker becomes recommended first
            info_dk = detect_platform_info(
                machine="aarch64",
                os_release_path=os_rel,
                proc_cmdline_path=cmdline,
                openrc_run_dir=openrc_dir,
                systemd_run_dir=systemd_dir,
                rc_conf_path=rc_conf,
                which_fn=lambda name: "/usr/bin/docker" if name == "docker" else None,
                env={},
            )
            self.assertEqual(info_dk["docker_flavor"], "native")
            self.assertEqual(info_dk["tier_variant"], "tier2b_avf")
            self.assertEqual(info_dk["recommended_adapters"], ["tier3_docker", "tier2_debian"])

            # Explicit PHONECLUSTER_AVF=1 override works even with plain cmdline
            plain_cmd = root / "plain-cmdline"
            plain_cmd.write_text("root=/dev/sda1 quiet\n", encoding="utf-8")
            info_env = detect_platform_info(
                machine="aarch64",
                os_release_path=os_rel,
                proc_cmdline_path=plain_cmd,
                openrc_run_dir=openrc_dir,
                systemd_run_dir=systemd_dir,
                rc_conf_path=rc_conf,
                which_fn=lambda name: None,
                env={"PHONECLUSTER_AVF": "1"},
            )
            self.assertTrue(info_env["is_android16_avf"])
            self.assertEqual(info_env["tier_variant"], "tier2b_avf")

            # vport device + androidboot + debian_version marker also detects AVF
            dev_dir = root / "dev"
            dev_dir.mkdir()
            (dev_dir / "vport0p1").write_text("", encoding="utf-8")
            deb_ver = root / "debian_version"
            deb_ver.write_text("12.9\n", encoding="utf-8")
            ab_cmd = root / "ab-cmdline"
            ab_cmd.write_text("root=/dev/vda1 androidboot.serialno=1234\n", encoding="utf-8")
            info_vport = detect_platform_info(
                machine="aarch64",
                os_release_path=root / "no-os-release",
                proc_cmdline_path=ab_cmd,
                openrc_run_dir=openrc_dir,
                systemd_run_dir=root / "no-systemd",
                rc_conf_path=rc_conf,
                which_fn=lambda name: None,
                env={},
                dev_dir=dev_dir,
                debian_version_path=deb_ver,
            )
            self.assertTrue(info_vport["is_android16_avf"])
            self.assertEqual(info_vport["tier_variant"], "tier2b_avf")

    def test_live_default_detect_platform_info_smoke(self) -> None:
        info = detect_platform_info()
        self.assertIn(info["init_system"], ("openrc", "systemd", "termux", "unknown"))
        self.assertIn(info["docker_flavor"], ("snap", "native", "none"))
        self.assertIn(
            info["tier_variant"],
            (
                "tier1_termux",
                "tier2_debian",
                "tier2b_avf",
                "tier3_ubuntu_touch",
                "tier3p_postmarketos",
                "amd64_linux",
            ),
        )
        self.assertIsInstance(info["recommended_adapters"], list)
        self.assertTrue(len(format_platform_summary(info)) > 0)

    def test_rooted_debian_chroot_not_misclassified_as_avf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os_rel = root / "os-release"
            os_rel.write_text('ID=debian\nVERSION_ID="13"\n', encoding="utf-8")
            cmdline = root / "cmdline"
            cmdline.write_text("androidboot.hardware=qcom androidboot.bootdevice=1d84000.ufshc\n", encoding="utf-8")
            info = detect_platform_info(
                machine="aarch64",
                os_release_path=os_rel,
                proc_cmdline_path=cmdline,
                openrc_run_dir=root / "no-openrc",
                systemd_run_dir=root / "no-systemd",
                rc_conf_path=root / "no-rc.conf",
                which_fn=lambda name: None,
                env={},
            )
            self.assertFalse(info["is_android16_avf"])
            self.assertEqual(info["init_system"], "unknown")
            self.assertEqual(info["tier_variant"], "tier2_debian")
            self.assertEqual(info["recommended_adapters"], ["tier2_debian"])

    def test_detect_postmarketos_tier3p_and_openrc_cgroup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os_rel = root / "os-release"
            os_rel.write_text(
                'ID=postmarketos\nID_LIKE=alpine\nVERSION_ID="edge"\nPRETTY_NAME="postmarketOS edge"\n',
                encoding="utf-8",
            )
            cmdline = root / "cmdline"
            cmdline.write_text("console=ttyMSM0,115200n8\n", encoding="utf-8")
            openrc_dir = root / "openrc"
            openrc_dir.mkdir()
            rc_conf = root / "rc.conf"
            rc_conf.write_text(
                '#rc_cgroup_mode="legacy"\n'
                'rc_cgroup_mode="hybrid"\n'
                'rc_cgroup_mode="unified" # cgroup v2 for mainline Linux 6.x\n',
                encoding="utf-8",
            )

            self.assertEqual(parse_openrc_cgroup_mode(rc_conf), "unified")

            info = detect_platform_info(
                machine="aarch64",
                os_release_path=os_rel,
                proc_cmdline_path=cmdline,
                openrc_run_dir=openrc_dir,
                systemd_run_dir=root / "no-systemd",
                rc_conf_path=rc_conf,
                which_fn=lambda name: "/usr/bin/docker" if name == "docker" else None,
                env={},
            )
            self.assertEqual(info["arch"], "arm64")
            self.assertEqual(info["os_id"], "postmarketos")
            self.assertEqual(info["os_family"], "postmarketos")
            self.assertTrue(info["is_postmarketos"])
            self.assertFalse(info["is_android16_avf"])
            self.assertEqual(info["init_system"], "openrc")
            self.assertEqual(info["docker_flavor"], "native")
            self.assertEqual(info["openrc_cgroup_mode"], "unified")
            self.assertEqual(info["tier_variant"], "tier3p_postmarketos")
            self.assertEqual(info["recommended_adapters"], ["tier3_docker", "tier2_debian"])
            self.assertIn("openrc(cgroup=unified)", format_platform_summary(info))

            # Alpine + OpenRC on ARM64 with commented rc_cgroup_mode
            alpine_rel = root / "alpine-os-release"
            alpine_rel.write_text('ID=alpine\nVERSION_ID="3.21"\n', encoding="utf-8")
            commented_rc = root / "rc-commented.conf"
            commented_rc.write_text('# rc_cgroup_mode="unified"\n', encoding="utf-8")
            info_alp = detect_platform_info(
                machine="aarch64",
                os_release_path=alpine_rel,
                proc_cmdline_path=cmdline,
                openrc_run_dir=openrc_dir,
                systemd_run_dir=root / "no-systemd",
                rc_conf_path=commented_rc,
                which_fn=lambda name: None,
                env={},
            )
            self.assertTrue(info_alp["is_postmarketos"])
            self.assertEqual(info_alp["tier_variant"], "tier3p_postmarketos")
            self.assertIsNone(info_alp["openrc_cgroup_mode"])
            self.assertTrue(any("rc_cgroup_mode" in n for n in info_alp["notes"]))

    def test_detect_ubuntu_touch_snap_docker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os_rel = root / "os-release"
            os_rel.write_text(
                'ID=ubuntu\nVERSION_ID="20.04"\nPRETTY_NAME="Ubuntu 20.04 LTS (Ubuntu Touch)"\n',
                encoding="utf-8",
            )
            systemd_dir = root / "systemd"
            systemd_dir.mkdir()
            info = detect_platform_info(
                machine="aarch64",
                os_release_path=os_rel,
                proc_cmdline_path=root / "no-cmdline",
                openrc_run_dir=root / "no-openrc",
                systemd_run_dir=systemd_dir,
                rc_conf_path=root / "no-rc.conf",
                which_fn=lambda name: "/snap/bin/docker" if name == "docker" else None,
                env={"UBUNTU_TOUCH": "1"},
            )
            self.assertTrue(info["is_ubuntu_touch"])
            self.assertEqual(info["init_system"], "systemd")
            self.assertEqual(info["docker_flavor"], "snap")
            self.assertEqual(info["tier_variant"], "tier3_ubuntu_touch")
            self.assertEqual(info["recommended_adapters"], ["tier3_docker", "tier2_debian"])
            self.assertTrue(any("Snap Docker" in n for n in info["notes"]))

    def test_detect_amd64_linux(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os_rel = root / "os-release"
            os_rel.write_text('ID=debian\nVERSION_ID="13"\nPRETTY_NAME="Debian GNU/Linux 13"\n', encoding="utf-8")
            systemd_dir = root / "systemd"
            systemd_dir.mkdir()
            info = detect_platform_info(
                machine="x86_64",
                os_release_path=os_rel,
                proc_cmdline_path=root / "no-cmdline",
                openrc_run_dir=root / "no-openrc",
                systemd_run_dir=systemd_dir,
                rc_conf_path=root / "no-rc.conf",
                which_fn=lambda name: "/usr/bin/docker" if name == "docker" else None,
                env={},
            )
            self.assertEqual(info["arch"], "amd64")
            self.assertEqual(info["tier_variant"], "amd64_linux")
            self.assertEqual(info["init_system"], "systemd")
            self.assertEqual(info["docker_flavor"], "native")
            self.assertEqual(info["recommended_adapters"], ["tier3_docker", "tier2_debian"])
            self.assertIn("amd64_linux [amd64]", format_platform_summary(info))

    def test_detect_tier1_termux(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            info = detect_platform_info(
                machine="aarch64",
                os_release_path=root / "no-os-release",
                proc_cmdline_path=root / "no-cmdline",
                openrc_run_dir=root / "no-openrc",
                systemd_run_dir=root / "no-systemd",
                rc_conf_path=root / "no-rc.conf",
                which_fn=lambda name: None,
                env={
                    "TERMUX_VERSION": "0.118.1",
                    "PREFIX": "/data/data/com.termux/files/usr",
                },
            )
            self.assertEqual(info["arch"], "arm64")
            self.assertEqual(info["os_id"], "termux")
            self.assertEqual(info["os_family"], "termux")
            self.assertTrue(info["is_termux"])
            self.assertFalse(info["is_android16_avf"])
            self.assertEqual(info["init_system"], "termux")
            self.assertEqual(info["docker_flavor"], "none")
            self.assertEqual(info["tier_variant"], "tier1_termux")
            self.assertEqual(info["recommended_adapters"], ["tier1_termux"])


class PlatformSetupScriptsTests(unittest.TestCase):
    def test_android16_avf_script_syntax_security_and_dry_run(self) -> None:
        self.assertTrue(AVF_SCRIPT.is_file())
        mode = AVF_SCRIPT.stat().st_mode
        self.assertTrue(bool(mode & stat.S_IXUSR), "08_android16_avf_setup.sh must be executable")
        text = AVF_SCRIPT.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("#!/usr/bin/env bash\n"))
        self.assertNotRegex(text, r"(curl|wget)[^|\n]*\|\s*(sh|bash|tar)\b")

        syntax = subprocess.run(
            ["bash", "-n", str(AVF_SCRIPT)],
            capture_output=True,
            text=True,
            timeout=180,
            shell=False,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_home.mkdir()
            env = {**os.environ, "HOME": str(fake_home), "USER": "droid"}

            dry = subprocess.run(
                ["bash", str(AVF_SCRIPT), "--dry-run", "--node-id", "avf1", "--port", "8765"],
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
                shell=False,
            )
            self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
            self.assertIn("apt-get", dry.stdout)
            self.assertIn("Port Control", dry.stdout)
            self.assertIn("8765", dry.stdout)
            self.assertIn("Tailscale", dry.stdout)
            self.assertIn("custom AVF guest kernel", dry.stdout)
            self.assertIn("NoNewPrivileges=yes", dry.stdout)
            self.assertIn("ProtectSystem=strict", dry.stdout)
            self.assertIn("CapabilityBoundingSet=", dry.stdout)
            self.assertEqual(list(fake_home.iterdir()), [], "--dry-run must not write files under HOME")

            # Verify rendered ExecStart matches phonecluster_cli.py worker CLI flags
            exec_line = next(
                ln for ln in dry.stdout.splitlines() if ln.startswith("ExecStart=")
            )
            argv = shlex.split(exec_line[len("ExecStart=") :])
            parsed = build_parser().parse_args(argv[3:])
            self.assertEqual(parsed.subcommand, "worker")
            self.assertEqual(parsed.node_id, "avf1")
            self.assertEqual(parsed.port, 8765)

            chk = subprocess.run(
                ["bash", str(AVF_SCRIPT), "--check", "--port", "8765"],
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
                shell=False,
            )
            self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)
            self.assertIn("Port Control", chk.stdout)
            self.assertEqual(list(fake_home.iterdir()), [], "--check must not write files under HOME")

            bad_port = subprocess.run(
                ["bash", str(AVF_SCRIPT), "--dry-run", "--port", "70000"],
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
                shell=False,
            )
            self.assertEqual(bad_port.returncode, 2)

            bad_node = subprocess.run(
                ["bash", str(AVF_SCRIPT), "--dry-run", "--node-id", "../evil"],
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
                shell=False,
            )
            self.assertEqual(bad_node.returncode, 2)

    def test_postmarketos_script_strict_posix_and_dry_run(self) -> None:
        self.assertTrue(PMOS_SCRIPT.is_file())
        mode = PMOS_SCRIPT.stat().st_mode
        self.assertTrue(bool(mode & stat.S_IXUSR), "09_postmarketos_node_setup.sh must be executable")
        text = PMOS_SCRIPT.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("#!/bin/sh\n"), "Must use strict POSIX #!/bin/sh shebang")

        # Strict bashism & unsafe pipe scan across entire script
        forbidden_patterns = (
            (r"\[\[", "bash [[ ... ]] conditional"),
            (r"\]\]", "bash ]] closing conditional"),
            (r"(?<!\$)\(\(", "bash (( ... )) arithmetic command"),
            (r"\bpipefail\b", "bash pipefail option"),
            (r"\bBASH_SOURCE\b", "bash BASH_SOURCE variable"),
            (r"<<<", "bash here-string <<<"),
            (r"&>", "bash &> redirection"),
            (r"\$\{[^}]*(,,|\^\^)", "bash case-modification expansion"),
            (r"(?m)^\s*source\s+", "bash source builtin"),
            (r"(?m)^\s*local\s+", "non-POSIX local builtin"),
            (r"=~", "bash regex operator =~"),
            (r"(curl|wget)[^|\n]*\|\s*(sh|bash|tar)\b", "piped curl/wget install"),
        )
        for pat, desc in forbidden_patterns:
            self.assertIsNone(
                re.search(pat, text),
                f"Forbidden construct ({desc}) found in {PMOS_SCRIPT.name}",
            )

        syntax = subprocess.run(
            ["sh", "-n", str(PMOS_SCRIPT)],
            capture_output=True,
            text=True,
            timeout=180,
            shell=False,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            fake_home.mkdir()
            rc_unified = root / "rc-unified.conf"
            rc_unified.write_text('# comment\nrc_cgroup_mode="unified"\n', encoding="utf-8")
            rc_legacy = root / "rc-legacy.conf"
            rc_legacy.write_text('rc_cgroup_mode="legacy"\n', encoding="utf-8")
            env = {**os.environ, "HOME": str(fake_home), "USER": "pmos"}

            dry_ok = subprocess.run(
                [
                    "sh",
                    str(PMOS_SCRIPT),
                    "--dry-run",
                    "--with-docker",
                    "--node-id",
                    "pmos1",
                    "--user",
                    "pmos",
                    "--rc-conf",
                    str(rc_unified),
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
                shell=False,
            )
            self.assertEqual(dry_ok.returncode, 0, dry_ok.stdout + dry_ok.stderr)
            self.assertIn("apk add --no-cache", dry_ok.stdout)
            self.assertIn("docker docker-cli", dry_ok.stdout)
            self.assertIn("rc-update add docker default", dry_ok.stdout)
            self.assertIn('rc_cgroup_mode="unified"', dry_ok.stdout)
            self.assertIn('command_user="pmos:', dry_ok.stdout)
            self.assertIn("non-Snap", dry_ok.stdout)
            self.assertEqual(list(fake_home.iterdir()), [], "--dry-run must not write files under HOME")

            # Verify rendered OpenRC command_args parses cleanly through phonecluster CLI parser
            args_line = next(
                ln for ln in dry_ok.stdout.splitlines() if ln.startswith("command_args=")
            )
            cmd_args_val = shlex.split(args_line.split("=", 1)[1])[0]
            parsed = build_parser().parse_args(shlex.split(cmd_args_val)[1:])
            self.assertEqual(parsed.subcommand, "worker")
            self.assertEqual(parsed.node_id, "pmos1")
            self.assertEqual(parsed.port, 8765)

            # Verify strict POSIX runtime execution (--no-docker & single-quoted rc.conf without trailing newline)
            rc_single = root / "rc-single.conf"
            rc_single.write_text("  rc_cgroup_mode='hybrid' # inline note", encoding="utf-8")
            posix_run = subprocess.run(
                [
                    "bash",
                    "--posix",
                    str(PMOS_SCRIPT),
                    "--dry-run",
                    "--no-docker",
                    "--node-id",
                    "pmos3",
                    "--user",
                    "pmos",
                    "--rc-conf",
                    str(rc_single),
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
                shell=False,
            )
            self.assertEqual(posix_run.returncode, 0, posix_run.stdout + posix_run.stderr)
            self.assertIn('rc_cgroup_mode="hybrid"', posix_run.stdout)
            self.assertNotIn("rc-update add docker default", posix_run.stdout)

            dry_warn = subprocess.run(
                [
                    "sh",
                    str(PMOS_SCRIPT),
                    "--dry-run",
                    "--node-id",
                    "pmos2",
                    "--user",
                    "pmos",
                    "--rc-conf",
                    str(rc_legacy),
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
                shell=False,
            )
            self.assertEqual(dry_warn.returncode, 0, dry_warn.stdout + dry_warn.stderr)
            self.assertIn("[WARN]", dry_warn.stdout)
            self.assertIn('rc_cgroup_mode="unified"', dry_warn.stdout)
            self.assertIn("xiaomi-miatoll", dry_warn.stdout)

            chk = subprocess.run(
                ["sh", str(PMOS_SCRIPT), "--check", "--user", "pmos", "--rc-conf", str(rc_unified)],
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
                shell=False,
            )
            self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)
            self.assertIn("OpenRC", chk.stdout)

            bad_root = subprocess.run(
                ["sh", str(PMOS_SCRIPT), "--dry-run", "--user", "root"],
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
                shell=False,
            )
            self.assertEqual(bad_root.returncode, 2)

            bad_nid = subprocess.run(
                ["sh", str(PMOS_SCRIPT), "--dry-run", "--node-id", "bad/id"],
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
                shell=False,
            )
            self.assertEqual(bad_nid.returncode, 2)


if __name__ == "__main__":
    unittest.main()
