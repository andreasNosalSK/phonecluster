"""Comprehensive offline mocked unit tests for PhoneCluster Tier 2 Debian 13 engine."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from phonecluster.config import (
    ClusterConfig,
    NodeConfig,
    load_config,
    save_config,
)
from phonecluster.gateway import derive_proxy_password
from phonecluster.ssh_host_keys import read_known, set_known
from phonecluster.tier2_debian import (
    DEBIAN_REQUIRED_PACKAGES,
    DEFAULT_DEBIAN_CHROOT_DIR,
    DEFAULT_MAGISK_USB_BOOT_PATH,
    DEFAULT_ROOTFS_CACHE_FILENAME,
    TERMUX_PACKAGES,
    build_or_get_debian_rootfs,
    configure_airgap_apt_proxy,
    migrate_termux_to_debian,
    provision_tier2_debian,
    render_tier2_magisk_boot_script,
    validate_ssh_pubkey,
    validate_tier2_chroot_dir,
    validate_tier2_node_id,
)

FAKE_PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestMasterPublicKey1234567890 master@pi5"
FAKE_FP = "ab" * 32
HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "Ab" * 21 + "A"
DEBIAN13_OS_RELEASE = (
    'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n'
    'NAME="Debian GNU/Linux"\n'
    'VERSION_ID="13"\n'
    'VERSION="13 (trixie)"\n'
    "VERSION_CODENAME=trixie\n"
    "ID=debian\n"
)
UID0_ONLY_PROCS = (
    "PROC|sshd|0|1012|/usr/sbin/sshd -D\n"
    "PROC|worker|0|1045|python3 /root/phonecluster/phonecluster_cli.py --config /root/phonecluster/config/cluster.json worker --node-id usb1\n"
)


def _cp(argv: list[str], rc: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=list(argv), returncode=rc, stdout=stdout, stderr=stderr)


def setUpModule() -> None:
    # The gateway reload looks for a dashboard on this computer's real ports: never touch one that runs here,
    # and don't wait for one that doesn't.
    patcher = mock.patch("phonecluster.cli._poll_local_tcp_port", return_value=False)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


def _decode_installed_root_file(stdin_script: str) -> tuple[str, str, str, str]:
    """Extract `(dest_path, owner, mode, decoded_content)` from an `adb_install_root_file` stdin script."""
    m_dest = re.search(r"^DEST=(.+)$", stdin_script, re.MULTILINE)
    m_owner = re.search(r"^chown\s+(\S+)\s+\"\$DEST\"$", stdin_script, re.MULTILINE)
    m_mode = re.search(r"^chmod\s+(\S+)\s+\"\$DEST\"$", stdin_script, re.MULTILINE)
    m_b64 = re.search(r"cat <<'(__PC_B64_[A-F0-9]+__)'[^\n]*\n([\s\S]*?)\n\1\n", stdin_script)
    dest = m_dest.group(1).strip("'\"") if m_dest else ""
    owner = m_owner.group(1) if m_owner else ""
    mode = m_mode.group(1) if m_mode else ""
    content = ""
    if m_b64:
        b64_body = "".join(m_b64.group(2).split())
        content = base64.b64decode(b64_body).decode("utf-8") if b64_body else ""
    return dest, owner, mode, content


def _make_cluster_config(
    cfg_path: Path,
    *,
    extra_nodes: list[NodeConfig] | None = None,
    gateway_enabled: bool = False,
    allowed_domains: list[str] | None = None,
) -> ClusterConfig:
    nodes: list[NodeConfig] = [
        NodeConfig(
            id="node0",
            host="192.168.1.200",
            role="master",
            ssh_port=22,
            ssh_user="pi",
            tags=["master", "sbc"],
            tls_fingerprint="11" * 32,
        )
    ]
    if extra_nodes:
        nodes.extend(extra_nodes)
    cfg = ClusterConfig(
        cluster_name="tier2-test",
        auth_token="master-admin-secret-token-0123456789abcdef",
        app_secret_key="a" * 64,
        nodes=nodes,
    )
    cfg.network.require_worker_tls = True
    cfg.network.allowed_master_ips = ["192.168.1.200"]
    cfg.gateway.enabled = gateway_enabled
    if allowed_domains is not None:
        cfg.gateway.allowed_domains = list(allowed_domains)
    save_config(cfg, cfg_path, expected_revision="")
    return cfg


def _make_fake_repo(repo_dir: Path) -> None:
    (repo_dir / "phonecluster").mkdir(parents=True, exist_ok=True)
    (repo_dir / "phonecluster" / "__init__.py").write_text('__version__ = "1.0"\n', encoding="utf-8")
    (repo_dir / "phonecluster" / "worker.py").write_text("# worker\n", encoding="utf-8")
    (repo_dir / "phonecluster_cli.py").write_text("#!/usr/bin/env python3\n", encoding="utf-8")
    (repo_dir / "scripts").mkdir(parents=True, exist_ok=True)
    (repo_dir / "scripts" / "helper.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    (repo_dir / "apps" / "demo").mkdir(parents=True, exist_ok=True)
    (repo_dir / "apps" / "demo" / "app.json").write_text('{"name":"demo"}\n', encoding="utf-8")
    # Excluded paths that MUST NOT be packaged into the worker code tarball:
    (repo_dir / ".git").mkdir(parents=True, exist_ok=True)
    (repo_dir / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (repo_dir / "config").mkdir(parents=True, exist_ok=True)
    (repo_dir / "config" / "cluster.json").write_text('{"auth_token":"LEAK"}\n', encoding="utf-8")
    (repo_dir / ".phonecluster" / "tls").mkdir(parents=True, exist_ok=True)
    (repo_dir / ".phonecluster" / "tls" / "worker-key.pem").write_text("SECRET KEY\n", encoding="utf-8")
    (repo_dir / "phonecluster" / "__pycache__").mkdir(parents=True, exist_ok=True)
    (repo_dir / "phonecluster" / "__pycache__" / "worker.cpython-311.pyc").write_bytes(b"\x00\x01")
    (repo_dir / "logs").mkdir(parents=True, exist_ok=True)
    (repo_dir / "logs" / "master.log").write_text("log line\n", encoding="utf-8")
    (repo_dir / "apps" / "custom").mkdir(parents=True, exist_ok=True)
    (repo_dir / "apps" / "custom" / "private.json").write_text('{"secret":"nope"}\n', encoding="utf-8")


class TestConstantsAndValidation(unittest.TestCase):
    def test_public_constants(self) -> None:
        self.assertEqual(DEFAULT_DEBIAN_CHROOT_DIR, "/data/local/debian")
        self.assertEqual(DEFAULT_ROOTFS_CACHE_FILENAME, "debian13-arm64-rootfs.tar.gz")
        self.assertEqual(DEFAULT_MAGISK_USB_BOOT_PATH, "/data/adb/service.d/99-phonecluster-usb.sh")
        self.assertEqual(
            DEBIAN_REQUIRED_PACKAGES,
            (
                "python3",
                "openssh-server",
                "openssl",
                "curl",
                "ca-certificates",
                "procps",
                "iproute2",
                "iputils-ping",
                "bash",
                "tar",
                "gzip",
                "xz-utils",
                "nano",
                "gnupg",
            ),
        )

    def test_strict_validators(self) -> None:
        self.assertEqual(validate_tier2_node_id("usb1"), "usb1")
        self.assertEqual(validate_tier2_node_id("redmi_9t-01"), "redmi_9t-01")
        for bad_id in ("", " usb1", "usb1 ", "-bad", "UPPER", "has.dot", "a/b", "usb1;id", "usb1\n", "x" * 33):
            with self.assertRaises(ValueError, msg=f"Should reject node_id {bad_id!r}"):
                validate_tier2_node_id(bad_id)

        self.assertEqual(validate_ssh_pubkey(""), "")
        self.assertEqual(validate_ssh_pubkey(FAKE_PUBKEY), FAKE_PUBKEY)
        for bad_key in (
            f"{FAKE_PUBKEY}\nssh-ed25519 AAAAevil",
            f"{FAKE_PUBKEY}\n",
            f"{FAKE_PUBKEY}\r",
            f"{FAKE_PUBKEY}\x00",
            "ssh-ed25519 AAAA... ;id",
            "not-a-key AAAA1234",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject ssh_pubkey {bad_key!r}"):
                validate_ssh_pubkey(bad_key)

        self.assertEqual(validate_tier2_chroot_dir("/data/local/debian"), "/data/local/debian")
        for bad_dir in ("", "/", "relative/dir", "/data/../etc", "/data/local/deb;id", "/data/local/deb\n", "/data/local/deb space"):
            with self.assertRaises(ValueError, msg=f"Should reject chroot_dir {bad_dir!r}"):
                validate_tier2_chroot_dir(bad_dir)


class TestBuildOrGetDebianRootfs(unittest.TestCase):
    def test_cache_hit_skips_build(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache_file = Path(td) / DEFAULT_ROOTFS_CACHE_FILENAME
            payload = b"fake-tar-gz-rootfs-bytes"
            cache_file.write_bytes(payload)
            expected_sha = hashlib.sha256(payload).hexdigest()

            called: list[list[str]] = []

            def runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                called.append(list(argv))
                return _cp(argv, 0)

            res = build_or_get_debian_rootfs(
                node_id="usb1",
                cache_path=cache_file,
                rebuild=False,
                cmd_runner=runner,
                arch="aarch64",
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["cached"])
            self.assertFalse(res["built"])
            self.assertEqual(res["path"], str(cache_file))
            self.assertEqual(res["sha256"], expected_sha)
            self.assertEqual(called, [])

    def test_refuses_symlink_cache_target_and_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_file = root / "real.tar.gz"
            real_file.write_bytes(b"real")
            link_file = root / "link.tar.gz"
            os.symlink(real_file, link_file)
            with self.assertRaises(ValueError):
                build_or_get_debian_rootfs(node_id="usb1", cache_path=link_file)

            real_dir = root / "real_dir"
            real_dir.mkdir()
            link_dir = root / "link_dir"
            os.symlink(real_dir, link_dir)
            with self.assertRaises(ValueError):
                build_or_get_debian_rootfs(node_id="usb1", cache_path=link_dir / "rootfs.tar.gz")

    def test_default_cache_path_respects_sudo_user(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sudo_home = Path(td) / "alice"
            cache_dir = sudo_home / ".cache" / "phonecluster"
            cache_dir.mkdir(parents=True)
            cache_file = cache_dir / DEFAULT_ROOTFS_CACHE_FILENAME
            cache_file.write_bytes(b"cached-under-sudo-user")

            fake_pw = mock.Mock(pw_dir=str(sudo_home))
            with (
                mock.patch("os.geteuid", return_value=0),
                mock.patch.dict(os.environ, {"SUDO_USER": "alice"}, clear=False),
                mock.patch("pwd.getpwnam", return_value=fake_pw),
            ):
                res = build_or_get_debian_rootfs(node_id="usb1", home_dir=None)
            self.assertTrue(res["cached"])
            self.assertEqual(res["path"], str(cache_file))

    def test_a_saved_image_with_shared_keys_loses_them_before_it_is_used_again(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            image = Path(td) / "image.tar.gz"

            def save(names: list[str]) -> None:
                with tarfile.open(image, "w:gz") as tf:
                    for name in names:
                        info = tarfile.TarInfo(name)
                        info.uid, info.gid, info.mode, info.size = 0, 42, 0o640, 5
                        if name.endswith("/"):
                            info.type, info.size = tarfile.DIRTYPE, 0
                        tf.addfile(info, io.BytesIO(b"data\n") if info.size else None)
                    link = tarfile.TarInfo("./bin")
                    link.type, link.linkname = tarfile.SYMTYPE, "usr/bin"
                    tf.addfile(link)

            clean = ["./etc/", "./etc/ssh/", "./etc/ssh/sshd_config", "./etc/shadow"]
            save([*clean, "./etc/ssh/ssh_host_rsa_key", "./etc/ssh/ssh_host_rsa_key.pub", "./etc/machine-id"])
            before = image.read_bytes()
            res = build_or_get_debian_rootfs(node_id="usb1", cache_path=image)
            self.assertTrue(res["cached"])
            self.assertEqual(res["sha256"], hashlib.sha256(image.read_bytes()).hexdigest())
            with tarfile.open(image) as tf:
                self.assertEqual([m.name for m in tf], [*(n.rstrip("/") for n in clean), "./bin"])
                shadow = tf.getmember("./etc/shadow")
                self.assertEqual((shadow.gid, shadow.mode), (42, 0o640))
                self.assertEqual(tf.extractfile(shadow).read(), b"data\n")
                self.assertEqual(tf.getmember("./bin").linkname, "usr/bin")
            # A clean image stays as it is
            inode = image.stat().st_ino
            build_or_get_debian_rootfs(node_id="usb2", cache_path=image)
            self.assertEqual(image.stat().st_ino, inode)
            # A damaged one is not handed to a phone, and the message says what to do
            image.write_bytes(before[: len(before) // 2])
            with self.assertRaisesRegex(RuntimeError, "Delete that file"):
                build_or_get_debian_rootfs(node_id="usb1", cache_path=image)
            self.assertEqual([p.name for p in Path(td).iterdir()], ["image.tar.gz"])

    def test_arm64_native_build_applies_all_android414_fixes_and_cleans_tmp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home_dir = root / "home"
            cache_file = root / "cache" / DEFAULT_ROOTFS_CACHE_FILENAME
            calls: list[list[str]] = []
            inspected: dict[str, Any] = {}

            def runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                self.assertIs(kwargs.get("shell"), False)
                calls.append(list(argv))
                if argv[0] == "ssh-keygen":
                    priv = Path(argv[argv.index("-f") + 1])
                    priv.write_text("FAKE-PRIV\n", encoding="utf-8")
                    priv.with_suffix(".pub").write_text(FAKE_PUBKEY + "\n", encoding="utf-8")
                    return _cp(argv, 0)
                if argv[0] == "debootstrap":
                    # Simulate debootstrap creating a dangling symlink /etc/resolv.conf
                    staged = Path(argv[-2])
                    (staged / "etc" / "ssh").mkdir(parents=True, exist_ok=True)
                    # Debian's packages create these while they are installed
                    for name in ("ssh_host_ed25519_key", "ssh_host_ed25519_key.pub", "ssh_host_rsa_key"):
                        (staged / "etc" / "ssh" / name).write_text("SHARED\n", encoding="utf-8")
                    (staged / "etc" / "machine-id").write_text("0" * 32 + "\n", encoding="utf-8")
                    (staged / "etc" / "machine-id").chmod(0o444)
                    os.symlink("/run/systemd/resolve/stub-resolv.conf", staged / "etc" / "resolv.conf")
                    return _cp(argv, 0)
                if argv[0] == "tar":
                    # Snapshot staged rootfs contents BEFORE finally block removes tmp_dir!
                    tmp_dir = Path(argv[argv.index("-C") + 1])
                    out_tar = Path(argv[argv.index("-czf") + 1])
                    inspected["tmp_dir"] = tmp_dir
                    inspected["ssh_files"] = sorted(p.name for p in (tmp_dir / "etc/ssh").iterdir())
                    inspected["machine_id"] = (tmp_dir / "etc/machine-id").exists()
                    inspected["apt_sandbox"] = (tmp_dir / "etc/apt/apt.conf.d/99-android-chroot").read_text(encoding="utf-8")
                    inspected["debian_chroot"] = (tmp_dir / "etc/debian_chroot").read_text(encoding="utf-8")
                    inspected["hostname"] = (tmp_dir / "etc/hostname").read_text(encoding="utf-8")
                    inspected["hosts"] = (tmp_dir / "etc/hosts").read_text(encoding="utf-8")
                    inspected["resolv"] = (tmp_dir / "etc/resolv.conf").read_text(encoding="utf-8")
                    inspected["resolv_is_symlink"] = (tmp_dir / "etc/resolv.conf").is_symlink()
                    inspected["sshd_dropin"] = (tmp_dir / "etc/ssh/sshd_config.d/99-phonecluster.conf").read_text(encoding="utf-8")
                    inspected["auth_keys"] = (tmp_dir / "root/.ssh/authorized_keys").read_text(encoding="utf-8")
                    inspected["auth_keys_mode"] = stat.S_IMODE((tmp_dir / "root/.ssh/authorized_keys").stat().st_mode)
                    inspected["root_ssh_mode"] = stat.S_IMODE((tmp_dir / "root/.ssh").stat().st_mode)
                    inspected["dirs_exist"] = {
                        d: (tmp_dir / d).is_dir()
                        for d in ("run/sshd", "root/.ssh", "root/phonecluster/logs", "srv/phonecluster")
                    }
                    out_tar.write_bytes(b"packed-arm64-debian13-tar-gz")
                    return _cp(argv, 0)
                return _cp(argv, 0)

            res = build_or_get_debian_rootfs(
                node_id="usb1",
                cache_path=cache_file,
                home_dir=home_dir,
                cmd_runner=runner,
                arch="aarch64",
                which_fn=lambda tool: f"/usr/sbin/{tool}" if tool == "debootstrap" else None,
            )

            self.assertTrue(res["ok"])
            self.assertTrue(res["built"])
            self.assertFalse(res["cached"])
            self.assertFalse(res["cross_build"])
            self.assertEqual(res["arch"], "arm64")
            self.assertTrue(cache_file.is_file())
            self.assertEqual(stat.S_IMODE(cache_file.stat().st_mode), 0o644)

            # Verify debootstrap native ARM64 argv (no --foreign)
            deboot = next(c for c in calls if c[0] == "debootstrap")
            self.assertIn("--arch=arm64", deboot)
            self.assertIn("--variant=minbase", deboot)
            self.assertNotIn("--foreign", deboot)
            self.assertIn(f"--include={','.join(DEBIAN_REQUIRED_PACKAGES)}", deboot)
            self.assertIn("trixie", deboot)
            self.assertIn("http://deb.debian.org/debian", deboot)

            # Verify Master SSH key auto-generated
            self.assertTrue(any(c[:4] == ["ssh-keygen", "-t", "ed25519", "-N"] for c in calls))

            # Verify chroot fixes invoked (including aid_inet GID 3003, aid_net_raw GID 3004 & /etc/debian_chroot)
            self.assertTrue(any(c[0] == "chroot" and c[2:] == ["groupadd", "-f", "-g", "3003", "aid_inet"] for c in calls))
            self.assertTrue(any(c[0] == "chroot" and c[2:] == ["groupadd", "-f", "-g", "3004", "aid_net_raw"] for c in calls))
            self.assertTrue(any(c[0] == "chroot" and c[2:] == ["usermod", "-aG", "aid_inet,aid_net_raw", "_apt"] for c in calls))
            # The image must not carry an identity: every phone gets this same image
            self.assertFalse(any(c[0] == "chroot" and "ssh-keygen" in c for c in calls))
            self.assertEqual(inspected["ssh_files"], ["sshd_config.d"])
            self.assertFalse(inspected["machine_id"])

            # Verify staged Android 4.14 files and permissions
            self.assertEqual(inspected["apt_sandbox"], 'APT::Sandbox::User "root";\n')
            self.assertEqual(inspected["debian_chroot"], "debian13-phonecluster\n")
            self.assertEqual(inspected["hostname"], "usb1\n")
            self.assertEqual(inspected["hosts"], "127.0.0.1 localhost usb1\n")
            self.assertEqual(inspected["resolv"], "nameserver 1.1.1.1\nnameserver 9.9.9.9\n")
            self.assertFalse(inspected["resolv_is_symlink"])
            self.assertEqual(
                inspected["sshd_dropin"],
                "Port 22\nPermitRootLogin prohibit-password\nPasswordAuthentication no\nPubkeyAuthentication yes\nUsePAM no\n",
            )
            self.assertEqual(inspected["auth_keys"], FAKE_PUBKEY + "\n")
            self.assertEqual(inspected["auth_keys_mode"], 0o600)
            self.assertEqual(inspected["root_ssh_mode"], 0o700)
            self.assertEqual(
                inspected["dirs_exist"],
                {
                    "run/sshd": True,
                    "root/.ssh": True,
                    "root/phonecluster/logs": True,
                    "srv/phonecluster": True,
                },
            )

            # Verify tar --numeric-owner used
            tar_call = next(c for c in calls if c[0] == "tar")
            self.assertEqual(tar_call[:3], ["tar", "--numeric-owner", "-czf"])

            # Verify temporary build directory was cleaned up in finally
            self.assertFalse(inspected["tmp_dir"].exists())
            leftovers = [p.name for p in cache_file.parent.iterdir()]
            self.assertEqual(leftovers, [DEFAULT_ROOTFS_CACHE_FILENAME])

    def test_x86_64_missing_tools_raises_actionable_runtime_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache_file = Path(td) / DEFAULT_ROOTFS_CACHE_FILENAME
            with self.assertRaises(RuntimeError) as ctx:
                build_or_get_debian_rootfs(
                    node_id="usb1",
                    ssh_pubkey=FAKE_PUBKEY,
                    cache_path=cache_file,
                    arch="x86_64",
                    which_fn=lambda tool: "/usr/sbin/debootstrap" if tool == "debootstrap" else None,
                )
            msg = str(ctx.exception)
            self.assertIn("qemu-aarch64-static", msg)
            self.assertIn("sudo apt install debootstrap qemu-user-static binfmt-support", msg)

    def test_x86_64_cross_build_runs_foreign_copies_qemu_and_second_stage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_qemu = root / "qemu-aarch64-static"
            fake_qemu.write_bytes(b"ELF-FAKE-QEMU")
            cache_file = root / "cache" / DEFAULT_ROOTFS_CACHE_FILENAME
            calls: list[list[str]] = []
            qemu_present_during_second_stage = False
            qemu_present_during_tar = True

            def runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                nonlocal qemu_present_during_second_stage, qemu_present_during_tar
                calls.append(list(argv))
                if argv[0] == "chroot" and "--second-stage" in argv:
                    staged = Path(argv[1])
                    qemu_present_during_second_stage = (staged / "usr/bin/qemu-aarch64-static").is_file()
                if argv[0] == "tar":
                    staged = Path(argv[argv.index("-C") + 1])
                    qemu_present_during_tar = (staged / "usr/bin/qemu-aarch64-static").exists()
                    out_tar = Path(argv[argv.index("-czf") + 1])
                    out_tar.write_bytes(b"packed-cross-arm64")
                return _cp(argv, 0)

            res = build_or_get_debian_rootfs(
                node_id="usb2",
                ssh_pubkey=FAKE_PUBKEY,
                cache_path=cache_file,
                cmd_runner=runner,
                arch="x86_64",
                which_fn=lambda tool: (
                    "/usr/sbin/debootstrap"
                    if tool == "debootstrap"
                    else (str(fake_qemu) if tool == "qemu-aarch64-static" else None)
                ),
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["built"])
            self.assertTrue(res["cross_build"])
            self.assertTrue(qemu_present_during_second_stage)
            self.assertFalse(qemu_present_during_tar)

            deboot = next(c for c in calls if c[0] == "debootstrap")
            self.assertIn("--foreign", deboot)
            self.assertTrue(
                any(c[0] == "chroot" and c[2:] == ["/debootstrap/debootstrap", "--second-stage"] for c in calls)
            )
            self.assertEqual([p.name for p in cache_file.parent.iterdir()], [DEFAULT_ROOTFS_CACHE_FILENAME])

    def test_temp_dir_and_existing_cache_safe_on_build_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cache_file = root / "cache" / DEFAULT_ROOTFS_CACHE_FILENAME
            cache_file.parent.mkdir(parents=True)
            cache_file.write_bytes(b"original-good-tarball")
            created_tmp: list[Path] = []

            def failing_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                if argv[0] == "debootstrap":
                    created_tmp.append(Path(argv[-2]))
                    return _cp(argv, 0)
                if argv[0] == "chroot" and "groupadd" in argv:
                    return _cp(argv, 1, stderr="simulated groupadd failure")
                return _cp(argv, 0)

            with self.assertRaises(RuntimeError):
                build_or_get_debian_rootfs(
                    node_id="usb1",
                    ssh_pubkey=FAKE_PUBKEY,
                    cache_path=cache_file,
                    rebuild=True,
                    cmd_runner=failing_runner,
                    arch="arm64",
                    which_fn=lambda tool: "/usr/sbin/debootstrap",
                )

            self.assertEqual(len(created_tmp), 1)
            self.assertFalse(created_tmp[0].exists())
            # Existing cache tarball was NOT corrupted or overwritten
            self.assertEqual(cache_file.read_bytes(), b"original-good-tarball")
            self.assertEqual([p.name for p in cache_file.parent.iterdir()], [DEFAULT_ROOTFS_CACHE_FILENAME])

    def test_dry_run_plans_without_mutating_disk_or_running_debootstrap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cache_file = root / "cache" / DEFAULT_ROOTFS_CACHE_FILENAME
            calls: list[list[str]] = []

            res = build_or_get_debian_rootfs(
                node_id="usb1",
                cache_path=cache_file,
                dry_run=True,
                home_dir=root / "home",
                cmd_runner=lambda argv, **kw: calls.append(list(argv)) or _cp(argv, 0),
                arch="x86_64",
                which_fn=lambda _: None,
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["dry_run"])
            self.assertFalse(res["built"])
            self.assertFalse(res["cached"])
            self.assertEqual(calls, [])
            self.assertFalse(cache_file.exists())
            self.assertFalse((root / "home").exists())
            self.assertTrue(any(c[0] == "debootstrap" and "--foreign" in c for c in res["commands"]))
            self.assertTrue(any("--second-stage" in c for c in res["commands"]))
            self.assertTrue(any("aid_inet" in fx for fx in res["fixes"]))
            self.assertIn("sudo apt install debootstrap qemu-user-static binfmt-support", res["install_hint"])


class TestRenderTier2MagiskBootScript(unittest.TestCase):
    def test_single_plane_and_dual_plane_pass_sh_n(self) -> None:
        for dual_plane in (False, True):
            script = render_tier2_magisk_boot_script(
                2,
                node_id="usb2",
                prefix="10.77",
                chroot_dir="/data/local/debian",
                dual_plane=dual_plane,
            )
            self.assertTrue(script.startswith("#!/system/bin/sh\n"))
            self.assertIn("export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH", script)
            self.assertIn("/data/local/tmp/pc-usb-boot.log", script)
            self.assertIn("/system/bin/svc usb setFunctions rndis", script)
            self.assertIn("/system/bin/ip addr replace 10.77.2.2/30 dev rndis0", script)
            self.assertIn("/system/bin/ip link set rndis0 up", script)
            self.assertIn("/system/bin/ip rule del to 10.77.0.0/16", script)
            self.assertIn("/system/bin/ip rule add to 10.77.0.0/16 lookup main pref 5000", script)
            self.assertNotIn("0.0.0.0/0", script)
            self.assertNotIn("pgrep", script)
            self.assertIn("/proc/[0-9]*/status", script)
            self.assertIn("Uid:", script)
            self.assertIn("cmdline", script)
            self.assertIn("mount -o bind \"$CHROOT_DIR\" \"$CHROOT_DIR\"", script)
            self.assertIn("mount -o bind,remount,exec,dev,suid \"$CHROOT_DIR\"", script)
            self.assertIn("mount -t tmpfs -o size=256M tmpfs \"$CHROOT_DIR/dev/shm\"", script)
            self.assertIn('mkdir -p "$CHROOT_DIR/run/sshd"', script)
            self.assertIn(
                "env -i HOME=/root USER=root PHONECLUSTER_IN_CHROOT=1 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin TERM=xterm-256color",
                script,
            )
            self.assertIn('chroot "$CHROOT_DIR" /usr/sbin/sshd', script)
            self.assertIn(
                'chroot "$CHROOT_DIR" python3 /root/phonecluster/phonecluster_cli.py',
                script,
            )
            self.assertIn('if [ "${1:-}" = "--now" ]; then', script)
            self.assertIn("sys.boot_completed", script)
            self.assertIn("sleep 8", script)
            self.assertIn("sleep 15", script)

            if dual_plane:
                self.assertIn("metric 200", script)
                self.assertIn("rp_filter=2", script)
                self.assertIn("/system/bin/ip route del default dev rndis0", script)
            else:
                self.assertNotIn("metric 200", script)
                self.assertNotIn("ip route del default dev rndis0", script)

            # Real POSIX syntax validation via `sh -n`
            chk = subprocess.run(
                ["sh", "-n"],
                input=script,
                shell=False,
                capture_output=True,
                text=True,
                timeout=180,
            )
            self.assertEqual(chk.returncode, 0, msg=f"sh -n failed (dual_plane={dual_plane}): {chk.stderr}")

    @unittest.skipUnless(shutil.which("ssh-keygen") and Path("/proc/sys/kernel/random/uuid").exists(), "needs ssh-keygen")
    def test_two_phones_from_one_image_create_their_own_identity_before_sshd_starts(self) -> None:
        script = render_tier2_magisk_boot_script(1, node_id="usb1")
        start = script.split("start_debian_services() {", 1)[1]
        self.assertLess(start.index("create_own_identity"), start.index('chroot "$CHROOT_DIR" /usr/sbin/sshd'))
        found = re.search(r"create_own_identity\(\) \{[\s\S]*?\n\}", script)
        assert found is not None
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # `chroot DIR ssh-keygen -A` without being root: ssh-keygen can create the keys under another folder itself
            (root / "chroot").write_text('#!/bin/sh\nd="$1"; shift; exec "$@" -f "$d"\n')
            (root / "chroot").chmod(0o755)
            code = found.group(0).replace("PATH=/usr/local/sbin", f"PATH={root}:/usr/local/sbin")
            identities = []
            for phone in ("a", "b", "a"):  # the last one is a second start of the first phone
                (root / phone / "etc" / "ssh").mkdir(parents=True, exist_ok=True)
                env = {**os.environ, "CHROOT_DIR": str(root / phone), "LOG_FILE": str(root / "log")}
                run = subprocess.run(["sh", "-c", f"log_step() {{ echo \"$1\"; }}\n{code}\ncreate_own_identity"],
                                     env=env, capture_output=True, text=True, timeout=180)
                self.assertEqual((run.returncode, run.stdout, run.stderr), (0, "", ""), (root / "log").read_text())
                etc = root / phone / "etc"
                self.assertRegex((etc / "machine-id").read_text(), r"\A[0-9a-f]{32}\n\Z")
                identities.append({(etc / "machine-id").read_text(),
                                   *(p.read_text() for p in (etc / "ssh").glob("ssh_host_*.pub"))})
                self.assertGreaterEqual(len(identities[-1]), 3)
            self.assertFalse(identities[0] & identities[1])
            self.assertEqual(identities[0], identities[2])

    def test_uid0_proc_filter_ignores_non_root_termux_pids(self) -> None:
        """Execute the rendered `has_root_proc` function in real `/bin/sh` against a fake `/proc` tree."""
        script = render_tier2_magisk_boot_script(1, node_id="usb1")
        m_fn = re.search(r"(proc_owner\(\) \{[\s\S]*?\n\}\n\nhas_root_proc\(\) \{[\s\S]*?\n\})", script)
        self.assertIsNotNone(m_fn)
        assert m_fn is not None

        with tempfile.TemporaryDirectory() as td:
            fake_proc = Path(td)
            # Non-root Termux sshd & worker (UID 10234)
            (fake_proc / "2001").mkdir()
            (fake_proc / "2001" / "status").write_text("Name:\tsshd\nUid:\t10234\t10234\t10234\t10234\n", encoding="utf-8")
            (fake_proc / "2001" / "cmdline").write_bytes(b"/usr/sbin/sshd\x00-D\x00")
            (fake_proc / "2002").mkdir()
            (fake_proc / "2002" / "status").write_text("Name:\tpython3\nUid:\t10234\t10234\t10234\t10234\n", encoding="utf-8")
            (fake_proc / "2002" / "cmdline").write_bytes(b"python3\x00/root/phonecluster/phonecluster_cli.py\x00worker\x00")

            fn_code = m_fn.group(1).replace("/proc/[0-9]*/status", f"{fake_proc}/[0-9]*/status")

            # Must NOT match non-root Termux PIDs!
            r_nonroot_sshd = subprocess.run(
                ["sh", "-c", f"{fn_code}\nhas_root_proc '/usr/sbin/sshd'\n"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=180,
            )
            self.assertNotEqual(r_nonroot_sshd.returncode, 0)

            r_nonroot_worker = subprocess.run(
                ["sh", "-c", f"{fn_code}\nhas_root_proc 'phonecluster_cli\\.py.*worker'\n"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=180,
            )
            self.assertNotEqual(r_nonroot_worker.returncode, 0)

            # Add UID 0 Debian sshd & worker -> MUST match!
            (fake_proc / "3001").mkdir()
            (fake_proc / "3001" / "status").write_text("Name:\tsshd\nUid:\t0\t0\t0\t0\n", encoding="utf-8")
            (fake_proc / "3001" / "cmdline").write_bytes(b"sshd: /usr/sbin/sshd [listener]\x00")
            (fake_proc / "3002").mkdir()
            (fake_proc / "3002" / "status").write_text("Name:\tpython3\nUid:\t0\t0\t0\t0\n", encoding="utf-8")
            (fake_proc / "3002" / "cmdline").write_bytes(b"python3\x00/root/phonecluster/phonecluster_cli.py\x00--config\x00c.json\x00worker\x00--node-id\x00usb1\x00")

            r_root_sshd = subprocess.run(
                ["sh", "-c", f"{fn_code}\nhas_root_proc '/usr/sbin/sshd'\n"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=180,
            )
            self.assertEqual(r_root_sshd.returncode, 0)

            r_root_worker = subprocess.run(
                ["sh", "-c", f"{fn_code}\nhas_root_proc 'phonecluster_cli\\.py.*worker'\n"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=180,
            )
            self.assertEqual(r_root_worker.returncode, 0)


class TestConfigureAirgapAptProxy(unittest.TestCase):
    def test_full_airgap_apt_proxy_clock_sync_and_secret_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "cluster.json"
            nft_persist = root / "usb_isolation.nft"
            node_tok = "worker-usb1-secret-token-abcdef0123456789"
            worker = NodeConfig(
                id="usb1",
                host="10.77.1.2",
                usb_host="10.77.1.2",
                role="worker",
                tier=2,
                pool="services",
                ssh_user="root",
                ssh_port=22,
                auth_token=node_tok,
                tls_fingerprint=FAKE_FP,
                tags=["worker", "usb-hub", "usb-mode:rndis"],
            )
            _make_cluster_config(
                cfg_path,
                extra_nodes=[worker],
                gateway_enabled=False,
                allowed_domains=["github.com"],
            )
            expected_proxy_pass = derive_proxy_password(node_tok, "usb1")

            calls: list[tuple[list[str], str]] = []
            installed_files: dict[str, tuple[str, str, str]] = {}
            nft_ruleset_seen: list[str] = []
            skewed_epoch = int(time.time()) - 3600  # 1 hour skew (> 60s)

            def runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                self.assertIs(kwargs.get("shell"), False)
                inp = str(kwargs.get("input") or "")
                calls.append((list(argv), inp))
                if argv[:3] == ["nft", "-f", "-"]:
                    nft_ruleset_seen.append(inp)
                    return _cp(argv, 0)
                if argv[:3] == ["adb", "-s", "SER0001"] and argv[3:] == ["shell", "date", "-u", "+%s"]:
                    return _cp(argv, 0, stdout=f"{skewed_epoch}\n")
                if argv[:3] == ["adb", "-s", "SER0001"] and argv[3:] == ["shell", "su", "-c", "sh"]:
                    if "__PC_B64_" in inp:
                        dest, owner, mode, content = _decode_installed_root_file(inp)
                        installed_files[dest] = (owner, mode, content)
                    return _cp(argv, 0)
                if argv[0] == "ssh" and argv[-2:] == ["apt-get", "update"]:
                    # Deliberately echo proxy URL with password in stderr to verify redaction!
                    return _cp(
                        argv,
                        0,
                        stdout="Hit:1 http://deb.debian.org/debian trixie InRelease\nReading package lists... Done\n",
                        stderr=f"Using proxy http://usb1:{expected_proxy_pass}@10.77.1.1:8888/\n",
                    )
                return _cp(argv, 0)

            res = configure_airgap_apt_proxy(
                "SER0001",
                "usb1",
                cfg_path,
                slot_idx=1,
                prefix="10.77",
                gateway_port=8888,
                cmd_runner=runner,
                verify_apt_update=True,
                nft_persist_path=nft_persist,
            )

            self.assertTrue(res["ok"])
            self.assertTrue(res["config_saved"])
            self.assertTrue(res["gateway_enabled"])
            self.assertTrue(res["clock_sync"]["synced"])
            self.assertGreater(res["clock_sync"]["skew_sec"], 60)
            self.assertTrue(res["apt_update"]["verified"])

            # Verify cluster.json updated on disk
            saved_cfg = load_config(cfg_path)
            self.assertTrue(saved_cfg.gateway.enabled)
            for dom in ("deb.debian.org", "security.debian.org", "ftp.debian.org"):
                self.assertIn(dom, saved_cfg.gateway.allowed_domains)

            # Verify nftables included --allow-ntp (udp 123) and gateway port 8888
            self.assertEqual(len(nft_ruleset_seen), 1)
            self.assertIn("udp dport 123 accept", nft_ruleset_seen[0])
            self.assertIn("tcp dport 8888 accept", nft_ruleset_seen[0])
            self.assertTrue(nft_persist.is_file())

            # Verify root clock sync script ran via stdin to `su -c sh`
            self.assertTrue(
                any(argv[3:] == ["shell", "su", "-c", "sh"] and "date -u -s @" in inp for argv, inp in calls)
            )

            # Verify APT proxy file installed via adb_install_root_file with 0600, 0:0 and real password
            proxy_dest = "/data/local/debian/etc/apt/apt.conf.d/99-phonecluster-proxy"
            self.assertIn(proxy_dest, installed_files)
            owner, mode, content = installed_files[proxy_dest]
            self.assertEqual(owner, "0:0")
            self.assertEqual(mode, "0600")
            self.assertIn(f'Acquire::http::Proxy "http://usb1:{expected_proxy_pass}@10.77.1.1:8888/";', content)
            self.assertIn(f'Acquire::https::Proxy "http://usb1:{expected_proxy_pass}@10.77.1.1:8888/";', content)

            # CRITICAL: Verify ZERO secret leakage anywhere in returned payload
            dumped = json.dumps(res)
            self.assertNotIn(expected_proxy_pass, dumped)
            self.assertNotIn(node_tok, dumped)
            self.assertNotIn("master-admin-secret-token", dumped)
            self.assertIn("http://usb1:[REDACTED]@10.77.1.1:8888/", res["proxy_url"])

    def test_permission_error_on_nft_and_407_or_connection_refused_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cluster.json"
            worker = NodeConfig(
                id="usb1",
                host="10.77.1.2",
                usb_host="10.77.1.2",
                role="worker",
                auth_token="tok-usb1-" + "c" * 24,
                tls_fingerprint=FAKE_FP,
            )
            _make_cluster_config(cfg_path, extra_nodes=[worker])
            now_epoch = int(time.time())

            def runner_perm_and_407(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                if argv[0] == "nft":
                    raise PermissionError("Operation not permitted: nft requires root")
                if argv[-3:] == ["date", "-u", "+%s"]:
                    return _cp(argv, 0, stdout=f"{now_epoch}\n")
                if argv[0] == "ssh" and argv[-2:] == ["apt-get", "update"]:
                    return _cp(argv, 100, stderr="Err:1 407 Proxy Authentication Required")
                return _cp(argv, 0)

            res = configure_airgap_apt_proxy(
                "SER0002",
                "usb1",
                cfg_path,
                cmd_runner=runner_perm_and_407,
                verify_apt_update=True,
            )
            self.assertFalse(res["ok"])
            self.assertTrue(res["usb_isolation"]["permission_denied"])
            self.assertIn("pc usb-hub isolate --apply", res["usb_isolation"]["sudo_note"])
            self.assertFalse(res["clock_sync"]["synced"])  # skew <= 60s -> not synced
            self.assertFalse(res["apt_update"]["verified"])
            self.assertTrue(res["apt_update"]["proxy_auth_error_407"])

    def test_dry_run_makes_no_mutations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cluster.json"
            node_tok = "tok-dryrun-" + "d" * 24
            worker = NodeConfig(
                id="usb1",
                host="10.77.1.2",
                usb_host="10.77.1.2",
                role="worker",
                auth_token=node_tok,
                tls_fingerprint=FAKE_FP,
            )
            _make_cluster_config(cfg_path, extra_nodes=[worker], gateway_enabled=False, allowed_domains=["github.com"])
            before = cfg_path.read_text(encoding="utf-8")
            calls: list[list[str]] = []

            res = configure_airgap_apt_proxy(
                "SER0003",
                "usb1",
                cfg_path,
                dry_run=True,
                cmd_runner=lambda argv, **kw: calls.append(list(argv)) or _cp(argv, 0),
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["dry_run"])
            self.assertFalse(res["config_saved"])
            self.assertEqual(calls, [])
            self.assertEqual(cfg_path.read_text(encoding="utf-8"), before)
            self.assertNotIn(derive_proxy_password(node_tok, "usb1"), json.dumps(res))


class TestProvisionTier2Debian(unittest.TestCase):
    def test_direct_tier2_zero_termux_provisioning_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "cluster.json"
            repo_dir = root / "repo"
            _make_fake_repo(repo_dir)
            cache_file = root / "cache" / DEFAULT_ROOTFS_CACHE_FILENAME
            cache_file.parent.mkdir(parents=True)
            cache_file.write_bytes(b"cached-debian13-arm64-rootfs")
            nft_persist = root / "usb_isolation.nft"
            _make_cluster_config(cfg_path)

            calls: list[tuple[list[str], str]] = []
            installed_files: dict[str, tuple[str, str, str]] = {}
            code_tar_members: list[str] = []

            def runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                self.assertIs(kwargs.get("shell"), False)
                inp = str(kwargs.get("input") or "")
                calls.append((list(argv), inp))
                # Inspect code tarball while it exists during `adb push`!
                if len(argv) >= 6 and argv[3] == "push" and argv[5] == "/data/local/tmp/phonecluster-code.tar.gz":
                    with tarfile.open(argv[4], "r:gz") as tf:
                        code_tar_members.extend(tf.getnames())
                    return _cp(argv, 0)
                if argv[3:7] == ["shell", "su", "-c", "sh"]:
                    if "__PC_B64_" in inp:
                        dest, owner, mode, content = _decode_installed_root_file(inp)
                        installed_files[dest] = (owner, mode, content)
                        return _cp(argv, 0)
                    if inp == "cat /data/local/debian/etc/ssh/ssh_host_*_key.pub\n":
                        return _cp(argv, 0, stdout=f"{HOST_KEY} root@debian\n")
                    if "PROC|worker|" in inp:
                        return _cp(argv, 0, stdout=UID0_ONLY_PROCS)
                    return _cp(argv, 0)
                if argv[3:] == ["shell", "date", "-u", "+%s"]:
                    return _cp(argv, 0, stdout=f"{int(time.time())}\n")
                if argv[0] == "ssh" and argv[-2:] == ["cat", "/etc/os-release"]:
                    return _cp(argv, 0, stdout=DEBIAN13_OS_RELEASE)
                if argv[0] == "ssh" and argv[-2:] == ["apt-get", "update"]:
                    return _cp(argv, 0, stdout="Hit:1 http://deb.debian.org/debian trixie InRelease\n")
                return _cp(argv, 0)

            res = provision_tier2_debian(
                "SERNEW02",
                "usb2",
                cfg_path,
                slot_idx=2,
                prefix="10.77",
                wifi_host="192.168.1.55",
                usb_vendor_id="2717",
                ssh_pubkey=FAKE_PUBKEY,
                cache_path=cache_file,
                airgap_apt=True,
                repo_root=repo_dir,
                cmd_runner=runner,
                nft_persist_path=nft_persist,
            )

            self.assertTrue(res["ok"], msg=res)
            self.assertTrue(res["zero_termux"])
            self.assertEqual(res["termux_apks_installed"], [])
            self.assertTrue(res["verification"]["verified"])
            self.assertTrue(res["airgap_apt"]["ok"])

            # The phone's SSH key came over USB, and every ssh accepted only that one
            self.assertEqual(read_known(root / "ssh_known_hosts"), {"usb2.phonecluster": [HOST_KEY]})
            ssh_calls = [argv for argv, _ in calls if argv[0] == "ssh"]
            self.assertGreaterEqual(len(ssh_calls), 2)
            for argv in ssh_calls:
                self.assertIn("HostKeyAlias=usb2.phonecluster", argv)
                self.assertIn("StrictHostKeyChecking=yes", argv)
                self.assertNotIn("StrictHostKeyChecking=accept-new", argv)

            # Verify ZERO Termux APKs installed & ZERO inline `adb shell "su -c '...'"` or `mv /sdcard/`
            boot_now_used_mm = False
            for argv, inp in calls:
                self.assertNotIn("install", argv)
                self.assertNotIn("com.termux", " ".join(argv))
                self.assertNotIn("/sdcard/", inp)
                if argv[0] == "adb" and "su" in argv:
                    self.assertIn(argv[3:], (["shell", "su", "-c", "sh"], ["shell", "su", "-mm", "-c", "sh"]))
                    if "99-phonecluster-usb.sh --now" in inp and argv[3:] == ["shell", "su", "-mm", "-c", "sh"]:
                        boot_now_used_mm = True
            self.assertTrue(boot_now_used_mm, "Expected 99-phonecluster-usb.sh --now to run with su -mm")

            # Verify busybox tar fallback and temp tarball cleanup in extract scripts
            rootfs_ext_scripts = [inp for argv, inp in calls if "/data/local/tmp/debian13-phone.tar.gz" in inp]
            self.assertEqual(len(rootfs_ext_scripts), 1)
            self.assertIn("/data/adb/magisk/busybox tar -xzf", rootfs_ext_scripts[0])
            self.assertIn('rm -f "$TMP_TAR"', rootfs_ext_scripts[0])

            code_ext_scripts = [inp for argv, inp in calls if "/data/local/tmp/phonecluster-code.tar.gz" in inp]
            self.assertEqual(len(code_ext_scripts), 1)
            self.assertIn('chown -R 0:0 "$CHROOT_DIR/root/phonecluster"', code_ext_scripts[0])
            self.assertIn('rm -f "$TMP_TAR"', code_ext_scripts[0])

            # Verify code tarball contents & strict exclusions
            self.assertIn("phonecluster/__init__.py", code_tar_members)
            self.assertIn("phonecluster_cli.py", code_tar_members)
            self.assertIn("apps/demo/app.json", code_tar_members)
            for forbidden in (".git", "config/", ".phonecluster", "__pycache__", "logs/", "apps/custom"):
                self.assertFalse(
                    any(m == forbidden.rstrip("/") or m.startswith(forbidden) or f"/{forbidden}" in m for m in code_tar_members),
                    msg=f"Forbidden path {forbidden!r} leaked into code tarball: {code_tar_members}",
                )

            # Verify Master cluster.json atomically updated with strict TLS & fresh 256-bit token
            saved_cfg = load_config(cfg_path)
            node = saved_cfg.get_node("usb2")
            self.assertEqual(node.tier, 2)
            self.assertEqual(node.pool, "services")
            self.assertEqual(node.ssh_user, "root")
            self.assertEqual(node.ssh_port, 22)
            self.assertEqual(node.chroot_path, "/data/local/debian")
            self.assertEqual(node.host, "10.77.2.2")
            self.assertEqual(node.usb_host, "10.77.2.2")
            self.assertEqual(node.wifi_host, "192.168.1.55")
            self.assertFalse(node.legacy_http)
            self.assertTrue(saved_cfg.network.require_worker_tls)
            self.assertTrue(node.auth_token)
            self.assertNotEqual(node.auth_token, saved_cfg.auth_token)
            self.assertGreaterEqual(len(node.auth_token), 40)
            self.assertIn("10.77.2.1", saved_cfg.network.allowed_master_ips)

            # Verify least-privilege scoped worker config installed (0600, 0:0)
            scoped_dest = "/data/local/debian/root/phonecluster/config/cluster.json"
            self.assertIn(scoped_dest, installed_files)
            s_owner, s_mode, s_content = installed_files[scoped_dest]
            self.assertEqual(s_owner, "0:0")
            self.assertEqual(s_mode, "0600")
            scoped_data = json.loads(s_content)
            self.assertEqual(scoped_data["auth_token"], node.auth_token)
            self.assertNotIn(saved_cfg.auth_token, s_content)
            self.assertNotIn(saved_cfg.app_secret_key, s_content)
            self.assertEqual([n["id"] for n in scoped_data["nodes"]], ["usb2"])
            self.assertTrue(scoped_data["network"]["require_worker_tls"])
            self.assertFalse(scoped_data["nodes"][0]["legacy_http"])

            # Verify Magisk boot script installed (0755, 0:0) and executed with --now
            self.assertIn(DEFAULT_MAGISK_USB_BOOT_PATH, installed_files)
            b_owner, b_mode, b_content = installed_files[DEFAULT_MAGISK_USB_BOOT_PATH]
            self.assertEqual(b_owner, "0:0")
            self.assertEqual(b_mode, "0755")
            self.assertIn("metric 200", b_content)  # dual_plane inferred from wifi_host
            self.assertTrue(
                any(f"sh {DEFAULT_MAGISK_USB_BOOT_PATH} --now" in inp for _, inp in calls)
            )

            # Verify ALL secrets redacted in result
            dumped = json.dumps(res)
            self.assertNotIn(node.auth_token, dumped)
            self.assertNotIn(saved_cfg.auth_token, dumped)
            self.assertNotIn(derive_proxy_password(node.auth_token, "usb2"), dumped)

    def test_provision_dry_run_with_airgap_apt_on_new_node(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "cluster.json"
            _make_cluster_config(cfg_path)
            before = cfg_path.read_text(encoding="utf-8")
            calls: list[list[str]] = []

            res = provision_tier2_debian(
                "SERDRY01",
                "usb3",
                cfg_path,
                slot_idx=3,
                airgap_apt=True,
                dry_run=True,
                home_dir=root / "home",
                arch="arm64",
                which_fn=lambda _: None,
                cmd_runner=lambda argv, **kw: calls.append(list(argv)) or _cp(argv, 0),
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["dry_run"])
            self.assertTrue(res["zero_termux"])
            self.assertTrue(res["airgap_apt"]["dry_run"])
            self.assertEqual(calls, [])
            self.assertEqual(cfg_path.read_text(encoding="utf-8"), before)


class TestMigrateTermuxToDebian(unittest.TestCase):
    def _make_termux_worker_cfg(self, cfg_path: Path) -> tuple[ClusterConfig, str]:
        tok = "existing-termux-worker-token-9876543210fedcba"
        node = NodeConfig(
            id="usb1",
            host="10.77.1.2",
            usb_host="10.77.1.2",
            role="worker",
            tier=1,
            pool="compute",
            ssh_user="u0_a234",
            ssh_port=8022,
            auth_token=tok,
            tls_fingerprint=FAKE_FP,
            legacy_http=False,
            usb_serial="SERMIG01",
            tags=["worker", "termux", "usb-hub", "usb-mode:rndis"],
        )
        cfg = _make_cluster_config(cfg_path, extra_nodes=[node])
        return cfg, tok

    def test_migration_preserves_tls_certs_kills_nonroot_only_and_uninstalls_termux_after_verify(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "cluster.json"
            cache_file = root / "cache" / DEFAULT_ROOTFS_CACHE_FILENAME
            cache_file.parent.mkdir(parents=True)
            cache_file.write_bytes(b"cached-debian13")
            _, existing_tok = self._make_termux_worker_cfg(cfg_path)

            events: list[str] = []
            calls: list[tuple[list[str], str]] = []
            installed_files: dict[str, tuple[str, str, str]] = {}

            def runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                self.assertIs(kwargs.get("shell"), False)
                inp = str(kwargs.get("input") or "")
                calls.append((list(argv), inp))
                if argv[0] == "ssh" and argv[-2:] == ["cat", "/etc/os-release"]:
                    events.append("verify_ssh")
                    return _cp(argv, 0, stdout=DEBIAN13_OS_RELEASE)
                if argv[3:7] == ["shell", "su", "-c", "sh"]:
                    if "__PC_B64_" in inp:
                        dest, owner, mode, content = _decode_installed_root_file(inp)
                        installed_files[dest] = (owner, mode, content)
                    elif "PROC|worker|" in inp:
                        events.append("verify_uids")
                        return _cp(argv, 0, stdout=UID0_ONLY_PROCS)
                    return _cp(argv, 0)
                if argv[:4] == ["adb", "-s", "SERMIG01", "uninstall"]:
                    events.append(f"uninstall:{argv[4]}")
                    return _cp(argv, 0, stdout="Success\n")
                return _cp(argv, 0)

            res = migrate_termux_to_debian(
                "SERMIG01",
                "usb1",
                cfg_path,
                ssh_pubkey=FAKE_PUBKEY,
                cache_path=cache_file,
                uninstall_termux=True,
                cmd_runner=runner,
            )

            self.assertTrue(res["ok"], msg=res)
            self.assertTrue(res["verification"]["verified"])
            self.assertTrue(res["tls_fingerprint_preserved"])
            self.assertTrue(res["termux_uninstalled"])

            # Verify Termux state copy + non-root-only kill + boot script removal script
            mig_scripts = [inp for _, inp in calls if "/data/data/com.termux/files/home" in inp and "01-phonecluster.sh" in inp]
            self.assertEqual(len(mig_scripts), 1)
            ms = mig_scripts[0]
            self.assertIn('$THOME/phonecluster', ms)
            self.assertIn('$THOME/.phonecluster', ms)
            self.assertIn('chown -R 0:0 "$CHROOT_DIR/root/phonecluster"', ms)
            self.assertIn('chown -R 0:0 "$CHROOT_DIR/root/.phonecluster"', ms)
            self.assertIn('[ "$_uid" = "0" ] && continue', ms)
            self.assertIn("01-phonecluster.sh", ms)
            self.assertIn("00-start-cluster.sh", ms)

            # Verify Master cluster.json updated while preserving existing token & TLS fingerprint
            saved_cfg = load_config(cfg_path)
            node = saved_cfg.get_node("usb1")
            self.assertEqual(node.tier, 2)
            self.assertEqual(node.pool, "services")
            self.assertEqual(node.ssh_user, "root")
            self.assertEqual(node.ssh_port, 22)
            self.assertEqual(node.chroot_path, "/data/local/debian")
            self.assertEqual(node.auth_token, existing_tok)
            self.assertEqual(node.tls_fingerprint, FAKE_FP)
            self.assertFalse(node.legacy_http)
            self.assertTrue(saved_cfg.network.require_worker_tls)

            # Verify `adb uninstall` ran ONLY AFTER both SSH & UID-0 verifications succeeded!
            self.assertEqual(
                events,
                [
                    "verify_ssh",
                    "verify_uids",
                    "uninstall:com.termux",
                    "uninstall:com.termux.api",
                    "uninstall:com.termux.boot",
                ],
            )
            self.assertNotIn(existing_tok, json.dumps(res))

    def test_migration_skips_termux_uninstall_when_nonroot_pid_or_ssh_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "cluster.json"
            cache_file = root / "cache" / DEFAULT_ROOTFS_CACHE_FILENAME
            cache_file.parent.mkdir(parents=True)
            cache_file.write_bytes(b"cached-debian13")
            self._make_termux_worker_cfg(cfg_path)

            uninstall_calls: list[list[str]] = []

            def runner_stale_termux_pid(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                inp = str(kwargs.get("input") or "")
                if argv[0] == "adb" and "uninstall" in argv:
                    uninstall_calls.append(list(argv))
                if argv[0] == "ssh" and argv[-2:] == ["cat", "/etc/os-release"]:
                    return _cp(argv, 0, stdout=DEBIAN13_OS_RELEASE)
                if argv[3:7] == ["shell", "su", "-c", "sh"] and "PROC|worker|" in inp:
                    # Simulate a leaked non-root Termux sshd PID (uid=10234)
                    return _cp(
                        argv,
                        0,
                        stdout=UID0_ONLY_PROCS + "PROC|sshd|10234|8888|/data/data/com.termux/files/usr/bin/sshd\n",
                    )
                return _cp(argv, 0)

            res = migrate_termux_to_debian(
                "SERMIG01",
                "usb1",
                cfg_path,
                ssh_pubkey=FAKE_PUBKEY,
                cache_path=cache_file,
                uninstall_termux=True,
                cmd_runner=runner_stale_termux_pid,
            )

            self.assertFalse(res["ok"])
            self.assertFalse(res["verification"]["uid0_only"])
            self.assertFalse(res["verification"]["verified"])
            self.assertFalse(res["termux_uninstalled"])
            self.assertEqual(uninstall_calls, [])
            self.assertIn("preserving Termux", res.get("termux_uninstall_skipped_reason", ""))
            # Cluster config MUST be rolled back to tier=1 on failed migration!
            rolled = load_config(cfg_path).get_node("usb1")
            self.assertEqual(rolled.tier, 1)
            self.assertEqual(rolled.ssh_user, "u0_a234")
            self.assertEqual(rolled.ssh_port, 8022)

    def test_migration_dry_run_never_mutates_or_uninstalls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "cluster.json"
            self._make_termux_worker_cfg(cfg_path)
            before = cfg_path.read_text(encoding="utf-8")
            calls: list[list[str]] = []

            res = migrate_termux_to_debian(
                "SERMIG01",
                "usb1",
                cfg_path,
                uninstall_termux=True,
                airgap_apt=True,
                dry_run=True,
                home_dir=root / "home",
                arch="arm64",
                which_fn=lambda _: None,
                cmd_runner=lambda argv, **kw: calls.append(list(argv)) or _cp(argv, 0),
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["dry_run"])
            self.assertFalse(res["termux_uninstalled"])
            self.assertEqual(res["planned_uninstall_packages"], list(TERMUX_PACKAGES))
            self.assertEqual(calls, [])
            self.assertEqual(cfg_path.read_text(encoding="utf-8"), before)

    def test_migration_with_airgap_apt_and_uninstall_disabled_and_sh_n_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "cluster.json"
            nft_persist = root / "usb_isolation.nft"
            cache_file = root / "cache" / DEFAULT_ROOTFS_CACHE_FILENAME
            cache_file.parent.mkdir(parents=True)
            cache_file.write_bytes(b"cached-debian13")
            self._make_termux_worker_cfg(cfg_path)

            root_scripts: list[str] = []
            uninstall_calls: list[list[str]] = []

            def runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                inp = str(kwargs.get("input") or "")
                if argv[0] == "adb" and "uninstall" in argv:
                    uninstall_calls.append(list(argv))
                if argv[3:7] == ["shell", "su", "-c", "sh"]:
                    root_scripts.append(inp)
                    if "PROC|worker|" in inp:
                        return _cp(argv, 0, stdout=UID0_ONLY_PROCS)
                    return _cp(argv, 0)
                if argv[3:] == ["shell", "date", "-u", "+%s"]:
                    return _cp(argv, 0, stdout=f"{int(time.time()) - 500}\n")
                if argv[0] == "ssh" and argv[-2:] == ["cat", "/etc/os-release"]:
                    return _cp(argv, 0, stdout=DEBIAN13_OS_RELEASE)
                if argv[0] == "ssh" and argv[-2:] == ["apt-get", "update"]:
                    return _cp(argv, 0, stdout="Hit:1 http://deb.debian.org/debian trixie InRelease\n")
                return _cp(argv, 0)

            res = migrate_termux_to_debian(
                "SERMIG01",
                "usb1",
                cfg_path,
                ssh_pubkey=FAKE_PUBKEY,
                cache_path=cache_file,
                airgap_apt=True,
                uninstall_termux=False,
                cmd_runner=runner,
                nft_persist_path=nft_persist,
            )
            self.assertTrue(res["ok"], msg=res)
            self.assertTrue(res["airgap_apt"]["ok"])
            self.assertTrue(res["airgap_apt"]["clock_sync"]["synced"])
            self.assertFalse(res["termux_uninstalled"])
            self.assertEqual(uninstall_calls, [])

            # Verify EVERY streamed root shell script passes real `sh -n`!
            self.assertGreaterEqual(len(root_scripts), 4)
            for script in root_scripts:
                chk = subprocess.run(
                    ["sh", "-n"],
                    input=script,
                    shell=False,
                    capture_output=True,
                    text=True,
                    timeout=180,
                )
                self.assertEqual(chk.returncode, 0, msg=f"Root script failed sh -n:\n{script}\nerr={chk.stderr}")

    def test_migration_skips_termux_uninstall_when_ssh_os_release_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "cluster.json"
            cache_file = root / "cache" / DEFAULT_ROOTFS_CACHE_FILENAME
            cache_file.parent.mkdir(parents=True)
            cache_file.write_bytes(b"cached-debian13")
            self._make_termux_worker_cfg(cfg_path)
            uninstall_calls: list[list[str]] = []
            termux_key = HOST_KEY.replace("Ab", "Cd")
            set_known(root / "ssh_known_hosts", "usb1", [termux_key])

            def runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                inp = str(kwargs.get("input") or "")
                if argv[0] == "adb" and "uninstall" in argv:
                    uninstall_calls.append(list(argv))
                if argv[0] == "ssh" and argv[-2:] == ["cat", "/etc/os-release"]:
                    return _cp(argv, 255, stderr="ssh: connect to host 10.77.1.2 port 22: Connection refused")
                if argv[3:7] == ["shell", "su", "-c", "sh"] and "PROC|worker|" in inp:
                    return _cp(argv, 0, stdout=UID0_ONLY_PROCS)
                return _cp(argv, 0)

            res = migrate_termux_to_debian(
                "SERMIG01",
                "usb1",
                cfg_path,
                ssh_pubkey=FAKE_PUBKEY,
                cache_path=cache_file,
                uninstall_termux=True,
                cmd_runner=runner,
            )
            self.assertFalse(res["ok"])
            self.assertFalse(res["verification"]["debian13_detected"])
            self.assertFalse(res["termux_uninstalled"])
            self.assertEqual(uninstall_calls, [])
            # The phone goes on with Termux, so its key counts again
            self.assertEqual(read_known(root / "ssh_known_hosts"), {"usb1.phonecluster": [termux_key]})

    def _run_migration_script(self, root: Path, procs: dict[int, tuple[int, str]]) -> None:
        """Run the script for the phone on folders under `root`, with `procs` as {pid: (uid, command line)}."""
        cfg_path, cache_file, scripts = root / "cluster.json", root / DEFAULT_ROOTFS_CACHE_FILENAME, []
        cache_file.write_bytes(b"cached-debian13")
        cfg_path.unlink(missing_ok=True)
        self._make_termux_worker_cfg(cfg_path)

        def runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            inp = str(kwargs.get("input") or "")
            if "THOME=" in inp:
                scripts.append(inp)
            return _cp(argv, 0, stdout=DEBIAN13_OS_RELEASE if argv[0] == "ssh" else UID0_ONLY_PROCS)

        migrate_termux_to_debian("SERMIG01", "usb1", cfg_path, ssh_pubkey=FAKE_PUBKEY, cache_path=cache_file, cmd_runner=runner)
        script = scripts[0].replace("/data/data/com.termux/files/home", f"{root}/termux").replace("/data/local/debian", f"{root}/debian")
        script = script.replace("/proc/", f"{root}/proc/").replace("export PATH=", f"export PATH={root}/bin:$PATH:")
        self.assertNotIn("/data/", script.replace("/data/adb", ""))
        (root / "bin").mkdir(exist_ok=True)
        for tool in ("chown", "sleep"):
            (root / "bin" / tool).write_text("#!/bin/sh\nexit 0\n")
            (root / "bin" / tool).chmod(0o755)
        for pid, (uid, cmd) in procs.items():
            (root / "proc" / str(pid)).mkdir(parents=True, exist_ok=True)
            (root / "proc" / str(pid) / "status").write_text(f"Name:\tx\nPPid:\t1\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
            (root / "proc" / str(pid) / "cmdline").write_bytes(cmd.replace(" ", "\0").encode())
        done = subprocess.run(["sh"], input=script, text=True, capture_output=True, timeout=180)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_second_migration_keeps_what_the_phone_saved_since_the_first(self) -> None:
        worker = "python3 /root/phonecluster/phonecluster_cli.py --config x worker --node-id usb1"
        nobody = 99999999  # above every real PID, because the script stops such processes
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in ("phonecluster/docker-data/web", ".phonecluster"):
                (root / "termux" / name).mkdir(parents=True)
                (root / "termux" / name / "state").write_text("termux")
            (root / "debian").mkdir()
            moved = [root / "debian/root" / name / "state" for name in ("phonecluster/docker-data/web", ".phonecluster")]
            self._run_migration_script(root, {nobody: (10123, worker)})
            self.assertEqual([p.read_text() for p in moved], ["termux"] * 2)
            for p in moved:
                p.write_text("debian")
            self._run_migration_script(root, {nobody: (0, worker), nobody - 1: (0, "/usr/sbin/sshd")})
            self.assertEqual([p.read_text() for p in moved], ["debian"] * 2)
            # The first attempt failed and the phone went on with Termux: then that is the newer copy.
            self._run_migration_script(root, {nobody: (0, worker), nobody - 1: (10123, worker)})
            self.assertEqual([p.read_text() for p in moved], ["termux"] * 2)


class TestEdgeCasesAndInvariants(unittest.TestCase):
    def test_rootfs_arm64_missing_debootstrap_and_unsupported_arch_and_existing_ssh_key(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cache_file = root / "cache" / DEFAULT_ROOTFS_CACHE_FILENAME
            with self.assertRaises(RuntimeError) as ctx_arm:
                build_or_get_debian_rootfs(
                    node_id="usb1",
                    ssh_pubkey=FAKE_PUBKEY,
                    cache_path=cache_file,
                    arch="arm64",
                    which_fn=lambda _: None,
                )
            self.assertIn("debootstrap", str(ctx_arm.exception))

            with self.assertRaises(RuntimeError) as ctx_arch:
                build_or_get_debian_rootfs(
                    node_id="usb1",
                    ssh_pubkey=FAKE_PUBKEY,
                    cache_path=cache_file,
                    arch="riscv64",
                    which_fn=lambda _: "/usr/sbin/debootstrap",
                )
            self.assertIn("Unsupported host architecture", str(ctx_arch.exception))

            # Pre-existing ~/.ssh/id_ed25519 + .pub must be reused without invoking ssh-keygen
            home_dir = root / "home"
            ssh_dir = home_dir / ".ssh"
            ssh_dir.mkdir(parents=True)
            (ssh_dir / "id_ed25519").write_text("PRIVATE\n", encoding="utf-8")
            (ssh_dir / "id_ed25519.pub").write_text(FAKE_PUBKEY + "\n", encoding="utf-8")
            calls: list[list[str]] = []

            def runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                calls.append(list(argv))
                if argv[0] == "tar":
                    Path(argv[argv.index("-czf") + 1]).write_bytes(b"tar-bytes")
                return _cp(argv, 0)

            res = build_or_get_debian_rootfs(
                node_id="usb1",
                cache_path=cache_file,
                home_dir=home_dir,
                cmd_runner=runner,
                arch="arm64",
                which_fn=lambda tool: "/usr/sbin/debootstrap" if tool == "debootstrap" else None,
            )
            self.assertTrue(res["built"])
            self.assertTrue(res["ssh_pubkey_installed"])
            self.assertFalse(any(c[0] == "ssh-keygen" for c in calls))

    def test_apt_proxy_detects_connection_refused_and_honors_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cluster.json"
            worker = NodeConfig(
                id="usb1",
                host="10.77.1.2",
                usb_host="10.77.1.2",
                role="worker",
                auth_token="tok-override-" + "e" * 24,
                tls_fingerprint=FAKE_FP,
            )
            _make_cluster_config(cfg_path, extra_nodes=[worker])
            seen_ssh: list[list[str]] = []

            def runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                if argv[-3:] == ["date", "-u", "+%s"]:
                    return _cp(argv, 0, stdout=f"{int(time.time())}\n")
                if argv[0] == "ssh":
                    seen_ssh.append(list(argv))
                    return _cp(argv, 0, stderr="Could not connect to 10.99.5.1:9888, Connection refused")
                return _cp(argv, 0)

            res = configure_airgap_apt_proxy(
                "SEROVR01",
                "usb1",
                cfg_path,
                gateway_port=9888,
                host_ip_override="10.99.5.1",
                phone_ip_override="10.99.5.2",
                cmd_runner=runner,
                verify_apt_update=True,
                nft_persist_path=Path(td) / "iso.nft",
            )
            self.assertFalse(res["ok"])
            self.assertTrue(res["apt_update"]["connection_refused"])
            self.assertFalse(res["apt_update"]["verified"])
            self.assertEqual(seen_ssh[0][-3:], ["root@10.99.5.2", "apt-get", "update"])
            self.assertIn("http://usb1:[REDACTED]@10.99.5.1:9888/", res["proxy_url"])

    def test_provision_single_plane_and_ssh_failure_reporting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "cluster.json"
            repo_dir = root / "repo"
            _make_fake_repo(repo_dir)
            cache_file = root / "cache" / DEFAULT_ROOTFS_CACHE_FILENAME
            cache_file.parent.mkdir(parents=True)
            cache_file.write_bytes(b"cached-rootfs")
            _make_cluster_config(cfg_path)
            installed_boot: list[str] = []

            def runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                inp = str(kwargs.get("input") or "")
                if argv[3:7] == ["shell", "su", "-c", "sh"]:
                    if "__PC_B64_" in inp:
                        dest, _, _, content = _decode_installed_root_file(inp)
                        if dest == DEFAULT_MAGISK_USB_BOOT_PATH:
                            installed_boot.append(content)
                    elif "PROC|worker|" in inp:
                        return _cp(argv, 0, stdout=UID0_ONLY_PROCS)
                if argv[0] == "ssh" and argv[-2:] == ["cat", "/etc/os-release"]:
                    return _cp(argv, 0, stdout='PRETTY_NAME="Ubuntu 24.04"\n')
                return _cp(argv, 0)

            res = provision_tier2_debian(
                "SERSING1",
                "usb1",
                cfg_path,
                slot_idx=1,
                wifi_host="",
                ssh_pubkey=FAKE_PUBKEY,
                cache_path=cache_file,
                repo_root=repo_dir,
                cmd_runner=runner,
            )
            self.assertFalse(res["ok"])
            self.assertFalse(res["dual_plane"])
            self.assertFalse(res["verification"]["debian13_detected"])
            self.assertEqual(len(installed_boot), 1)
            self.assertNotIn("metric 200", installed_boot[0])


if __name__ == "__main__":
    unittest.main()
