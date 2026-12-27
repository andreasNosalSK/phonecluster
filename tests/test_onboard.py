"""Comprehensive offline unit tests for PhoneCluster unified 8-stage device onboarding."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import subprocess
import tempfile
import types
import unittest
from pathlib import Path
from typing import Optional
from unittest import mock

from phonecluster.config import (
    ClusterConfig,
    NodeConfig,
    load_config,
    save_config,
)
from phonecluster.onboard import (
    DEFAULT_MAGISK_USB_BOOT_PATH,
    VALID_SETUP_MODES,
    OnboardOptions,
    allocate_node_slot,
    apply_android_adb_hardening,
    check_master_preflight,
    diagnose_adb_devices,
    ensure_dual_plane_allowed_master_ips,
    ensure_master_cluster_config,
    evaluate_android_preflight,
    plan_onboarding_strategy,
    redact_secrets,
    redact_text,
    remove_cluster_node,
    render_termux_boot_script,
    render_unrooted_termux_bootstrap_script,
    resolve_cached_apk,
    run_onboard,
    select_onboarding_strategy,
    select_termux_release_asset,
    validate_apk_dir,
    validate_onboard_mode,
    validate_onboard_node_id,
    validate_onboard_tier,
    validate_rootfs_cache,
    validate_setup_mode,
    validate_termux_mirror,
    validate_termux_suite_signatures,
    verify_apk_sha256,
)
from phonecluster.ssh_host_keys import read_known, set_known
from phonecluster.usb_hardening import (
    apply_udev_pin_artifacts,
    generate_udev_pin_artifacts,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
WRAPPER_PATH = REPO_ROOT / "scripts" / "onboard_device.sh"
FAKE_FP = "a1" * 32


def _cp(argv, rc: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=list(argv), returncode=rc, stdout=stdout, stderr=stderr)


class _FakeHTTPResponse:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._buf = io.BytesIO(body)
        self.status = status

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self._buf.close()
        return False


class _FakeOpener:
    def __init__(self, routes: dict[str, bytes]) -> None:
        self.routes = dict(routes)
        self.requests: list[tuple[str, dict[str, str]]] = []

    def open(self, req, timeout: float = 10.0) -> _FakeHTTPResponse:
        url = req.full_url if hasattr(req, "full_url") else str(req)
        hdrs = dict(req.header_items()) if hasattr(req, "header_items") else {}
        self.requests.append((url, hdrs))
        if url in self.routes:
            return _FakeHTTPResponse(self.routes[url], status=200)
        for prefix, payload in self.routes.items():
            if url.endswith(prefix):
                return _FakeHTTPResponse(payload, status=200)
        raise AssertionError(f"Unexpected HTTP request in offline test: {url}")


def _make_base_config(
    cfg_path: Path,
    *,
    master_host: str = "192.168.1.200",
    extra_nodes: Optional[list[NodeConfig]] = None,
) -> ClusterConfig:
    nodes = [
        NodeConfig(
            id="node0",
            host=master_host,
            role="master",
            ssh_port=22,
            ssh_user="pi",
            tags=["master", "sbc"],
            tls_fingerprint="b2" * 32,
        )
    ]
    if extra_nodes:
        nodes.extend(extra_nodes)
    cfg = ClusterConfig(
        cluster_name="test-cluster",
        auth_token="master-secret-token-1234567890abcdef",
        nodes=nodes,
    )
    cfg.network.require_worker_tls = True
    cfg.network.allowed_master_ips = [master_host]
    save_config(cfg, cfg_path, expected_revision="")
    return cfg


class TestValidationAndRedaction(unittest.TestCase):
    def test_validate_mode_tier_node_id(self) -> None:
        self.assertEqual(validate_onboard_mode("USB"), "usb")
        self.assertEqual(validate_onboard_mode("dual"), "dual")
        self.assertEqual(validate_onboard_mode("wifi"), "wifi")
        with self.assertRaises(ValueError):
            validate_onboard_mode("bluetooth")

        self.assertEqual(validate_onboard_tier("auto"), "auto")
        self.assertEqual(validate_onboard_tier(2), "2")
        self.assertEqual(validate_onboard_tier("3"), "3")
        with self.assertRaises(ValueError):
            validate_onboard_tier(True)
        with self.assertRaises(ValueError):
            validate_onboard_tier("4")

        self.assertEqual(validate_onboard_node_id("usb1"), "usb1")
        self.assertEqual(validate_onboard_node_id("redmi_9t-01"), "redmi_9t-01")
        for bad in ("", "-bad", "UPPER", "has.dot", "a/b", "a;id", "x" * 33, "usb1\n"):
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                validate_onboard_node_id(bad)

    def test_validate_termux_mirror(self) -> None:
        self.assertEqual(validate_termux_mirror(""), "")
        self.assertEqual(
            validate_termux_mirror("https://packages-cf.termux.dev/apt/termux-main/"),
            "https://packages-cf.termux.dev/apt/termux-main",
        )
        self.assertEqual(validate_termux_mirror("http://192.168.1.50:8080/termux"), "http://192.168.1.50:8080/termux")
        for bad in (
            "ftp://mirror.example.com/termux",
            "https://user:pass@mirror.example.com/termux",
            "https://mirror.example.com/a;rm -rf /",
            "https://mirror.example.com/a $(id)",
            "https://mirror.example.com/a\nEvil",
            "https://mirror.example.com/../etc",
            "https://mirror.example.com/termux?x=1",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject mirror {bad!r}"):
                validate_termux_mirror(bad)

    def test_validate_apk_dir_rejects_symlinks_and_nul(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_dir = root / "apks"
            real_dir.mkdir()
            link_dir = root / "apks-link"
            link_dir.symlink_to(real_dir)
            self.assertEqual(validate_apk_dir(real_dir), real_dir)
            with self.assertRaises(ValueError):
                validate_apk_dir(link_dir)
            with self.assertRaises(ValueError):
                validate_apk_dir("/tmp/bad\x00dir")

    def test_redact_secrets_bearer_and_private_key(self) -> None:
        key_blob = (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ==\n"
            "-----END OPENSSH PRIVATE KEY-----"
        )
        payload = {
            "auth_token": "super-secret-worker-token-9876543210",
            "header": "Authorization: Bearer my-bearer-secret-12345678",
            "nested": [{"note": f"leaked key: {key_blob}"}],
        }
        cleaned = redact_secrets(payload, extra_secrets=["extra-secret-999999"])
        dumped = json.dumps(cleaned)
        self.assertNotIn("super-secret-worker-token-9876543210", dumped)
        self.assertNotIn("my-bearer-secret-12345678", dumped)
        self.assertNotIn("b3BlbnNzaC1rZXktdjE", dumped)
        self.assertIn("[REDACTED]", dumped)
        self.assertIn("[REDACTED PRIVATE KEY]", dumped)
        self.assertEqual(redact_text("token=extra-secret-999999", extra_secrets=["extra-secret-999999"]), "token=[REDACTED]")


class TestStage0PreflightAndInit(unittest.TestCase):
    def test_preflight_missing_tools_and_install_commands(self) -> None:
        present = {"ssh", "ssh-keygen", "openssl", "curl", "ip", "systemctl"}
        with tempfile.TemporaryDirectory() as td:
            hp = Path(td)
            adbkey = hp / ".android" / "adbkey"
            adbkey.parent.mkdir(parents=True)
            adbkey.write_text("dummy-key", encoding="utf-8")
            os.chmod(adbkey, 0o644)  # Too open -> must fail

            res = check_master_preflight(
                "usb",
                which_fn=lambda name: f"/usr/bin/{name}" if name in present else None,
                adbkey_path=adbkey,
                path_env="/usr/bin:/bin",
                home_dir=hp,
            )
            self.assertFalse(res["ok"])
            self.assertIn("adb", res["missing_tools"])
            self.assertIn("udevadm", res["missing_tools"])
            self.assertIn("nft", res["missing_tools"])
            self.assertIn("sudo apt install -y", res["install_commands"]["apt"])
            self.assertIn("nftables", res["install_commands"]["apt"])
            self.assertIn("sudo dnf install -y", res["install_commands"]["dnf"])
            self.assertIn("android-tools", res["install_commands"]["dnf"])
            self.assertFalse(res["adbkey"]["ok"])
            self.assertFalse(res["local_bin_in_path"])

            # Fix permissions and PATH + provide all tools
            os.chmod(adbkey, 0o600)
            res_ok = check_master_preflight(
                "usb",
                which_fn=lambda name: f"/usr/bin/{name}",
                adbkey_path=adbkey,
                path_env=f"{hp / '.local' / 'bin'}:/usr/bin:/bin",
                home_dir=hp,
            )
            self.assertTrue(res_ok["ok"])
            self.assertTrue(res_ok["adbkey"]["ok"])
            self.assertTrue(res_ok["local_bin_in_path"])

    def test_ensure_master_cluster_config_sbc_override_and_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config" / "cluster.json"
            dry = ensure_master_cluster_config(
                cfg_path,
                master_host="192.168.1.200",
                ssh_user="pi",
                dry_run=True,
                has_battery=False,
                os_env="debian-13",
            )
            self.assertFalse(cfg_path.exists())
            self.assertTrue(dry["sbc_thermal_override"])
            self.assertEqual(dry["config"].nodes[0].thermal_override["block_temp_c"], 65.0)
            self.assertEqual(dry["config"].nodes[0].thermal_override["resume_temp_c"], 60.0)
            self.assertEqual(dry["config"].nodes[0].thermal_override["pause_running_at_c"], 70.0)
            self.assertTrue(dry["config"].network.require_worker_tls)

            live = ensure_master_cluster_config(
                cfg_path,
                master_host="192.168.1.200",
                ssh_user="pi",
                dry_run=False,
                has_battery=False,
                os_env="debian-13",
            )
            self.assertTrue(live["created"])
            self.assertTrue(cfg_path.is_file())
            reloaded = load_config(cfg_path)
            self.assertEqual(reloaded.nodes[0].thermal_override["block_temp_c"], 65.0)
            self.assertTrue(reloaded.network.require_worker_tls)


class TestStage1DiagnosticsBranchingAndSlots(unittest.TestCase):
    def test_adb_diagnostics_all_states(self) -> None:
        # 1. no devices -> 51-android.rules with Google/Xiaomi/MediaTek VIDs
        d_none = diagnose_adb_devices([])
        self.assertFalse(d_none["ok"])
        self.assertEqual(d_none["status"], "no_devices")
        self.assertIn("18d1", d_none["udev_rules_snippet"])
        self.assertIn("2717", d_none["udev_rules_snippet"])
        self.assertIn("0e8d", d_none["udev_rules_snippet"])
        self.assertIn("data-capable", d_none["diagnostics"][0]["remediation"])

        # 2. unauthorized
        d_unauth = diagnose_adb_devices([{"serial": "SER1234", "state": "unauthorized"}])
        self.assertFalse(d_unauth["ok"])
        self.assertEqual(d_unauth["status"], "unauthorized")
        self.assertIn("Always allow from this computer", d_unauth["diagnostics"][0]["remediation"])

        # 3. no permissions
        d_perm = diagnose_adb_devices([{"serial": "????????????", "state": "no permissions"}])
        self.assertFalse(d_perm["ok"])
        self.assertEqual(d_perm["status"], "no_permissions")
        self.assertIn("51-android.rules", d_perm["diagnostics"][0]["remediation"])
        self.assertIn("18d1", d_perm["udev_rules_snippet"])

        # 4. offline with auto-retry adb kill-server + start-server
        calls: list[list[str]] = []

        def fake_runner(argv, **kwargs):
            self.assertFalse(kwargs.get("shell", False))
            calls.append(list(argv))
            if list(argv) == ["adb", "devices", "-l"]:
                return _cp(argv, 0, "List of devices attached\nSER1234 device model:Redmi\n")
            return _cp(argv, 0, "")

        d_off = diagnose_adb_devices(
            [{"serial": "SER1234", "state": "offline"}],
            cmd_runner=fake_runner,
            auto_retry_offline=True,
            dry_run=False,
        )
        self.assertTrue(d_off["retried_offline"])
        self.assertTrue(d_off["ok"])
        self.assertEqual(d_off["status"], "ready")
        self.assertIn(["adb", "kill-server"], calls)
        self.assertIn(["adb", "start-server"], calls)

    def test_root_aware_branching(self) -> None:
        # Unrooted Android in usb mode -> ADB Peer Mesh, Tier 1, NEVER Layer-3 RNDIS
        unrooted = plan_onboarding_strategy(
            {"model": "Redmi 9", "termux_user": "u0_a142"},
            has_root=False,
            mode="usb",
            requested_tier="2",  # Even if user asks for tier 2, unrooted MUST stay tier 1!
        )
        self.assertEqual(unrooted["transport_mode"], "adb")
        self.assertFalse(unrooted["l3_rndis_allowed"])
        self.assertTrue(unrooted["use_adb_peer_mesh"])
        self.assertFalse(unrooted["use_magisk"])
        self.assertFalse(unrooted["use_acc"])
        self.assertEqual(unrooted["tier"], 1)
        self.assertEqual(unrooted["runtime"], "termux")
        self.assertIn("45%", unrooted["battery_note"])
        self.assertIn("60%", unrooted["battery_note"])

        # Rooted Android in usb mode (auto tier) -> Layer-3 RNDIS + Magisk + acc, tier 1 default
        rooted = plan_onboarding_strategy(
            {"model": "Redmi Note 9T", "termux_user": "u0_a118"},
            has_root=True,
            mode="usb",
            requested_tier="auto",
        )
        self.assertEqual(rooted["transport_mode"], "rndis")
        self.assertTrue(rooted["l3_rndis_allowed"])
        self.assertTrue(rooted["use_magisk"])
        self.assertTrue(rooted["use_acc"])
        self.assertEqual(rooted["tier"], 1)
        self.assertFalse(rooted["install_tier2_chroot"])

        # Rooted Android with --tier 2 -> still starts tier=1 until live chroot verified!
        rooted_t2 = plan_onboarding_strategy(
            {"model": "Redmi Note 9T"},
            has_root=True,
            mode="usb",
            requested_tier="2",
        )
        self.assertEqual(rooted_t2["tier"], 1)
        self.assertEqual(rooted_t2["target_tier"], 2)
        self.assertTrue(rooted_t2["install_tier2_chroot"])

        # Ubuntu Touch -> Tier 3
        ut = plan_onboarding_strategy({"os_type": "ubuntu-touch"}, has_root=True, mode="usb", requested_tier="auto")
        self.assertEqual(ut["platform"], "ubuntu-touch")
        self.assertEqual(ut["tier"], 3)
        self.assertEqual(ut["pool"], "docker")
        self.assertEqual(ut["setup_script"], "scripts/06_ubuntu_touch_node_setup.sh")
        self.assertIn("docker-data", ut["snap_docker_data_dir"])
        self.assertEqual(ut["service_manager"], "systemd --user")
        self.assertEqual(ut["wakelock_tool"], "repowerd")

        # Standard Linux / SBC
        sbc_svc = plan_onboarding_strategy({"os_type": "debian-13", "docker_installed": False}, has_root=True, mode="wifi")
        self.assertEqual(sbc_svc["pool"], "services")
        sbc_dk = plan_onboarding_strategy({"os_type": "debian-13", "docker_installed": True}, has_root=True, mode="wifi")
        self.assertEqual(sbc_dk["pool"], "docker")

    def test_allocate_node_slot_avoids_collisions_and_reuses_on_repair(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cluster.json"
            existing = NodeConfig(
                id="usb1",
                host="10.77.1.2",
                usb_host="10.77.1.2",
                usb_iface="pcusb1",
                usb_serial="SER1111",
                tags=["worker", "usb-hub", "usb-mode:rndis"],
                auth_token="tok-usb1-" + "x" * 24,
            )
            cfg = _make_base_config(cfg_path, extra_nodes=[existing])

            nxt = allocate_node_slot(cfg, mode="usb")
            self.assertEqual(nxt["node_id"], "usb2")
            self.assertEqual(nxt["subnet_index"], 2)
            self.assertEqual(nxt["phone_ip"], "10.77.2.2")
            self.assertEqual(nxt["usb_iface"], "pcusb2")

            repaired = allocate_node_slot(cfg, mode="usb", repair_node_id="usb1")
            self.assertEqual(repaired["node_id"], "usb1")
            self.assertEqual(repaired["subnet_index"], 1)
            self.assertTrue(repaired["reused"])


class TestStage2AndroidPreflightAndHardening(unittest.TestCase):
    def test_evaluate_android_preflight_lineage_and_miui(self) -> None:
        lineage_checks = evaluate_android_preflight(
            {
                "sdk_int": 33,
                "model": "cannon",
                "is_lineage": True,
                "lineage_version": "20.0",
                "is_miui": False,
                "usb_functions": "mtp,adb",
            },
            mode="usb",
            has_root=True,
        )
        ids = [c["id"] for c in lineage_checks]
        self.assertIn("lineage_trust_usb", ids)
        trust = next(c for c in lineage_checks if c["id"] == "lineage_trust_usb")
        self.assertEqual(trust["status"], "ACTION NEEDED")
        self.assertIn("Trust -> Restrict USB -> Allow", trust["title"])

        miui_checks = evaluate_android_preflight(
            {
                "sdk_int": 31,
                "model": "merlin",
                "is_lineage": False,
                "is_miui": True,
                "miui_version": "V13.0.4",
                "usb_functions": "rndis,adb",
                "wifi_ip": "192.168.1.55",
            },
            mode="usb",
            has_root=True,
        )
        perm_item = next(c for c in miui_checks if c["id"] == "termux_app_permissions")
        self.assertIn("Autostart", perm_item["action"])
        self.assertIn("No battery restrictions", perm_item["action"])
        self.assertIn("USB Debugging (Security settings)", perm_item["action"])
        tether_item = next(c for c in miui_checks if c["id"] == "default_usb_tethering")
        self.assertEqual(tether_item["status"], "OK")

    def test_apply_android_adb_hardening_shell_false_and_dry_run(self) -> None:
        invoked: list[list[str]] = []

        def fake_runner(argv, **kwargs):
            self.assertFalse(kwargs.get("shell", False))
            invoked.append(list(argv))
            return _cp(argv, 0, "")

        dry = apply_android_adb_hardening("SER9999", sdk_int=34, cmd_runner=fake_runner, dry_run=True)
        self.assertTrue(dry["dry_run"])
        self.assertEqual(invoked, [])
        self.assertEqual(len(dry["planned_commands"]), 7)
        self.assertTrue(any("Android 14+" in w for w in dry["warnings"]))

        live = apply_android_adb_hardening("SER9999", sdk_int=33, cmd_runner=fake_runner, dry_run=False)
        self.assertTrue(live["ok"])
        self.assertEqual(len(live["results"]), 7)
        self.assertEqual(len(invoked), 1)  # one adb call for all of them
        joined = [" ".join(c) for c in invoked]
        self.assertTrue(any("max_phantom_processes 2147483647" in s for s in joined))
        self.assertTrue(any("settings_enable_monitor_phantom_procs false" in s for s in joined))
        self.assertTrue(any("whitelist +com.termux" in s for s in joined))
        self.assertTrue(any("whitelist +com.termux.api" in s for s in joined))
        self.assertTrue(any("whitelist +com.termux.boot" in s for s in joined))
        self.assertTrue(any("captive_portal_mode 0" in s for s in joined))


class TestStage3TermuxSuiteAndScripts(unittest.TestCase):
    def test_select_termux_release_asset_v118_v119_and_universal_fallback(self) -> None:
        # v0.118.x scheme
        v118_assets = [
            {"name": "termux-app_v0.118.1+github-debug_armeabi-v7a.apk", "browser_download_url": "https://example.invalid/v7a.apk"},
            {"name": "termux-app_v0.118.1+github-debug_arm64-v8a.apk", "browser_download_url": "https://example.invalid/arm64.apk"},
            {"name": "termux-app_v0.118.1+github-debug_universal.apk", "browser_download_url": "https://example.invalid/uni.apk"},
            {"name": "termux-app_v0.118.1+github-debug_sha256sums", "browser_download_url": "https://example.invalid/sums"},
        ]
        sel118 = select_termux_release_asset(v118_assets, abi="arm64-v8a", app_kind="termux")
        self.assertEqual(sel118["asset_name"], "termux-app_v0.118.1+github-debug_arm64-v8a.apk")
        self.assertEqual(sel118["checksum_name"], "termux-app_v0.118.1+github-debug_sha256sums")

        # v0.119+ apt-android-7 scheme (must prefer apt-android-7 over apt-android-5!)
        v119_assets = [
            {"name": "termux-app_v0.119.0-beta.1+apt-android-5-github-debug_arm64-v8a.apk", "browser_download_url": "https://example.invalid/a5.apk"},
            {"name": "termux-app_v0.119.0-beta.1+apt-android-5-github-debug_sha256sums", "browser_download_url": "https://example.invalid/a5sums"},
            {"name": "termux-app_v0.119.0-beta.1+apt-android-7-github-debug_arm64-v8a.apk", "browser_download_url": "https://example.invalid/a7.apk"},
            {"name": "termux-app_v0.119.0-beta.1+apt-android-7-github-debug_universal.apk", "browser_download_url": "https://example.invalid/a7uni.apk"},
            {"name": "termux-app_v0.119.0-beta.1+apt-android-7-github-debug_sha256sums", "browser_download_url": "https://example.invalid/a7sums"},
        ]
        sel119 = select_termux_release_asset(v119_assets, abi="aarch64", app_kind="termux")
        self.assertEqual(sel119["asset_name"], "termux-app_v0.119.0-beta.1+apt-android-7-github-debug_arm64-v8a.apk")
        self.assertEqual(sel119["checksum_name"], "termux-app_v0.119.0-beta.1+apt-android-7-github-debug_sha256sums")

        # Universal fallback when requested ABI has no dedicated build
        sel_uni = select_termux_release_asset(v119_assets, abi="x86_64", app_kind="termux")
        self.assertEqual(sel_uni["asset_name"], "termux-app_v0.119.0-beta.1+apt-android-7-github-debug_universal.apk")
        self.assertEqual(sel_uni["matched_abi"], "universal")

    def test_verify_apk_sha256_pass_and_reject(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "termux-app_v0.118.1+github-debug_arm64-v8a.apk"
            data = b"PK\x03\x04fake-termux-apk-content"
            apk.write_bytes(data)
            good_hash = hashlib.sha256(data).hexdigest()
            bad_hash = "0" * 64

            sums_ok = f"{good_hash}  {apk.name}\n"
            sums_bad = f"{bad_hash}  {apk.name}\n"

            self.assertTrue(verify_apk_sha256(apk, sums_ok, apk.name))
            self.assertFalse(verify_apk_sha256(apk, sums_bad, apk.name))
            self.assertFalse(verify_apk_sha256(apk, sums_ok, "other.apk"))

            # Symlink APK must be rejected
            link = Path(td) / "link.apk"
            link.symlink_to(apk)
            self.assertFalse(verify_apk_sha256(link, f"{good_hash}  link.apk\n", "link.apk"))

    def test_resolve_cached_apk_local_apk_dir_and_cache_reuse_and_signature_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apk_dir = root / "local-apks"
            apk_dir.mkdir()
            cache_dir = root / "cache-apks"

            apk_bytes = b"PK\x03\x04valid-github-termux"
            apk_name = "termux-app_v0.119.0-beta.1+apt-android-7-github-debug_arm64-v8a.apk"
            apk_path = apk_dir / apk_name
            apk_path.write_bytes(apk_bytes)
            digest = hashlib.sha256(apk_bytes).hexdigest()
            (apk_dir / "termux-app_sha256sums").write_text(f"{digest}  {apk_name}\n", encoding="utf-8")

            # 1. Local --apk-dir cache hit (zero network calls!)
            never_opener = _FakeOpener({})
            hit = resolve_cached_apk("termux", abi="arm64-v8a", apk_dir=apk_dir, cache_dir=cache_dir, http_opener=never_opener)
            self.assertEqual(hit["source"], "apk_dir")
            self.assertTrue(hit["cached"])
            self.assertTrue(hit["checksum_verified"])
            self.assertEqual(never_opener.requests, [])

            # 2. Tampered local APK must fail SHA-256 verification
            apk_path.write_bytes(b"TAMPERED")
            with self.assertRaises(ValueError):
                resolve_cached_apk("termux", abi="arm64-v8a", apk_dir=apk_dir, cache_dir=cache_dir, http_opener=never_opener)

            # 3. Mixing F-Droid + GitHub signatures must raise ValueError
            with self.assertRaises(ValueError):
                validate_termux_suite_signatures(
                    [
                        "termux-app_v0.118.1+github-debug_arm64-v8a.apk",
                        "termux-api_v0.50.1+fdroid-release.apk",
                    ]
                )
            with self.assertRaises(ValueError):
                validate_termux_suite_signatures(["termux-playstore.apk"])

            # 4. Download via mocked GitHub Releases, verify SHA-256, cache, then reuse offline on phone #2!
            rel_url = "https://api.github.com/repos/termux/termux-app/releases/latest"
            dl_url = f"https://github.com/termux/termux-app/releases/download/v0.119.0/{apk_name}"
            ck_url = "https://github.com/termux/termux-app/releases/download/v0.119.0/termux-app_v0.119.0-beta.1+apt-android-7-github-debug_sha256sums"
            rel_payload = json.dumps(
                {
                    "assets": [
                        {"name": apk_name, "browser_download_url": dl_url},
                        {"name": "termux-app_v0.119.0-beta.1+apt-android-7-github-debug_sha256sums", "browser_download_url": ck_url},
                    ]
                }
            ).encode("utf-8")
            opener = _FakeOpener(
                {
                    rel_url: rel_payload,
                    ck_url: f"{digest}  {apk_name}\n".encode("utf-8"),
                    dl_url: apk_bytes,
                }
            )
            first = resolve_cached_apk("termux", abi="arm64-v8a", cache_dir=cache_dir, http_opener=opener)
            self.assertTrue(first["downloaded"])
            self.assertTrue(first["checksum_verified"])
            self.assertEqual(len(opener.requests), 3)

            # Second phone reuses cache offline without any network call
            second = resolve_cached_apk("termux", abi="arm64-v8a", cache_dir=cache_dir, http_opener=never_opener)
            self.assertEqual(second["source"], "cache")
            self.assertTrue(second["cached"])
            self.assertFalse(second["downloaded"])
            self.assertEqual(never_opener.requests, [])

            # 5. Tampered downloaded APK must be rejected and leave cache clean
            bad_cache = root / "bad-cache"
            bad_opener = _FakeOpener(
                {
                    rel_url: rel_payload,
                    ck_url: f"{digest}  {apk_name}\n".encode("utf-8"),
                    dl_url: b"CORRUPTED-APK-BYTES",
                }
            )
            with self.assertRaises(ValueError):
                resolve_cached_apk("termux", abi="arm64-v8a", cache_dir=bad_cache, http_opener=bad_opener)
            self.assertFalse((bad_cache / apk_name).exists())
            self.assertEqual(list(bad_cache.glob("*.tmp")), [])

    def test_termux_packages_continue_after_an_interruption_and_are_fetched_once(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tools = {
                "apt-get": 'echo "$1" >> "$T/apt.log"; [ ! -e "$T/interrupted" ] || exit 100; [ ! -e "$T/offline" ] || exit 100\n'
                           '[ "$1" != install ] || touch "$T/installed"',
                "dpkg": 'case "$*" in *"--configure -a") rm -f "$T/interrupted" ;; esac',
                "dpkg-query": 'shift 2; [ ! -e "$T/installed" ] || for p; do echo installed; done',
                "sshd": 'touch "$T/sshd-ran"', "pkill": ":", "termux-wake-lock": ":",
            }
            for name, body in tools.items():
                (root / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
                (root / name).chmod(0o755)
            sources = root / "etc" / "apt" / "sources.list.d" / "main.sources"
            sources.parent.mkdir(parents=True)
            sources.write_text("Types: deb\nURIs: https://packages.example/termux-main\nSuites: stable\n", encoding="utf-8")
            script = render_unrooted_termux_bootstrap_script("n1", "ssh-ed25519 AAAAC3Nz pc@master", termux_mirror="https://near.example/t")
            guard = "[ -d /data/data/com.termux ]"
            self.assertIn(guard, script)

            def run() -> tuple[int, str, list[str]]:
                log = root / "apt.log"
                log.write_text("")
                # The script is read from stdin, as on a rooted phone: no command in it may swallow the rest.
                res = subprocess.run(["sh"], input=script.replace(guard, "true"), capture_output=True, text=True, timeout=30,
                                     env={"PATH": f"{root}:{os.environ['PATH']}", "HOME": str(root / "home"), "PREFIX": str(root), "T": td})
                return res.returncode, res.stdout, log.read_text().split()

            (root / "offline").touch()
            code, out, runs = run()
            self.assertEqual((code, runs), (1, ["update"]))
            self.assertIn("continues where it stopped", out)
            self.assertFalse((root / "sshd-ran").exists())
            (root / "offline").unlink()
            (root / "interrupted").touch()  # the phone went off in the middle of an installation
            self.assertEqual(run()[::2], (0, ["update", "upgrade", "install"]))
            self.assertTrue((root / "sshd-ran").exists())
            self.assertEqual(run()[::2], (0, []))
            self.assertIn("URIs: https://near.example/t\n", sources.read_text(encoding="utf-8"))
            self.assertFalse((root / "etc" / "apt" / "sources.list").exists(), "both servers would be asked")

    def test_packages_that_need_too_long_do_not_end_the_onboarding(self) -> None:
        from phonecluster.onboard import _inject_rooted_termux_ssh_and_boot

        with mock.patch("phonecluster.android_helpers.adb_install_root_file", return_value={"ok": True}), \
             mock.patch("phonecluster.android_helpers.adb_run_root", side_effect=subprocess.TimeoutExpired("adb", 1)):
            res = _inject_rooted_termux_ssh_and_boot("SER1", "usb1", "u0_a118", "")
        self.assertFalse(res["ok"])
        self.assertIn("run the same command again", res["detail"])

    def test_an_app_download_that_stops_is_continued(self) -> None:
        name = "termux-app_v0.119.0+apt-android-7-github-debug_arm64-v8a.apk"
        base = "https://github.com/termux/termux-app/releases/download/v0.119.0/"
        apk = os.urandom(3_000_000)
        rel = json.dumps({"assets": [{"name": n, "browser_download_url": base + n} for n in (name, "termux-app_sha256sums")]})

        class Github:
            """Drops the connection after `limit` bytes of the app; `resumes` is whether it understands Range."""

            def __init__(self, limit: int, resumes: bool = True) -> None:
                self.limit, self.resumes, self.sent = limit, resumes, []

            def open(self, req, timeout: float = 30.0):
                if not req.full_url.endswith(".apk"):
                    text = rel if "api.github" in req.full_url else f"{hashlib.sha256(apk).hexdigest()}  {name}"
                    return _FakeHTTPResponse(text.encode())
                start = int(req.get_header("Range", "bytes=0-")[6:-1]) if self.resumes else 0
                body = apk[start:start + self.limit]
                self.sent.append((start, len(body)))
                resp = _FakeHTTPResponse(body, status=206 if start else 200)
                resp.headers = {"Content-Length": str(len(apk) - start)}
                if start:
                    resp.headers["Content-Range"] = f"bytes {start}-{len(apk) - 1}/{len(apk)}"
                return resp

        with tempfile.TemporaryDirectory() as td, mock.patch("phonecluster.onboard.time.sleep"):
            cache = Path(td)
            (cache / ".termux-app_v0.118.0+github-debug_arm64-v8a.apk.part").write_bytes(b"old")
            wifi = Github(500_000)
            with self.assertRaisesRegex(OSError, "continues where it stopped"):
                resolve_cached_apk("termux", cache_dir=cache, http_opener=wifi)
            self.assertEqual([p.name for p in cache.glob(".*.part")], [f".{name}.part"], "the old version's part is gone")
            better = Github(len(apk))
            res = resolve_cached_apk("termux", cache_dir=cache, http_opener=better)
            self.assertEqual(Path(res["path"]).read_bytes(), apk)
            self.assertEqual(sum(n for _, n in wifi.sent + better.sent), len(apk), "a part was sent twice")
            self.assertEqual(list(cache.glob(".*.part")), [])
            # A server that always sends the whole file, and a part that belongs to something else.
            Path(res["path"]).unlink()
            (cache / f".{name}.part").write_bytes(b"x" * 1000)
            res = resolve_cached_apk("termux", cache_dir=cache, http_opener=Github(len(apk), resumes=False))
            self.assertEqual(Path(res["path"]).read_bytes(), apk)
            Path(res["path"]).unlink()
            (cache / f".{name}.part").write_bytes(b"x" * 1000)
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                resolve_cached_apk("termux", cache_dir=cache, http_opener=Github(len(apk)))
            self.assertEqual(list(cache.glob("*.apk")) + list(cache.glob(".*.part")), [])

    def test_select_termux_api_and_boot_assets(self) -> None:
        api_assets = [
            {"name": "termux-api-app_v0.51.0+github.debug.apk", "browser_download_url": "https://example.invalid/api.apk"},
            {"name": "termux-api-app_v0.51.0+github.debug_sha256sums", "browser_download_url": "https://example.invalid/api.sums"},
        ]
        sel_api = select_termux_release_asset(api_assets, abi="arm64-v8a", app_kind="termux-api")
        self.assertEqual(sel_api["asset_name"], "termux-api-app_v0.51.0+github.debug.apk")
        self.assertEqual(sel_api["checksum_name"], "termux-api-app_v0.51.0+github.debug_sha256sums")

        boot_assets = [
            {"name": "termux-boot-app_v0.8.1+github.debug.apk", "browser_download_url": "https://example.invalid/boot.apk"},
            {"name": "termux-boot-app_v0.8.1+github.debug_sha256sums", "browser_download_url": "https://example.invalid/boot.sums"},
        ]
        sel_boot = select_termux_release_asset(boot_assets, abi="arm64-v8a", app_kind="termux-boot")
        self.assertEqual(sel_boot["asset_name"], "termux-boot-app_v0.8.1+github.debug.apk")
        self.assertEqual(sel_boot["checksum_name"], "termux-boot-app_v0.8.1+github.debug_sha256sums")

    def test_termux_boot_and_unrooted_bootstrap_scripts_pass_sh_and_bash_syntax(self) -> None:
        boot = render_termux_boot_script("usb1")
        self.assertIn("termux-wake-lock", boot)
        self.assertIn("sshd", boot)
        self.assertIn('phonecluster_cli.py', boot)
        self.assertIn('--config "$HOME/phonecluster/config/cluster.json"', boot)
        self.assertIn('NODE_ID="usb1"', boot)

        bootstrap = render_unrooted_termux_bootstrap_script(
            "usb1",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyForUnitTest master@pi",
            termux_mirror="https://packages-cf.termux.dev/apt/termux-main",
            rooted=False,
        )
        self.assertIn('[ -d /data/data/com.termux ] || { echo "ERROR: Run inside Termux on the phone, not on the Linux Master."; exit 1; }', bootstrap)
        self.assertIn("PasswordAuthentication no", bootstrap)
        self.assertIn("--force-confdef", bootstrap)
        self.assertIn("--force-confold", bootstrap)
        self.assertIn("https://packages-cf.termux.dev/apt/termux-main", bootstrap)

        with tempfile.TemporaryDirectory() as td:
            for name, content in (("01-phonecluster.sh", boot), ("bootstrap.sh", bootstrap)):
                p = Path(td) / name
                p.write_text(content, encoding="utf-8")
                for sh_bin in ("sh", "bash"):
                    r = subprocess.run([sh_bin, "-n", str(p)], capture_output=True, text=True, check=False)
                    self.assertEqual(r.returncode, 0, msg=f"{sh_bin} -n failed on {name}: {r.stderr}")


class TestFullOnboardPipelines(unittest.TestCase):
    def _write_fake_ssh_keys(self, home_dir: Path) -> None:
        ssh_dir = home_dir / ".ssh"
        ssh_dir.mkdir(parents=True, exist_ok=True)
        (ssh_dir / "id_ed25519").write_text(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTPRIVATEKEYDATA\n-----END OPENSSH PRIVATE KEY-----\n",
            encoding="utf-8",
        )
        (ssh_dir / "id_ed25519.pub").write_text(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyForUnitTest master@pi\n",
            encoding="utf-8",
        )

    def test_rooted_dual_plane_onboard_adds_both_master_ips_and_enforces_pinned_tls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config" / "cluster.json"
            _make_base_config(cfg_path, master_host="192.168.1.200")
            hp = root / "home"
            self._write_fake_ssh_keys(hp)
            udev_path = root / "75-phonecluster-usb.rules"
            unit_path = root / "phonecluster-usb@.service"
            ifup_path = root / "phonecluster-usb-ifup.sh"
            nft_path = root / "usb_isolation.nft"

            cmd_log: list[list[str]] = []
            known_at_sync: list[dict[str, list[str]]] = []
            key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "Ab" * 21 + "A"
            set_known(root / "config" / "ssh_known_hosts", "usb1", [key.replace("Ab", "Cd")])  # of an earlier phone

            def as_root(_serial, script, **_kw):
                return _cp(["adb"], 0, f"{key} u0_a118@localhost\n" if script.startswith("cat /data/data/com.termux") else "ok")

            def fake_runner(argv, **kwargs):
                self.assertFalse(kwargs.get("shell", False))
                cmd = list(argv)
                cmd_log.append(cmd)
                # Simulate `03_sync_cluster.sh` pinning the worker's TLS cert into cluster.json
                if len(cmd) >= 2 and cmd[0] == "bash" and cmd[1].endswith("03_sync_cluster.sh"):
                    known_at_sync.append(read_known(root / "config" / "ssh_known_hosts"))
                    c = load_config(cfg_path)
                    c.get_node("usb1").tls_fingerprint = FAKE_FP
                    c.get_node("usb1").legacy_http = False
                    save_config(c, cfg_path)
                    return _cp(cmd, 0, "Sync complete!")
                return _cp(cmd, 0, "")

            opener = _FakeOpener({"/health": json.dumps({"ok": True, "ready_for_jobs": True, "temp_c": 31.0}).encode("utf-8")})

            with mock.patch("phonecluster.android_helpers.adb_list_devices", return_value=[{"serial": "SERROOT1", "state": "device", "model": "cannon"}]), \
                 mock.patch(
                     "phonecluster.android_helpers.adb_get_android_info",
                     return_value={
                         "sdk_int": 33,
                         "abi": "arm64-v8a",
                         "model": "Redmi Note 9T",
                         "device": "cannon",
                         "lineage_version": "20.0",
                         "miui_version": "",
                         "is_lineage": True,
                         "is_miui": False,
                         "packages": {"com.termux": True, "com.termux.api": True, "com.termux.boot": True},
                         "termux_user": "u0_a118",
                         "usb_functions": "rndis,adb",
                         "usb_vid": "2717",
                     },
                 ), \
                 mock.patch("phonecluster.android_helpers.adb_has_root", return_value={"has_root": True, "uid": 0, "timed_out": False, "detail": "root"}), \
                 mock.patch("phonecluster.android_helpers.adb_install_root_file", return_value={"ok": True, "path": DEFAULT_MAGISK_USB_BOOT_PATH}) as mock_install, \
                 mock.patch("phonecluster.android_helpers.adb_run_root", side_effect=as_root), \
                 mock.patch("phonecluster.android_helpers.configure_acc_safely", return_value={"ok": True, "installed": True, "working_switch": "input_suspend 0 1"}) as mock_acc:
                res = run_onboard(
                    mode="dual",
                    tier="auto",
                    wifi_host="192.168.1.211",
                    master_lan_ip="192.168.1.200",
                    config_path=cfg_path,
                    home_dir=hp,
                    udev_rules_path=udev_path,
                    systemd_unit_path=unit_path,
                    ifup_script_path=ifup_path,
                    nft_persist_path=nft_path,
                    cmd_runner=fake_runner,
                    http_opener=opener,
                    sleep_fn=lambda _s: None,
                    which_fn=lambda name: f"/usr/bin/{name}",
                    non_interactive=True,
                )

            self.assertTrue(res["ok"])
            self.assertEqual(res["node_id"], "usb1")
            self.assertEqual(res["tier"], 1)
            # Read over USB before `pc sync` trusts what comes over SSH
            self.assertEqual(known_at_sync, [{"usb1.phonecluster": [key]}])
            self.assertEqual(res["transport_mode"], "rndis")
            self.assertTrue(udev_path.is_file())
            self.assertIn("udp dport 123", nft_path.read_text(encoding="utf-8"))
            self.assertTrue(mock_install.called)
            self.assertTrue(mock_acc.called)

            # Dual-plane guardrail: BOTH Master USB IP (10.77.1.1) AND Master LAN IP (192.168.1.200) must be allowlisted!
            final_cfg = load_config(cfg_path)
            self.assertIn("10.77.1.1", final_cfg.network.allowed_master_ips)
            self.assertIn("192.168.1.200", final_cfg.network.allowed_master_ips)
            self.assertTrue(final_cfg.network.require_worker_tls)
            node = final_cfg.get_node("usb1")
            self.assertEqual(node.usb_host, "10.77.1.2")
            self.assertEqual(node.wifi_host, "192.168.1.211")
            self.assertEqual(node.ssh_user, "u0_a118")
            self.assertFalse(node.legacy_http)
            self.assertEqual(node.tls_fingerprint, FAKE_FP)
            self.assertNotEqual(node.auth_token, final_cfg.auth_token)
            # Smoke test MUST use https:// (pinned TLS)
            self.assertTrue(opener.requests[0][0].startswith("https://10.77.1.2:8765/health"))
            # Secrets MUST be redacted in returned dict
            dumped = json.dumps(res)
            self.assertNotIn(node.auth_token, dumped)
            self.assertNotIn(final_cfg.auth_token, dumped)
            self.assertNotIn("TESTPRIVATEKEYDATA", dumped)

    def test_unrooted_android_branches_to_adb_tier1_without_l3_rndis_or_acc(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config" / "cluster.json"
            _make_base_config(cfg_path, master_host="192.168.1.200")
            hp = root / "home"
            self._write_fake_ssh_keys(hp)
            cmd_log: list[list[str]] = []

            def fake_runner(argv, **kwargs):
                cmd = list(argv)
                cmd_log.append(cmd)
                if len(cmd) >= 2 and cmd[0] == "bash" and cmd[1].endswith("03_sync_cluster.sh"):
                    c = load_config(cfg_path)
                    c.get_node("usb1").tls_fingerprint = FAKE_FP
                    save_config(c, cfg_path)
                return _cp(cmd, 0, "")

            opener = _FakeOpener({"/health": json.dumps({"ok": True}).encode("utf-8")})

            with mock.patch("phonecluster.android_helpers.adb_list_devices", return_value=[{"serial": "UNROOT01", "state": "device", "model": "merlin"}]), \
                 mock.patch(
                     "phonecluster.android_helpers.adb_get_android_info",
                     return_value={
                         "sdk_int": 31,
                         "abi": "arm64-v8a",
                         "model": "Redmi Note 9",
                         "device": "merlin",
                         "lineage_version": "",
                         "miui_version": "V13.0",
                         "is_lineage": False,
                         "is_miui": True,
                         "packages": {"com.termux": True, "com.termux.api": True, "com.termux.boot": True},
                         "termux_user": "u0_a201",
                         "usb_functions": "mtp,adb",
                         "usb_vid": "2717",
                     },
                 ), \
                 mock.patch("phonecluster.android_helpers.adb_has_root", return_value={"has_root": False, "uid": 2000, "timed_out": False, "detail": "no su"}), \
                 mock.patch("phonecluster.android_helpers.adb_install_root_file") as mock_root_install, \
                 mock.patch("phonecluster.android_helpers.configure_acc_safely") as mock_acc:
                res = run_onboard(
                    mode="usb",
                    tier="auto",
                    config_path=cfg_path,
                    home_dir=hp,
                    cmd_runner=fake_runner,
                    http_opener=opener,
                    which_fn=lambda name: f"/usr/bin/{name}",
                    non_interactive=True,
                )

            self.assertTrue(res["ok"])
            self.assertEqual(res["transport_mode"], "adb")
            self.assertEqual(res["tier"], 1)
            self.assertFalse(mock_root_install.called)
            self.assertFalse(mock_acc.called)
            # Never attempted Layer-3 rndis0 ip addr replace
            all_cmds = " ".join(" ".join(c) for c in cmd_log)
            self.assertNotIn("rndis0", all_cmds)
            self.assertIn("forward", all_cmds)
            self.assertIn("[ -d /data/data/com.termux ]", res["stages"]["stage3_runtime_ssh"]["bootstrap_script"])
            self.assertEqual(res["stages"]["stage5_battery_guard"]["mode"], "smart_plug_advisory")
            final_cfg = load_config(cfg_path)
            node = final_cfg.get_node("usb1")
            self.assertIsNotNone(node.adb)
            self.assertEqual(node.adb.serial, "UNROOT01")
            self.assertEqual(node.tier, 1)

    def test_dry_run_safety_zero_writes_and_zero_mutations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config" / "cluster.json"
            hp = root / "home"
            udev_path = root / "75-phonecluster-usb.rules"
            unit_path = root / "phonecluster-usb@.service"
            ifup_path = root / "phonecluster-usb-ifup.sh"
            nft_path = root / "usb_isolation.nft"
            cache_dir = root / "apk-cache"

            cmd_calls: list[list[str]] = []

            def fail_if_mutating(argv, **kwargs):
                cmd_calls.append(list(argv))
                raise AssertionError(f"Dry-run must not invoke mutating command: {argv}")

            with mock.patch("phonecluster.android_helpers.adb_list_devices", return_value=[{"serial": "DRYRUN01", "state": "device"}]), \
                 mock.patch(
                     "phonecluster.android_helpers.adb_get_android_info",
                     return_value={
                         "sdk_int": 33,
                         "abi": "arm64-v8a",
                         "model": "Redmi",
                         "device": "cannon",
                         "lineage_version": "",
                         "miui_version": "",
                         "is_lineage": False,
                         "is_miui": False,
                         "packages": {"com.termux": False, "com.termux.api": False, "com.termux.boot": False},
                         "termux_user": "u0_a100",
                         "usb_functions": "rndis,adb",
                         "usb_vid": "2717",
                     },
                 ), \
                 mock.patch("phonecluster.android_helpers.adb_has_root", return_value={"has_root": True, "uid": 0, "timed_out": False, "detail": "root"}), \
                 mock.patch("phonecluster.android_helpers.configure_acc_safely", return_value={"ok": True, "dry_run": True, "installed": True}), \
                 mock.patch("phonecluster.android_helpers.adb_install_root_file") as mock_inst, \
                 mock.patch("phonecluster.android_helpers.adb_run_root") as mock_root:
                res = run_onboard(
                    OnboardOptions(
                        mode="usb",
                        tier="2",
                        verify_reboot=True,
                        dry_run=True,
                        non_interactive=True,
                        config_path=cfg_path,
                        home_dir=hp,
                        udev_rules_path=udev_path,
                        systemd_unit_path=unit_path,
                        ifup_script_path=ifup_path,
                        nft_persist_path=nft_path,
                        apk_cache_dir=cache_dir,
                    ),
                    cmd_runner=fail_if_mutating,
                    which_fn=lambda name: f"/usr/bin/{name}",
                )

            self.assertTrue(res["ok"])
            self.assertTrue(res["dry_run"])
            self.assertEqual(cmd_calls, [])
            self.assertFalse(mock_inst.called)
            self.assertFalse(mock_root.called)
            self.assertFalse(cfg_path.exists())
            self.assertFalse(udev_path.exists())
            self.assertFalse(unit_path.exists())
            self.assertFalse(ifup_path.exists())
            self.assertFalse(nft_path.exists())
            self.assertFalse((hp / ".ssh" / "id_ed25519").exists())
            self.assertFalse(cache_dir.exists())

    def test_repair_preserves_node_id_subnet_and_token_and_verify_reboot_hook(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config" / "cluster.json"
            orig_token = "existing-unique-token-usb2-1234567890"
            existing = NodeConfig(
                id="usb2",
                host="10.77.2.2",
                usb_host="10.77.2.2",
                wifi_host="192.168.1.222",
                ssh_port=8022,
                ssh_user="u0_a155",
                usb_serial="SERREP02",
                usb_vendor_id="2717",
                usb_iface="pcusb2",
                tags=["worker", "usb-hub", "usb-mode:rndis"],
                auth_token=orig_token,
                tls_fingerprint=FAKE_FP,
            )
            _make_base_config(cfg_path, master_host="192.168.1.200", extra_nodes=[existing])
            hp = root / "home"
            self._write_fake_ssh_keys(hp)
            udev_path = root / "75-phonecluster-usb.rules"
            unit_path = root / "phonecluster-usb@.service"
            ifup_path = root / "phonecluster-usb-ifup.sh"
            nft_path = root / "usb_isolation.nft"

            opener = _FakeOpener({"/health": json.dumps({"ok": True}).encode("utf-8")})

            with mock.patch("phonecluster.android_helpers.adb_list_devices", return_value=[{"serial": "SERREP02", "state": "device"}]), \
                 mock.patch(
                     "phonecluster.android_helpers.adb_get_android_info",
                     return_value={
                         "sdk_int": 33,
                         "abi": "arm64-v8a",
                         "model": "Redmi",
                         "device": "cannon",
                         "lineage_version": "",
                         "miui_version": "",
                         "is_lineage": False,
                         "is_miui": False,
                         "packages": {"com.termux": True, "com.termux.api": True, "com.termux.boot": True},
                         "termux_user": "u0_a155",
                         "usb_functions": "rndis,adb",
                         "usb_vid": "2717",
                     },
                 ), \
                 mock.patch("phonecluster.android_helpers.adb_has_root", return_value={"has_root": True, "uid": 0, "timed_out": False, "detail": "root"}), \
                 mock.patch("phonecluster.android_helpers.adb_install_root_file", return_value={"ok": True}), \
                 mock.patch("phonecluster.android_helpers.adb_run_root", return_value=_cp(["adb"], 0, "ok")), \
                 mock.patch("phonecluster.android_helpers.configure_acc_safely", return_value={"ok": True, "installed": True}), \
                 mock.patch("phonecluster.usb_hardening.verify_node_reboot", return_value={"ok": True, "node_id": "usb2"}) as mock_reb:
                res = run_onboard(
                    repair="usb2",
                    verify_reboot=True,
                    config_path=cfg_path,
                    home_dir=hp,
                    udev_rules_path=udev_path,
                    systemd_unit_path=unit_path,
                    ifup_script_path=ifup_path,
                    nft_persist_path=nft_path,
                    cmd_runner=lambda argv, **kw: _cp(argv, 0, ""),
                    http_opener=opener,
                    which_fn=lambda name: f"/usr/bin/{name}",
                    non_interactive=True,
                )

            self.assertTrue(res["ok"])
            self.assertTrue(res["repair"])
            self.assertEqual(res["node_id"], "usb2")
            self.assertEqual(res["mode"], "dual")
            self.assertTrue(mock_reb.called)
            reloaded = load_config(cfg_path)
            node = reloaded.get_node("usb2")
            self.assertEqual(node.host, "10.77.2.2")
            self.assertEqual(node.wifi_host, "192.168.1.222")
            self.assertEqual(node.auth_token, orig_token)
            self.assertIn("10.77.2.1", reloaded.network.allowed_master_ips)
            self.assertIn("192.168.1.200", reloaded.network.allowed_master_ips)

    def test_tier2_upgrade_promotes_only_when_live_chroot_verified(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config" / "cluster.json"
            existing = NodeConfig(
                id="usb1",
                host="10.77.1.2",
                usb_host="10.77.1.2",
                ssh_port=8022,
                ssh_user="u0_a118",
                usb_serial="SERT2001",
                usb_vendor_id="2717",
                usb_iface="pcusb1",
                tags=["worker", "usb-hub", "usb-mode:rndis"],
                auth_token="tok-t2-" + "z" * 24,
                tls_fingerprint=FAKE_FP,
                tier=1,
            )
            _make_base_config(cfg_path, extra_nodes=[existing])
            hp = root / "home"
            self._write_fake_ssh_keys(hp)
            udev_path = root / "75-phonecluster-usb.rules"
            unit_path = root / "phonecluster-usb@.service"
            ifup_path = root / "phonecluster-usb-ifup.sh"
            nft_path = root / "usb_isolation.nft"
            opener = _FakeOpener({"/health": json.dumps({"ok": True}).encode("utf-8")})

            def root_fail_verify(serial, script, **kw):
                if "enter_debian13.sh" in script:
                    return _cp(["adb"], 1, "", "chroot missing")
                return _cp(["adb"], 0, "ok")

            def root_pass_verify(serial, script, **kw):
                if "enter_debian13.sh" in script:
                    return _cp(["adb"], 0, "Python 3.13.2\nMAGISK_USB_OK\n")
                return _cp(["adb"], 0, "ok")

            base_patches = [
                mock.patch("phonecluster.android_helpers.adb_list_devices", return_value=[{"serial": "SERT2001", "state": "device"}]),
                mock.patch(
                    "phonecluster.android_helpers.adb_get_android_info",
                    return_value={
                        "sdk_int": 33, "abi": "arm64-v8a", "model": "Redmi", "device": "cannon",
                        "lineage_version": "", "miui_version": "", "is_lineage": False, "is_miui": False,
                        "packages": {"com.termux": True, "com.termux.api": True, "com.termux.boot": True},
                        "termux_user": "u0_a118", "usb_functions": "rndis,adb", "usb_vid": "2717",
                    },
                ),
                mock.patch("phonecluster.android_helpers.adb_has_root", return_value={"has_root": True, "uid": 0, "timed_out": False, "detail": "root"}),
                mock.patch("phonecluster.android_helpers.adb_install_root_file", return_value={"ok": True}),
                mock.patch("phonecluster.android_helpers.configure_acc_safely", return_value={"ok": True, "installed": True}),
            ]

            with base_patches[0], base_patches[1], base_patches[2], base_patches[3], base_patches[4], \
                 mock.patch("phonecluster.onboard._get_tier2_debian", return_value=None), \
                 mock.patch("phonecluster.android_helpers.adb_run_root", side_effect=root_fail_verify):
                res_fail = run_onboard(
                    upgrade_tier2="usb1",
                    config_path=cfg_path,
                    home_dir=hp,
                    udev_rules_path=udev_path,
                    systemd_unit_path=unit_path,
                    ifup_script_path=ifup_path,
                    nft_persist_path=nft_path,
                    cmd_runner=lambda argv, **kw: _cp(argv, 0, ""),
                    http_opener=opener,
                    which_fn=lambda name: f"/usr/bin/{name}",
                    non_interactive=True,
                )
            self.assertEqual(res_fail["tier"], 1)
            self.assertEqual(load_config(cfg_path).get_node("usb1").tier, 1)

            with base_patches[0], base_patches[1], base_patches[2], base_patches[3], base_patches[4], \
                 mock.patch("phonecluster.onboard._get_tier2_debian", return_value=None), \
                 mock.patch("phonecluster.android_helpers.adb_run_root", side_effect=root_pass_verify):
                res_ok = run_onboard(
                    upgrade_tier2="usb1",
                    config_path=cfg_path,
                    home_dir=hp,
                    udev_rules_path=udev_path,
                    systemd_unit_path=unit_path,
                    ifup_script_path=ifup_path,
                    nft_persist_path=nft_path,
                    cmd_runner=lambda argv, **kw: _cp(argv, 0, ""),
                    http_opener=opener,
                    which_fn=lambda name: f"/usr/bin/{name}",
                    non_interactive=True,
                )
            self.assertEqual(res_ok["tier"], 2)
            node_after = load_config(cfg_path).get_node("usb1")
            self.assertEqual(node_after.tier, 2)
            self.assertEqual(node_after.pool, "services")
            self.assertEqual(node_after.chroot_path, "/data/local/linux/debian13")

    def test_usb_only_missing_acc_warns_airplane_mode_and_refuses_http_downgrade(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config" / "cluster.json"
            _make_base_config(cfg_path, master_host="192.168.1.200")
            hp = root / "home"
            self._write_fake_ssh_keys(hp)
            udev_path = root / "75-phonecluster-usb.rules"
            unit_path = root / "phonecluster-usb@.service"
            ifup_path = root / "phonecluster-usb-ifup.sh"
            nft_path = root / "usb_isolation.nft"

            # Sync succeeds WITHOUT setting a tls_fingerprint -> must NEVER downgrade to plain HTTP!
            opener = _FakeOpener({})
            with mock.patch("phonecluster.android_helpers.adb_list_devices", return_value=[{"serial": "SERNOACC", "state": "device"}]), \
                 mock.patch(
                     "phonecluster.android_helpers.adb_get_android_info",
                     return_value={
                         "sdk_int": 33, "abi": "arm64-v8a", "model": "Redmi", "device": "cannon",
                         "lineage_version": "", "miui_version": "", "is_lineage": False, "is_miui": False,
                         "packages": {"com.termux": True, "com.termux.api": True, "com.termux.boot": True},
                         "termux_user": "u0_a110", "usb_functions": "rndis,adb", "usb_vid": "2717",
                     },
                 ), \
                 mock.patch("phonecluster.android_helpers.adb_has_root", return_value={"has_root": True, "uid": 0, "timed_out": False, "detail": "root"}), \
                 mock.patch("phonecluster.android_helpers.adb_install_root_file", return_value={"ok": True}), \
                 mock.patch("phonecluster.android_helpers.adb_run_root", return_value=_cp(["adb"], 0, "ok")), \
                 mock.patch("phonecluster.android_helpers.configure_acc_safely", return_value={"ok": False, "installed": False, "error": "acc missing"}):
                res = run_onboard(
                    mode="usb",
                    config_path=cfg_path,
                    home_dir=hp,
                    udev_rules_path=udev_path,
                    systemd_unit_path=unit_path,
                    ifup_script_path=ifup_path,
                    nft_persist_path=nft_path,
                    cmd_runner=lambda argv, **kw: _cp(argv, 0, ""),
                    http_opener=opener,
                    which_fn=lambda name: f"/usr/bin/{name}",
                    non_interactive=True,
                )

            self.assertTrue(any("vr-25/acc" in w and "Magisk" in w for w in res["warnings"]))
            self.assertIn("Airplane Mode ON", res["stages"]["stage7_registration_verify"]["airplane_mode_guidance"])
            # Smoke test refused unpinned plain HTTP (zero HTTP requests sent!)
            self.assertFalse(res["stages"]["stage7_registration_verify"]["smoke_test"]["ok"])
            self.assertEqual(opener.requests, [])
            final_cfg = load_config(cfg_path)
            self.assertTrue(final_cfg.network.require_worker_tls)
            self.assertFalse(final_cfg.get_node("usb1").legacy_http)

    def test_ubuntu_touch_wifi_onboard_sets_tier3_and_snap_docker_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config" / "cluster.json"
            _make_base_config(cfg_path, master_host="192.168.1.200")
            hp = root / "home"
            self._write_fake_ssh_keys(hp)
            res = run_onboard(
                mode="wifi",
                device_type="ubuntu-touch",
                wifi_host="192.168.1.215",
                config_path=cfg_path,
                home_dir=hp,
                dry_run=True,
                which_fn=lambda name: f"/usr/bin/{name}",
                non_interactive=True,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["node_id"], "node1")
            self.assertEqual(res["tier"], 3)
            self.assertEqual(res["node"]["pool"], "docker")
            self.assertEqual(res["node"]["ssh_user"], "phablet")
            self.assertEqual(res["node"]["ssh_port"], 22)
            ut = res["stages"]["stage3_runtime_ssh"]["ubuntu_touch_setup"]
            self.assertEqual(ut["script"], "scripts/06_ubuntu_touch_node_setup.sh")
            self.assertIn("docker-data", ut["snap_docker_data_dir"])
            self.assertEqual(ut["service_manager"], "systemd --user")
            self.assertEqual(ut["wakelock_tool"], "repowerd")


class TestRemoveClusterNodeAndWrapper(unittest.TestCase):
    def test_remove_cluster_node_apps_warning_sole_master_purge_udev_and_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config" / "cluster.json"
            usb1 = NodeConfig(
                id="usb1",
                host="10.77.1.2",
                usb_host="10.77.1.2",
                usb_serial="SERDEL01",
                usb_vendor_id="2717",
                usb_iface="pcusb1",
                tags=["worker", "usb-hub", "usb-mode:rndis"],
                auth_token="tok-del-1234567890abcdef",
            )
            cfg = _make_base_config(cfg_path, extra_nodes=[usb1])

            apps_state = cfg_path.parent / "apps_state.json"
            apps_state.write_text(
                json.dumps({"schema_version": 1, "apps": {"uptime-kuma": {"node_id": "usb1"}, "mqtt": {"node_id": "node0"}}}),
                encoding="utf-8",
            )

            udev_path = root / "75-phonecluster-usb.rules"
            unit_path = root / "phonecluster-usb@.service"
            ifup_path = root / "phonecluster-usb-ifup.sh"
            art = generate_udev_pin_artifacts(cfg, config_path=str(cfg_path))
            apply_udev_pin_artifacts(
                art,
                dry_run=False,
                udev_rules_path=udev_path,
                systemd_unit_path=unit_path,
                ifup_script_path=ifup_path,
                cmd_runner=lambda argv, **kw: _cp(argv, 0, ""),
            )
            self.assertIn("SERDEL01", udev_path.read_text(encoding="utf-8"))

            # 1. Refuses removing sole master
            with self.assertRaises(ValueError):
                remove_cluster_node(cfg_path, "node0")

            # 2. Dry-run emits apps warning + udev preview with ZERO mutations
            dry_res = remove_cluster_node(
                cfg_path,
                "usb1",
                purge_udev=True,
                dry_run=True,
                apps_state_path=apps_state,
                udev_rules_path=udev_path,
                ifup_script_path=ifup_path,
                cmd_runner=lambda argv, **kw: _cp(argv, 0, ""),
            )
            self.assertTrue(dry_res["dry_run"])
            self.assertFalse(dry_res["removed"])
            self.assertEqual(dry_res["assigned_apps"], ["uptime-kuma"])
            self.assertTrue(any("pc node drain usb1" in w for w in dry_res["warnings"]))
            self.assertEqual(len(load_config(cfg_path).nodes), 2)
            self.assertIn("SERDEL01", udev_path.read_text(encoding="utf-8"))

            # 3. Live removal deletes node from cluster.json AND purges udev pin stanza
            live_res = remove_cluster_node(
                cfg_path,
                "usb1",
                purge_udev=True,
                dry_run=False,
                apps_state_path=apps_state,
                udev_rules_path=udev_path,
                ifup_script_path=ifup_path,
                cmd_runner=lambda argv, **kw: _cp(argv, 0, ""),
            )
            self.assertTrue(live_res["ok"])
            self.assertTrue(live_res["removed"])
            self.assertEqual(live_res["remaining_nodes"], ["node0"])
            self.assertTrue(live_res["udev_result"]["found"])
            self.assertTrue(live_res["udev_result"]["removed"])
            self.assertEqual([n.id for n in load_config(cfg_path).nodes], ["node0"])
            self.assertNotIn("SERDEL01", udev_path.read_text(encoding="utf-8"))

    def test_ensure_dual_plane_allowed_master_ips_helper(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cluster.json"
            cfg = _make_base_config(cfg_path, master_host="192.168.1.200")
            cfg.network.allowed_master_ips = []
            added = ensure_dual_plane_allowed_master_ips(
                cfg,
                mode="dual",
                master_usb_ip="10.77.3.1",
                master_lan_ip="192.168.1.200",
            )
            self.assertEqual(added, ["10.77.3.1", "192.168.1.200"])
            self.assertEqual(cfg.network.allowed_master_ips, ["10.77.3.1", "192.168.1.200"])

    def test_onboard_device_shell_wrapper(self) -> None:
        self.assertTrue(WRAPPER_PATH.is_file())
        mode = stat.S_IMODE(WRAPPER_PATH.stat().st_mode)
        self.assertEqual(mode, 0o755)
        txt = WRAPPER_PATH.read_text(encoding="utf-8")
        self.assertTrue(txt.startswith("#!/usr/bin/env bash\n"))
        self.assertIn("phonecluster_cli.py", txt)
        self.assertIn('onboard "$@"', txt)
        res = subprocess.run(["bash", "-n", str(WRAPPER_PATH)], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stderr)

    def test_verifier_regressions_sshd_order_sync_usb_nonroot_perm_and_failure_ok(self) -> None:
        from phonecluster.android_helpers import render_magisk_usb_boot_script
        from phonecluster.onboard import _http_fetch_bytes, _inject_rooted_termux_ssh_and_boot

        # 1. Magisk USB boot script supports synchronous `--now` mode for Stage 4 before Stage 5 ACC probe
        m_script = render_magisk_usb_boot_script(1, prefix="10.77", node_id="usb1")
        self.assertIn('if [ "${1:-}" = "--now" ]; then', m_script)
        self.assertIn('apply_usb_net "immediate"', m_script)

        # 2. Fresh Termux sshd hardening runs pkg install openssh BEFORE editing sshd_config and starts sshd AFTER
        captured_scripts: list[str] = []

        def fake_root_run(serial, script, **kwargs):
            captured_scripts.append(script)
            return _cp(["adb", "-s", serial, "shell", "su", "-c", "sh"], 0, "ok")

        with mock.patch("phonecluster.android_helpers.adb_install_root_file", return_value={"ok": True}), \
             mock.patch("phonecluster.android_helpers.adb_run_root", side_effect=fake_root_run):
            inj = _inject_rooted_termux_ssh_and_boot(
                "SERFRESH1",
                "usb1",
                "u0_a118",
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey phonecluster@master",
                dry_run=False,
            )
        self.assertTrue(inj["ok"])
        self.assertEqual(len(captured_scripts), 1)
        rs = captured_scripts[0]
        self.assertNotIn("su - u0_a118", rs)
        self.assertIn("su u0_a118 -c", rs)
        self.assertIn("00-start-cluster.sh", rs)
        idx_pkg = rs.index("apt-get install ")
        idx_cfg = rs.index("PasswordAuthentication no")
        idx_sshd = rs.index("pkill -x sshd")
        self.assertLess(idx_pkg, idx_cfg)
        self.assertLess(idx_cfg, idx_sshd)

        # 3. Path-traversal APK asset_name rejected & HTTPS->HTTP redirect downgrade rejected
        with self.assertRaises(ValueError):
            select_termux_release_asset(
                [{"name": "../termux-app_v0.119.0+apt-android-7-github-debug_arm64-v8a.apk", "browser_download_url": "https://github.com/x.apk"}],
                abi="arm64-v8a",
                app_kind="termux",
            )

        class _DowngradeResp:
            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def geturl(self) -> str:
                return "http://insecure.example/evil.apk"

            def read(self, _n: int = -1) -> bytes:
                return b"evil"

        class _DowngradeOpener:
            def open(self, _req, timeout: float = 30.0):
                return _DowngradeResp()

        with self.assertRaises(ValueError):
            _http_fetch_bytes("https://github.com/example.apk", http_opener=_DowngradeOpener())

        # 4. Non-root PermissionError in Stage 4 does NOT crash, invokes `--now` before ACC, and returns ok=False on failures
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config" / "cluster.json"
            _make_base_config(cfg_path, master_host="192.168.1.200")
            hp = root / "home"
            (hp / ".ssh").mkdir(parents=True, exist_ok=True)
            (hp / ".ssh" / "id_ed25519").write_text("PRIVATE", encoding="utf-8")
            (hp / ".ssh" / "id_ed25519.pub").write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey pi@master\n", encoding="utf-8")

            root_cmds: list[str] = []

            def fail_sync_runner(argv, **kwargs):
                cmd = list(argv)
                if len(cmd) >= 2 and cmd[0] == "bash" and cmd[1].endswith("03_sync_cluster.sh"):
                    return _cp(cmd, 1, "", "sync failed")
                return _cp(cmd, 0, "")

            def track_root(serial, script, **kwargs):
                root_cmds.append(script)
                return _cp(["adb"], 0, "ok")

            opener = _FakeOpener({"/health": json.dumps({"ok": True}).encode("utf-8")})
            with mock.patch("phonecluster.android_helpers.adb_list_devices", return_value=[{"serial": "SERPERM1", "state": "device", "model": "camellia"}]), \
                 mock.patch(
                     "phonecluster.android_helpers.adb_get_android_info",
                     return_value={
                         "sdk_int": 33, "abi": "arm64-v8a", "model": "Redmi Note 10 5G", "device": "camellia",
                         "lineage_version": "20.0", "miui_version": "", "is_lineage": True, "is_miui": False,
                         "packages": {"com.termux": True, "com.termux.api": True, "com.termux.boot": True},
                         "termux_user": "u0_a118", "usb_functions": "rndis,adb", "usb_vid": "18d1",
                     },
                 ), \
                 mock.patch("phonecluster.android_helpers.adb_has_root", return_value={"has_root": True, "uid": 0, "timed_out": False, "detail": "root"}), \
                 mock.patch("phonecluster.android_helpers.adb_install_root_file", return_value={"ok": True, "path": DEFAULT_MAGISK_USB_BOOT_PATH}), \
                 mock.patch("phonecluster.android_helpers.adb_run_root", side_effect=track_root), \
                 mock.patch("phonecluster.android_helpers.configure_acc_safely", return_value={"ok": True, "installed": True}), \
                 mock.patch("phonecluster.onboard.apply_udev_pin_artifacts", side_effect=PermissionError("Permission denied: /etc/udev/rules.d/75-phonecluster-usb.rules")):
                res = run_onboard(
                    mode="usb",
                    config_path=cfg_path,
                    home_dir=hp,
                    cmd_runner=fail_sync_runner,
                    http_opener=opener,
                    sleep_fn=lambda _s: None,
                    which_fn=lambda name: f"/usr/bin/{name}",
                    non_interactive=True,
                )

            # Must NOT crash, MUST save cluster.json, MUST pass --now to 99-phonecluster-usb.sh, MUST return ok=False!
            self.assertFalse(res["ok"])
            self.assertTrue(res["stages"]["stage4_transport"]["udev_pin"]["permission_denied"])
            self.assertTrue(any("pc usb-hub pin-udev --apply" in w for w in res["warnings"]))
            self.assertTrue(any("99-phonecluster-usb.sh --now" in c for c in root_cmds))
            self.assertIn("pc sync failed", res.get("error", ""))
            self.assertIn("usb1", [n.id for n in load_config(cfg_path).nodes])


class TestThreePathAndTier2DebianOnboard(unittest.TestCase):
    def _write_fake_ssh_keys(self, home_dir: Path) -> None:
        ssh_dir = home_dir / ".ssh"
        ssh_dir.mkdir(parents=True, exist_ok=True)
        (ssh_dir / "id_ed25519").write_text(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTPRIVATEKEYDATA\n-----END OPENSSH PRIVATE KEY-----\n",
            encoding="utf-8",
        )
        (ssh_dir / "id_ed25519.pub").write_text(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyForUnitTest master@pi\n",
            encoding="utf-8",
        )

    def test_validate_setup_mode_and_rootfs_cache(self) -> None:
        self.assertEqual(VALID_SETUP_MODES, ("", "unrooted-termux", "rooted-termux", "tier2-debian"))
        for valid in ("", "unrooted-termux", "ROOTED-TERMUX", " tier2-debian ", None):
            cleaned = validate_setup_mode(valid)
            self.assertIn(cleaned, VALID_SETUP_MODES)
        for bad in ("docker", "termux", "debian", "tier2;id", 123):
            with self.assertRaises(ValueError, msg=f"Should reject setup_mode={bad!r}"):
                validate_setup_mode(bad)  # type: ignore[arg-type]

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_tar = root / "debian13-arm64-rootfs.tar.gz"
            real_tar.write_bytes(b"tar-bytes")
            link_tar = root / "link.tar.gz"
            link_tar.symlink_to(real_tar)
            self.assertEqual(validate_rootfs_cache(real_tar), real_tar)
            self.assertIsNone(validate_rootfs_cache(None))
            self.assertIsNone(validate_rootfs_cache(""))
            with self.assertRaises(ValueError):
                validate_rootfs_cache(link_tar)
            with self.assertRaises(ValueError):
                validate_rootfs_cache("/tmp/bad\x00rootfs.tar.gz")
            with self.assertRaises(ValueError):
                validate_rootfs_cache("/tmp/bad\nrootfs.tar.gz")

    def test_select_onboarding_strategy_three_paths(self) -> None:
        self.assertIs(select_onboarding_strategy, plan_onboarding_strategy)

        # Path 1: --mode unrooted-termux forces Zero-Root ADB Peer Mesh even on a rooted phone
        p1 = select_onboarding_strategy(
            {"model": "Redmi Note 9T", "termux_user": "u0_a118"},
            has_root=True,
            mode="usb",
            setup_mode="unrooted-termux",
        )
        self.assertTrue(p1["use_adb_peer_mesh"])
        self.assertFalse(p1["l3_rndis_allowed"])
        self.assertFalse(p1["use_magisk"])
        self.assertFalse(p1["use_acc"])
        self.assertEqual(p1["tier"], 1)
        self.assertTrue(p1["install_termux"])
        self.assertFalse(p1["direct_tier2_debian"])
        self.assertEqual(p1["transport_mode"], "adb")

        # Path 2: --mode rooted-termux requires root (clear actionable error when unrooted)
        with self.assertRaises(ValueError) as ctx_p2:
            select_onboarding_strategy({"model": "Redmi 9"}, has_root=False, mode="usb", setup_mode="rooted-termux")
        self.assertIn("rooted-termux", str(ctx_p2.exception))
        self.assertIn("unrooted-termux", str(ctx_p2.exception))

        p2 = select_onboarding_strategy(
            {"model": "Redmi Note 9T", "termux_user": "u0_a118"},
            has_root=True,
            mode="usb",
            setup_mode="rooted-termux",
        )
        self.assertFalse(p2["use_adb_peer_mesh"])
        self.assertTrue(p2["l3_rndis_allowed"])
        self.assertTrue(p2["use_magisk"])
        self.assertTrue(p2["use_acc"])
        self.assertEqual(p2["tier"], 1)
        self.assertTrue(p2["install_termux"])
        self.assertFalse(p2["direct_tier2_debian"])
        self.assertEqual(p2["transport_mode"], "rndis")

        # Path 3: --mode tier2-debian requires root (clear actionable error when unrooted)
        with self.assertRaises(ValueError) as ctx_p3:
            select_onboarding_strategy({"model": "Redmi 9"}, has_root=False, mode="usb", setup_mode="tier2-debian")
        self.assertIn("tier2-debian", str(ctx_p3.exception))
        self.assertIn("root", str(ctx_p3.exception).lower())

        p3 = select_onboarding_strategy(
            {"model": "Redmi Note 9T"},
            has_root=True,
            mode="usb",
            setup_mode="tier2-debian",
        )
        self.assertTrue(p3["direct_tier2_debian"])
        self.assertFalse(p3["install_termux"])
        self.assertTrue(p3["l3_rndis_allowed"])
        self.assertTrue(p3["use_magisk"])
        self.assertTrue(p3["use_acc"])
        self.assertEqual(p3["tier"], 2)
        self.assertEqual(p3["target_tier"], 2)
        self.assertEqual(p3["ssh_port"], 22)
        self.assertEqual(p3["default_ssh_user"], "root")

        # Auto mode with usb + tier="2" on rooted Android also selects direct_tier2_debian (zero Termux)
        auto_t2 = select_onboarding_strategy(
            {"model": "Redmi Note 9T"},
            has_root=True,
            mode="usb",
            requested_tier="2",
        )
        self.assertTrue(auto_t2["direct_tier2_debian"])
        self.assertFalse(auto_t2["install_termux"])
        self.assertEqual(auto_t2["target_tier"], 2)

        # Android setup_mode rejected on non-Android platforms
        with self.assertRaises(ValueError):
            select_onboarding_strategy({"os_type": "ubuntu-touch"}, has_root=True, mode="usb", setup_mode="tier2-debian")

    def test_mode_unrooted_termux_forces_adb_mesh_even_when_phone_has_root(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config" / "cluster.json"
            _make_base_config(cfg_path, master_host="192.168.1.200")
            hp = root / "home"
            self._write_fake_ssh_keys(hp)
            cmd_log: list[list[str]] = []

            def fake_runner(argv, **kwargs):
                cmd = list(argv)
                cmd_log.append(cmd)
                if len(cmd) >= 2 and cmd[0] == "bash" and cmd[1].endswith("03_sync_cluster.sh"):
                    c = load_config(cfg_path)
                    c.get_node("usb1").tls_fingerprint = FAKE_FP
                    save_config(c, cfg_path)
                return _cp(cmd, 0, "")

            opener = _FakeOpener({"/health": json.dumps({"ok": True}).encode("utf-8")})

            with mock.patch("phonecluster.android_helpers.adb_list_devices", return_value=[{"serial": "ROOTEDBUTP1", "state": "device"}]), \
                 mock.patch(
                     "phonecluster.android_helpers.adb_get_android_info",
                     return_value={
                         "sdk_int": 33, "abi": "arm64-v8a", "model": "Redmi", "device": "cannon",
                         "lineage_version": "", "miui_version": "", "is_lineage": False, "is_miui": False,
                         "packages": {"com.termux": True, "com.termux.api": True, "com.termux.boot": True},
                         "termux_user": "u0_a118", "usb_functions": "rndis,adb", "usb_vid": "2717",
                     },
                 ), \
                 mock.patch("phonecluster.android_helpers.adb_has_root", return_value={"has_root": True, "uid": 0, "timed_out": False, "detail": "root"}), \
                 mock.patch("phonecluster.android_helpers.adb_install_root_file") as mock_root_inst, \
                 mock.patch("phonecluster.android_helpers.adb_run_root") as mock_root_run, \
                 mock.patch("phonecluster.android_helpers.configure_acc_safely") as mock_acc:
                res = run_onboard(
                    mode="usb",
                    setup_mode="unrooted-termux",
                    config_path=cfg_path,
                    home_dir=hp,
                    cmd_runner=fake_runner,
                    http_opener=opener,
                    which_fn=lambda name: f"/usr/bin/{name}",
                    non_interactive=True,
                )

            self.assertTrue(res["ok"])
            self.assertEqual(res["setup_mode"], "unrooted-termux")
            self.assertEqual(res["transport_mode"], "adb")
            self.assertEqual(res["tier"], 1)
            self.assertFalse(res["direct_tier2_debian"])
            self.assertFalse(mock_root_inst.called)
            self.assertFalse(mock_root_run.called)
            self.assertFalse(mock_acc.called)
            self.assertIn("bootstrap_script", res["stages"]["stage3_runtime_ssh"])
            self.assertEqual(res["stages"]["stage5_battery_guard"]["mode"], "smart_plug_advisory")

    def test_mode_rooted_termux_errors_when_unrooted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config" / "cluster.json"
            _make_base_config(cfg_path, master_host="192.168.1.200")
            hp = root / "home"
            self._write_fake_ssh_keys(hp)

            with mock.patch("phonecluster.android_helpers.adb_list_devices", return_value=[{"serial": "NOROOT01", "state": "device"}]), \
                 mock.patch(
                     "phonecluster.android_helpers.adb_get_android_info",
                     return_value={"sdk_int": 33, "abi": "arm64-v8a", "model": "Redmi", "device": "merlin"},
                 ), \
                 mock.patch("phonecluster.android_helpers.adb_has_root", return_value={"has_root": False, "uid": 2000, "timed_out": False, "detail": "no su"}):
                with self.assertRaises(ValueError) as ctx:
                    run_onboard(
                        mode="usb",
                        setup_mode="rooted-termux",
                        config_path=cfg_path,
                        home_dir=hp,
                        which_fn=lambda name: f"/usr/bin/{name}",
                        non_interactive=True,
                    )
            self.assertIn("rooted-termux", str(ctx.exception))
            self.assertIn("unrooted-termux", str(ctx.exception))

    def test_mode_tier2_debian_skips_termux_completely_and_delegates_options(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config" / "cluster.json"
            _make_base_config(cfg_path, master_host="192.168.1.200")
            hp = root / "home"
            self._write_fake_ssh_keys(hp)
            udev_path = root / "75-phonecluster-usb.rules"
            unit_path = root / "phonecluster-usb@.service"
            ifup_path = root / "phonecluster-usb-ifup.sh"
            nft_path = root / "usb_isolation.nft"
            rootfs_tar = root / "cache" / "debian13-arm64-rootfs.tar.gz"
            rootfs_tar.parent.mkdir(parents=True)
            rootfs_tar.write_bytes(b"fake-rootfs")

            prov_calls: list[dict[str, object]] = []

            def fake_provision(
                serial,
                node_id,
                config_path,
                *,
                slot_idx=1,
                prefix="10.77",
                wifi_host="",
                dual_plane=False,
                chroot_dir="/data/local/debian",
                rootfs_cache=None,
                rebuild_rootfs=False,
                airgap_apt=True,
                repo_root=None,
                home_dir=None,
                dry_run=False,
                cmd_runner=None,
                which_fn=None,
                sleep_fn=None,
            ):
                prov_calls.append(
                    {
                        "serial": serial,
                        "node_id": node_id,
                        "config_path": Path(config_path),
                        "slot_idx": slot_idx,
                        "prefix": prefix,
                        "wifi_host": wifi_host,
                        "dual_plane": dual_plane,
                        "chroot_dir": chroot_dir,
                        "rootfs_cache": rootfs_cache,
                        "rebuild_rootfs": rebuild_rootfs,
                        "airgap_apt": airgap_apt,
                        "dry_run": dry_run,
                    }
                )
                if not dry_run:
                    c = load_config(config_path)
                    c.nodes.append(
                        NodeConfig(
                            id=node_id,
                            host=f"{prefix}.{slot_idx}.2",
                            usb_host=f"{prefix}.{slot_idx}.2",
                            wifi_host=wifi_host,
                            ssh_port=22,
                            ssh_user="root",
                            tier=2,
                            pool="services",
                            chroot_path=chroot_dir,
                            auth_token="tier2-unique-token-abcdef0123456789",
                            tls_fingerprint=FAKE_FP,
                            legacy_http=False,
                            usb_serial=serial,
                            usb_iface=f"pcusb{slot_idx}",
                            tags=["worker", "debian-chroot", "usb-hub", "usb-mode:rndis"],
                        )
                    )
                    save_config(c, config_path)
                return {
                    "ok": True,
                    "verified": not dry_run,
                    "dry_run": dry_run,
                    "node_id": node_id,
                    "tier": 2,
                    "chroot_dir": chroot_dir,
                }

            fake_tier2_mod = types.SimpleNamespace(
                DEFAULT_DEBIAN_CHROOT_DIR="/data/local/debian",
                provision_tier2_debian=fake_provision,
            )

            adb_cmds: list[list[str]] = []

            def fake_runner(argv, **kwargs):
                self.assertFalse(kwargs.get("shell", False))
                adb_cmds.append(list(argv))
                return _cp(argv, 0, "")

            opener = _FakeOpener({"/health": json.dumps({"ok": True, "runtime_env": "debian-chroot"}).encode("utf-8")})

            android_no_termux = {
                "sdk_int": 33, "abi": "arm64-v8a", "model": "Redmi Note 9T", "device": "cannon",
                "lineage_version": "20.0", "miui_version": "", "is_lineage": True, "is_miui": False,
                "packages": {"com.termux": False, "com.termux.api": False, "com.termux.boot": False},
                "termux_user": "", "usb_functions": "rndis,adb", "usb_vid": "2717",
            }

            with mock.patch("phonecluster.onboard._get_tier2_debian", return_value=fake_tier2_mod), \
                 mock.patch("phonecluster.onboard.resolve_cached_apk", side_effect=AssertionError("MUST NOT fetch Termux APKs in tier2-debian mode")), \
                 mock.patch("phonecluster.onboard._inject_rooted_termux_ssh_and_boot", side_effect=AssertionError("MUST NOT inject Termux SSH in tier2-debian mode")), \
                 mock.patch("phonecluster.android_helpers.adb_list_devices", return_value=[{"serial": "SERT2DIR1", "state": "device"}]), \
                 mock.patch("phonecluster.android_helpers.adb_get_android_info", return_value=android_no_termux), \
                 mock.patch("phonecluster.android_helpers.adb_has_root", return_value={"has_root": True, "uid": 0, "timed_out": False, "detail": "root"}), \
                 mock.patch("phonecluster.android_helpers.configure_acc_safely", return_value={"ok": True, "installed": True}) as mock_acc:
                # 1. USB Direct Tier 2 Debian: airgap_apt defaults to True, zero Termux!
                res = run_onboard(
                    mode="usb",
                    setup_mode="tier2-debian",
                    rootfs_cache=rootfs_tar,
                    rebuild_rootfs=True,
                    config_path=cfg_path,
                    home_dir=hp,
                    udev_rules_path=udev_path,
                    systemd_unit_path=unit_path,
                    ifup_script_path=ifup_path,
                    nft_persist_path=nft_path,
                    cmd_runner=fake_runner,
                    http_opener=opener,
                    sleep_fn=lambda _s: None,
                    which_fn=lambda name: f"/usr/bin/{name}",
                    non_interactive=True,
                )

                # 2. --no-airgap-apt (`airgap_apt=False`) & --dry-run
                res_dry = run_onboard(
                    mode="usb",
                    setup_mode="tier2-debian",
                    airgap_apt=False,
                    rootfs_cache=rootfs_tar,
                    rebuild_rootfs=False,
                    dry_run=True,
                    config_path=cfg_path,
                    home_dir=hp,
                    udev_rules_path=udev_path,
                    systemd_unit_path=unit_path,
                    ifup_script_path=ifup_path,
                    nft_persist_path=nft_path,
                    cmd_runner=lambda argv, **kw: (_ for _ in ()).throw(AssertionError(f"dry-run called {argv}")),
                    which_fn=lambda name: f"/usr/bin/{name}",
                    non_interactive=True,
                )

            self.assertTrue(res["ok"], res)
            self.assertTrue(res["direct_tier2_debian"])
            self.assertTrue(res["airgap_apt"])
            self.assertEqual(res["tier"], 2)
            self.assertEqual(res["node"]["ssh_user"], "root")
            self.assertEqual(res["node"]["ssh_port"], 22)
            self.assertEqual(res["node"]["chroot_path"], "/data/local/debian")
            self.assertEqual(
                res["stages"]["stage3_termux"],
                {"ok": True, "skipped": True, "reason": "Direct Tier 2 Debian mode (zero Termux)"},
            )
            self.assertTrue(udev_path.is_file())
            self.assertIn("udp dport 123", nft_path.read_text(encoding="utf-8"))
            self.assertTrue(mock_acc.called)
            # Zero adb install / Termux Doze whitelist calls
            joined_cmds = " ".join(" ".join(c) for c in adb_cmds)
            self.assertNotIn("install -r", joined_cmds)
            self.assertNotIn("com.termux", joined_cmds)
            # Verify exact args forwarded to provision_tier2_debian
            self.assertEqual(len(prov_calls), 2)
            self.assertEqual(prov_calls[0]["serial"], "SERT2DIR1")
            self.assertEqual(prov_calls[0]["node_id"], "usb1")
            self.assertEqual(prov_calls[0]["chroot_dir"], "/data/local/debian")
            self.assertTrue(prov_calls[0]["airgap_apt"])
            self.assertEqual(prov_calls[0]["rootfs_cache"], rootfs_tar)
            self.assertTrue(prov_calls[0]["rebuild_rootfs"])
            self.assertFalse(prov_calls[0]["dry_run"])

            # Verify --no-airgap-apt + --dry-run call
            self.assertTrue(res_dry["ok"])
            self.assertTrue(res_dry["dry_run"])
            self.assertFalse(res_dry["airgap_apt"])
            self.assertFalse(prov_calls[1]["airgap_apt"])
            self.assertTrue(prov_calls[1]["dry_run"])

            # Verify strict pinned TLS + secret redaction
            final_cfg = load_config(cfg_path)
            node = final_cfg.get_node("usb1")
            self.assertEqual(node.tier, 2)
            self.assertEqual(node.ssh_user, "root")
            self.assertEqual(node.ssh_port, 22)
            self.assertFalse(node.legacy_http)
            self.assertTrue(final_cfg.network.require_worker_tls)
            self.assertTrue(opener.requests[0][0].startswith("https://10.77.1.2:8765/health"))
            self.assertNotIn("tier2-unique-token-abcdef0123456789", json.dumps(res))

    def test_upgrade_tier2_delegates_to_migrate_termux_to_debian_and_gates_on_verification(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config" / "cluster.json"
            existing = NodeConfig(
                id="usb1",
                host="10.77.1.2",
                usb_host="10.77.1.2",
                ssh_port=8022,
                ssh_user="u0_a118",
                usb_serial="SERMIG01",
                usb_vendor_id="2717",
                usb_iface="pcusb1",
                tags=["worker", "termux", "usb-hub", "usb-mode:rndis"],
                auth_token="tok-mig-" + "m" * 24,
                tls_fingerprint=FAKE_FP,
                tier=1,
            )
            _make_base_config(cfg_path, master_host="192.168.1.200", extra_nodes=[existing])
            hp = root / "home"
            self._write_fake_ssh_keys(hp)
            udev_path = root / "75-phonecluster-usb.rules"
            unit_path = root / "phonecluster-usb@.service"
            ifup_path = root / "phonecluster-usb-ifup.sh"
            nft_path = root / "usb_isolation.nft"
            opener = _FakeOpener({"/health": json.dumps({"ok": True}).encode("utf-8")})

            mig_calls: list[dict[str, object]] = []
            verify_flag = {"pass": False}

            def fake_migrate(
                serial,
                node_id,
                config_path,
                *,
                slot_idx=1,
                prefix="10.77",
                dual_plane=False,
                chroot_dir="/data/local/debian",
                rootfs_cache=None,
                rebuild_rootfs=False,
                airgap_apt=True,
                uninstall_termux=False,
                home_dir=None,
                dry_run=False,
                cmd_runner=None,
                which_fn=None,
                sleep_fn=None,
            ):
                mig_calls.append(
                    {
                        "serial": serial,
                        "node_id": node_id,
                        "slot_idx": slot_idx,
                        "prefix": prefix,
                        "dual_plane": dual_plane,
                        "chroot_dir": chroot_dir,
                        "airgap_apt": airgap_apt,
                        "uninstall_termux": uninstall_termux,
                        "dry_run": dry_run,
                    }
                )
                if not verify_flag["pass"]:
                    return {
                        "ok": False,
                        "verified": False,
                        "dry_run": dry_run,
                        "node_id": node_id,
                        "tier": 1,
                        "termux_uninstalled": False,
                        "error": "UID-0 verification failed",
                    }
                return {
                    "ok": True,
                    "dry_run": dry_run,
                    "node_id": node_id,
                    "tier": 2,
                    "chroot_dir": chroot_dir,
                    "termux_uninstalled": bool(uninstall_termux),
                    "verification": {"verified": True, "debian13_detected": True, "uid0_only": True},
                }

            fake_tier2_mod = types.SimpleNamespace(
                DEFAULT_DEBIAN_CHROOT_DIR="/data/local/debian",
                migrate_termux_to_debian=fake_migrate,
            )

            common_patches = [
                mock.patch("phonecluster.onboard._get_tier2_debian", return_value=fake_tier2_mod),
                mock.patch("phonecluster.android_helpers.adb_list_devices", return_value=[{"serial": "SERMIG01", "state": "device"}]),
                mock.patch(
                    "phonecluster.android_helpers.adb_get_android_info",
                    return_value={
                        "sdk_int": 33, "abi": "arm64-v8a", "model": "Redmi", "device": "cannon",
                        "lineage_version": "", "miui_version": "", "is_lineage": False, "is_miui": False,
                        "packages": {"com.termux": True, "com.termux.api": True, "com.termux.boot": True},
                        "termux_user": "u0_a118", "usb_functions": "rndis,adb", "usb_vid": "2717",
                    },
                ),
                mock.patch("phonecluster.android_helpers.adb_has_root", return_value={"has_root": True, "uid": 0, "timed_out": False, "detail": "root"}),
                mock.patch("phonecluster.android_helpers.configure_acc_safely", return_value={"ok": True, "installed": True}),
            ]

            # 1. Verification fails -> MUST refuse tier=2 promotion, preserve Termux settings & pinned TLS!
            with common_patches[0], common_patches[1], common_patches[2], common_patches[3], common_patches[4]:
                res_fail = run_onboard(
                    upgrade_tier2="usb1",
                    uninstall_termux=True,
                    airgap_apt=True,
                    config_path=cfg_path,
                    home_dir=hp,
                    udev_rules_path=udev_path,
                    systemd_unit_path=unit_path,
                    ifup_script_path=ifup_path,
                    nft_persist_path=nft_path,
                    cmd_runner=lambda argv, **kw: _cp(argv, 0, ""),
                    http_opener=opener,
                    which_fn=lambda name: f"/usr/bin/{name}",
                    non_interactive=True,
                )
            self.assertFalse(res_fail["ok"])
            self.assertEqual(res_fail["tier"], 1)
            node_fail = load_config(cfg_path).get_node("usb1")
            self.assertEqual(node_fail.tier, 1)
            self.assertEqual(node_fail.ssh_port, 8022)
            self.assertEqual(node_fail.ssh_user, "u0_a118")
            self.assertEqual(node_fail.tls_fingerprint, FAKE_FP)
            self.assertFalse(node_fail.legacy_http)

            # 2. Verification succeeds (nested verification.verified=True) + --verify-reboot
            verify_flag["pass"] = True
            with common_patches[0], common_patches[1], common_patches[2], common_patches[3], common_patches[4], \
                 mock.patch("phonecluster.usb_hardening.verify_node_reboot", return_value={"ok": True, "node_id": "usb1"}) as mock_reb:
                res_ok = run_onboard(
                    upgrade_tier2="usb1",
                    uninstall_termux=True,
                    airgap_apt=True,
                    verify_reboot=True,
                    config_path=cfg_path,
                    home_dir=hp,
                    udev_rules_path=udev_path,
                    systemd_unit_path=unit_path,
                    ifup_script_path=ifup_path,
                    nft_persist_path=nft_path,
                    cmd_runner=lambda argv, **kw: _cp(argv, 0, ""),
                    http_opener=opener,
                    which_fn=lambda name: f"/usr/bin/{name}",
                    non_interactive=True,
                )
            self.assertTrue(res_ok["ok"], res_ok)
            self.assertEqual(res_ok["tier"], 2)
            self.assertTrue(mock_reb.called)
            self.assertTrue(res_ok["stages"]["stage6_tier2_chroot"]["termux_uninstalled"])
            node_ok = load_config(cfg_path).get_node("usb1")
            self.assertEqual(node_ok.tier, 2)
            self.assertEqual(node_ok.pool, "services")
            self.assertEqual(node_ok.chroot_path, "/data/local/debian")
            self.assertEqual(node_ok.ssh_port, 22)
            self.assertEqual(node_ok.ssh_user, "root")
            self.assertEqual(node_ok.tls_fingerprint, FAKE_FP)
            self.assertFalse(node_ok.legacy_http)
            self.assertTrue(mig_calls[-1]["uninstall_termux"])
            self.assertTrue(mig_calls[-1]["airgap_apt"])
            self.assertEqual(mig_calls[-1]["chroot_dir"], "/data/local/debian")

    def test_real_tier2_debian_module_dry_run_integration(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config" / "cluster.json"
            existing = NodeConfig(
                id="usb1",
                host="10.77.1.2",
                usb_host="10.77.1.2",
                ssh_port=8022,
                ssh_user="u0_a118",
                usb_serial="SERREAL01",
                usb_vendor_id="2717",
                usb_iface="pcusb1",
                tags=["worker", "termux", "usb-hub", "usb-mode:rndis"],
                auth_token="tok-real-" + "r" * 24,
                tls_fingerprint=FAKE_FP,
                tier=1,
            )
            _make_base_config(cfg_path, master_host="192.168.1.200", extra_nodes=[existing])
            hp = root / "home"
            self._write_fake_ssh_keys(hp)
            udev_path = root / "75-phonecluster-usb.rules"
            unit_path = root / "phonecluster-usb@.service"
            ifup_path = root / "phonecluster-usb-ifup.sh"
            nft_path = root / "usb_isolation.nft"
            before_cfg = cfg_path.read_bytes()

            def forbid_cmd(argv, **kw):
                raise AssertionError(f"Dry-run must not run commands: {argv}")

            with mock.patch("phonecluster.android_helpers.adb_list_devices", return_value=[{"serial": "SERREAL01", "state": "device"}]), \
                 mock.patch(
                     "phonecluster.android_helpers.adb_get_android_info",
                     return_value={
                         "sdk_int": 33, "abi": "arm64-v8a", "model": "Redmi", "device": "cannon",
                         "lineage_version": "", "miui_version": "", "is_lineage": False, "is_miui": False,
                         "packages": {"com.termux": False, "com.termux.api": False, "com.termux.boot": False},
                         "termux_user": "", "usb_functions": "rndis,adb", "usb_vid": "2717",
                     },
                 ), \
                 mock.patch("phonecluster.android_helpers.adb_has_root", return_value={"has_root": True, "uid": 0, "timed_out": False, "detail": "root"}), \
                 mock.patch("phonecluster.android_helpers.configure_acc_safely", return_value={"ok": True, "dry_run": True, "installed": True}):
                res_prov = run_onboard(
                    mode="usb",
                    setup_mode="tier2-debian",
                    dry_run=True,
                    config_path=cfg_path,
                    home_dir=hp,
                    udev_rules_path=udev_path,
                    systemd_unit_path=unit_path,
                    ifup_script_path=ifup_path,
                    nft_persist_path=nft_path,
                    cmd_runner=forbid_cmd,
                    which_fn=lambda name: f"/usr/bin/{name}",
                    non_interactive=True,
                )
                res_mig = run_onboard(
                    upgrade_tier2="usb1",
                    uninstall_termux=True,
                    airgap_apt=True,
                    chroot_path="/data/local/custom-debian",
                    dry_run=True,
                    config_path=cfg_path,
                    home_dir=hp,
                    udev_rules_path=udev_path,
                    systemd_unit_path=unit_path,
                    ifup_script_path=ifup_path,
                    nft_persist_path=nft_path,
                    cmd_runner=forbid_cmd,
                    which_fn=lambda name: f"/usr/bin/{name}",
                    non_interactive=True,
                )

            self.assertTrue(res_prov["ok"], res_prov)
            self.assertTrue(res_prov["dry_run"])
            self.assertTrue(res_prov["direct_tier2_debian"])
            self.assertEqual(res_prov["stages"]["stage6_tier2_chroot"]["chroot_dir"], "/data/local/debian")
            self.assertTrue(res_mig["ok"], res_mig)
            self.assertTrue(res_mig["dry_run"])
            self.assertEqual(res_mig["stages"]["stage6_tier2_chroot"]["chroot_dir"], "/data/local/custom-debian")
            self.assertEqual(cfg_path.read_bytes(), before_cfg)
            self.assertFalse(udev_path.exists())
            self.assertFalse(nft_path.exists())

    def test_mode_tier2_debian_unrooted_error_unverified_refusal_dual_airgap_and_tls_pin_sync(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config" / "cluster.json"
            _make_base_config(cfg_path, master_host="192.168.1.200")
            hp = root / "home"
            self._write_fake_ssh_keys(hp)
            udev_path = root / "75-phonecluster-usb.rules"
            unit_path = root / "phonecluster-usb@.service"
            ifup_path = root / "phonecluster-usb-ifup.sh"
            nft_path = root / "usb_isolation.nft"

            # 1. Unrooted phone with --mode tier2-debian MUST raise clear actionable ValueError
            with mock.patch("phonecluster.android_helpers.adb_list_devices", return_value=[{"serial": "NOROOT2", "state": "device"}]), \
                 mock.patch("phonecluster.android_helpers.adb_get_android_info", return_value={"sdk_int": 33, "abi": "arm64-v8a", "model": "Redmi", "device": "merlin"}), \
                 mock.patch("phonecluster.android_helpers.adb_has_root", return_value={"has_root": False, "uid": 2000, "timed_out": False, "detail": "no su"}):
                with self.assertRaises(ValueError) as ctx:
                    run_onboard(
                        mode="usb",
                        setup_mode="tier2-debian",
                        config_path=cfg_path,
                        home_dir=hp,
                        which_fn=lambda name: f"/usr/bin/{name}",
                        non_interactive=True,
                    )
            self.assertIn("tier2-debian", str(ctx.exception))

            # 2. Unverified provision_tier2_debian MUST refuse tier=2 promotion and return ok=False
            fail_mod = types.SimpleNamespace(
                DEFAULT_DEBIAN_CHROOT_DIR="/data/local/debian",
                provision_tier2_debian=lambda *a, **kw: {
                    "ok": False,
                    "verified": False,
                    "dry_run": False,
                    "node_id": "usb1",
                    "tier": 1,
                    "error": "Debian SSH failed",
                },
            )
            with mock.patch("phonecluster.onboard._get_tier2_debian", return_value=fail_mod), \
                 mock.patch("phonecluster.android_helpers.adb_list_devices", return_value=[{"serial": "SERT2FAIL", "state": "device"}]), \
                 mock.patch(
                     "phonecluster.android_helpers.adb_get_android_info",
                     return_value={"sdk_int": 33, "abi": "arm64-v8a", "model": "Redmi", "device": "cannon", "usb_functions": "rndis,adb", "usb_vid": "2717"},
                 ), \
                 mock.patch("phonecluster.android_helpers.adb_has_root", return_value={"has_root": True, "uid": 0, "timed_out": False, "detail": "root"}), \
                 mock.patch("phonecluster.android_helpers.configure_acc_safely", return_value={"ok": True, "installed": True}):
                res_fail = run_onboard(
                    mode="usb",
                    setup_mode="tier2-debian",
                    config_path=cfg_path,
                    home_dir=hp,
                    udev_rules_path=udev_path,
                    systemd_unit_path=unit_path,
                    ifup_script_path=ifup_path,
                    nft_persist_path=nft_path,
                    cmd_runner=lambda argv, **kw: _cp(argv, 0, ""),
                    http_opener=_FakeOpener({}),
                    which_fn=lambda name: f"/usr/bin/{name}",
                    non_interactive=True,
                )
            self.assertFalse(res_fail["ok"])
            self.assertEqual(res_fail["tier"], 1)
            self.assertEqual(load_config(cfg_path).get_node("usb1").tier, 1)

            # 3. Dual-plane Tier 2 Debian defaults airgap_apt=False and runs 03_sync_cluster.sh to pin TLS when fingerprint is empty
            dual_calls: list[dict[str, object]] = []

            def fake_prov_no_fp(serial, node_id, config_path, **kw):
                dual_calls.append(dict(kw))
                return {
                    "ok": True,
                    "dry_run": False,
                    "node_id": node_id,
                    "tier": 2,
                    "chroot_dir": kw.get("chroot_dir", "/data/local/debian"),
                    "verification": {"verified": True, "debian13_detected": True, "uid0_only": True},
                }

            sync_invoked: list[list[str]] = []

            def pin_on_sync(argv, **kw):
                cmd = list(argv)
                if len(cmd) >= 2 and cmd[0] == "bash" and cmd[1].endswith("03_sync_cluster.sh"):
                    sync_invoked.append(cmd)
                    c = load_config(cfg_path)
                    c.get_node("usb2").tls_fingerprint = FAKE_FP
                    save_config(c, cfg_path)
                return _cp(cmd, 0, "")

            dual_mod = types.SimpleNamespace(
                DEFAULT_DEBIAN_CHROOT_DIR="/data/local/debian",
                provision_tier2_debian=fake_prov_no_fp,
            )
            opener = _FakeOpener({"/health": json.dumps({"ok": True}).encode("utf-8")})
            with mock.patch("phonecluster.onboard._get_tier2_debian", return_value=dual_mod), \
                 mock.patch("phonecluster.android_helpers.adb_list_devices", return_value=[{"serial": "SERT2DUAL", "state": "device"}]), \
                 mock.patch(
                     "phonecluster.android_helpers.adb_get_android_info",
                     return_value={"sdk_int": 33, "abi": "arm64-v8a", "model": "Redmi", "device": "cannon", "usb_functions": "rndis,adb", "usb_vid": "2717"},
                 ), \
                 mock.patch("phonecluster.android_helpers.adb_has_root", return_value={"has_root": True, "uid": 0, "timed_out": False, "detail": "root"}), \
                 mock.patch("phonecluster.android_helpers.configure_acc_safely", return_value={"ok": True, "installed": True}):
                res_dual = run_onboard(
                    mode="dual",
                    setup_mode="tier2-debian",
                    wifi_host="192.168.1.219",
                    master_lan_ip="192.168.1.200",
                    config_path=cfg_path,
                    home_dir=hp,
                    udev_rules_path=udev_path,
                    systemd_unit_path=unit_path,
                    ifup_script_path=ifup_path,
                    nft_persist_path=nft_path,
                    cmd_runner=pin_on_sync,
                    http_opener=opener,
                    which_fn=lambda name: f"/usr/bin/{name}",
                    non_interactive=True,
                )
            self.assertTrue(res_dual["ok"], res_dual)
            self.assertFalse(res_dual["airgap_apt"])
            self.assertFalse(dual_calls[0]["airgap_apt"])
            self.assertTrue(dual_calls[0]["dual_plane"])
            self.assertEqual(len(sync_invoked), 1)
            self.assertEqual(load_config(cfg_path).get_node("usb2").tls_fingerprint, FAKE_FP)
            self.assertIn("10.77.2.1", load_config(cfg_path).network.allowed_master_ips)
            self.assertIn("192.168.1.200", load_config(cfg_path).network.allowed_master_ips)


class TestMultiDeviceAdbSelection(unittest.TestCase):
    """Tests for multi-ADB device selection, auto-skipping enrolled phones, and `pc onboard usb --all`."""

    def test_select_auto_skips_enrolled_device_and_picks_only_new_phone(self) -> None:
        from phonecluster.onboard import map_enrolled_adb_serials, select_adb_target_device

        cfg = ClusterConfig(
            cluster_name="hub-lab",
            auth_token="tok-hub-0123456789abcdef",
            nodes=[
                NodeConfig(id="node0", host="192.168.1.200", role="master", auth_token="tok-hub-0123456789abcdef"),
                NodeConfig(id="usb1", host="10.77.1.2", usb_host="10.77.1.2", usb_serial="SER_OLD1", role="worker", auth_token="tok-u1"),
            ],
        )
        enrolled = map_enrolled_adb_serials(cfg)
        self.assertEqual(enrolled, {"SER_OLD1": "usb1"})

        emitted: list[str] = []
        ready = [
            {"serial": "SER_OLD1", "state": "device", "model": "Redmi Note 10"},
            {"serial": "SER_NEW2", "state": "device", "model": "Pixel 6a"},
        ]
        sel = select_adb_target_device(
            ready,
            enrolled_serials=enrolled,
            non_interactive=True,
            emit_fn=emitted.append,
        )
        self.assertEqual(sel["serial"], "SER_NEW2")
        self.assertEqual(sel["selection_mode"], "auto_new_device")
        self.assertEqual(len(sel["skipped_enrolled"]), 1)
        self.assertEqual(sel["skipped_enrolled"][0]["node_id"], "usb1")
        self.assertTrue(any("SER_NEW2" in line and "usb1" in line for line in emitted))

    def test_select_interactive_menu_pick_by_number_serial_retry_and_cancel(self) -> None:
        from phonecluster.onboard import select_adb_target_device

        ready = [
            {"serial": "SER_OLD1", "state": "device", "model": "Redmi"},
            {"serial": "SER_NEW2", "state": "device", "model": "Pixel 6a"},
            {"serial": "SER_NEW3", "state": "device", "model": "Moto G"},
        ]
        enrolled = {"SER_OLD1": "usb1"}

        # Pick #2 by number (after one invalid input)
        answers = iter(["99", "2"])
        emitted: list[str] = []
        sel = select_adb_target_device(
            ready,
            enrolled_serials=enrolled,
            non_interactive=False,
            input_fn=lambda _p: next(answers),
            emit_fn=emitted.append,
        )
        self.assertEqual(sel["serial"], "SER_NEW3")
        self.assertEqual(sel["selection_mode"], "interactive_pick")
        self.assertTrue(any("SER_OLD1 -> usb1" in line for line in emitted))
        self.assertTrue(any("Invalid selection" in line for line in emitted))

        # Paste exact serial directly
        sel_ser = select_adb_target_device(
            ready,
            enrolled_serials=enrolled,
            non_interactive=False,
            input_fn=lambda _p: "SER_NEW2",
        )
        self.assertEqual(sel_ser["serial"], "SER_NEW2")

        # Empty input defaults to first new device
        sel_def = select_adb_target_device(
            ready,
            enrolled_serials=enrolled,
            non_interactive=False,
            input_fn=lambda _p: "",
        )
        self.assertEqual(sel_def["serial"], "SER_NEW2")

        # 'q' cancels cleanly
        with self.assertRaises(ValueError) as ctx_q:
            select_adb_target_device(
                ready,
                enrolled_serials=enrolled,
                non_interactive=False,
                input_fn=lambda _p: "q",
            )
        self.assertIn("cancelled", str(ctx_q.exception).lower())

        # EOF cancels cleanly
        def _eof(_p: str) -> str:
            raise EOFError()

        with self.assertRaises(ValueError) as ctx_eof:
            select_adb_target_device(
                ready,
                enrolled_serials=enrolled,
                non_interactive=False,
                input_fn=_eof,
            )
        self.assertIn("cancelled", str(ctx_eof.exception).lower())

    def test_select_non_interactive_refuses_guessing_when_multiple_new_devices(self) -> None:
        from phonecluster.onboard import select_adb_target_device

        ready = [
            {"serial": "SER_NEW1", "state": "device", "model": "Redmi"},
            {"serial": "SER_NEW2", "state": "device", "model": "Pixel"},
        ]
        with self.assertRaises(ValueError) as ctx:
            select_adb_target_device(ready, enrolled_serials={}, non_interactive=True)
        msg = str(ctx.exception)
        self.assertIn("--serial", msg)
        self.assertIn("--all", msg)
        self.assertIn("SER_NEW1", msg)
        self.assertIn("SER_NEW2", msg)

    def test_select_all_connected_already_enrolled_refuses_duplicate_and_suggests_repair(self) -> None:
        from phonecluster.onboard import select_adb_target_device

        ready = [{"serial": "SER_OLD1", "state": "device", "model": "Redmi"}]
        with self.assertRaises(ValueError) as ctx:
            select_adb_target_device(ready, enrolled_serials={"SER_OLD1": "usb1"}, non_interactive=False, input_fn=lambda _p: "1")
        msg = str(ctx.exception)
        self.assertIn("already onboarded", msg.lower())
        self.assertIn("--repair usb1", msg)
        self.assertIn("--upgrade-tier2 usb1", msg)

    def test_select_legacy_repair_without_saved_serial_and_explicit_serial_checks(self) -> None:
        from phonecluster.onboard import select_adb_target_device

        ready = [
            {"serial": "SER_A", "state": "device", "model": "PhoneA"},
            {"serial": "SER_B", "state": "device", "model": "PhoneB"},
        ]
        # Non-interactive repair on legacy node without saved serial refuses to guess
        with self.assertRaises(ValueError) as ctx_rep:
            select_adb_target_device(ready, existing_target_id="usb1", non_interactive=True)
        self.assertIn("--serial", str(ctx_rep.exception))
        self.assertIn("usb1", str(ctx_rep.exception))

        # Interactive repair lets user choose #2
        sel_rep = select_adb_target_device(
            ready,
            existing_target_id="usb1",
            non_interactive=False,
            input_fn=lambda _p: "2",
        )
        self.assertEqual(sel_rep["serial"], "SER_B")

        # Missing explicit serial lists connected devices
        with self.assertRaises(ValueError) as ctx_miss:
            select_adb_target_device(ready, requested_serial="SER_MISSING", enrolled_serials={"SER_A": "usb1"})
        self.assertIn("SER_A", str(ctx_miss.exception))
        self.assertIn("usb1", str(ctx_miss.exception))

    def test_run_onboard_all_dry_run_skips_enrolled_and_allocates_distinct_slots(self) -> None:
        from phonecluster.onboard import OnboardOptions, run_onboard_all

        with tempfile.TemporaryDirectory() as td:
            hp = Path(td) / "home"
            hp.mkdir()
            (hp / ".android").mkdir()
            adbkey = hp / ".android" / "adbkey"
            adbkey.write_text("dummy", encoding="utf-8")
            adbkey.chmod(0o600)
            cfg_path = Path(td) / "cluster.json"
            cfg = ClusterConfig(
                cluster_name="multi-all-lab",
                auth_token="tok-all-0123456789abcdef",
                nodes=[
                    NodeConfig(id="node0", host="192.168.1.200", role="master", auth_token="tok-all-0123456789abcdef"),
                    NodeConfig(
                        id="usb1",
                        host="10.77.1.2",
                        usb_host="10.77.1.2",
                        usb_iface="pcusb1",
                        usb_serial="SER_ENROLLED1",
                        role="worker",
                        auth_token="tok-u1-0123456789abcdef",
                    ),
                ],
            )
            save_config(cfg, cfg_path)

            ready_devs = [
                {"serial": "SER_ENROLLED1", "state": "device", "model": "RedmiOld"},
                {"serial": "SER_NEW_A", "state": "device", "model": "PixelNewA"},
                {"serial": "SER_NEW_B", "state": "device", "model": "MotoNewB"},
            ]

            def fake_info(serial: str, **_kw):
                return {
                    "serial": serial,
                    "model": "PixelNewA" if serial == "SER_NEW_A" else "MotoNewB",
                    "sdk_int": 33,
                    "android_release": "13",
                    "abi": "arm64-v8a",
                    "termux_user": "u0_a200",
                    "os_type": "android",
                }

            opts = OnboardOptions(
                mode="usb",
                dry_run=True,
                config_path=cfg_path,
                home_dir=hp,
                udev_rules_path=Path(td) / "75.rules",
                systemd_unit_path=Path(td) / "u.service",
                ifup_script_path=Path(td) / "ifup.sh",
                nft_persist_path=Path(td) / "iso.nft",
                apk_cache_dir=Path(td) / "apks",
            )
            with mock.patch("phonecluster.android_helpers.adb_list_devices", return_value=ready_devs), \
                 mock.patch("phonecluster.android_helpers.adb_get_android_info", side_effect=fake_info), \
                 mock.patch("phonecluster.android_helpers.adb_has_root", return_value={"has_root": False, "uid": 2000, "timed_out": False, "detail": "no su"}), \
                 mock.patch("phonecluster.onboard.detect_local_ip", return_value="192.168.1.200"):
                res = run_onboard_all(
                    opts,
                    cmd_runner=lambda cmd, **_kw: _ok_cp(cmd),
                    which_fn=lambda name: f"/usr/bin/{name}",
                )

            self.assertTrue(res["ok"], res)
            self.assertTrue(res["all_mode"])
            self.assertTrue(res["dry_run"])
            self.assertEqual(res["total"], 2)
            self.assertEqual(res["succeeded"], 2)
            self.assertEqual(res["failed"], 0)
            self.assertEqual(len(res["skipped_enrolled"]), 1)
            self.assertEqual(res["skipped_enrolled"][0]["serial"], "SER_ENROLLED1")
            node_ids = [r["node_id"] for r in res["results"]]
            self.assertEqual(node_ids, ["usb2", "usb3"])
            # Check aligned /30 subnets in dry-run previews
            self.assertEqual(res["results"][0]["result"]["stages"]["stage1_discovery"]["slot"]["phone_ip"], "10.77.2.2")
            self.assertEqual(res["results"][1]["result"]["stages"]["stage1_discovery"]["slot"]["phone_ip"], "10.77.3.2")

    def test_run_onboard_all_rejects_incompatible_flags_and_handles_partial_failure(self) -> None:
        from phonecluster.onboard import OnboardOptions, run_onboard_all

        for bad_kwargs in (
            {"mode": "wifi"},
            {"serial": "SER12345"},
            {"node_id": "usb2"},
            {"repair": "usb1"},
            {"upgrade_tier2": "usb1"},
            {"wifi_host": "192.168.1.55"},
        ):
            with self.assertRaises(ValueError):
                run_onboard_all(OnboardOptions(**bad_kwargs))

        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cluster.json"
            cfg = ClusterConfig(
                cluster_name="partial-lab",
                auth_token="tok-part-0123456789abcdef",
                nodes=[NodeConfig(id="node0", host="192.168.1.200", role="master", auth_token="tok-part-0123456789abcdef")],
            )
            save_config(cfg, cfg_path)
            ready = [
                {"serial": "SER_FAIL1", "state": "device", "model": "BadPhone"},
                {"serial": "SER_OK2", "state": "device", "model": "GoodPhone"},
            ]

            def fake_run(dev_opts, **_kw):
                if dev_opts.serial == "SER_FAIL1":
                    raise ValueError("cable dropped")
                return {"ok": True, "node_id": "usb1", "tier": 1}

            with mock.patch("phonecluster.android_helpers.adb_list_devices", return_value=ready), \
                 mock.patch("phonecluster.onboard.run_onboard", side_effect=fake_run):
                res = run_onboard_all(OnboardOptions(mode="usb", config_path=cfg_path))
            self.assertFalse(res["ok"])
            self.assertEqual(res["total"], 2)
            self.assertEqual(res["succeeded"], 1)
            self.assertEqual(res["failed"], 1)
            self.assertIn("cable dropped", res["results"][0]["error"])
            self.assertTrue(res["results"][1]["ok"])

    def test_cli_onboard_wires_input_fn_on_tty_and_dispatches_all_flag(self) -> None:
        import io
        from contextlib import redirect_stdout
        from phonecluster.cli import main as cli_main

        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cluster.json"
            cfg = ClusterConfig(
                cluster_name="cli-multi-lab",
                auth_token="tok-clim-0123456789abcdef",
                nodes=[NodeConfig(id="node0", host="192.168.1.200", role="master", auth_token="tok-clim-0123456789abcdef")],
            )
            save_config(cfg, cfg_path)

            # 1. Interactive TTY -> input_fn is passed
            seen_kwargs: list[dict[str, object]] = []

            def capture_onboard(_opts, **kw):
                seen_kwargs.append(kw)
                return {"ok": True, "dry_run": True, "mode": "usb", "node_id": "usb1", "tier": 1}

            buf = io.StringIO()
            with mock.patch("phonecluster.cli._stdin_is_tty", return_value=True), \
                 mock.patch("phonecluster.onboard.run_onboard", side_effect=capture_onboard):
                with redirect_stdout(buf):
                    rc = cli_main(["--config", str(cfg_path), "onboard", "usb", "--dry-run"])
            self.assertEqual(rc, 0)
            self.assertIs(seen_kwargs[0]["input_fn"], input)

            # 2. --non-interactive -> input_fn is None
            seen_kwargs.clear()
            buf = io.StringIO()
            with mock.patch("phonecluster.cli._stdin_is_tty", return_value=True), \
                 mock.patch("phonecluster.onboard.run_onboard", side_effect=capture_onboard):
                with redirect_stdout(buf):
                    rc2 = cli_main(["--config", str(cfg_path), "onboard", "usb", "--non-interactive", "--dry-run"])
            self.assertEqual(rc2, 0)
            self.assertIsNone(seen_kwargs[0]["input_fn"])

            # 3. --all dispatches to run_onboard_all cleanly
            buf = io.StringIO()
            fake_all = {
                "ok": True,
                "all_mode": True,
                "dry_run": True,
                "total": 2,
                "succeeded": 2,
                "failed": 0,
                "skipped_enrolled": [{"serial": "SER1", "node_id": "usb1", "model": "Redmi"}],
                "results": [
                    {"serial": "SER2", "model": "Pixel", "node_id": "usb2", "ok": True, "error": ""},
                    {"serial": "SER3", "model": "Moto", "node_id": "usb3", "ok": True, "error": ""},
                ],
            }
            with mock.patch("phonecluster.onboard.run_onboard_all", return_value=fake_all) as m_all:
                with redirect_stdout(buf):
                    rc3 = cli_main(["--config", str(cfg_path), "onboard", "usb", "--all", "--dry-run", "--json"])
            self.assertEqual(rc3, 0)
            self.assertTrue(m_all.called)
            parsed = json.loads(buf.getvalue())
            self.assertTrue(parsed["all_mode"])
            self.assertEqual(parsed["succeeded"], 2)


if __name__ == "__main__":
    unittest.main()
