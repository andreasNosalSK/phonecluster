"""Tests verifying template updates for Claude's secure-by-default commits (MQTT auth,
generated app credentials, Tuya bearer token, pinned worker TLS) plus all new Print-Farm,
Mechatronics, Embedded/FRI UNIZA, Electrical & Observability usage templates.
"""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

from phonecluster.apps import AppCatalog, validate_profile
from phonecluster.appsecrets import LEGACY_DEFAULT_PASSWORDS, derive_app_secret, describe_app_credentials
from phonecluster.config import ClusterConfig
from phonecluster.dashboard import DASHBOARD_HTML

REPO_ROOT = Path(__file__).resolve().parent.parent
APPS_DIR = REPO_ROOT / "apps"
EXAMPLES_DIR = REPO_ROOT / "examples"
PIPELINES_DIR = EXAMPLES_DIR / "pipelines"
ESP32_DIR = EXAMPLES_DIR / "esp32"
HA_DIR = EXAMPLES_DIR / "homeassistant"
NODERED_DIR = EXAMPLES_DIR / "nodered"
GO2RTC_DIR = EXAMPLES_DIR / "go2rtc"
PROM_DIR = EXAMPLES_DIR / "prometheus"
SIM_DIR = EXAMPLES_DIR / "simulations"


class TestUpdatedAndNewUsageTemplates(unittest.TestCase):
    def test_dashboard_and_docs_mqtt_templates_include_authenticated_login_flags(self) -> None:
        # Dashboard Visual Pipeline Builder `mqtt` + new Print Farm & Mechatronics templates must pass MQTT auth flags
        self.assertIn('option value="printfarm"', DASHBOARD_HTML)
        self.assertIn('option value="mechatronics"', DASHBOARD_HTML)
        self.assertIn('option value="embedded"', DASHBOARD_HTML)
        self.assertIn('option value="security_tls"', DASHBOARD_HTML)
        self.assertIn('option value="pid_tuning"', DASHBOARD_HTML)
        self.assertIn('option value="enclosure_sim"', DASHBOARD_HTML)
        self.assertIn("PHONECLUSTER_MQTT_PASSWORD:+-u", DASHBOARD_HTML)
        self.assertIn("+ MQTT Auth Flags", DASHBOARD_HTML)

        # Every `mosquitto_pub` invocation inside DASHBOARD_HTML JS starter templates must include auth flags
        for ln in DASHBOARD_HTML.splitlines():
            if "mosquitto_pub -h" in ln:
                self.assertIn("PHONECLUSTER_MQTT_PASSWORD", ln, f"Unauthenticated mosquitto_pub in dashboard: {ln}")

        workloads_md = (REPO_ROOT / "docs" / "WORKLOADS.md").read_text(encoding="utf-8")
        for ln in workloads_md.splitlines():
            if "mosquitto_pub -h" in ln:
                self.assertIn("PHONECLUSTER_MQTT_PASSWORD", ln, f"Unauthenticated mosquitto_pub in WORKLOADS.md: {ln}")

    def test_example_cluster_configs_parse_with_tls_and_dual_plane_blocks(self) -> None:
        for fname in ("mixed_cluster.example.json", "ubuntu_touch_docker_cluster.example.json"):
            raw = json.loads((EXAMPLES_DIR / fname).read_text(encoding="utf-8"))
            cfg = ClusterConfig.from_dict(raw)
            self.assertGreaterEqual(cfg.safety.pause_running_at_c, cfg.safety.max_temp_c)
            self.assertIn("network", raw)
            self.assertIn("require_worker_tls", raw["network"])
            self.assertIn("llama_rpc_clients", raw["network"])
            self.assertIn("transport", raw)

    def test_new_stacks_and_nodered_shared_generated_credentials(self) -> None:
        key = "a" * 64
        cat = AppCatalog(apps_dir=APPS_DIR, custom_dir=APPS_DIR / "custom")
        all_profs = {p["name"]: p for p in cat.list_profiles()}

        for stack_name, expected_cat, expected_apps in (
            (
                "mechatronics-robotics-lab-stack",
                "engineering",
                ["mosquitto", "nodered-plc-lab", "vibration-fft-analyzer", "ros2-foxglove-edge"],
            ),
            (
                "electrical-embedded-lab-stack",
                "engineering",
                ["mosquitto", "dsp-signal-workbench", "canbus-automotive-lab", "engineering-jupyter-lab"],
            ),
        ):
            prof = validate_profile(json.loads((APPS_DIR / f"{stack_name}.json").read_text(encoding="utf-8")))
            self.assertEqual(prof["type"], "stack")
            self.assertEqual(prof["category"], expected_cat)
            self.assertEqual([s["app"] for s in prof["services"]], expected_apps)
            for app_name in expected_apps:
                self.assertIn(app_name, all_profs)

        # Node-RED PLC shares MQTT login and Tuya bridge token with Mosquitto & Air Hub
        nodered = validate_profile(json.loads((APPS_DIR / "nodered-plc-lab.json").read_text(encoding="utf-8")))
        creds = describe_app_credentials(nodered, key)
        self.assertEqual(creds["MQTT_USERNAME"], "phonecluster")
        self.assertEqual(creds["MQTT_PASSWORD"], derive_app_secret(key, "mqtt"))
        self.assertEqual(creds["TUYA_BRIDGE_TOKEN"], derive_app_secret(key, "tuya-bridge"))

    def test_all_cross_tier_pipeline_templates_valid_and_authenticated(self) -> None:
        pipeline_files = [EXAMPLES_DIR / "cross_tier_pipeline.json", *sorted(PIPELINES_DIR.glob("*.json"))]
        self.assertGreaterEqual(len(pipeline_files), 6)
        valid_targets = {"auto", "all", "tier:1", "tier:2", "tier:3"}
        for pf in pipeline_files:
            data = json.loads(pf.read_text(encoding="utf-8"))
            self.assertTrue(data.get("name"), pf.name)
            self.assertIsInstance(data.get("steps"), list)
            self.assertGreaterEqual(len(data["steps"]), 2, pf.name)
            for step in data["steps"]:
                self.assertIn(step.get("target"), valid_targets, f"Unexpected target in {pf.name}")
                cmd = str(step.get("command") or "")
                self.assertTrue(cmd.strip(), pf.name)
                if "mosquitto_pub" in cmd:
                    self.assertIn("PHONECLUSTER_MQTT_PASSWORD", cmd, f"{pf.name} missing MQTT auth flags")
                for legacy in LEGACY_DEFAULT_PASSWORDS:
                    self.assertNotIn(legacy, cmd, pf.name)

    def test_nodered_esphome_ha_go2rtc_and_prometheus_templates(self) -> None:
        # 1. Node-RED importable PLC & Print-Lab flow JSON
        nr_raw = (NODERED_DIR / "mechatronics_plc_and_printlab_flows.json").read_text(encoding="utf-8")
        nr_nodes = json.loads(nr_raw)
        self.assertIsInstance(nr_nodes, list)
        self.assertGreaterEqual(len(nr_nodes), 10)
        self.assertIn("${MQTT_USERNAME}", nr_raw)
        self.assertIn("${MQTT_PASSWORD}", nr_raw)
        self.assertIn("TUYA_BRIDGE_TOKEN", nr_raw)
        self.assertIn("Authorization", nr_raw)

        # 2. New ESPHome hardware templates (generic, auth MQTT, discovery: false, 8.5dB, finite JSON null)
        for fname in (
            "esphome_filament_dryer_and_enclosure.yaml",
            "esphome_adxl345_vibration_node.yaml",
        ):
            txt = (ESP32_DIR / fname).read_text(encoding="utf-8")
            self.assertIn("pc apps credentials mosquitto", txt, fname)
            self.assertIn("discovery: false", txt, fname)
            self.assertIn("output_power: 8.5dB", txt, fname)
            self.assertIn("std::isfinite", txt, fname)
            non_comments = "\n".join(l for l in txt.splitlines() if not l.lstrip().startswith("#"))
            self.assertNotIn("device_class: gas", non_comments, fname)

        # 3. Home Assistant bridge & Lovelace templates
        ha_auto = (HA_DIR / "printlab_bridge_automations.yaml").read_text(encoding="utf-8")
        self.assertIn("pc apps credentials mosquitto", ha_auto)
        self.assertIn("TUYA_BRIDGE_TOKEN", ha_auto)
        ha_dash = (HA_DIR / "printlab_lovelace_dashboard.yaml").read_text(encoding="utf-8")
        self.assertIn("sensor.phonecluster_aq_hcho_ppb", ha_dash)
        self.assertIn("fan.phonecluster_aq_exhaust", ha_dash)
        self.assertIn("pc apps credentials mosquitto", ha_dash)

        # 4. go2rtc & Prometheus example configs
        g2 = (GO2RTC_DIR / "go2rtc.example.yaml").read_text(encoding="utf-8")
        self.assertIn(":1984", g2)
        self.assertIn("/api/frame.jpeg?src=printer1", g2)
        prom = (PROM_DIR / "prometheus.example.yml").read_text(encoding="utf-8")
        self.assertIn("metrics_path: \"/metrics\"", prom)
        self.assertIn("8182", prom)

    def test_new_pure_python_simulation_templates_run_and_validate_inputs(self) -> None:
        # 1. Mechatronics PID motor tuning sweep
        p_pid = subprocess.run(
            [
                sys.executable,
                str(SIM_DIR / "pid_motor_tuning_sweep.py"),
                "--kp",
                "8.0",
                "--ki",
                "0.5",
                "--kd",
                "0.6",
            ],
            capture_output=True,
            text=True,
            timeout=180,
        )
        self.assertEqual(p_pid.returncode, 0, p_pid.stderr)
        pid_out = json.loads(p_pid.stdout)
        self.assertTrue(pid_out["metrics"]["settled"])
        self.assertLess(pid_out["metrics"]["steady_state_error"], 0.02)
        self.assertGreater(pid_out["metrics"]["itae"], 0.0)

        # Invalid negative inertia rejected
        p_pid_bad = subprocess.run(
            [sys.executable, str(SIM_DIR / "pid_motor_tuning_sweep.py"), "--inertia", "-1.0"],
            capture_output=True,
            text=True,
            timeout=180,
        )
        self.assertNotEqual(p_pid_bad.returncode, 0)

        # 2. Print-Farm enclosure thermal & VOC purge mass-balance sweep
        p_lo = subprocess.run(
            [sys.executable, str(SIM_DIR / "thermal_enclosure_pid_sim.py"), "--exhaust-cfm", "10", "--voc-mg-hr", "120"],
            capture_output=True,
            text=True,
            timeout=180,
        )
        p_hi = subprocess.run(
            [sys.executable, str(SIM_DIR / "thermal_enclosure_pid_sim.py"), "--exhaust-cfm", "40", "--voc-mg-hr", "120"],
            capture_output=True,
            text=True,
            timeout=180,
        )
        self.assertEqual(p_lo.returncode, 0, p_lo.stderr)
        self.assertEqual(p_hi.returncode, 0, p_hi.stderr)
        lo = json.loads(p_lo.stdout)["metrics"]
        hi = json.loads(p_hi.stdout)["metrics"]
        # Higher exhaust CFM yields lower steady-state VOC and faster purge time
        self.assertLess(hi["steady_voc_mg_m3"], lo["steady_voc_mg_m3"])
        self.assertLess(hi["purge_to_safe_min"], lo["purge_to_safe_min"])

        # Invalid zero CFM rejected
        p_enc_bad = subprocess.run(
            [sys.executable, str(SIM_DIR / "thermal_enclosure_pid_sim.py"), "--exhaust-cfm", "0"],
            capture_output=True,
            text=True,
            timeout=180,
        )
        self.assertNotEqual(p_enc_bad.returncode, 0)


if __name__ == "__main__":
    unittest.main()
