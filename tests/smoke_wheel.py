"""Exercise the CLI in an installed wheel or an extracted Debian package."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import threading
import urllib.request
from unittest.mock import patch


def check_package(command, bin_dir, *, wheel=False):
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp)
        ssh = dest / "ssh"
        ssh.write_text(
            "#!/bin/sh\n"
            'case "$*" in\n'
            '  *"tar -xf "*) cat > "$PC_WHEEL_SMOKE_ARCHIVE" ;;\n'
            "  *) cat >/dev/null ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        ssh.chmod(0o755)
        archive = dest / "payload.tar"
        config = dest / "cluster.json"
        env = dict(os.environ, PATH=f"{dest}:{bin_dir}:{os.environ['PATH']}",
                   PC_WHEEL_SMOKE_ARCHIVE=str(archive))
        env.pop("PYTHONPATH", None)
        # A fresh master can audit its installed catalog before creating any config.
        audit = subprocess.run([*command, "--config", config, "app", "check-digests", "--json"],
                               cwd=dest, env=env, capture_output=True, text=True, check=True, timeout=20)
        report = json.loads(audit.stdout)
        expected_images = {}
        for profile_path in (Path(__file__).resolve().parents[1] / "apps").glob("*.json"):
            profile = json.loads(profile_path.read_text(encoding="utf-8"))
            adapter = profile.get("adapters", {}).get("tier3_docker")
            if adapter:
                expected_images[profile_path.name] = adapter["image"]
        images = {row["file"]: row["image"] for row in report["findings"]}
        if not expected_images or images != expected_images or report["parse_errors"]:
            raise RuntimeError("The installed catalog audit differs from the source catalog")

        subprocess.run([*command, "init-config", "--workers", "192.0.2.11", "-o", config],
                       cwd=dest, env=env, check=True)
        subprocess.run([*command, "--config", config, "sync", "--node-id", "node1"],
                       cwd=dest, env=env, check=True)
        required = ["phonecluster_cli.py", "phonecluster/cli.py", "scripts/03_sync_cluster.sh",
                    "apps/wyoming-piper.json", "scripts/apps/install_adguard.sh"]
        if wheel:
            required.extend(["examples/sample_job.py", "examples/go2rtc/go2rtc.example.yaml",
                             "examples/nodered/mechatronics_plc_and_printlab_flows.json",
                             "examples/pipelines/printfarm_health_and_air_audit.json",
                             "examples/prometheus/prometheus.example.yml"])
        with tarfile.open(archive) as tar:
            for member in required:
                if not tar.getmember(member).isfile():
                    raise RuntimeError(f"Missing file in worker payload: {member}")
        if wheel:
            subprocess.run(
                [bin_dir / "python", Path(__file__).resolve(), "--check-workload-helper", config],
                cwd=dest, env=env, check=True, timeout=10,
            )


def check_workload_helper(config):
    from phonecluster.config import load_config
    from phonecluster.dashboard import DashboardHTTPServer
    from phonecluster.master import MasterController

    ctrl = MasterController(load_config(config))
    with DashboardHTTPServer(("127.0.0.1", 0), ctrl, enable_pairing_beacon=False) as dash:
        thread = threading.Thread(target=dash.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        try:
            port = dash.server_address[1]
            request = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/workloads/action",
                data=b'{"action":"distcc-stop"}',
                headers={"Authorization": "Bearer " + ctrl.config.auth_token, "Content-Type": "application/json"},
            )
            with patch.object(ctrl, "run_single", return_value=[]) as run:
                with urllib.request.urlopen(request, timeout=3) as reply:
                    assert json.load(reply)["action"] == "distcc-stop"
                spec = run.call_args.args[0]
                assert spec.script_name == "05_workload_helpers.sh"
                assert "distcc-stop)" in spec.script_content
                assert spec.command is None
        finally:
            dash.shutdown()
            thread.join(timeout=2)


if __name__ == "__main__":
    if sys.argv[1] == "--check-workload-helper":
        check_workload_helper(sys.argv[2])
    elif sys.argv[1] == "--deb-root":
        # The installed /usr/local/bin/pc runs python3 /opt/phonecluster/phonecluster_cli.py.
        script = Path(sys.argv[2]).resolve() / "opt/phonecluster/phonecluster_cli.py"
        check_package([sys.executable, script], Path(sys.executable).parent)
    else:
        pc = Path(sys.argv[1]).resolve()
        check_package([pc], pc.parent, wheel=True)
