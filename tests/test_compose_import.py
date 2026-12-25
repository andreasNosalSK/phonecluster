"""`pc apps import <docker-compose.yml>`: the stdlib compose reader and the service -> profile converter."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import textwrap
import unittest
from pathlib import Path

from phonecluster.apps import AppCatalog, validate_profile
from phonecluster.compose_import import (
    ComposeError,
    convert_compose_service,
    looks_like_compose,
    parse_compose,
    write_imported_profile,
)


def _compose(text: str) -> dict:
    return parse_compose(textwrap.dedent(text))


class _TmpApps(unittest.TestCase):
    """A throwaway apps/ folder, so port picks and writes never touch the real catalog."""

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.apps = Path(self._td.name)
        (self.apps / "custom").mkdir()
        # one catalog app already uses 8100 and 3000
        (self.apps / "taken.json").write_text(json.dumps({
            "name": "taken", "type": "app", "ports": [{"proto": "tcp", "internal": 80, "expose": 8100},
                                                      {"proto": "tcp", "internal": 3000, "expose": 3000}],
        }))

    def tearDown(self) -> None:
        self._td.cleanup()

    def convert(self, text: str, **kw):
        return convert_compose_service(_compose(text), apps_dir=self.apps, **kw)


class TestComposeReader(unittest.TestCase):
    def test_common_yaml_subset(self) -> None:
        data = _compose("""
            # top comment
            name: demo
            services:
              web:
                image: "nginx:1.27"   # trailing comment
                command: ["nginx", "-g", 'daemon off;']
                environment:
                  - A=1
                  - B=two words # not part of the value
                  - URL=http://x/#anchor
                ports: [ "8080:80", 443 ]
                healthcheck:
                  test: |
                    curl -f http://localhost/ ||
                    exit 1
                deploy:
                  resources:
                    limits: {memory: 256M, cpus: "0.5"}
                volumes:
                  - type: bind
                    source: ./html
                    target: /usr/share/nginx/html
                    read_only: true
                enabled: yes
            """)
        web = data["services"]["web"]
        self.assertEqual(web["image"], "nginx:1.27")
        self.assertEqual(web["command"], ["nginx", "-g", "daemon off;"])
        self.assertEqual(web["environment"], ["A=1", "B=two words", "URL=http://x/#anchor"])
        self.assertEqual(web["ports"], ["8080:80", 443])
        self.assertEqual(web["healthcheck"]["test"], "curl -f http://localhost/ ||\nexit 1\n")
        self.assertEqual(web["deploy"]["resources"]["limits"], {"memory": "256M", "cpus": "0.5"})
        self.assertEqual(web["volumes"][0], {"type": "bind", "source": "./html", "target": "/usr/share/nginx/html", "read_only": True})
        self.assertIs(web["enabled"], True)

    def test_list_directly_under_key_at_same_indent(self) -> None:
        data = _compose("""
            services:
              app:
                image: alpine:3.21
                ports:
                - "8080:80"
                - "8443:443"
                user: "1000"
            """)
        self.assertEqual(data["services"]["app"]["ports"], ["8080:80", "8443:443"])
        self.assertEqual(data["services"]["app"]["user"], "1000")

    def test_json_compose_is_accepted(self) -> None:
        data = parse_compose('{"services": {"a": {"image": "redis:7.4", "ports": ["6379:6379"]}}}')
        self.assertEqual(data["services"]["a"]["image"], "redis:7.4")

    def test_unsupported_yaml_fails_with_a_line_number(self) -> None:
        cases = {
            "unknown alias": "services:\n  a:\n    <<: *common\n    image: a:1\n",
            "tag": "services:\n  a:\n    image: !secret a\n",
            "tab": "services:\n\ta:\n\t\timage: a:1\n",
            "two documents": "services:\n  a:\n    image: a:1\n---\nservices: {}\n",
            "unterminated quote": 'services:\n  a:\n    image: "a:1\n',
            "bad indentation": "services:\n  a:\n    image: a:1\n      oops: 1\n",
        }
        for label, text in cases.items():
            with self.subTest(label), self.assertRaises(ComposeError) as cm:
                parse_compose(text)
            self.assertRegex(str(cm.exception), r"line \d+|tabs|document|services")

    def test_not_a_compose_file(self) -> None:
        with self.assertRaises(ComposeError):
            parse_compose("version: '3'\nnetworks: {}\n")
        self.assertTrue(looks_like_compose(Path("docker-compose.yml"), ""))
        self.assertTrue(looks_like_compose(Path("c.json"), '{"services": {"a": {}}}'))
        self.assertFalse(looks_like_compose(Path("p.json"), '{"name": "x", "adapters": {}}'))
        self.assertFalse(looks_like_compose(Path("s.json"), '{"type": "stack", "services": []}'))


class TestRealWorldCompose(_TmpApps):
    WORDPRESS = """
        services:
          db:
            image: mariadb:11.4
            command: '--default-authentication-plugin=mysql_native_password'
            volumes:
              - db_data:/var/lib/mysql
            restart: always
            environment:
              - MYSQL_ROOT_PASSWORD=somewordpress
              - MYSQL_DATABASE=wordpress
              - MYSQL_USER=wordpress
              - MYSQL_PASSWORD=wordpress
            expose:
              - 3306
          wordpress:
            image: wordpress:latest
            depends_on: [db]
            ports:
              - "80:80"
            environment:
              WORDPRESS_DB_HOST: db
              WORDPRESS_DB_USER: wordpress
              WORDPRESS_DB_PASSWORD: wordpress
              WORDPRESS_DB_NAME: wordpress
        volumes:
          db_data: {}
        """

    def test_wordpress_and_mariadb_share_the_generated_db_password(self) -> None:
        with self.assertRaises(ComposeError):  # two services: must pick one
            self.convert(self.WORDPRESS)
        db = self.convert(self.WORDPRESS, service="db")
        wp = self.convert(self.WORDPRESS, service="wordpress")
        self.assertEqual(db["profile"]["env_defaults"]["MYSQL_PASSWORD"], wp["profile"]["env_defaults"]["WORDPRESS_DB_PASSWORD"])
        self.assertRegex(db["profile"]["env_defaults"]["MYSQL_PASSWORD"], r"^\{\{secret:compose-[0-9a-f]{12}\}\}$")
        self.assertEqual(db["profile"]["env_defaults"]["MYSQL_ROOT_PASSWORD"], "{{secret:db-mysql-root-password}}")
        self.assertEqual(db["profile"]["env_defaults"]["MYSQL_USER"], "wordpress")  # user names stay
        self.assertNotIn("somewordpress", json.dumps(db["profile"]))
        # expose: 3306 is published so apps on other phones reach it; 8100 is taken, so 8101
        self.assertEqual(db["profile"]["ports"], [{"proto": "tcp", "internal": 3306, "expose": 8101}])
        self.assertEqual(db["profile"]["adapters"]["tier3_docker"]["mounts"], [{"subpath": "db_data", "container": "/var/lib/mysql"}])
        self.assertEqual(db["profile"]["adapters"]["tier3_docker"]["command"], ["--default-authentication-plugin=mysql_native_password"])
        # wordpress: port 80 is below 1024 -> a free high port; :latest warned; 'db' host noted
        self.assertEqual(wp["profile"]["ports"][0]["internal"], 80)
        self.assertGreaterEqual(wp["profile"]["ports"][0]["expose"], 8101)
        self.assertFalse(wp["pinned"])
        self.assertTrue(any(":latest" in w for w in wp["warnings"]))
        self.assertTrue(any("'db' is a compose service name" in n for n in wp["notes"]))
        with self.assertRaises(ComposeError):
            write_imported_profile(wp, apps_dir=self.apps)
        path = write_imported_profile(wp, apps_dir=self.apps, allow_latest=True)
        self.assertEqual(path, self.apps / "custom" / "wordpress.json")

    def test_gitea_rootless_user_bind_mounts_and_timezone(self) -> None:
        res = self.convert("""
            services:
              server:
                image: docker.gitea.com/gitea:1.25.2-rootless
                environment:
                  - GITEA__security__SECRET_KEY=changeme
                  - GITEA__security__INSTALL_LOCK=true
                user: "1000:1000"
                volumes:
                  - ./data:/var/lib/gitea
                  - ./config:/etc/gitea
                  - /etc/timezone:/etc/timezone:ro
                  - /etc/localtime:/etc/localtime:ro
                ports:
                  - "3000:3000"
                  - "2222:2222"
            """, name="gitea")
        dk = res["profile"]["adapters"]["tier3_docker"]
        self.assertTrue(dk["run_as_worker_user"])
        self.assertEqual(dk["cap_drop"], ["ALL"])
        self.assertTrue(dk["no_new_privileges"])
        self.assertEqual(dk["mounts"], [{"subpath": "data", "container": "/var/lib/gitea"},
                                        {"subpath": "config", "container": "/etc/gitea"}])
        self.assertEqual(res["profile"]["env_defaults"]["GITEA__security__SECRET_KEY"], "{{secret:gitea-gitea-security-secret-key}}")
        self.assertEqual(res["profile"]["env_defaults"]["GITEA__security__INSTALL_LOCK"], "true")
        ports = {p["internal"]: p["expose"] for p in res["profile"]["ports"]}
        self.assertNotEqual(ports[3000], 3000)  # 3000 is taken in this catalog
        self.assertEqual(ports[2222], 2222)
        self.assertTrue(any("TZ" in n for n in res["notes"]))
        self.assertTrue(res["pinned"])

    def test_long_syntax_ports_and_volumes_absolute_host_path(self) -> None:
        res = self.convert("""
            services:
              vaultwarden:
                image: vaultwarden/server:1.34.3
                environment:
                  ADMIN_TOKEN: ${ADMIN_TOKEN}
                  SIGNUPS_ALLOWED: "false"
                  DOMAIN: ${DOMAIN:-https://vault.lan}
                ports:
                  - target: 80
                    published: 8222
                    protocol: tcp
                volumes:
                  - type: bind
                    source: /srv/vaultwarden
                    target: /data
                deploy:
                  resources:
                    limits:
                      memory: 512M
            """)
        prof = res["profile"]
        self.assertEqual(prof["ports"], [{"proto": "tcp", "internal": 80, "expose": 8222}])
        self.assertEqual(prof["adapters"]["tier3_docker"]["mounts"], [{"subpath": "vaultwarden", "container": "/data"}])
        self.assertNotIn("/srv", json.dumps(prof["adapters"]))  # never an absolute host path
        self.assertTrue(any("/srv/vaultwarden" in w for w in res["warnings"]))
        self.assertEqual(prof["env_defaults"]["ADMIN_TOKEN"], "{{secret:vaultwarden-admin-token}}")
        self.assertEqual(prof["env_defaults"]["SIGNUPS_ALLOWED"], "false")
        self.assertEqual(prof["env_defaults"]["DOMAIN"], "https://vault.lan")  # ${VAR:-default}
        self.assertEqual(prof["max_ram_mb"], 512)

    def test_pihole_needs_net_admin_and_is_refused_with_the_reason(self) -> None:
        with self.assertRaises(ComposeError) as cm:
            self.convert("""
                services:
                  pihole:
                    image: pihole/pihole:2025.11.0
                    ports: ["53:53/tcp", "53:53/udp", "8081:80/tcp"]
                    cap_add: [NET_ADMIN]
                    environment:
                      FTLCONF_webserver_api_password: correct horse
                """)
        self.assertIn("cap_add: NET_ADMIN", str(cm.exception))

    def test_udp_and_tcp_on_one_port_share_the_published_port(self) -> None:
        res = self.convert("""
            services:
              dns:
                image: mvance/unbound:1.22.0
                ports: ["5335:53/tcp", "5335:53/udp"]
            """)
        self.assertEqual(sorted((p["proto"], p["expose"]) for p in res["profile"]["ports"]), [("tcp", 5335), ("udp", 5335)])

    def test_hard_blocked_options_are_all_listed(self) -> None:
        with self.assertRaises(ComposeError) as cm:
            self.convert("""
                services:
                  homeassistant:
                    image: ghcr.io/home-assistant/home-assistant:2025.11.3
                    privileged: true
                    network_mode: host
                    pid: host
                    devices:
                      - /dev/ttyUSB0:/dev/ttyUSB0
                    security_opt: [apparmor:unconfined]
                    volumes:
                      - /var/run/docker.sock:/var/run/docker.sock
                      - /proc:/host/proc:ro
                """)
        msg = str(cm.exception)
        for needle in ("privileged", "devices", "pid: host", "security_opt", "docker.sock", "/proc"):
            self.assertIn(needle, msg)

    def test_build_entrypoint_and_command(self) -> None:
        with self.assertRaises(ComposeError) as cm:
            self.convert("services:\n  app:\n    build: .\n")
        self.assertIn("build", str(cm.exception))
        res = self.convert("""
            services:
              worker:
                image: python:3.13-slim
                entrypoint: ["python3", "-u"]
                command: worker.py --verbose
                read_only: true
                tmpfs: [/tmp]
            """)
        dk = res["profile"]["adapters"]["tier3_docker"]
        self.assertEqual(dk["entrypoint"], "python3")
        self.assertEqual(dk["command"], ["-u", "worker.py", "--verbose"])
        self.assertTrue(dk["read_only"])
        self.assertEqual(dk["tmpfs"], ["/tmp"])
        self.assertEqual(res["profile"]["ports"], [])

    def test_written_profile_loads_from_the_catalog(self) -> None:
        res = self.convert("services:\n  kuma:\n    image: louislam/uptime-kuma:2.0.2\n    ports: ['3001:3001']\n"
                           "    volumes: ['kuma:/app/data']\n")
        path = write_imported_profile(res, apps_dir=self.apps)
        with self.assertRaises(FileExistsError):
            write_imported_profile(res, apps_dir=self.apps)
        loaded = AppCatalog(apps_dir=self.apps).get_profile("kuma")
        self.assertEqual(loaded["source"], "custom")
        self.assertEqual(validate_profile(json.loads(path.read_text()))["name"], "kuma")


class TestImportCli(unittest.TestCase):
    def _run(self, *argv: str) -> tuple[int, str, str]:
        from phonecluster import cli

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(list(argv))
            except SystemExit as exc:
                rc = int(exc.code or 0)
        return rc, out.getvalue(), err.getvalue()

    def test_preview_by_default_and_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "docker-compose.yml"
            f.write_text("services:\n  notes:\n    image: ghcr.io/usememos/memos:0.25.2\n    ports: ['5230:5230']\n"
                         "    environment:\n      MEMOS_SECRET: hunter2\n")
            rc, out, _ = self._run("apps", "import", str(f))
            self.assertEqual(rc, 0)
            self.assertIn("Preview only", out)
            self.assertIn("MEMOS_SECRET -> {{secret:notes-memos-secret}}", out)
            self.assertNotIn("hunter2", out)
            self.assertFalse((Path(__file__).resolve().parents[1] / "apps" / "custom" / "notes.json").exists())
            rc, out, _ = self._run("apps", "import", str(f), "--json", "--name", "my-notes")
            data = json.loads(out)
            self.assertEqual((rc, data["name"], data["saved"]), (0, "my-notes", False))
            f.write_text("services:\n  bad:\n    image: x:1\n    privileged: true\n")
            rc, _, err = self._run("apps", "import", str(f))
            self.assertEqual(rc, 2)
            self.assertIn("privileged", err)


if __name__ == "__main__":
    unittest.main()
