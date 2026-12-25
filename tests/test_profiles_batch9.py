"""The ninth December batch: new apps and templates, plus scrape targets for Prometheus."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from phonecluster.apps import AppCatalog, analyze_profile_security, validate_profile
from phonecluster.appsecrets import SECRET_REF_RE

APPS = Path(__file__).resolve().parents[1] / "apps"
LAN = ["127.0.0.1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

NEW_APPS: dict[str, str] = {  # app -> category
    "pigallery2": "media",
    "swingmusic": "media",
    "sabnzbd": "media",
    "calibre-web": "media",
    "tautulli": "media",
    "gimp": "media",
    "siyuan": "notes",
    "dokuwiki": "notes",
    "shiori": "notes",
    "commafeed": "notes",
    "fusion-rss": "notes",
    "wiki-go": "notes",
    "rsshub": "notes",
    "versitygw": "files",
    "psitransfer": "files",
    "transfer-sh": "files",
    "rclone-webdav": "files",
    "enclosed": "files",
    "papra": "office",
    "docuseal": "office",
    "wbo-whiteboard": "office",
    "plantuml": "office",
    "kanboard": "home",
    "super-productivity": "home",
    "tasks-md": "home",
    "babybuddy": "home",
    "ihatemoney": "home",
    "element-web": "home",
    "ergo-irc": "home",
    "beaver-habits": "home",
    "ezbookkeeping": "home",
    "wishlist": "home",
    "grocy": "home",
    "homer": "monitoring",
    "glance": "monitoring",
    "flame": "monitoring",
    "heimdall": "monitoring",
    "node-exporter": "monitoring",
    "snmp-exporter": "monitoring",
    "karma": "monitoring",
    "jaeger": "monitoring",
    "zipkin": "monitoring",
    "victoria-traces": "monitoring",
    "otel-collector": "monitoring",
    "pyroscope": "monitoring",
    "perses": "monitoring",
    "openobserve": "monitoring",
    "goatcounter": "monitoring",
    "liwan": "monitoring",
    "openhab": "smarthome",
    "domoticz": "smarthome",
    "keycloak": "network",
    "cowrie-honeypot": "network",
    "openbao": "network",
    "ddns-updater": "network",
    "sshwifty": "network",
    "ghost-blog": "dev",
    "jenkins": "dev",
    "wiremock": "dev",
    "directus": "dev",
    "prefect": "dev",
    "flipt": "dev",
    "moto-aws-mock": "dev",
    "azurite": "dev",
    "fake-gcs": "dev",
    "athens-goproxy": "dev",
    "reposilite": "dev",
    "rstudio": "engineering",
    "marimo": "engineering",
    "couchdb": "databases",
    "neo4j": "databases",
    "questdb": "databases",
    "timescaledb": "databases",
    "rqlite": "databases",
    "firebird": "databases",
    "mysql": "databases",
    "kafka": "databases",
    "kafka-ui": "databases",
    "activemq-artemis": "databases",
    "redisinsight": "databases",
    "pgweb": "databases",
    "dbgate": "databases",
    "sqlite-web": "databases",
    "phpmyadmin": "databases",
    "oxigraph": "databases",
    "localai": "ai",
    "big-agi": "ai",
    "nextchat": "ai",
    "lobe-chat": "ai",
    "sillytavern": "ai",
    "solr": "ai",
}
NEW_STACKS: dict[str, tuple[str, str]] = {  # template -> (category, apps)
    "family-photos-stack": ("media", "pigallery2 syncthing"),
    "usenet-media-stack": ("media", "sabnzbd sonarr radarr jellyfin"),
    "ebook-shelf-stack": ("media", "calibre-web calibre"),
    "comic-corner-stack": ("media", "komga kavita"),
    "music-server-stack": ("media", "swingmusic navidrome"),
    "podcast-audiobook-stack": ("media", "audiobookshelf pinchflat"),
    "photo-editing-stack": ("media", "gimp darktable mazanoke"),
    "music-automation-stack": ("media", "lidarr prowlarr transmission navidrome"),
    "plex-companion-stack": ("media", "tautulli jellyseerr ntfy-alerts"),
    "stream-studio-stack": ("media", "owncast kdenlive audacity"),
    "watch-tracker-stack": ("media", "yamtrack jellyfin"),
    "paper-free-home-stack": ("office", "papra docuseal stirling-pdf"),
    "diagram-desk-stack": ("office", "drawio excalidraw plantuml"),
    "teacher-desk-stack": ("office", "wbo-whiteboard etherpad excalidraw"),
    "small-office-stack": ("office", "nextcloud valkey paperless-ngx vaultwarden"),
    "pdf-workshop-stack": ("office", "stirling-pdf pdfding bentopdf"),
    "data-tables-stack": ("office", "nocodb grist"),
    "remote-desk-stack": ("office", "webtop-desktop firefox sshwifty"),
    "wiki-choice-stack": ("notes", "dokuwiki wikijs otterwiki"),
    "light-notes-stack": ("notes", "flatnotes linkding-bookmarks fusion-rss"),
    "news-desk-stack": ("notes", "rsshub commafeed readeck"),
    "bookmark-keeper-stack": ("notes", "shiori karakeep"),
    "zettelkasten-stack": ("notes", "siyuan trilium"),
    "markdown-files-stack": ("notes", "silverbullet tasks-md syncthing"),
    "obsidian-anywhere-stack": ("notes", "obsidian-livesync obsidian"),
    "class-notes-stack": ("notes", "hedgedoc excalidraw plantuml"),
    "offline-library-stack": ("notes", "kiwix-offline-wiki calibre-web"),
    "file-drop-stack": ("files", "pairdrop psitransfer"),
    "network-folder-stack": ("files", "rclone-webdav samba-share"),
    "s3-lab-stack": ("files", "versitygw seaweedfs"),
    "secure-share-stack": ("files", "enclosed privatebin gokapi"),
    "offsite-backup-stack": ("files", "duplicati versitygw"),
    "backup-lab-stack": ("files", "kopia restic-rest-server duplicati"),
    "cli-share-stack": ("files", "transfer-sh microbin"),
    "family-cloud-stack": ("files", "nextcloud vaultwarden syncthing"),
    "household-money-stack": ("home", "actual-budget ezbookkeeping wallos"),
    "flat-share-stack": ("home", "ihatemoney kitchenowl donetick"),
    "kitchen-stack": ("home", "grocy mealie kitchenowl"),
    "new-parents-stack": ("home", "babybuddy ntfy-alerts jellyfin"),
    "gift-planner-stack": ("home", "wishlist radicale"),
    "personal-goals-stack": ("home", "beaver-habits super-productivity vikunja"),
    "kanban-board-stack": ("home", "kanboard tasks-md"),
    "matrix-chat-stack": ("home", "matrix-conduit element-web"),
    "irc-corner-stack": ("home", "ergo-irc microbin"),
    "car-and-travel-stack": ("home", "lubelogger traccar owntracks-recorder"),
    "home-inventory-stack": ("home", "homebox grocy"),
    "digital-frame-stack": ("home", "magicmirror pigallery2"),
    "self-care-stack": ("home", "beaver-habits memos-notes"),
    "start-page-choice-stack": ("monitoring", "homer glance heimdall"),
    "bookmarks-portal-stack": ("monitoring", "flame uptime-kuma"),
    "phone-metrics-stack": ("monitoring", "node-exporter prometheus grafana"),
    "network-devices-stack": ("monitoring", "snmp-exporter prometheus grafana"),
    "alert-desk-stack": ("monitoring", "alertmanager karma ntfy-alerts"),
    "tracing-lab-stack": ("monitoring", "otel-collector victoria-traces grafana"),
    "trace-viewer-stack": ("monitoring", "jaeger zipkin"),
    "profiling-stack": ("monitoring", "pyroscope grafana"),
    "all-in-one-logs-stack": ("monitoring", "openobserve otel-collector"),
    "open-dashboards-stack": ("monitoring", "perses node-exporter prometheus"),
    "web-stats-stack": ("monitoring", "goatcounter liwan"),
    "website-watch-stack": ("monitoring", "changedetection gatus ntfy-alerts"),
    "victoria-full-stack": ("monitoring", "victoria-metrics victorialogs victoria-traces"),
    "uptime-duo-stack": ("monitoring", "uptime-kuma healthchecks"),
    "openhab-home-stack": ("smarthome", "mosquitto openhab"),
    "domoticz-home-stack": ("smarthome", "mosquitto domoticz zigbee2mqtt"),
    "smart-home-choice-stack": ("smarthome", "homeassistant openhab domoticz"),
    "voice-home-stack": ("smarthome", "homeassistant wyoming-piper wyoming-whisper"),
    "energy-history-stack": ("smarthome", "mosquitto timescaledb grafana"),
    "camera-watch-stack": ("smarthome", "mediamtx-cam-hub ntfy-alerts"),
    "sensor-node-stack": ("smarthome", "esphome-builder mosquitto influxdb"),
    "login-server-stack": ("network", "keycloak lldap"),
    "secret-keeper-stack": ("network", "vaultwarden openbao"),
    "security-lab-stack": ("network", "cowrie-honeypot victorialogs grafana"),
    "remote-access-stack": ("network", "sshwifty ddns-updater"),
    "dns-choice-stack": ("network", "adguard-home technitium-dns"),
    "home-domain-stack": ("network", "ddns-updater step-ca adguard-home"),
    "speed-history-stack": ("network", "speedtest-tracker myspeed librespeed"),
    "java-build-stack": ("dev", "jenkins reposilite devops-forgejo"),
    "package-cache-stack": ("dev", "athens-goproxy verdaccio pypiserver reposilite"),
    "api-workshop-stack": ("dev", "wiremock swagger-editor go-httpbin"),
    "cloud-mock-stack": ("dev", "moto-aws-mock azurite fake-gcs"),
    "blog-stack": ("dev", "ghost-blog goatcounter"),
    "headless-cms-stack": ("dev", "directus static-site"),
    "data-pipeline-stack": ("dev", "prefect postgres-db grafana"),
    "feature-flags-stack": ("dev", "flipt redis-cache whoami"),
    "backend-kit-stack": ("dev", "pocketbase mailpit it-tools"),
    "code-and-ci-stack": ("dev", "devops-forgejo woodpecker-agent docker-registry"),
    "python-course-stack": ("dev", "marimo code-server pypiserver"),
    "team-automation-stack": ("dev", "n8n prefect ntfy-alerts"),
    "mysql-admin-stack": ("databases", "mariadb-db phpmyadmin"),
    "kafka-lab-stack": ("databases", "kafka kafka-ui"),
    "messaging-lab-stack": ("databases", "rabbitmq activemq-artemis nats"),
    "timeseries-lab-stack": ("databases", "questdb timescaledb influxdb"),
    "postgres-tools-stack": ("databases", "postgres-db pgweb"),
    "redis-lab-stack": ("databases", "redis-cache redisinsight"),
    "graph-compare-stack": ("databases", "neo4j memgraph"),
    "semantic-web-stack": ("databases", "oxigraph marimo"),
    "sql-sampler-stack": ("databases", "mysql firebird postgres-db dbgate"),
    "sqlite-everywhere-stack": ("databases", "rqlite sqlite-web"),
    "document-db-stack": ("databases", "couchdb mongodb mongo-express"),
    "universal-db-client-stack": ("databases", "dbgate postgres-db mariadb-db mongodb"),
    "local-llm-choice-stack": ("ai", "localai nextchat"),
    "ollama-chat-choice-stack": ("ai", "ollama lobe-chat big-agi"),
    "story-ai-stack": ("ai", "ollama sillytavern"),
    "search-lab-stack": ("ai", "solr meilisearch typesense"),
    "statistics-lab-stack": ("engineering", "rstudio marimo postgres-db"),
    "data-science-stack": ("engineering", "engineering-jupyter-lab rstudio questdb"),
    "iot-course-stack": ("engineering", "mosquitto nodered-plc-lab timescaledb grafana"),
    "circuit-design-stack": ("engineering", "kicad spice-circuit-lab"),
    "chip-design-stack": ("engineering", "verilog-fpga-sim vhdl-fpga-lab"),
}
# Apps whose own first login is public: the notes must say so, because the phone's port is open to the whole network.
PUBLIC_DEFAULT_LOGIN = (
    "pigallery2",
    "calibre-web",
    "shiori",
    "wiki-go",
    "kanboard",
    "babybuddy",
    "grocy",
)


def _raw(name: str) -> dict:
    return json.loads((APPS / f"{name}.json").read_text(encoding="utf-8"))


class TestNewApps(unittest.TestCase):
    def test_valid_hardened_and_pinned(self) -> None:
        for name, category in NEW_APPS.items():
            with self.subTest(name):
                raw = _raw(name)
                self.assertEqual(raw["category"], category)
                self.assertLessEqual(len(raw["hardware_notes"]), 240)
                prof = validate_profile(raw)
                self.assertTrue(analyze_profile_security(raw)["valid"])
                self.assertEqual(prof["arches"], ["arm64", "amd64"])  # every one of them runs on phones
                dk = prof["adapters"]["tier3_docker"]
                self.assertRegex(dk["image"].rsplit(":", 1)[1], r"\d+[.-]\d+")
                self.assertTrue(dk["no_new_privileges"])
                self.assertLessEqual(set(dk.get("cap_add") or []), {"NET_BIND_SERVICE"})
                if dk["cap_drop"] == ["ALL"]:
                    self.assertTrue(dk["run_as_worker_user"])
                else:  # images whose own start-up needs root inside the container still lose the risky rights
                    self.assertLessEqual({"MKNOD", "NET_RAW", "SETFCAP", "SETPCAP", "SYS_CHROOT"}, set(dk["cap_drop"]))
                for port in prof["ports"]:
                    self.assertEqual(port["allow_from"], LAN)

    def test_logins_are_generated(self) -> None:
        for name in NEW_APPS:
            for key, value in _raw(name)["env_defaults"].items():
                if re.search(r"PASS|SECRET|TOKEN|_KEY$|ACCESS_CODE|^CODE$", key) and key not in ("ROOT_ACCESS_KEY", "HIDE_USER_API_KEY"):
                    with self.subTest(app=name, key=key):
                        self.assertTrue(SECRET_REF_RE.fullmatch(value), "must be a generated secret")

    def test_public_first_logins_are_announced(self) -> None:
        for name in PUBLIC_DEFAULT_LOGIN:
            with self.subTest(name):
                raw = _raw(name)
                self.assertIn("public login", raw["hardware_notes"])
                self.assertIs(raw["require_cluster_login"], True)

    def test_every_new_app_has_container_checks(self) -> None:
        import tests.container_apps as ca

        for name in NEW_APPS:
            self.assertIsNotNone(ca.SPECS[name].check, name)

    def test_prometheus_reads_the_phones_it_is_told_about(self) -> None:
        raw = _raw("prometheus")
        self.assertEqual(raw["env_defaults"], {"SCRAPE_TARGETS": "", "ALERTMANAGER_ADDRESS": ""})
        script = raw["adapters"]["tier3_docker"]["command"][1]
        self.assertIn("[ -f /config/prometheus.yml ] ||", script)  # never overwrites the owner's own configuration
        self.assertIn("SCRAPE_TARGETS", raw["hardware_notes"])

    def test_kafka_is_advertised_under_the_name_its_page_uses(self) -> None:
        kafka, page = _raw("kafka"), _raw("kafka-ui")
        address = page["env_defaults"]["KAFKA_CLUSTERS_0_BOOTSTRAPSERVERS"]
        self.assertIn(f"PLAINTEXT://{address}", kafka["env_defaults"]["KAFKA_ADVERTISED_LISTENERS"])
        self.assertEqual(int(address.rsplit(":", 1)[1]), kafka["ports"][0]["expose"])

    def test_cluster_addresses_point_at_real_ports(self) -> None:
        for name in NEW_APPS:
            for host, port in re.findall(r"([a-z0-9-]+)\.cluster:(\d+)", json.dumps(_raw(name))):
                with self.subTest(app=name, target=host):
                    self.assertIn(int(port), [p["expose"] for p in _raw(host)["ports"]])


class TestTemplates(unittest.TestCase):
    def test_new_templates(self) -> None:
        cat = AppCatalog()
        for name, (category, members) in NEW_STACKS.items():
            with self.subTest(name):
                raw = _raw(name)
                self.assertLessEqual(len(raw["hardware_notes"]), 240)
                self.assertTrue(analyze_profile_security(raw)["valid"])
                stack = cat.get_profile(name)
                self.assertEqual(stack["category"], category)
                self.assertEqual([s["app"] for s in stack["services"]], members.split())
                for member in members.split():
                    cat.get_profile(member)

    def test_no_two_templates_are_the_same(self) -> None:
        seen: dict[tuple[str, ...], str] = {}
        for path in sorted(APPS.glob("*.json")):
            raw = json.loads(path.read_text(encoding="utf-8"))
            if raw.get("type") == "stack":
                key = tuple(sorted(s["app"] for s in raw["services"]))
                self.assertNotIn(key, seen, f"{raw['name']} repeats {seen.get(key)}")
                seen[key] = raw["name"]


if __name__ == "__main__":
    unittest.main()
