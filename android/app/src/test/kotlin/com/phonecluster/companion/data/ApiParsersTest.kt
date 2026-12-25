package com.phonecluster.companion.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ApiParsersTest {

    @Test
    fun parsesSampleAgeHeaderStrictly() {
        assertEquals(0.412, ApiParsers.parseSampleAgeHeader("0.412")!!, 0.0001)
        assertEquals(3.5, ApiParsers.parseSampleAgeHeader("  3.50 ")!!, 0.0001)
        assertEquals(0.0, ApiParsers.parseSampleAgeHeader("0")!!, 0.0001)
        assertNull(ApiParsers.parseSampleAgeHeader(null))
        assertNull(ApiParsers.parseSampleAgeHeader(""))
        assertNull(ApiParsers.parseSampleAgeHeader("not-a-number"))
        assertNull(ApiParsers.parseSampleAgeHeader("-0.5"))
        assertNull(ApiParsers.parseSampleAgeHeader("NaN"))
        assertNull(ApiParsers.parseSampleAgeHeader("Infinity"))
    }

    @Test
    fun parsesLiveSnapshotWithMasterNestedHealthAndSampleAge() {
        val json = """
            {
              "summary": {
                "cluster_name": "Homelab Rack",
                "nodes_online": 2,
                "nodes_total": 3,
                "nodes_ready": 1,
                "total_cores": 16,
                "cluster_cpu_pct": 24.5,
                "cluster_ram_pct": 48.2,
                "mem_total_mb": 12288,
                "mem_available_mb": 6365,
                "avg_latency_ms": 12.4,
                "timestamp": 1766690000,
                "nodes": [
                  {
                    "id": "pixel-6",
                    "tier": 3,
                    "role": "worker",
                    "online": true,
                    "ready_for_jobs": true,
                    "health_unhealthy": false,
                    "host": "10.77.0.2",
                    "usb_host": "10.77.0.2",
                    "wifi_host": "192.168.1.52",
                    "cordoned": false,
                    "quarantined": false,
                    "no_battery": false,
                    "latency_ms": 8.2,
                    "transport": {"control_plane": "usb", "data_plane": "wifi", "has_dual_plane": true},
                    "health": {
                      "cpu_cores": 8,
                      "cpu_pct": 18.0,
                      "load_1m": 0.62,
                      "mem_total_mb": 8192,
                      "mem_used_mb": 3200,
                      "battery_pct": 78,
                      "temp_c": 33.4,
                      "has_battery": true,
                      "battery_status": "CHARGING"
                    }
                  },
                  {
                    "id": "moto-g",
                    "tier": 2,
                    "role": "worker",
                    "online": false,
                    "ready_for_jobs": false,
                    "health_unhealthy": true,
                    "error": "worker TLS mismatch",
                    "host": "192.168.1.53",
                    "wifi_host": "192.168.1.53",
                    "active_plane": "wifi",
                    "no_battery": true,
                    "cordoned": true,
                    "quarantined": false
                  },
                  {
                    "id": "spare-a12",
                    "tier": 1,
                    "role": "worker",
                    "online": false,
                    "ready_for_jobs": false,
                    "health_unhealthy": false,
                    "error": "connection refused",
                    "host": "192.168.1.54",
                    "cpu_count": 4,
                    "load_1m": 0.15,
                    "ram_used_mb": 512,
                    "ram_total_mb": 2048,
                    "battery_pct": 45,
                    "battery_temp_c": 29.0,
                    "has_battery": true
                  }
                ]
              }
            }
        """.trimIndent()

        val snap = ApiParsers.parseLiveSnapshot(json, sampleAgeHeader = "0.845")
        assertEquals("Homelab Rack", snap.clusterName)
        assertEquals(2, snap.nodesOnline)
        assertEquals(3, snap.nodesTotal)
        assertEquals(0.845, snap.sampleAgeSec!!, 0.0001)
        assertEquals(3, snap.nodes.size)

        val p6 = snap.nodes[0]
        assertEquals(PhoneHealthState.READY, p6.healthState)
        assertEquals("Ready", p6.statusLabel)
        assertEquals("usb", p6.activePlane)
        assertEquals(8, p6.cpuCount)
        assertEquals(3200, p6.ramUsedMb)
        assertEquals(8192, p6.ramTotalMb)
        assertEquals(78, p6.batteryPct)
        assertEquals(33.4, p6.batteryTempC!!, 0.01)
        assertTrue(p6.hasBattery)

        val moto = snap.nodes[1]
        assertEquals(PhoneHealthState.HEALTH_UNAVAILABLE, moto.healthState)
        assertEquals("Health unavailable", moto.statusLabel)
        assertEquals("wifi", moto.activePlane)
        assertTrue(moto.cordoned)
        assertTrue(moto.noBattery)

        val spare = snap.nodes[2]
        assertEquals(PhoneHealthState.OFFLINE, spare.healthState)
        assertEquals("Offline", spare.statusLabel)
        assertEquals(4, spare.cpuCount)
        assertEquals(512, spare.ramUsedMb)
        assertEquals(2048, spare.ramTotalMb)
    }

    @Test
    fun parsesAttentionItemsWithFixAndCommandFallback() {
        val json = """
            {
              "items": [
                {
                  "id": "login-off",
                  "severity": "warn",
                  "title": "Dashboard login is off",
                  "detail": "Anyone on LAN can view cluster status.",
                  "command": "pc dashboard-login on",
                  "tab": "settings"
                },
                {
                  "id": "vol-quota",
                  "severity": "bad",
                  "title": "jellyfin over disk quota",
                  "detail": "Using 1120 MB / 1000 MB",
                  "fix": "pc storage-audit --volumes"
                }
              ]
            }
        """.trimIndent()

        val items = ApiParsers.parseAttention(json)
        assertEquals(2, items.size)
        assertEquals("pc dashboard-login on", items[0].fix)
        assertEquals("warn", items[0].severity)
        assertEquals("pc storage-audit --volumes", items[1].fix)
        assertEquals("bad", items[1].severity)
    }

    @Test
    fun parsesCatalogProfiles() {
        val json = """
            {
              "count": 2,
              "profiles": [
                {
                  "name": "pihole",
                  "category": "networking",
                  "description": "Network-wide ad blocker",
                  "type": "app",
                  "min_ram_mb": 128,
                  "max_ram_mb": 512,
                  "preferred_tiers": [3, 2],
                  "arches": ["arm64", "amd64"],
                  "ports": [{"proto": "tcp", "internal": 80, "expose": 8053}],
                  "tags": ["dns", "adblock"]
                },
                {
                  "name": "jellyfin",
                  "category": "media",
                  "description": "Self-hosted media server",
                  "min_ram_mb": 512,
                  "max_ram_mb": 2048,
                  "preferred_tiers": [3],
                  "arches": ["arm64"]
                }
              ]
            }
        """.trimIndent()

        val profiles = ApiParsers.parseCatalog(json)
        assertEquals(2, profiles.size)
        assertEquals("pihole", profiles[0].name)
        assertEquals("networking", profiles[0].category)
        assertEquals(128, profiles[0].minRamMb)
        assertEquals(listOf(3, 2), profiles[0].preferredTiers)
        assertEquals(listOf("8053->80/tcp"), profiles[0].ports)
        assertEquals(listOf("arm64"), profiles[1].arches)
    }

    @Test
    fun parsesStorageVolumesAndSelfTestReports() {
        val volJson = """
            {
              "total_bytes": 734003200,
              "total_mb": 700.0,
              "nodes_checked": ["pixel-6"],
              "nodes_skipped": ["legacy-1"],
              "warnings": [],
              "volumes": [
                {
                  "app": "immich",
                  "node_id": "pixel-6",
                  "path": "/srv/phonecluster/immich",
                  "bytes": 629145600,
                  "mb": 600.0,
                  "file_count": 412,
                  "quota_mb": 500.0,
                  "quota_pct": 120.0,
                  "mount_free_mb": 12000.0,
                  "mount_used_pct": 42.0,
                  "status": "over_quota",
                  "truncated": false
                }
              ]
            }
        """.trimIndent()

        val volRep = ApiParsers.parseVolumeUsage(volJson)
        assertTrue(volRep.supported)
        assertEquals(700.0, volRep.totalMb, 0.01)
        assertEquals(1, volRep.volumes.size)
        assertEquals("over_quota", volRep.volumes[0].status)
        assertEquals(120.0, volRep.volumes[0].quotaPct!!, 0.01)

        val stJson = """
            {
              "running": false,
              "dry_run": true,
              "ok": false,
              "passed": 2,
              "failed": 1,
              "skipped": 3,
              "steps": [
                {"step": "Node answers", "status": "PASS", "node": "pixel-6", "detail": "pinned TLS ok", "fix": ""},
                {"step": "Backups writable", "status": "FAIL", "node": "master", "detail": "permission denied", "fix": "chmod 700 ~/.local/share/phonecluster/backups"},
                {"step": "Test app via ingress", "status": "SKIP", "node": "", "detail": "skipped in dry-run", "fix": ""}
              ]
            }
        """.trimIndent()

        val stRep = ApiParsers.parseSelfTest(stJson)
        assertTrue(stRep.supported)
        assertFalse(stRep.running)
        assertEquals(false, stRep.ok)
        assertEquals(2, stRep.passed)
        assertEquals(1, stRep.failed)
        assertEquals(3, stRep.skipped)
        assertEquals(3, stRep.steps.size)
        assertEquals("FAIL", stRep.steps[1].status)
        assertTrue(stRep.steps[1].fix.contains("chmod"))
    }

    @Test
    fun parsesPowerReliabilityAndLogs() {
        val powerJson = """
            {
              "total_watts": 6.4,
              "estimated_monthly_cost": 0.85,
              "kwh_per_month": 4.61,
              "measurement_source": "pmic",
              "nodes": [{"node_id": "pixel-6", "estimated_watts": 3.2, "source": "pmic", "online": true}]
            }
        """.trimIndent()
        val power = ApiParsers.parsePowerReport(powerJson)
        assertEquals(6.4, power.totalWatts!!, 0.01)
        assertEquals(0.85, power.estimatedMonthlyCost!!, 0.01)
        assertEquals(1, power.nodes.size)

        val relJson = """
            {
              "can_restore": true,
              "backups": {
                "enabled": true,
                "apps": [
                  {"app": "vaultwarden", "node_id": "pixel-6", "deployed": true, "enabled": true, "schedule": "daily", "health": "ok", "archives": 7, "last_verify_ok": true, "stale": false}
                ]
              },
              "failover": {
                "enabled": true,
                "held_moves": [],
                "pending": [],
                "events": [{"timestamp": 1766690000, "app": "vaultwarden", "kind": "verified", "detail": "Archive restored in test container"}]
              },
              "offsite": {"configured": true}
            }
        """.trimIndent()
        val rel = ApiParsers.parseReliability(relJson)
        assertTrue(rel.backupsEnabled)
        assertTrue(rel.failoverEnabled)
        assertTrue(rel.offsiteConfigured)
        assertEquals(1, rel.backupApps.size)
        assertEquals(7, rel.backupApps[0].archives)
        assertEquals(1, rel.failoverEvents.size)

        val logsJson = """
            {
              "entries": [
                {"id": 101, "timestamp": "2026-12-25T20:40:00Z", "node_id": "pixel-6", "app": "pihole", "level": "warn", "message": "DNS upstream slow"}
              ]
            }
        """.trimIndent()
        val logs = ApiParsers.parseRecentLogs(logsJson)
        assertEquals(1, logs.size)
        assertEquals("WARN", logs[0].level)
        assertEquals("pihole", logs[0].app)
        assertNotNull(logs[0].message)
    }
}
