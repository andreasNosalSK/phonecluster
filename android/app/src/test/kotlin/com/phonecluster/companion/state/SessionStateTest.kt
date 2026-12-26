package com.phonecluster.companion.state

import com.phonecluster.companion.data.AppUpgradeInfo
import com.phonecluster.companion.data.AppVolume
import com.phonecluster.companion.data.AttentionItem
import com.phonecluster.companion.data.AuthStatus
import com.phonecluster.companion.data.BackupAppStatus
import com.phonecluster.companion.data.CatalogProfile
import com.phonecluster.companion.data.DeployedApp
import com.phonecluster.companion.data.LiveSnapshot
import com.phonecluster.companion.data.LogEntry
import com.phonecluster.companion.data.PhoneNode
import com.phonecluster.companion.data.PowerReport
import com.phonecluster.companion.data.ReliabilityReport
import com.phonecluster.companion.data.SelfTestReport
import com.phonecluster.companion.data.SelfTestStep
import com.phonecluster.companion.data.VolumeUsageReport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SessionStateTest {

    @Test
    fun lockImmediatelyScrubsTokenAndAllClusterDataWhilePreservingThemeAndRefreshPrefs() {
        val sampleNode = PhoneNode(
            id = "pixel-6",
            tier = 3,
            role = "worker",
            online = true,
            readyForJobs = true,
            healthUnhealthy = false,
            error = "",
            host = "10.77.0.2",
            usbHost = "10.77.0.2",
            wifiHost = "192.168.1.52",
            activePlane = "usb",
            cpuCount = 8,
            cpuPct = 20.0,
            load1m = 0.5,
            ramUsedMb = 2048,
            ramTotalMb = 8192,
            batteryPct = 80,
            batteryTempC = 32.0,
            batteryStatus = "CHARGING",
            hasBattery = true,
            noBattery = false,
            cordoned = false,
            cordonReason = "",
            quarantined = false,
            overheated = false,
            latencyMs = 5.0,
            notReadyReasons = emptyList(),
        )
        val sampleProfile = CatalogProfile(
            name = "pihole",
            category = "networking",
            description = "DNS ad blocker",
            type = "app",
            minRamMb = 128,
            maxRamMb = 512,
            preferredTiers = listOf(3),
            arches = listOf("arm64"),
            arch = "arm64",
            ports = listOf("8053->80/tcp"),
            tags = listOf("dns"),
            hardwareNotes = "",
        )

        val unlocked = SessionState(
            sessionGeneration = 4L,
            isUnlocked = true,
            masterUrlInput = "http://10.0.2.2:8080",
            tokenInput = "leftover-token",
            rememberConnection = true,
            connectedBaseUrl = "http://10.0.2.2:8080",
            authToken = "super-secret-bearer-token",
            authStatus = AuthStatus(loginRequired = true),
            activeTab = MainTab.OPS,
            appsSubTab = AppsSubTab.CATALOG,
            themeMode = AppThemeMode.HIGH_CONTRAST,
            refreshInterval = RefreshInterval.FAST_3S,
            isRefreshing = true,
            actionInProgress = "Deploying...",
            actionMessage = "Deployed pihole",
            errorMessage = "Some error",
            live = LiveSnapshot(
                clusterName = "Secret Homelab",
                nodesOnline = 1,
                nodesTotal = 1,
                nodesReady = 1,
                totalCores = 8,
                clusterCpuPct = 20.0,
                clusterRamPct = 25.0,
                memTotalMb = 8192,
                memAvailableMb = 6144,
                maxTempC = 32.0,
                avgLatencyMs = 5.0,
                sampleAgeSec = 0.3,
                timestamp = 1766690000L,
                nodes = listOf(sampleNode),
            ),
            power = PowerReport(5.0, 0.7, 3.6, 0.15, "pmic", emptyList()),
            attentionItems = listOf(AttentionItem("a1", "Title", "Detail", "warn", "pc fix")),
            deployedApps = listOf(
                DeployedApp("pihole", "pixel-6", "10.77.0.2", "running", "running", "tier3_docker", listOf("8053/tcp"), 100L, 0, "pihole/pihole:latest", "")
            ),
            appUpgrades = mapOf("pihole" to AppUpgradeInfo("pihole", "pixel-6", true, true, "1.0", "1.1", "", "", false, "")),
            catalogProfiles = listOf(sampleProfile),
            catalogLoaded = true,
            catalogSearch = "pihole",
            selectedCategory = "networking",
            volumes = VolumeUsageReport(
                supported = true,
                volumes = listOf(AppVolume("pihole", "pixel-6", "/srv/pihole", 1024L, 1.0, 10, 100.0, 1.0, 5000.0, 10000.0, 50.0, "ok", false)),
                totalBytes = 1024L,
                totalMb = 1.0,
                nodesChecked = listOf("pixel-6"),
                nodesSkipped = emptyList(),
                warnings = emptyList(),
            ),
            selfTest = SelfTestReport(
                supported = true,
                running = false,
                dryRun = true,
                node = "",
                ok = true,
                passed = 1,
                failed = 0,
                skipped = 0,
                startedAt = 1L,
                finishedAt = 2L,
                error = "",
                steps = listOf(SelfTestStep("Nodes", "PASS", "pixel-6", "ok", "")),
            ),
            reliability = ReliabilityReport(
                supported = true,
                backupsEnabled = true,
                failoverEnabled = true,
                backupPolicyError = "",
                failoverPolicyError = "",
                canRestore = true,
                offsiteConfigured = false,
                heldMovesCount = 0,
                pendingCount = 0,
                backupApps = listOf(BackupAppStatus("pihole", "pixel-6", true, true, "daily", "ok", 3, 1L, true, "", false)),
                failoverEvents = emptyList(),
            ),
            recentLogs = listOf(LogEntry(1L, "2026-12-25T20:00:00Z", "pixel-6", "pihole", "INFO", "hello")),
            selectedNodeId = "pixel-6",
            pendingDeployProfile = sampleProfile,
        )

        val locked = unlocked.lock(reason = "Locked by user", clearRememberFlag = true)

        assertFalse(locked.isUnlocked)
        assertEquals(5L, locked.sessionGeneration)
        assertEquals("", locked.authToken)
        assertEquals("", locked.tokenInput)
        assertEquals("", locked.connectedBaseUrl)
        assertFalse(locked.rememberConnection)
        assertEquals("Locked by user", locked.connectError)
        assertNull(locked.authStatus)
        assertNull(locked.live)
        assertNull(locked.power)
        assertTrue(locked.attentionItems.isEmpty())
        assertTrue(locked.deployedApps.isEmpty())
        assertTrue(locked.appUpgrades.isEmpty())
        assertTrue(locked.catalogProfiles.isEmpty())
        assertFalse(locked.catalogLoaded)
        assertNull(locked.volumes)
        assertNull(locked.selfTest)
        assertNull(locked.reliability)
        assertTrue(locked.recentLogs.isEmpty())
        assertNull(locked.selectedNodeId)
        assertNull(locked.pendingDeployProfile)
        assertNull(locked.actionInProgress)
        assertNull(locked.actionMessage)
        assertNull(locked.errorMessage)
        assertEquals(MainTab.FLEET, locked.activeTab)

        // UI preferences remain intact
        assertEquals(AppThemeMode.HIGH_CONTRAST, locked.themeMode)
        assertEquals(RefreshInterval.FAST_3S, locked.refreshInterval)
    }
}
