package com.phonecluster.companion.data

import org.json.JSONArray
import org.json.JSONObject

data class AuthStatus(
    val loginRequired: Boolean,
    val forcedByFlag: Boolean = false,
    val hint: String = "",
    val showTokenCommand: String = "pc dashboard-login show",
    val enableCommand: String = "pc dashboard-login on",
)

data class AuthVerifyResult(
    val valid: Boolean,
)

enum class PhoneHealthState {
    READY,
    HEALTH_UNAVAILABLE,
    OFFLINE,
}

data class PhoneNode(
    val id: String,
    val tier: Int,
    val role: String,
    val online: Boolean,
    val readyForJobs: Boolean,
    val healthUnhealthy: Boolean,
    val error: String,
    val host: String,
    val usbHost: String,
    val wifiHost: String,
    val activePlane: String,
    val cpuCount: Int,
    val cpuPct: Double?,
    val load1m: Double?,
    val ramUsedMb: Int?,
    val ramTotalMb: Int?,
    val batteryPct: Int?,
    val batteryTempC: Double?,
    val batteryStatus: String,
    val hasBattery: Boolean,
    val noBattery: Boolean,
    val cordoned: Boolean,
    val cordonReason: String,
    val quarantined: Boolean,
    val overheated: Boolean,
    val latencyMs: Double?,
    val notReadyReasons: List<String>,
) {
    val healthState: PhoneHealthState
        get() = when {
            !online && healthUnhealthy -> PhoneHealthState.HEALTH_UNAVAILABLE
            !online -> PhoneHealthState.OFFLINE
            healthUnhealthy -> PhoneHealthState.HEALTH_UNAVAILABLE
            else -> PhoneHealthState.READY
        }

    val statusLabel: String
        get() = when (healthState) {
            PhoneHealthState.READY -> if (readyForJobs) "Ready" else "Online"
            PhoneHealthState.HEALTH_UNAVAILABLE -> "Health unavailable"
            PhoneHealthState.OFFLINE -> "Offline"
        }
}

data class LiveSnapshot(
    val clusterName: String,
    val nodesOnline: Int,
    val nodesTotal: Int,
    val nodesReady: Int,
    val totalCores: Int,
    val clusterCpuPct: Double,
    val clusterRamPct: Double,
    val memTotalMb: Int,
    val memAvailableMb: Int,
    val maxTempC: Double?,
    val avgLatencyMs: Double,
    val sampleAgeSec: Double?,
    val timestamp: Long,
    val nodes: List<PhoneNode>,
)

data class AttentionItem(
    val id: String,
    val title: String,
    val detail: String,
    val severity: String,
    val fix: String,
    val tab: String = "",
)

data class NodePower(
    val nodeId: String,
    val watts: Double?,
    val source: String,
    val online: Boolean,
)

data class PowerReport(
    val totalWatts: Double?,
    val estimatedMonthlyCost: Double?,
    val kwhPerMonth: Double?,
    val kwhRate: Double?,
    val measurementSource: String,
    val nodes: List<NodePower>,
)

data class DeployedApp(
    val name: String,
    val nodeId: String,
    val nodeHost: String,
    val status: String,
    val desiredState: String,
    val adapter: String,
    val ports: List<String>,
    val uptimeSec: Long,
    val restarts: Int,
    val image: String,
    val lastError: String,
)

data class AppUpgradeInfo(
    val app: String,
    val nodeId: String,
    val applicable: Boolean,
    val updateAvailable: Boolean,
    val runningVersion: String,
    val targetVersion: String,
    val runningImage: String,
    val targetImage: String,
    val major: Boolean,
    val reason: String,
)

data class CatalogProfile(
    val name: String,
    val category: String,
    val description: String,
    val type: String,
    val minRamMb: Int,
    val maxRamMb: Int,
    val preferredTiers: List<Int>,
    val arches: List<String>,
    val arch: String,
    val ports: List<String>,
    val tags: List<String>,
    val hardwareNotes: String,
)

data class AppVolume(
    val app: String,
    val nodeId: String,
    val path: String,
    val bytes: Long,
    val mb: Double,
    val fileCount: Int,
    val quotaMb: Double,
    val quotaPct: Double?,
    val mountFreeMb: Double?,
    val mountTotalMb: Double?,
    val mountUsedPct: Double?,
    val status: String,
    val truncated: Boolean,
)

data class VolumeUsageReport(
    val supported: Boolean,
    val volumes: List<AppVolume>,
    val totalBytes: Long,
    val totalMb: Double,
    val nodesChecked: List<String>,
    val nodesSkipped: List<String>,
    val warnings: List<String>,
)

data class SelfTestStep(
    val step: String,
    val status: String,
    val node: String,
    val detail: String,
    val fix: String,
)

data class SelfTestReport(
    val supported: Boolean,
    val running: Boolean,
    val dryRun: Boolean,
    val node: String,
    val ok: Boolean?,
    val passed: Int,
    val failed: Int,
    val skipped: Int,
    val startedAt: Long?,
    val finishedAt: Long?,
    val error: String,
    val steps: List<SelfTestStep>,
)

data class BackupAppStatus(
    val app: String,
    val nodeId: String,
    val deployed: Boolean,
    val enabled: Boolean,
    val schedule: String,
    val health: String,
    val archives: Int,
    val lastSuccessAt: Long?,
    val lastVerifyOk: Boolean?,
    val lastError: String,
    val stale: Boolean,
)

data class FailoverEvent(
    val timestamp: Long,
    val app: String,
    val kind: String,
    val detail: String,
)

data class ReliabilityReport(
    val supported: Boolean,
    val backupsEnabled: Boolean,
    val failoverEnabled: Boolean,
    val backupPolicyError: String,
    val failoverPolicyError: String,
    val canRestore: Boolean,
    val offsiteConfigured: Boolean,
    val heldMovesCount: Int,
    val pendingCount: Int,
    val backupApps: List<BackupAppStatus>,
    val failoverEvents: List<FailoverEvent>,
)

data class LogEntry(
    val id: Long,
    val timestamp: String,
    val nodeId: String,
    val app: String,
    val level: String,
    val message: String,
)

/**
 * Pure org.json parsers for PhoneCluster Master REST API responses.
 * Defensive against optional fields and compatible across Master versions.
 */
object ApiParsers {

    fun parseSampleAgeHeader(rawHeader: String?): Double? {
        val trimmed = rawHeader?.trim() ?: return null
        if (trimmed.isEmpty()) return null
        val parsed = trimmed.toDoubleOrNull() ?: return null
        if (!parsed.isFinite() || parsed < 0.0) return null
        return parsed
    }

    fun parseAuthStatus(jsonStr: String): AuthStatus {
        val obj = JSONObject(jsonStr)
        return AuthStatus(
            loginRequired = obj.optBoolean("login_required", false),
            forcedByFlag = obj.optBoolean("forced_by_flag", false),
            hint = obj.optCleanString("hint"),
            showTokenCommand = obj.optCleanString("show_token_command", "pc dashboard-login show"),
            enableCommand = obj.optCleanString("enable_command", "pc dashboard-login on"),
        )
    }

    fun parseAuthVerify(jsonStr: String): AuthVerifyResult {
        val obj = JSONObject(jsonStr)
        return AuthVerifyResult(valid = obj.optBoolean("valid", true))
    }

    fun parseLiveSnapshot(jsonStr: String, sampleAgeHeader: String? = null): LiveSnapshot {
        val root = JSONObject(jsonStr)
        val summary = root.optJSONObject("summary") ?: root
        val nodesArr = summary.optJSONArray("nodes") ?: JSONArray()
        val nodes = buildList(nodesArr.length()) {
            for (i in 0 until nodesArr.length()) {
                val nObj = nodesArr.optJSONObject(i) ?: continue
                add(parsePhoneNode(nObj))
            }
        }
        val nodesTotal = summary.optIntOrNull("nodes_total") ?: nodes.size
        val nodesOnline = summary.optIntOrNull("nodes_online") ?: nodes.count { it.online }
        val nodesReady = summary.optIntOrNull("nodes_ready") ?: nodes.count { it.readyForJobs }

        return LiveSnapshot(
            clusterName = summary.optCleanString("cluster_name", "PhoneCluster"),
            nodesOnline = nodesOnline,
            nodesTotal = nodesTotal,
            nodesReady = nodesReady,
            totalCores = summary.optInt("total_cores", nodes.sumOf { it.cpuCount }),
            clusterCpuPct = summary.optDoubleOrNull("cluster_cpu_pct") ?: 0.0,
            clusterRamPct = summary.optDoubleOrNull("cluster_ram_pct") ?: 0.0,
            memTotalMb = summary.optInt("mem_total_mb", 0),
            memAvailableMb = summary.optInt("mem_available_mb", 0),
            maxTempC = summary.optDoubleOrNull("max_temp_c"),
            avgLatencyMs = summary.optDoubleOrNull("avg_latency_ms") ?: 0.0,
            sampleAgeSec = parseSampleAgeHeader(sampleAgeHeader),
            timestamp = summary.optLong("timestamp", 0L),
            nodes = nodes,
        )
    }

    fun parsePhoneNode(obj: JSONObject): PhoneNode {
        val health = obj.optJSONObject("health")
        val transport = obj.optJSONObject("transport")

        val usbHost = obj.optCleanString("usb_host")
        val wifiHost = obj.optCleanString("wifi_host")
        val explicitPlane = obj.optCleanString("active_plane")
        val activePlane = when {
            explicitPlane.isNotEmpty() -> explicitPlane
            transport != null -> {
                val ctrl = transport.optCleanString("control_plane")
                val data = transport.optCleanString("data_plane")
                when {
                    ctrl.isNotEmpty() -> ctrl
                    data.isNotEmpty() -> data
                    transport.optBoolean("has_dual_plane", false) -> "dual"
                    else -> ""
                }
            }
            usbHost.isNotEmpty() && wifiHost.isEmpty() -> "usb"
            wifiHost.isNotEmpty() && usbHost.isEmpty() -> "wifi"
            else -> ""
        }

        val ramTotalMb = obj.optIntOrNull("ram_total_mb")
            ?: health?.optIntOrNull("mem_total_mb")
            ?: health?.optIntOrNull("ram_total_mb")
        val memAvailMb = health?.optIntOrNull("mem_available_mb")
        val ramUsedMb = obj.optIntOrNull("ram_used_mb")
            ?: health?.optIntOrNull("mem_used_mb")
            ?: health?.optIntOrNull("ram_used_mb")
            ?: if (ramTotalMb != null && memAvailMb != null) (ramTotalMb - memAvailMb).coerceAtLeast(0) else null

        val cpuCount = obj.optIntOrNull("cpu_count")
            ?: health?.optIntOrNull("cpu_cores")
            ?: health?.optIntOrNull("cpu_count")
            ?: 0

        val cpuPct = obj.optDoubleOrNull("cpu_pct") ?: health?.optDoubleOrNull("cpu_pct")
        val load1m = obj.optDoubleOrNull("load_1m") ?: health?.optDoubleOrNull("load_1m")
        val batteryPct = obj.optIntOrNull("battery_pct") ?: health?.optIntOrNull("battery_pct")
        val batteryTempC = obj.optDoubleOrNull("battery_temp_c")
            ?: obj.optDoubleOrNull("temp_c")
            ?: health?.optDoubleOrNull("temp_c")
            ?: health?.optDoubleOrNull("battery_temp_c")
        val hasBattery = if (obj.has("has_battery") && !obj.isNull("has_battery")) {
            obj.optBoolean("has_battery", true)
        } else if (health != null && health.has("has_battery") && !health.isNull("has_battery")) {
            health.optBoolean("has_battery", true)
        } else {
            !obj.optBoolean("no_battery", false)
        }

        val notReady = mutableListOf<String>()
        val reasonsArr = health?.optJSONArray("not_ready_reasons") ?: obj.optJSONArray("not_ready_reasons")
        if (reasonsArr != null) {
            for (i in 0 until reasonsArr.length()) {
                val r = reasonsArr.optString(i, "").trim()
                if (r.isNotEmpty()) notReady.add(r)
            }
        }

        return PhoneNode(
            id = obj.optCleanString("id", "unknown"),
            tier = obj.optInt("tier", health?.optInt("tier", 1) ?: 1),
            role = obj.optCleanString("role", "worker"),
            online = obj.optBoolean("online", false),
            readyForJobs = obj.optBoolean("ready_for_jobs", false),
            healthUnhealthy = obj.optBoolean("health_unhealthy", false),
            error = obj.optCleanString("error"),
            host = obj.optCleanString("host"),
            usbHost = usbHost,
            wifiHost = wifiHost,
            activePlane = activePlane,
            cpuCount = cpuCount,
            cpuPct = cpuPct,
            load1m = load1m,
            ramUsedMb = ramUsedMb,
            ramTotalMb = ramTotalMb,
            batteryPct = batteryPct,
            batteryTempC = batteryTempC,
            batteryStatus = health?.optCleanString("battery_status") ?: obj.optCleanString("battery_status"),
            hasBattery = hasBattery,
            noBattery = obj.optBoolean("no_battery", false),
            cordoned = obj.optBoolean("cordoned", false),
            cordonReason = obj.optCleanString("cordon_reason"),
            quarantined = obj.optBoolean("quarantined", false),
            overheated = obj.optBoolean("overheated", health?.optBoolean("overheated", false) ?: false),
            latencyMs = obj.optDoubleOrNull("latency_ms"),
            notReadyReasons = notReady,
        )
    }

    fun parseAttention(jsonStr: String): List<AttentionItem> {
        val root = JSONObject(jsonStr)
        val arr = root.optJSONArray("items") ?: return emptyList()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                val fixText = item.optCleanString("fix").ifEmpty { item.optCleanString("command") }
                add(
                    AttentionItem(
                        id = item.optCleanString("id", "item-$i"),
                        title = item.optCleanString("title"),
                        detail = item.optCleanString("detail"),
                        severity = item.optCleanString("severity", "info").lowercase(),
                        fix = fixText,
                        tab = item.optCleanString("tab"),
                    )
                )
            }
        }
    }

    fun parsePowerReport(jsonStr: String): PowerReport {
        val root = JSONObject(jsonStr)
        val nodesArr = root.optJSONArray("nodes") ?: JSONArray()
        val nodes = buildList(nodesArr.length()) {
            for (i in 0 until nodesArr.length()) {
                val n = nodesArr.optJSONObject(i) ?: continue
                add(
                    NodePower(
                        nodeId = n.optCleanString("node_id").ifEmpty { n.optCleanString("id", "node-$i") },
                        watts = n.optDoubleOrNull("watts") ?: n.optDoubleOrNull("estimated_watts"),
                        source = n.optCleanString("source"),
                        online = n.optBoolean("online", true),
                    )
                )
            }
        }
        return PowerReport(
            totalWatts = root.optDoubleOrNull("total_watts")
                ?: root.optDoubleOrNull("smart_plug_watts")
                ?: root.optDoubleOrNull("pmic_total_watts"),
            estimatedMonthlyCost = root.optDoubleOrNull("estimated_monthly_cost"),
            kwhPerMonth = root.optDoubleOrNull("kwh_per_month"),
            kwhRate = root.optDoubleOrNull("kwh_rate"),
            measurementSource = root.optCleanString("measurement_source"),
            nodes = nodes,
        )
    }

    fun parseDeployedApps(jsonStr: String): List<DeployedApp> {
        val root = JSONObject(jsonStr)
        val arr = root.optJSONArray("services") ?: root.optJSONArray("apps") ?: return emptyList()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                add(
                    DeployedApp(
                        name = obj.optCleanString("name"),
                        nodeId = obj.optCleanString("node_id"),
                        nodeHost = obj.optCleanString("node_host"),
                        status = obj.optCleanString("status", "unknown").lowercase(),
                        desiredState = obj.optCleanString("desired_state"),
                        adapter = obj.optCleanString("adapter"),
                        ports = parsePorts(obj.opt("ports")),
                        uptimeSec = obj.optLong("uptime_sec", 0L),
                        restarts = obj.optInt("restarts", 0),
                        image = obj.optCleanString("image"),
                        lastError = obj.optCleanString("last_error"),
                    )
                )
            }
        }
    }

    fun parseAppUpgrades(jsonStr: String): List<AppUpgradeInfo> {
        val root = JSONObject(jsonStr)
        val arr = root.optJSONArray("apps") ?: return emptyList()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                add(
                    AppUpgradeInfo(
                        app = obj.optCleanString("app"),
                        nodeId = obj.optCleanString("node_id"),
                        applicable = obj.optBoolean("applicable", false),
                        updateAvailable = obj.optBoolean("update_available", false),
                        runningVersion = obj.optCleanString("running_version"),
                        targetVersion = obj.optCleanString("target_version"),
                        runningImage = obj.optCleanString("running_image"),
                        targetImage = obj.optCleanString("target_image"),
                        major = obj.optBoolean("major", false),
                        reason = obj.optCleanString("reason"),
                    )
                )
            }
        }
    }

    fun parseCatalog(jsonStr: String): List<CatalogProfile> {
        val root = JSONObject(jsonStr)
        val arr = root.optJSONArray("profiles") ?: return emptyList()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val tiersArr = obj.optJSONArray("preferred_tiers")
                val tiers = buildList {
                    if (tiersArr != null) {
                        for (t in 0 until tiersArr.length()) {
                            val v = tiersArr.optInt(t, -1)
                            if (v in 1..3) add(v)
                        }
                    }
                }
                val archesArr = obj.optJSONArray("arches")
                val arches = buildList {
                    if (archesArr != null) {
                        for (a in 0 until archesArr.length()) {
                            val s = archesArr.optString(a, "").trim()
                            if (s.isNotEmpty()) add(s)
                        }
                    }
                }
                val tagsArr = obj.optJSONArray("tags")
                val tags = buildList {
                    if (tagsArr != null) {
                        for (t in 0 until tagsArr.length()) {
                            val s = tagsArr.optString(t, "").trim()
                            if (s.isNotEmpty()) add(s)
                        }
                    }
                }
                add(
                    CatalogProfile(
                        name = obj.optCleanString("name"),
                        category = obj.optCleanString("category", "other").lowercase(),
                        description = obj.optCleanString("description"),
                        type = obj.optCleanString("type", "app"),
                        minRamMb = obj.optInt("min_ram_mb", 0),
                        maxRamMb = obj.optInt("max_ram_mb", 0),
                        preferredTiers = tiers,
                        arches = arches,
                        arch = obj.optCleanString("arch", "any"),
                        ports = parsePorts(obj.opt("ports")),
                        tags = tags,
                        hardwareNotes = obj.optCleanString("hardware_notes"),
                    )
                )
            }
        }
    }

    fun parseVolumeUsage(jsonStr: String): VolumeUsageReport {
        val root = JSONObject(jsonStr)
        val supported = if (root.has("supported")) root.optBoolean("supported", true) else true
        val arr = root.optJSONArray("volumes") ?: JSONArray()
        val volumes = buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                add(
                    AppVolume(
                        app = obj.optCleanString("app", "unknown"),
                        nodeId = obj.optCleanString("node_id"),
                        path = obj.optCleanString("path"),
                        bytes = obj.optLong("bytes", 0L),
                        mb = obj.optDoubleOrNull("mb") ?: 0.0,
                        fileCount = obj.optInt("file_count", 0),
                        quotaMb = obj.optDoubleOrNull("quota_mb") ?: 0.0,
                        quotaPct = obj.optDoubleOrNull("quota_pct"),
                        mountFreeMb = obj.optDoubleOrNull("mount_free_mb"),
                        mountTotalMb = obj.optDoubleOrNull("mount_total_mb"),
                        mountUsedPct = obj.optDoubleOrNull("mount_used_pct"),
                        status = obj.optCleanString("status", "ok").lowercase(),
                        truncated = obj.optBoolean("truncated", false),
                    )
                )
            }
        }
        return VolumeUsageReport(
            supported = supported,
            volumes = volumes,
            totalBytes = root.optLong("total_bytes", volumes.sumOf { it.bytes }),
            totalMb = root.optDoubleOrNull("total_mb") ?: volumes.sumOf { it.mb },
            nodesChecked = root.optStringList("nodes_checked"),
            nodesSkipped = root.optStringList("nodes_skipped"),
            warnings = root.optStringList("warnings"),
        )
    }

    fun parseSelfTest(jsonStr: String): SelfTestReport {
        val root = JSONObject(jsonStr)
        val stepsArr = root.optJSONArray("steps") ?: JSONArray()
        val steps = buildList(stepsArr.length()) {
            for (i in 0 until stepsArr.length()) {
                val obj = stepsArr.optJSONObject(i) ?: continue
                add(
                    SelfTestStep(
                        step = obj.optCleanString("step").ifEmpty { obj.optCleanString("name", "Step ${i + 1}") },
                        status = obj.optCleanString("status", "SKIP").uppercase(),
                        node = obj.optCleanString("node"),
                        detail = obj.optCleanString("detail"),
                        fix = obj.optCleanString("fix"),
                    )
                )
            }
        }
        val okVal = if (root.has("ok") && !root.isNull("ok")) root.optBoolean("ok") else null
        return SelfTestReport(
            supported = true,
            running = root.optBoolean("running", false),
            dryRun = root.optBoolean("dry_run", true),
            node = root.optCleanString("node"),
            ok = okVal,
            passed = root.optIntOrNull("passed") ?: steps.count { it.status == "PASS" },
            failed = root.optIntOrNull("failed") ?: steps.count { it.status == "FAIL" },
            skipped = root.optIntOrNull("skipped") ?: steps.count { it.status == "SKIP" },
            startedAt = root.optLongOrNull("started_at"),
            finishedAt = root.optLongOrNull("finished_at"),
            error = root.optCleanString("error"),
            steps = steps,
        )
    }

    fun parseReliability(jsonStr: String): ReliabilityReport {
        val root = JSONObject(jsonStr)
        val backups = root.optJSONObject("backups")
        val failover = root.optJSONObject("failover")
        val offsite = root.optJSONObject("offsite")

        val backupAppsArr = backups?.optJSONArray("apps") ?: JSONArray()
        val backupApps = buildList(backupAppsArr.length()) {
            for (i in 0 until backupAppsArr.length()) {
                val obj = backupAppsArr.optJSONObject(i) ?: continue
                add(
                    BackupAppStatus(
                        app = obj.optCleanString("app"),
                        nodeId = obj.optCleanString("node_id"),
                        deployed = obj.optBoolean("deployed", false),
                        enabled = obj.optBoolean("enabled", false),
                        schedule = obj.optCleanString("schedule"),
                        health = obj.optCleanString("health", "unknown").lowercase(),
                        archives = obj.optInt("archives", 0),
                        lastSuccessAt = obj.optLongOrNull("last_success_at"),
                        lastVerifyOk = if (obj.has("last_verify_ok") && !obj.isNull("last_verify_ok")) {
                            obj.optBoolean("last_verify_ok")
                        } else {
                            null
                        },
                        lastError = obj.optCleanString("last_error"),
                        stale = obj.optBoolean("stale", false),
                    )
                )
            }
        }

        val eventsArr = failover?.optJSONArray("events") ?: JSONArray()
        val events = buildList(eventsArr.length()) {
            for (i in 0 until eventsArr.length()) {
                val obj = eventsArr.optJSONObject(i) ?: continue
                add(
                    FailoverEvent(
                        timestamp = obj.optLong("timestamp", obj.optLong("ts", 0L)),
                        app = obj.optCleanString("app"),
                        kind = obj.optCleanString("kind").ifEmpty { obj.optCleanString("event", "event") },
                        detail = obj.optCleanString("detail").ifEmpty { obj.optCleanString("message") },
                    )
                )
            }
        }

        return ReliabilityReport(
            supported = true,
            backupsEnabled = backups?.optBoolean("enabled", false) ?: false,
            failoverEnabled = failover?.optBoolean("enabled", false) ?: false,
            backupPolicyError = backups?.optCleanString("policy_error") ?: "",
            failoverPolicyError = failover?.optCleanString("policy_error") ?: "",
            canRestore = root.optBoolean("can_restore", false),
            offsiteConfigured = offsite?.optBoolean("configured", false) ?: false,
            heldMovesCount = failover?.optJSONArray("held_moves")?.length() ?: 0,
            pendingCount = failover?.optJSONArray("pending")?.length() ?: 0,
            backupApps = backupApps,
            failoverEvents = events,
        )
    }

    fun parseRecentLogs(jsonStr: String): List<LogEntry> {
        val root = JSONObject(jsonStr)
        val arr = root.optJSONArray("entries") ?: return emptyList()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                add(
                    LogEntry(
                        id = obj.optLong("id", i.toLong()),
                        timestamp = obj.optCleanString("timestamp"),
                        nodeId = obj.optCleanString("node_id"),
                        app = obj.optCleanString("app"),
                        level = obj.optCleanString("level", "info").uppercase(),
                        message = obj.optCleanString("message"),
                    )
                )
            }
        }
    }

    fun parseErrorMessage(jsonStr: String?): String? {
        if (jsonStr.isNullOrBlank()) return null
        return try {
            val obj = JSONObject(jsonStr)
            obj.optCleanString("error").ifEmpty {
                obj.optCleanString("message").ifEmpty { null }
            }
        } catch (_: Exception) {
            null
        }
    }

    fun parseRetryAfterSec(jsonStr: String?): Int? {
        if (jsonStr.isNullOrBlank()) return null
        return try {
            JSONObject(jsonStr).optIntOrNull("retry_after_sec")
        } catch (_: Exception) {
            null
        }
    }

    private fun parsePorts(raw: Any?): List<String> {
        if (raw !is JSONArray) return emptyList()
        return buildList(raw.length()) {
            for (i in 0 until raw.length()) {
                when (val elem = raw.opt(i)) {
                    is JSONObject -> {
                        val expose = elem.optIntOrNull("expose")
                        val internal = elem.optIntOrNull("internal")
                        val proto = elem.optCleanString("proto", "tcp")
                        val label = when {
                            expose != null && internal != null && expose != internal -> "$expose->$internal/$proto"
                            expose != null -> "$expose/$proto"
                            internal != null -> "$internal/$proto"
                            else -> ""
                        }
                        if (label.isNotEmpty()) add(label)
                    }
                    is Number -> add(elem.toInt().toString())
                    is String -> if (elem.isNotBlank()) add(elem.trim())
                }
            }
        }
    }

    private fun JSONObject.optCleanString(key: String, default: String = ""): String {
        if (!has(key) || isNull(key)) return default
        val raw = optString(key, default).trim()
        return if (raw == "null") default else raw
    }

    private fun JSONObject.optIntOrNull(key: String): Int? {
        if (!has(key) || isNull(key)) return null
        val v = opt(key)
        return when (v) {
            is Number -> v.toInt()
            is String -> v.trim().toIntOrNull()
            else -> null
        }
    }

    private fun JSONObject.optLongOrNull(key: String): Long? {
        if (!has(key) || isNull(key)) return null
        val v = opt(key)
        return when (v) {
            is Number -> v.toLong()
            is String -> v.trim().toLongOrNull()
            else -> null
        }
    }

    private fun JSONObject.optDoubleOrNull(key: String): Double? {
        if (!has(key) || isNull(key)) return null
        val v = opt(key)
        val d = when (v) {
            is Number -> v.toDouble()
            is String -> v.trim().toDoubleOrNull()
            else -> null
        }
        return if (d != null && d.isFinite()) d else null
    }

    private fun JSONObject.optStringList(key: String): List<String> {
        val arr = optJSONArray(key) ?: return emptyList()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val s = arr.optString(i, "").trim()
                if (s.isNotEmpty()) add(s)
            }
        }
    }
}
