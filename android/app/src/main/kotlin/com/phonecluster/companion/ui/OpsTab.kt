package com.phonecluster.companion.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Backup
import androidx.compose.material.icons.automirrored.rounded.FactCheck
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.phonecluster.companion.data.AppVolume
import com.phonecluster.companion.data.BackupAppStatus
import com.phonecluster.companion.data.LogEntry
import com.phonecluster.companion.data.ReliabilityReport
import com.phonecluster.companion.data.SelfTestReport
import com.phonecluster.companion.data.SelfTestStep
import com.phonecluster.companion.data.VolumeUsageReport
import com.phonecluster.companion.state.SessionState
import com.phonecluster.companion.ui.theme.LocalStatusColors
import java.util.Locale

@Composable
fun OpsTab(
    state: SessionState,
    onRunSelfTest: (dryRun: Boolean) -> Unit,
    onRefreshOps: () -> Unit,
    onLogLevelSelected: (String) -> Unit,
    onRefreshLogs: () -> Unit,
    modifier: Modifier = Modifier,
) {
    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .testTag("ops_list"),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item(key = "selftest_card") {
            SelfTestCard(
                report = state.selfTest,
                busy = state.actionInProgress != null,
                onRunDryRun = { onRunSelfTest(true) },
                onRunFull = { onRunSelfTest(false) },
            )
        }

        item(key = "volumes_card") {
            StorageVolumesCard(
                report = state.volumes,
                onRefresh = onRefreshOps,
            )
        }

        item(key = "reliability_card") {
            ReliabilityCard(report = state.reliability)
        }

        item(key = "logs_card") {
            RecentLogsCard(
                logs = state.recentLogs,
                supported = state.logsSupported,
                selectedLevel = state.logLevelFilter,
                onLevelSelected = onLogLevelSelected,
                onRefresh = onRefreshLogs,
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SelfTestCard(
    report: SelfTestReport?,
    busy: Boolean,
    onRunDryRun: () -> Unit,
    onRunFull: () -> Unit,
) {
    val statusColors = LocalStatusColors.current
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("ops_selftest_card"),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.FactCheck,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Cluster Self-Test", style = MaterialTheme.typography.titleMedium)
                }
                if (report != null && report.supported && (report.running || report.steps.isNotEmpty())) {
                    val (fg, bg, txt) = when {
                        report.running -> Triple(statusColors.info, statusColors.infoContainer, "Running")
                        report.ok == true -> Triple(statusColors.ok, statusColors.okContainer, "${report.passed} PASS")
                        report.failed > 0 -> Triple(statusColors.bad, statusColors.badContainer, "${report.failed} FAIL")
                        else -> Triple(statusColors.warn, statusColors.warnContainer, "Complete")
                    }
                    StatusPill(text = txt, textColor = fg, containerColor = bg)
                }
            }

            if (report != null && !report.supported) {
                Text(
                    text = "This Master version does not expose /api/selftest yet. Run `pc selftest` on the Master CLI.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = onRunDryRun,
                        enabled = !busy && report?.running != true,
                        modifier = Modifier
                            .testTag("btn_selftest_dry")
                            .semantics { contentDescription = "Run Dry-Run" },
                    ) {
                        Icon(Icons.Rounded.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Run Dry-Run")
                    }
                    Button(
                        onClick = onRunFull,
                        enabled = !busy && report?.running != true,
                        modifier = Modifier
                            .testTag("btn_selftest_full")
                            .semantics { contentDescription = "Run Full" },
                    ) {
                        Icon(Icons.Rounded.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Run Full")
                    }
                }

                if (report?.running == true) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }

                if (report != null && report.error.isNotBlank()) {
                    Text(
                        text = report.error,
                        style = MaterialTheme.typography.bodySmall,
                        color = statusColors.bad,
                    )
                }

                if (report != null && report.steps.isNotEmpty()) {
                    Text(
                        text = "Summary: ${report.passed} PASS · ${report.failed} FAIL · ${report.skipped} SKIP",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    report.steps.forEachIndexed { idx, step ->
                        if (idx > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        SelfTestStepRow(step = step)
                    }
                } else if (report == null || !report.running) {
                    Text(
                        text = "Verify node TLS health, ingress relay, job round-trip, and writable backup storage.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

@Composable
private fun SelfTestStepRow(step: SelfTestStep) {
    val statusColors = LocalStatusColors.current
    val (fg, bg) = when (step.status.uppercase()) {
        "PASS" -> statusColors.ok to statusColors.okContainer
        "FAIL" -> statusColors.bad to statusColors.badContainer
        else -> statusColors.warn to statusColors.warnContainer
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = if (step.node.isNotBlank()) "${step.step} (${step.node})" else step.step,
                style = MaterialTheme.typography.titleSmall,
                modifier = Modifier.weight(1f),
            )
            Spacer(modifier = Modifier.width(8.dp))
            StatusPill(text = step.status, textColor = fg, containerColor = bg)
        }
        if (step.detail.isNotBlank()) {
            Text(
                text = step.detail,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (step.fix.isNotBlank()) {
            MonospaceHintBox(text = "Fix: ${step.fix}")
        }
    }
}

@Composable
private fun StorageVolumesCard(
    report: VolumeUsageReport?,
    onRefresh: () -> Unit,
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("ops_volumes_card"),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.Storage,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("App Storage & Quotas", style = MaterialTheme.typography.titleMedium)
                }
                IconButton(
                    onClick = onRefresh,
                    modifier = Modifier.semantics { contentDescription = "Refresh storage volumes" },
                ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = "Refresh storage volumes")
                }
            }

            when {
                report == null -> {
                    Text(
                        text = "Loading per-app storage usage...",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                !report.supported -> {
                    Text(
                        text = "Per-app volume quotas (/api/storage/volumes) are not supported on this Master version.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                report.volumes.isEmpty() -> {
                    Text(
                        text = "No persistent app volumes reported across online workers.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                else -> {
                    Text(
                        text = String.format(
                            Locale.US,
                            "Total: %.1f MB across %d volume%s",
                            report.totalMb,
                            report.volumes.size,
                            if (report.volumes.size == 1) "" else "s",
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    report.volumes.forEachIndexed { idx, vol ->
                        if (idx > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        VolumeRow(vol = vol)
                    }
                }
            }
        }
    }
}

@Composable
private fun VolumeRow(vol: AppVolume) {
    val statusColors = LocalStatusColors.current
    val (fg, bg, label) = when (vol.status) {
        "over_quota" -> Triple(statusColors.bad, statusColors.badContainer, "Over quota")
        "disk_low" -> Triple(statusColors.bad, statusColors.badContainer, "Disk low")
        "warn" -> Triple(statusColors.warn, statusColors.warnContainer, "High")
        else -> Triple(statusColors.ok, statusColors.okContainer, "OK")
    }
    val progress = when {
        vol.quotaPct != null -> (vol.quotaPct / 100.0).toFloat().coerceIn(0f, 1f)
        vol.quotaMb > 0.0 -> (vol.mb / vol.quotaMb).toFloat().coerceIn(0f, 1f)
        vol.mountUsedPct != null -> (vol.mountUsedPct / 100.0).toFloat().coerceIn(0f, 1f)
        else -> 0f
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(text = vol.app, style = MaterialTheme.typography.titleSmall)
                Text(
                    text = buildString {
                        if (vol.nodeId.isNotBlank()) append("${vol.nodeId} · ")
                        append(String.format(Locale.US, "%.1f MB", vol.mb))
                        if (vol.quotaMb > 0.0) {
                            append(String.format(Locale.US, " / %.0f MB quota", vol.quotaMb))
                        }
                        if (vol.fileCount > 0) append(" · ${vol.fileCount} files")
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            StatusPill(text = label, textColor = fg, containerColor = bg)
        }
        LinearProgressIndicator(
            progress = { progress },
            color = fg,
            trackColor = MaterialTheme.colorScheme.surfaceVariant,
            modifier = Modifier
                .fillMaxWidth()
                .height(6.dp),
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ReliabilityCard(report: ReliabilityReport?) {
    val statusColors = LocalStatusColors.current
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("ops_reliability_card"),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Rounded.Backup,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text("Backups & Failover", style = MaterialTheme.typography.titleMedium)
            }

            when {
                report == null -> {
                    Text(
                        text = "Loading backup and failover state...",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                !report.supported -> {
                    Text(
                        text = "Backups & failover endpoint (/api/reliability) is not available on this Master.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                else -> {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        StatusPill(
                            text = if (report.backupsEnabled) "Backups ON" else "Backups OFF",
                            textColor = if (report.backupsEnabled) statusColors.ok else statusColors.warn,
                            containerColor = if (report.backupsEnabled) statusColors.okContainer else statusColors.warnContainer,
                        )
                        StatusPill(
                            text = if (report.failoverEnabled) "Failover ON" else "Failover OFF",
                            textColor = if (report.failoverEnabled) statusColors.ok else statusColors.info,
                            containerColor = if (report.failoverEnabled) statusColors.okContainer else statusColors.infoContainer,
                        )
                        if (report.offsiteConfigured) {
                            StatusPill(
                                text = "Offsite configured",
                                textColor = statusColors.info,
                                containerColor = statusColors.infoContainer,
                            )
                        }
                    }

                    if (report.backupPolicyError.isNotBlank()) {
                        Text(
                            text = "Backup policy: ${report.backupPolicyError}",
                            style = MaterialTheme.typography.bodySmall,
                            color = statusColors.bad,
                        )
                    }
                    if (report.failoverPolicyError.isNotBlank()) {
                        Text(
                            text = "Failover policy: ${report.failoverPolicyError}",
                            style = MaterialTheme.typography.bodySmall,
                            color = statusColors.bad,
                        )
                    }

                    if (report.backupApps.isEmpty()) {
                        Text(
                            text = "No stateful app backups configured yet.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    } else {
                        report.backupApps.forEachIndexed { idx, app ->
                            if (idx > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            BackupAppRow(app = app)
                        }
                    }

                    if (report.failoverEvents.isNotEmpty()) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        Text("Recent Failover Events", style = MaterialTheme.typography.titleSmall)
                        report.failoverEvents.take(5).forEach { ev ->
                            Text(
                                text = "• [${ev.app.ifBlank { "cluster" }}] ${ev.kind}: ${ev.detail}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun BackupAppRow(app: BackupAppStatus) {
    val statusColors = LocalStatusColors.current
    val (fg, bg) = when {
        app.lastError.isNotBlank() || app.health == "bad" || app.health == "failed" ->
            statusColors.bad to statusColors.badContainer
        app.stale || app.health == "warn" || app.health == "stale" ->
            statusColors.warn to statusColors.warnContainer
        else -> statusColors.ok to statusColors.okContainer
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 3.dp),
        verticalArrangement = Arrangement.spacedBy(3.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(text = app.app, style = MaterialTheme.typography.titleSmall)
                Text(
                    text = buildString {
                        if (app.nodeId.isNotBlank()) append("${app.nodeId} · ")
                        append("${app.archives} archive${if (app.archives == 1) "" else "s"}")
                        if (app.schedule.isNotBlank()) append(" · ${app.schedule}")
                        if (app.lastVerifyOk == true) append(" · verified")
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            StatusPill(
                text = app.health.replaceFirstChar { it.uppercase() },
                textColor = fg,
                containerColor = bg,
            )
        }
        if (app.lastError.isNotBlank()) {
            Text(
                text = app.lastError,
                style = MaterialTheme.typography.bodySmall,
                color = statusColors.bad,
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RecentLogsCard(
    logs: List<LogEntry>,
    supported: Boolean,
    selectedLevel: String,
    onLevelSelected: (String) -> Unit,
    onRefresh: () -> Unit,
) {
    val statusColors = LocalStatusColors.current
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("ops_logs_card"),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.Terminal,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Recent Logs", style = MaterialTheme.typography.titleMedium)
                }
                IconButton(
                    onClick = onRefresh,
                    modifier = Modifier.semantics { contentDescription = "Refresh logs" },
                ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = "Refresh logs")
                }
            }

            if (!supported) {
                Text(
                    text = "Recent logs endpoint (/api/logs/recent) is not available on this Master.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf("ALL", "WARN", "ERROR").forEach { lvl ->
                        FilterChip(
                            selected = selectedLevel == lvl,
                            onClick = { onLevelSelected(lvl) },
                            label = { Text(if (lvl == "ALL") "All" else lvl) },
                            modifier = Modifier.testTag("log_filter_${lvl.lowercase()}"),
                        )
                    }
                }

                if (logs.isEmpty()) {
                    Text(
                        text = "No log lines in the current window.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    logs.takeLast(40).asReversed().forEachIndexed { idx, entry ->
                        if (idx > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        val (fg, bg) = when (entry.level) {
                            "ERROR", "CRITICAL", "FATAL" -> statusColors.bad to statusColors.badContainer
                            "WARN", "WARNING" -> statusColors.warn to statusColors.warnContainer
                            "INFO" -> statusColors.info to statusColors.infoContainer
                            else -> MaterialTheme.colorScheme.onSurfaceVariant to MaterialTheme.colorScheme.surfaceVariant
                        }
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 4.dp),
                            verticalArrangement = Arrangement.spacedBy(3.dp),
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                StatusPill(text = entry.level, textColor = fg, containerColor = bg)
                                Text(
                                    text = listOf(entry.nodeId, entry.app).filter { it.isNotBlank() }.joinToString("/"),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                if (entry.timestamp.isNotBlank()) {
                                    Text(
                                        text = entry.timestamp.substringAfter('T').substringBefore('.').removeSuffix("Z"),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                            Text(
                                text = entry.message,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                        }
                    }
                }
            }
        }
    }
}
