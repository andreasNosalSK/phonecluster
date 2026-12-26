package com.phonecluster.companion.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BatteryChargingFull
import androidx.compose.material.icons.rounded.BatteryUnknown
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Power
import androidx.compose.material.icons.rounded.Thermostat
import androidx.compose.material.icons.rounded.Usb
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.phonecluster.companion.data.AttentionItem
import com.phonecluster.companion.data.LiveSnapshot
import com.phonecluster.companion.data.PhoneHealthState
import com.phonecluster.companion.data.PhoneNode
import com.phonecluster.companion.data.PowerReport
import com.phonecluster.companion.state.SessionState
import com.phonecluster.companion.ui.theme.LocalStatusColors
import java.util.Locale

@Composable
fun FleetTab(
    state: SessionState,
    onPhoneClick: (String) -> Unit,
    onDismissDetail: () -> Unit,
    onToggleCordon: (String, Boolean) -> Unit,
    onToggleNoBattery: (String, Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    val live = state.live
    val selectedNode = live?.nodes?.firstOrNull { it.id == state.selectedNodeId }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .testTag("fleet_list"),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item(key = "kpi_summary") {
            FleetSummaryCard(live = live, power = state.power)
        }

        item(key = "needs_attention") {
            NeedsAttentionCard(items = state.attentionItems)
        }

        item(key = "phones_header") {
            val count = live?.nodes?.size ?: 0
            SectionTitle(
                title = "Phones ($count)",
                subtitle = "Tap any phone for controls and full diagnostics",
                modifier = Modifier.padding(top = 4.dp),
            )
        }

        if (live == null) {
            item(key = "fleet_loading") {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                ) {
                    Text(
                        text = if (state.isRefreshing) "Loading cluster snapshot..." else "No fleet snapshot received yet.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(16.dp),
                    )
                }
            }
        } else if (live.nodes.isEmpty()) {
            item(key = "fleet_empty") {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                ) {
                    Text(
                        text = "No phones configured in this cluster yet.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(16.dp),
                    )
                }
            }
        } else {
            items(live.nodes, key = { it.id }) { node ->
                PhoneCard(
                    node = node,
                    onClick = { onPhoneClick(node.id) },
                )
            }
        }
    }

    if (selectedNode != null) {
        PhoneDetailDialog(
            node = selectedNode,
            busy = state.actionInProgress != null,
            onDismiss = onDismissDetail,
            onToggleCordon = { want -> onToggleCordon(selectedNode.id, want) },
            onToggleNoBattery = { want -> onToggleNoBattery(selectedNode.id, want) },
        )
    }
}

@Composable
private fun FleetSummaryCard(
    live: LiveSnapshot?,
    power: PowerReport?,
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("fleet_summary_card"),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                KpiMetric(
                    label = "Online Phones",
                    value = if (live != null) "${live.nodesOnline}/${live.nodesTotal}" else "—",
                    subtext = if (live != null) "${live.nodesReady} ready" else null,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("kpi_online_phones"),
                )
                KpiMetric(
                    label = "Live Power",
                    value = formatWatts(power?.totalWatts),
                    subtext = formatMonthlyCost(power?.estimatedMonthlyCost),
                    modifier = Modifier
                        .weight(1f)
                        .testTag("kpi_live_power"),
                )
                KpiMetric(
                    label = "Sample Age",
                    value = formatSampleAge(live?.sampleAgeSec),
                    subtext = if (live != null && live.avgLatencyMs > 0.0) {
                        String.format(Locale.US, "%.0f ms", live.avgLatencyMs)
                    } else {
                        null
                    },
                    modifier = Modifier
                        .weight(1f)
                        .testTag("kpi_sample_age"),
                )
            }

            if (live != null) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = String.format(Locale.US, "Cluster CPU: %.0f%% (%d cores)", live.clusterCpuPct, live.totalCores),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        text = String.format(Locale.US, "RAM: %.0f%%", live.clusterRamPct),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

@Composable
private fun KpiMetric(
    label: String,
    value: String,
    subtext: String?,
    modifier: Modifier = Modifier,
) {
    Column(modifier = modifier) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(modifier = Modifier.height(2.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.titleLarge,
            color = MaterialTheme.colorScheme.onSurface,
        )
        if (!subtext.isNullOrBlank()) {
            Text(
                text = subtext,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun NeedsAttentionCard(items: List<AttentionItem>) {
    val statusColors = LocalStatusColors.current
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("fleet_attention_card"),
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
                        imageVector = if (items.isEmpty()) Icons.Rounded.CheckCircle else Icons.Rounded.Warning,
                        contentDescription = null,
                        tint = if (items.isEmpty()) statusColors.ok else statusColors.warn,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "Needs Attention",
                        style = MaterialTheme.typography.titleMedium,
                    )
                }
                StatusPill(
                    text = if (items.isEmpty()) "All clear" else "${items.size} item${if (items.size == 1) "" else "s"}",
                    textColor = if (items.isEmpty()) statusColors.ok else statusColors.warn,
                    containerColor = if (items.isEmpty()) statusColors.okContainer else statusColors.warnContainer,
                )
            }

            if (items.isEmpty()) {
                Text(
                    text = "No active cluster warnings or alerts.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                items.forEachIndexed { idx, item ->
                    if (idx > 0) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    }
                    AttentionItemRow(item = item)
                }
            }
        }
    }
}

@Composable
private fun AttentionItemRow(item: AttentionItem) {
    val statusColors = LocalStatusColors.current
    val (fg, bg, sevLabel) = when (item.severity) {
        "bad", "critical", "error" -> Triple(statusColors.bad, statusColors.badContainer, "Critical")
        "warn", "warning" -> Triple(statusColors.warn, statusColors.warnContainer, "Warning")
        else -> Triple(statusColors.info, statusColors.infoContainer, "Info")
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("attention_item_${item.id}"),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            StatusPill(text = sevLabel, textColor = fg, containerColor = bg)
            Text(
                text = item.title,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface,
            )
        }
        if (item.detail.isNotBlank()) {
            Text(
                text = item.detail,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (item.fix.isNotBlank()) {
            MonospaceHintBox(text = "Fix: ${item.fix}")
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PhoneCard(
    node: PhoneNode,
    onClick: () -> Unit,
) {
    val statusColors = LocalStatusColors.current
    val (badgeFg, badgeBg) = when (node.healthState) {
        PhoneHealthState.READY -> statusColors.ok to statusColors.okContainer
        PhoneHealthState.HEALTH_UNAVAILABLE -> statusColors.warn to statusColors.warnContainer
        PhoneHealthState.OFFLINE -> statusColors.bad to statusColors.badContainer
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("phone_card_${node.id}")
            .semantics { contentDescription = "Phone ${node.id}, ${node.statusLabel}" }
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(15.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = node.id,
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = "Tier ${node.tier} · ${node.role.replaceFirstChar { it.uppercase() }}${if (node.host.isNotBlank()) " · ${node.host}" else ""}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                StatusPill(
                    text = node.statusLabel,
                    textColor = badgeFg,
                    containerColor = badgeBg,
                )
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                if (node.activePlane.isNotBlank()) {
                    val isUsb = node.activePlane.lowercase().contains("usb")
                    StatusPill(
                        text = when (node.activePlane.lowercase()) {
                            "usb" -> "USB plane"
                            "wifi" -> "Wi-Fi plane"
                            "dual" -> "USB + Wi-Fi"
                            else -> node.activePlane.uppercase()
                        },
                        textColor = if (isUsb) statusColors.info else MaterialTheme.colorScheme.secondary,
                        containerColor = if (isUsb) statusColors.infoContainer else MaterialTheme.colorScheme.secondaryContainer,
                    )
                }
                if (node.cordoned) {
                    StatusPill(
                        text = "Cordoned",
                        textColor = statusColors.warn,
                        containerColor = statusColors.warnContainer,
                    )
                }
                if (node.quarantined) {
                    StatusPill(
                        text = "Quarantined",
                        textColor = statusColors.bad,
                        containerColor = statusColors.badContainer,
                    )
                }
                if (node.noBattery || !node.hasBattery) {
                    StatusPill(
                        text = "No battery",
                        textColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        containerColor = MaterialTheme.colorScheme.surfaceVariant,
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                StatChip(
                    label = "CPU",
                    value = when {
                        node.load1m != null && node.cpuCount > 0 -> String.format(Locale.US, "%dc / %.2f", node.cpuCount, node.load1m)
                        node.cpuCount > 0 -> "${node.cpuCount} cores"
                        else -> "—"
                    },
                    modifier = Modifier.weight(1f),
                )
                StatChip(
                    label = "RAM",
                    value = formatRamMb(node.ramUsedMb, node.ramTotalMb),
                    modifier = Modifier.weight(1f),
                )
                StatChip(
                    label = "Temp",
                    value = node.batteryTempC?.let { String.format(Locale.US, "%.1f°C", it) } ?: "—",
                    modifier = Modifier.weight(0.8f),
                )
                StatChip(
                    label = "Battery",
                    value = when {
                        node.noBattery || !node.hasBattery -> "DC"
                        node.batteryPct != null -> "${node.batteryPct}%"
                        else -> "—"
                    },
                    modifier = Modifier.weight(0.8f),
                )
            }

            if (node.error.isNotBlank() && (!node.online || node.healthUnhealthy)) {
                Text(
                    text = node.error,
                    style = MaterialTheme.typography.bodySmall,
                    color = statusColors.bad,
                )
            }
        }
    }
}

@Composable
private fun StatChip(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
) {
    Column(modifier = modifier) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

@Composable
private fun PhoneDetailDialog(
    node: PhoneNode,
    busy: Boolean,
    onDismiss: () -> Unit,
    onToggleCordon: (Boolean) -> Unit,
    onToggleNoBattery: (Boolean) -> Unit,
) {
    val statusColors = LocalStatusColors.current
    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.testTag("phone_detail_dialog"),
        title = {
            Column {
                Text(text = node.id, style = MaterialTheme.typography.titleLarge)
                Text(
                    text = "${node.statusLabel} · Tier ${node.tier} ${node.role}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                KeyValueRow("Primary Host", node.host.ifBlank { "—" }, monospaceValue = true)
                if (node.usbHost.isNotBlank()) {
                    KeyValueRow("USB Plane", node.usbHost, monospaceValue = true)
                }
                if (node.wifiHost.isNotBlank()) {
                    KeyValueRow("Wi-Fi Plane", node.wifiHost, monospaceValue = true)
                }
                KeyValueRow("Active Plane", node.activePlane.ifBlank { "—" })
                KeyValueRow(
                    "CPU",
                    if (node.cpuCount > 0) "${node.cpuCount} cores (load ${node.load1m?.let { String.format(Locale.US, "%.2f", it) } ?: "—"})" else "—",
                )
                KeyValueRow("Memory", formatRamMb(node.ramUsedMb, node.ramTotalMb))
                KeyValueRow("Temperature", node.batteryTempC?.let { String.format(Locale.US, "%.1f°C", it) } ?: "—")
                KeyValueRow(
                    "Battery",
                    if (node.noBattery || !node.hasBattery) "No battery / direct DC" else "${node.batteryPct ?: "—"}% ${node.batteryStatus}",
                )
                if (node.latencyMs != null) {
                    KeyValueRow("Latency", String.format(Locale.US, "%.1f ms", node.latencyMs))
                }
                if (node.notReadyReasons.isNotEmpty()) {
                    KeyValueRow("Not Ready", node.notReadyReasons.joinToString(", "))
                }
                if (node.error.isNotBlank()) {
                    Text(
                        text = "Error: ${node.error}",
                        style = MaterialTheme.typography.bodySmall,
                        color = statusColors.bad,
                    )
                }

                HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "No-Battery Mode",
                            style = MaterialTheme.typography.titleSmall,
                        )
                        Text(
                            text = "Mark phone as battery-removed (USB/DC powered)",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        checked = node.noBattery,
                        enabled = !busy,
                        onCheckedChange = onToggleNoBattery,
                        modifier = Modifier
                            .testTag("switch_no_battery")
                            .semantics { contentDescription = "No-Battery Mode" },
                    )
                }

                Spacer(modifier = Modifier.height(4.dp))

                if (node.cordoned) {
                    Button(
                        onClick = { onToggleCordon(false) },
                        enabled = !busy,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("btn_toggle_cordon")
                            .semantics { contentDescription = "Uncordon Phone" },
                    ) {
                        Text("Uncordon Phone")
                    }
                } else {
                    OutlinedButton(
                        onClick = { onToggleCordon(true) },
                        enabled = !busy,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("btn_toggle_cordon")
                            .semantics { contentDescription = "Cordon Phone" },
                    ) {
                        Text("Cordon Phone (Pause New Jobs)")
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.testTag("btn_close_phone_detail"),
            ) {
                Text("Close")
            }
        },
    )
}
