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
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Clear
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.SystemUpdateAlt
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.phonecluster.companion.data.AppUpgradeInfo
import com.phonecluster.companion.data.CatalogProfile
import com.phonecluster.companion.data.DeployedApp
import com.phonecluster.companion.data.PhoneNode
import com.phonecluster.companion.state.AppsSubTab
import com.phonecluster.companion.state.SessionState
import com.phonecluster.companion.ui.theme.LocalStatusColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppsTab(
    state: SessionState,
    onSubTabSelected: (AppsSubTab) -> Unit,
    onAppAction: (name: String, action: String, nodeId: String?) -> Unit,
    onUpgradeApp: (appName: String) -> Unit,
    onSearchChange: (String) -> Unit,
    onCategorySelected: (String) -> Unit,
    onOpenDeployDialog: (CatalogProfile) -> Unit,
    onDismissDeployDialog: () -> Unit,
    onConfirmDeploy: (CatalogProfile, String?, Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(modifier = modifier.fillMaxSize()) {
        SingleChoiceSegmentedButtonRow(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 10.dp),
        ) {
            AppsSubTab.entries.forEachIndexed { idx, tab ->
                val countSuffix = when (tab) {
                    AppsSubTab.DEPLOYED -> " (${state.deployedApps.size})"
                    AppsSubTab.CATALOG -> if (state.catalogLoaded) " (${state.catalogProfiles.size})" else ""
                }
                SegmentedButton(
                    selected = state.appsSubTab == tab,
                    onClick = { onSubTabSelected(tab) },
                    shape = SegmentedButtonDefaults.itemShape(index = idx, count = AppsSubTab.entries.size),
                    modifier = Modifier
                        .testTag(if (tab == AppsSubTab.DEPLOYED) "apps_seg_deployed" else "apps_seg_catalog")
                        .semantics { contentDescription = tab.label },
                ) {
                    Text("${tab.label}$countSuffix")
                }
            }
        }

        when (state.appsSubTab) {
            AppsSubTab.DEPLOYED -> DeployedAppsView(
                apps = state.deployedApps,
                upgrades = state.appUpgrades,
                busy = state.actionInProgress != null,
                onAction = onAppAction,
                onUpgrade = onUpgradeApp,
            )
            AppsSubTab.CATALOG -> CatalogView(
                profiles = state.catalogProfiles,
                loading = state.catalogLoading,
                search = state.catalogSearch,
                selectedCategory = state.selectedCategory,
                onSearchChange = onSearchChange,
                onCategorySelected = onCategorySelected,
                onDeployClick = onOpenDeployDialog,
            )
        }
    }

    val pendingProfile = state.pendingDeployProfile
    if (pendingProfile != null) {
        DeployConfirmDialog(
            profile = pendingProfile,
            nodes = state.live?.nodes.orEmpty(),
            busy = state.actionInProgress != null,
            onDismiss = onDismissDeployDialog,
            onConfirm = { nodeId, expose -> onConfirmDeploy(pendingProfile, nodeId, expose) },
        )
    }
}

@Composable
private fun DeployedAppsView(
    apps: List<DeployedApp>,
    upgrades: Map<String, AppUpgradeInfo>,
    busy: Boolean,
    onAction: (name: String, action: String, nodeId: String?) -> Unit,
    onUpgrade: (String) -> Unit,
) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("deployed_apps_list"),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (apps.isEmpty()) {
            item(key = "deployed_empty") {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Text("No deployed apps found", style = MaterialTheme.typography.titleSmall)
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = "Switch to Catalog to browse 1,000+ self-hosted homelab profiles and deploy in 1 tap.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        } else {
            items(apps, key = { "${it.nodeId}:${it.name}" }) { app ->
                DeployedAppCard(
                    app = app,
                    upgrade = upgrades[app.name],
                    busy = busy,
                    onAction = { act -> onAction(app.name, act, app.nodeId.ifBlank { null }) },
                    onUpgrade = { onUpgrade(app.name) },
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DeployedAppCard(
    app: DeployedApp,
    upgrade: AppUpgradeInfo?,
    busy: Boolean,
    onAction: (String) -> Unit,
    onUpgrade: () -> Unit,
) {
    val statusColors = LocalStatusColors.current
    val (fg, bg) = when (app.status) {
        "running", "healthy" -> statusColors.ok to statusColors.okContainer
        "stopped", "exited", "paused" -> statusColors.warn to statusColors.warnContainer
        else -> statusColors.bad to statusColors.badContainer
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("deployed_app_${app.name}"),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(text = app.name, style = MaterialTheme.typography.titleMedium)
                    Text(
                        text = buildString {
                            append(app.nodeId.ifBlank { "cluster" })
                            if (app.uptimeSec > 0L) append(" · up ${formatUptime(app.uptimeSec)}")
                            if (app.ports.isNotEmpty()) append(" · ${app.ports.joinToString(", ")}")
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                StatusPill(
                    text = app.status.replaceFirstChar { it.uppercase() },
                    textColor = fg,
                    containerColor = bg,
                )
            }

            if (app.image.isNotBlank()) {
                Text(
                    text = app.image,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            if (upgrade?.updateAvailable == true) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    StatusPill(
                        text = "Update available (${upgrade.runningVersion} -> ${upgrade.targetVersion})",
                        textColor = statusColors.info,
                        containerColor = statusColors.infoContainer,
                    )
                    TextButton(
                        onClick = onUpgrade,
                        enabled = !busy,
                        modifier = Modifier
                            .testTag("btn_upgrade_${app.name}")
                            .semantics { contentDescription = "Upgrade ${app.name}" },
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.SystemUpdateAlt,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Upgrade")
                    }
                }
            }

            if (app.lastError.isNotBlank()) {
                Text(
                    text = app.lastError,
                    style = MaterialTheme.typography.bodySmall,
                    color = statusColors.bad,
                )
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                OutlinedButton(
                    onClick = { onAction("start") },
                    enabled = !busy,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                    modifier = Modifier
                        .testTag("btn_start_${app.name}")
                        .semantics { contentDescription = "Start ${app.name}" },
                ) {
                    Icon(Icons.Rounded.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("Start")
                }
                OutlinedButton(
                    onClick = { onAction("stop") },
                    enabled = !busy,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                    modifier = Modifier
                        .testTag("btn_stop_${app.name}")
                        .semantics { contentDescription = "Stop ${app.name}" },
                ) {
                    Icon(Icons.Rounded.Stop, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("Stop")
                }
                OutlinedButton(
                    onClick = { onAction("restart") },
                    enabled = !busy,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                    modifier = Modifier
                        .testTag("btn_restart_${app.name}")
                        .semantics { contentDescription = "Restart ${app.name}" },
                ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("Restart")
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CatalogView(
    profiles: List<CatalogProfile>,
    loading: Boolean,
    search: String,
    selectedCategory: String,
    onSearchChange: (String) -> Unit,
    onCategorySelected: (String) -> Unit,
    onDeployClick: (CatalogProfile) -> Unit,
) {
    val categories = remember(profiles) {
        listOf("all") + profiles.map { it.category }.distinct().sorted()
    }
    val filtered = remember(profiles, search, selectedCategory) {
        val q = search.trim().lowercase()
        profiles.filter { p ->
            val catOk = selectedCategory == "all" || p.category == selectedCategory
            val qOk = q.isEmpty() ||
                p.name.lowercase().contains(q) ||
                p.description.lowercase().contains(q) ||
                p.category.contains(q) ||
                p.tags.any { it.lowercase().contains(q) }
            catOk && qOk
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        OutlinedTextField(
            value = search,
            onValueChange = onSearchChange,
            placeholder = { Text("Search ${profiles.size.takeIf { it > 0 } ?: 1069} profiles...") },
            leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
            trailingIcon = {
                if (search.isNotEmpty()) {
                    IconButton(onClick = { onSearchChange("") }) {
                        Icon(Icons.Rounded.Clear, contentDescription = "Clear search")
                    }
                }
            },
            singleLine = true,
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
                .testTag("catalog_search_field")
                .semantics { contentDescription = "Search catalog profiles" },
        )

        LazyRow(
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            items(categories, key = { it }) { cat ->
                FilterChip(
                    selected = selectedCategory == cat,
                    onClick = { onCategorySelected(cat) },
                    label = { Text(if (cat == "all") "All" else cat.replaceFirstChar { it.uppercase() }) },
                    modifier = Modifier.testTag("catalog_cat_$cat"),
                )
            }
        }

        Text(
            text = if (loading) {
                "Loading catalog from Master..."
            } else {
                "Showing ${filtered.size} of ${profiles.size} profiles"
            },
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 2.dp),
        )

        if (loading && profiles.isEmpty()) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(32.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                CircularProgressIndicator()
            }
        } else {
            LazyColumn(
                modifier = Modifier
                    .fillMaxSize()
                    .testTag("catalog_list"),
                contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                items(filtered, key = { it.name }) { profile ->
                    CatalogProfileCard(
                        profile = profile,
                        onDeployClick = { onDeployClick(profile) },
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CatalogProfileCard(
    profile: CatalogProfile,
    onDeployClick: () -> Unit,
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("catalog_item_${profile.name}"),
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(text = profile.name, style = MaterialTheme.typography.titleMedium)
                    Text(
                        text = profile.category.replaceFirstChar { it.uppercase() },
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
                Button(
                    onClick = onDeployClick,
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                    modifier = Modifier
                        .testTag("btn_deploy_${profile.name}")
                        .semantics { contentDescription = "Deploy ${profile.name}" },
                ) {
                    Icon(Icons.Rounded.CloudDownload, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Deploy")
                }
            }

            if (profile.description.isNotBlank()) {
                Text(
                    text = profile.description,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                if (profile.minRamMb > 0) {
                    val ramText = if (profile.maxRamMb > profile.minRamMb) {
                        "${profile.minRamMb}-${profile.maxRamMb} MB RAM"
                    } else {
                        "${profile.minRamMb} MB RAM"
                    }
                    StatusPill(
                        text = ramText,
                        textColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        containerColor = MaterialTheme.colorScheme.surfaceVariant,
                    )
                }
                if (profile.preferredTiers.isNotEmpty()) {
                    StatusPill(
                        text = "Tier ${profile.preferredTiers.joinToString("/")}",
                        textColor = MaterialTheme.colorScheme.secondary,
                        containerColor = MaterialTheme.colorScheme.secondaryContainer,
                    )
                }
                val archText = if (profile.arches.isNotEmpty()) profile.arches.joinToString("/") else profile.arch
                if (archText.isNotBlank()) {
                    StatusPill(
                        text = archText,
                        textColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        containerColor = MaterialTheme.colorScheme.surfaceVariant,
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DeployConfirmDialog(
    profile: CatalogProfile,
    nodes: List<PhoneNode>,
    busy: Boolean,
    onDismiss: () -> Unit,
    onConfirm: (targetNodeId: String?, expose: Boolean) -> Unit,
) {
    var selectedNode by remember { mutableStateOf<String?>(null) }
    var expose by remember { mutableStateOf(true) }
    val candidateNodes = remember(nodes) { nodes.filter { it.online && !it.cordoned } }

    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.testTag("deploy_confirm_dialog"),
        title = { Text("Deploy ${profile.name}") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (profile.description.isNotBlank()) {
                    Text(
                        text = profile.description,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (profile.minRamMb > 0) {
                    KeyValueRow("Memory", "${profile.minRamMb} MB min / ${profile.maxRamMb} MB max")
                }
                if (profile.preferredTiers.isNotEmpty()) {
                    KeyValueRow("Preferred Tier", profile.preferredTiers.joinToString(", "))
                }
                if (profile.ports.isNotEmpty()) {
                    KeyValueRow("Ports", profile.ports.joinToString(", "), monospaceValue = true)
                }

                Text(
                    text = "Target Phone",
                    style = MaterialTheme.typography.titleSmall,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    FilterChip(
                        selected = selectedNode == null,
                        onClick = { selectedNode = null },
                        label = { Text("Auto") },
                    )
                    candidateNodes.forEach { n ->
                        FilterChip(
                            selected = selectedNode == n.id,
                            onClick = { selectedNode = n.id },
                            label = { Text(n.id) },
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Expose via Master ingress", style = MaterialTheme.typography.bodyMedium)
                    Switch(
                        checked = expose,
                        onCheckedChange = { expose = it },
                        modifier = Modifier.testTag("deploy_expose_switch"),
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onConfirm(selectedNode, expose) },
                enabled = !busy,
                modifier = Modifier
                    .testTag("btn_confirm_deploy")
                    .semantics { contentDescription = "Confirm Deploy" },
            ) {
                Text("Deploy Now")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        },
    )
}
