package com.phonecluster.companion.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.phonecluster.companion.state.CompanionViewModel
import com.phonecluster.companion.state.MainTab
import com.phonecluster.companion.state.SessionState
import com.phonecluster.companion.ui.theme.LocalStatusColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScaffold(
    state: SessionState,
    viewModel: CompanionViewModel,
    modifier: Modifier = Modifier,
) {
    val statusColors = LocalStatusColors.current
    val live = state.live

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    titleContentColor = MaterialTheme.colorScheme.onSurface,
                ),
                title = {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = live?.clusterName ?: "PhoneCluster",
                            style = MaterialTheme.typography.titleMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false),
                        )
                        if (live != null) {
                            val allUp = live.nodesTotal > 0 && live.nodesOnline == live.nodesTotal
                            StatusPill(
                                text = "${live.nodesOnline}/${live.nodesTotal} online",
                                textColor = if (allUp) statusColors.ok else statusColors.warn,
                                containerColor = if (allUp) statusColors.okContainer else statusColors.warnContainer,
                                modifier = Modifier.testTag("topbar_online_pill"),
                            )
                        }
                    }
                },
                actions = {
                    IconButton(
                        onClick = { viewModel.refreshAll(forceLiveFresh = true) },
                        modifier = Modifier
                            .testTag("action_refresh")
                            .semantics { contentDescription = "Refresh" },
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Refresh,
                            contentDescription = "Refresh",
                        )
                    }
                    IconButton(
                        onClick = { viewModel.lock() },
                        modifier = Modifier
                            .testTag("action_lock")
                            .semantics { contentDescription = "Lock" },
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Lock,
                            contentDescription = "Lock",
                            tint = MaterialTheme.colorScheme.primary,
                        )
                    }
                },
            )
        },
        bottomBar = {
            NavigationBar(
                containerColor = MaterialTheme.colorScheme.surface,
            ) {
                MainTab.entries.forEach { tab ->
                    val (icon, tag) = when (tab) {
                        MainTab.FLEET -> Icons.Rounded.PhoneAndroid to "nav_fleet"
                        MainTab.APPS -> Icons.Rounded.Apps to "nav_apps"
                        MainTab.OPS -> Icons.Rounded.Build to "nav_ops"
                        MainTab.SETTINGS -> Icons.Rounded.Settings to "nav_settings"
                    }
                    NavigationBarItem(
                        selected = state.activeTab == tab,
                        onClick = { viewModel.onSelectTab(tab) },
                        icon = { Icon(imageVector = icon, contentDescription = tab.label) },
                        label = { Text(tab.label) },
                        modifier = Modifier
                            .testTag(tag)
                            .semantics { contentDescription = tab.label },
                    )
                }
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            if (state.isRefreshing || state.actionInProgress != null) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }
            if (!state.actionInProgress.isNullOrBlank()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Spacer(modifier = Modifier.width(2.dp))
                    Text(
                        text = state.actionInProgress,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
            }
            if (!state.errorMessage.isNullOrBlank()) {
                InlineMessageBanner(
                    message = state.errorMessage,
                    isError = true,
                    onDismiss = viewModel::dismissBanner,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
                )
            } else if (!state.actionMessage.isNullOrBlank()) {
                InlineMessageBanner(
                    message = state.actionMessage,
                    isError = false,
                    onDismiss = viewModel::dismissBanner,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
                )
            }

            when (state.activeTab) {
                MainTab.FLEET -> FleetTab(
                    state = state,
                    onPhoneClick = viewModel::openPhoneDetail,
                    onDismissDetail = viewModel::closePhoneDetail,
                    onToggleCordon = viewModel::toggleNodeCordon,
                    onToggleNoBattery = viewModel::toggleNodeNoBattery,
                    modifier = Modifier.weight(1f),
                )
                MainTab.APPS -> AppsTab(
                    state = state,
                    onSubTabSelected = viewModel::onSelectAppsSubTab,
                    onAppAction = viewModel::performAppAction,
                    onUpgradeApp = viewModel::upgradeApp,
                    onSearchChange = viewModel::onCatalogSearchChange,
                    onCategorySelected = viewModel::onCategorySelected,
                    onOpenDeployDialog = viewModel::openDeployDialog,
                    onDismissDeployDialog = viewModel::closeDeployDialog,
                    onConfirmDeploy = viewModel::deployCatalogApp,
                    modifier = Modifier.weight(1f),
                )
                MainTab.OPS -> OpsTab(
                    state = state,
                    onRunSelfTest = viewModel::runSelfTest,
                    onRefreshOps = viewModel::refreshOpsTab,
                    onLogLevelSelected = viewModel::onLogLevelSelected,
                    onRefreshLogs = viewModel::refreshRecentLogs,
                    modifier = Modifier.weight(1f),
                )
                MainTab.SETTINGS -> SettingsTab(
                    state = state,
                    onThemeChange = viewModel::onThemeChange,
                    onRefreshIntervalChange = viewModel::onRefreshIntervalChange,
                    onRememberChange = viewModel::onRememberConnectionChange,
                    onLockAndDisconnect = viewModel::lockAndDisconnect,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}
