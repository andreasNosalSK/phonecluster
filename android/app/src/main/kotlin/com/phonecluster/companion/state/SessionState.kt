package com.phonecluster.companion.state

import com.phonecluster.companion.data.AppUpgradeInfo
import com.phonecluster.companion.data.AttentionItem
import com.phonecluster.companion.data.AuthStatus
import com.phonecluster.companion.data.CatalogProfile
import com.phonecluster.companion.data.DeployedApp
import com.phonecluster.companion.data.LiveSnapshot
import com.phonecluster.companion.data.LogEntry
import com.phonecluster.companion.data.PowerReport
import com.phonecluster.companion.data.ReliabilityReport
import com.phonecluster.companion.data.SelfTestReport
import com.phonecluster.companion.data.VolumeUsageReport

enum class AppThemeMode(val label: String) {
    NIGHT("Night"),
    DAYLIGHT("Daylight"),
    HIGH_CONTRAST("High Contrast"),
}

enum class RefreshInterval(val label: String, val millis: Long?) {
    FAST_3S("3s", 3_000L),
    NORMAL_10S("10s", 10_000L),
    MANUAL("Manual", null),
}

enum class MainTab(val label: String) {
    FLEET("Fleet"),
    APPS("Apps"),
    OPS("Ops"),
    SETTINGS("Settings"),
}

enum class AppsSubTab(val label: String) {
    DEPLOYED("Deployed"),
    CATALOG("Catalog"),
}

data class SessionState(
    val sessionGeneration: Long = 0L,
    val isUnlocked: Boolean = false,
    val isConnecting: Boolean = false,
    val masterUrlInput: String = "",
    val tokenInput: String = "",
    val rememberConnection: Boolean = false,
    val connectError: String? = null,
    val connectedBaseUrl: String = "",
    val authToken: String = "",
    val authStatus: AuthStatus? = null,
    val activeTab: MainTab = MainTab.FLEET,
    val appsSubTab: AppsSubTab = AppsSubTab.DEPLOYED,
    val themeMode: AppThemeMode = AppThemeMode.NIGHT,
    val refreshInterval: RefreshInterval = RefreshInterval.NORMAL_10S,
    val isRefreshing: Boolean = false,
    val actionInProgress: String? = null,
    val actionMessage: String? = null,
    val errorMessage: String? = null,
    // Cluster data (all scrubbed immediately on lock())
    val live: LiveSnapshot? = null,
    val power: PowerReport? = null,
    val attentionItems: List<AttentionItem> = emptyList(),
    val deployedApps: List<DeployedApp> = emptyList(),
    val appUpgrades: Map<String, AppUpgradeInfo> = emptyMap(),
    val upgradesSupported: Boolean = true,
    val catalogProfiles: List<CatalogProfile> = emptyList(),
    val catalogLoaded: Boolean = false,
    val catalogLoading: Boolean = false,
    val catalogSearch: String = "",
    val selectedCategory: String = "all",
    val volumes: VolumeUsageReport? = null,
    val selfTest: SelfTestReport? = null,
    val reliability: ReliabilityReport? = null,
    val recentLogs: List<LogEntry> = emptyList(),
    val logsSupported: Boolean = true,
    val logLevelFilter: String = "ALL",
    // Interactive dialogs
    val selectedNodeId: String? = null,
    val pendingDeployProfile: CatalogProfile? = null,
) {
    /**
     * Immediately scrubs all in-memory secrets and cluster data, invalidates any in-flight
     * async responses via [sessionGeneration], and returns the UI to the Connect/Unlock screen.
     */
    fun lock(reason: String? = null, clearRememberFlag: Boolean = false): SessionState = copy(
        sessionGeneration = sessionGeneration + 1L,
        isUnlocked = false,
        isConnecting = false,
        tokenInput = "",
        rememberConnection = if (clearRememberFlag) false else rememberConnection,
        connectError = reason,
        connectedBaseUrl = "",
        authToken = "",
        authStatus = null,
        activeTab = MainTab.FLEET,
        appsSubTab = AppsSubTab.DEPLOYED,
        isRefreshing = false,
        actionInProgress = null,
        actionMessage = null,
        errorMessage = null,
        live = null,
        power = null,
        attentionItems = emptyList(),
        deployedApps = emptyList(),
        appUpgrades = emptyMap(),
        upgradesSupported = true,
        catalogProfiles = emptyList(),
        catalogLoaded = false,
        catalogLoading = false,
        catalogSearch = "",
        selectedCategory = "all",
        volumes = null,
        selfTest = null,
        reliability = null,
        recentLogs = emptyList(),
        logsSupported = true,
        logLevelFilter = "ALL",
        selectedNodeId = null,
        pendingDeployProfile = null,
    )
}
