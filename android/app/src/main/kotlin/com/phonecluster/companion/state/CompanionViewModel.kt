package com.phonecluster.companion.state

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.phonecluster.companion.data.ApiResult
import com.phonecluster.companion.data.CatalogProfile
import com.phonecluster.companion.data.ConnectionPreferences
import com.phonecluster.companion.data.PhoneClusterApi
import com.phonecluster.companion.data.PreferencesStore
import com.phonecluster.companion.data.ReliabilityReport
import com.phonecluster.companion.data.SelfTestReport
import com.phonecluster.companion.data.UrlValidationResult
import com.phonecluster.companion.data.UrlValidator
import com.phonecluster.companion.data.VolumeUsageReport
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class CompanionViewModel(application: Application) : AndroidViewModel(application) {
    private val prefs: PreferencesStore = ConnectionPreferences(application)
    private val api = PhoneClusterApi()

    private val _state = MutableStateFlow(
        SessionState(
            masterUrlInput = prefs.loadRememberedUrl(),
            tokenInput = prefs.loadRememberedToken(),
            rememberConnection = prefs.isRememberConnectionEnabled(),
            themeMode = prefs.loadTheme(),
            refreshInterval = prefs.loadRefreshInterval(),
        )
    )
    val state: StateFlow<SessionState> = _state.asStateFlow()

    private var autoRefreshJob: Job? = null
    private var selfTestPollJob: Job? = null

    fun onMasterUrlChange(value: String) {
        _state.update { it.copy(masterUrlInput = value, connectError = null) }
    }

    fun onTokenChange(value: String) {
        _state.update { it.copy(tokenInput = value, connectError = null) }
    }

    fun onRememberConnectionChange(remember: Boolean) {
        _state.update { it.copy(rememberConnection = remember) }
        if (!remember) {
            prefs.clearRememberedConnection()
        } else if (_state.value.isUnlocked) {
            prefs.saveConnection(true, _state.value.connectedBaseUrl, _state.value.authToken)
        }
    }

    fun applyQuickUrl(url: String) {
        _state.update { it.copy(masterUrlInput = url, connectError = null) }
    }

    fun onThemeChange(mode: AppThemeMode) {
        prefs.saveTheme(mode)
        _state.update { it.copy(themeMode = mode) }
    }

    fun onRefreshIntervalChange(interval: RefreshInterval) {
        prefs.saveRefreshInterval(interval)
        _state.update { it.copy(refreshInterval = interval) }
        restartAutoRefreshLoop()
    }

    fun onSelectTab(tab: MainTab) {
        _state.update { it.copy(activeTab = tab, errorMessage = null) }
        val s = _state.value
        if (!s.isUnlocked) return
        when (tab) {
            MainTab.FLEET -> refreshAll(forceLiveFresh = false)
            MainTab.APPS -> {
                refreshAppsTab()
                if (s.appsSubTab == AppsSubTab.CATALOG && !s.catalogLoaded) {
                    loadCatalog()
                }
            }
            MainTab.OPS -> refreshOpsTab()
            MainTab.SETTINGS -> Unit
        }
    }

    fun onSelectAppsSubTab(subTab: AppsSubTab) {
        _state.update { it.copy(appsSubTab = subTab) }
        val s = _state.value
        if (!s.isUnlocked) return
        if (subTab == AppsSubTab.CATALOG && !s.catalogLoaded && !s.catalogLoading) {
            loadCatalog()
        } else if (subTab == AppsSubTab.DEPLOYED) {
            refreshAppsTab()
        }
    }

    fun onCatalogSearchChange(query: String) {
        _state.update { it.copy(catalogSearch = query) }
    }

    fun onCategorySelected(category: String) {
        _state.update { it.copy(selectedCategory = category) }
    }

    fun onLogLevelSelected(level: String) {
        _state.update { it.copy(logLevelFilter = level) }
        refreshRecentLogs()
    }

    fun openPhoneDetail(nodeId: String) {
        _state.update { it.copy(selectedNodeId = nodeId) }
    }

    fun closePhoneDetail() {
        _state.update { it.copy(selectedNodeId = null) }
    }

    fun openDeployDialog(profile: CatalogProfile) {
        _state.update { it.copy(pendingDeployProfile = profile) }
    }

    fun closeDeployDialog() {
        _state.update { it.copy(pendingDeployProfile = null) }
    }

    fun dismissBanner() {
        _state.update { it.copy(actionMessage = null, errorMessage = null) }
    }

    fun connectAndUnlock() {
        val current = _state.value
        if (current.isConnecting) return

        val trimmedInput = current.masterUrlInput.trim { it == ' ' }
        val normalizedUrl = when (val res = UrlValidator.validate(trimmedInput)) {
            is UrlValidationResult.Invalid -> {
                _state.update { it.copy(connectError = res.reason) }
                return
            }
            is UrlValidationResult.Valid -> res.normalizedUrl
        }

        val token = current.tokenInput.trim()
        val gen = current.sessionGeneration
        _state.update {
            it.copy(
                masterUrlInput = normalizedUrl,
                isConnecting = true,
                connectError = null,
            )
        }

        viewModelScope.launch {
            val statusResult = api.getAuthStatus(normalizedUrl)
            if (_state.value.sessionGeneration != gen) return@launch

            val authStatus = when (statusResult) {
                is ApiResult.Success -> statusResult.data
                is ApiResult.Unauthorized -> {
                    _state.update { it.copy(isConnecting = false, connectError = statusResult.message) }
                    return@launch
                }
                is ApiResult.Forbidden -> {
                    _state.update { it.copy(isConnecting = false, connectError = statusResult.message) }
                    return@launch
                }
                is ApiResult.NotFound -> null // Older Master without /api/auth/status
                is ApiResult.Error -> {
                    _state.update { it.copy(isConnecting = false, connectError = statusResult.message) }
                    return@launch
                }
            }

            if (token.isEmpty()) {
                if (authStatus == null || authStatus.loginRequired) {
                    _state.update {
                        it.copy(
                            isConnecting = false,
                            connectError = "Dashboard token is required. Run `pc dashboard-login show` on your Master.",
                        )
                    }
                    return@launch
                }
            } else {
                when (val verify = api.verifyAuth(normalizedUrl, token)) {
                    is ApiResult.Success -> {
                        if (!verify.data.valid) {
                            _state.update {
                                it.copy(isConnecting = false, connectError = "Master rejected the dashboard token.")
                            }
                            return@launch
                        }
                    }
                    is ApiResult.Unauthorized -> {
                        _state.update { it.copy(isConnecting = false, connectError = verify.message) }
                        return@launch
                    }
                    is ApiResult.Forbidden -> {
                        _state.update { it.copy(isConnecting = false, connectError = verify.message) }
                        return@launch
                    }
                    is ApiResult.NotFound -> {
                        _state.update {
                            it.copy(isConnecting = false, connectError = "Master did not recognize /api/auth/verify.")
                        }
                        return@launch
                    }
                    is ApiResult.Error -> {
                        _state.update { it.copy(isConnecting = false, connectError = verify.message) }
                        return@launch
                    }
                }
            }

            if (_state.value.sessionGeneration != gen) return@launch

            prefs.saveConnection(_state.value.rememberConnection, normalizedUrl, token)
            _state.update {
                it.copy(
                    isConnecting = false,
                    isUnlocked = true,
                    connectedBaseUrl = normalizedUrl,
                    authToken = token,
                    tokenInput = "",
                    authStatus = authStatus,
                    connectError = null,
                    errorMessage = null,
                )
            }
            refreshAll(forceLiveFresh = true)
            restartAutoRefreshLoop()
        }
    }

    /**
     * Immediately locks the companion, scrubs every in-memory token/data structure, cancels polling,
     * and returns to the Connect screen.
     */
    fun lock(reason: String? = null) {
        autoRefreshJob?.cancel()
        autoRefreshJob = null
        selfTestPollJob?.cancel()
        selfTestPollJob = null
        _state.update { it.lock(reason = reason, clearRememberFlag = false) }
    }

    /**
     * Locks AND wipes any saved connection credentials from device storage.
     */
    fun lockAndDisconnect() {
        prefs.clearRememberedConnection()
        autoRefreshJob?.cancel()
        autoRefreshJob = null
        selfTestPollJob?.cancel()
        selfTestPollJob = null
        _state.update { it.lock(reason = null, clearRememberFlag = true) }
    }

    fun refreshAll(forceLiveFresh: Boolean = false) {
        val snap = _state.value
        if (!snap.isUnlocked) return
        val gen = snap.sessionGeneration
        val baseUrl = snap.connectedBaseUrl
        val token = snap.authToken

        _state.update { it.copy(isRefreshing = true) }
        viewModelScope.launch {
            coroutineScope {
                val liveDeferred = async { api.getLive(baseUrl, token.ifBlank { null }, fresh = forceLiveFresh) }
                val attentionDeferred = async {
                    if (token.isNotBlank()) api.getAttention(baseUrl, token) else null
                }
                val powerDeferred = async {
                    if (token.isNotBlank()) api.getPower(baseUrl, token) else null
                }

                val liveRes = liveDeferred.await()
                val attentionRes = attentionDeferred.await()
                val powerRes = powerDeferred.await()

                if (_state.value.sessionGeneration != gen) return@coroutineScope

                if (liveRes is ApiResult.Unauthorized) {
                    lock("Session expired or token rejected (${liveRes.message}).")
                    return@coroutineScope
                }

                _state.update { cur ->
                    if (cur.sessionGeneration != gen) return@update cur
                    var next = cur.copy(isRefreshing = false)
                    when (liveRes) {
                        is ApiResult.Success -> next = next.copy(live = liveRes.data, errorMessage = null)
                        is ApiResult.Error -> next = next.copy(errorMessage = liveRes.message)
                        is ApiResult.Forbidden -> next = next.copy(errorMessage = liveRes.message)
                        is ApiResult.NotFound -> next = next.copy(errorMessage = liveRes.message)
                        is ApiResult.Unauthorized -> Unit
                    }
                    when (attentionRes) {
                        is ApiResult.Success -> next = next.copy(attentionItems = attentionRes.data)
                        else -> Unit
                    }
                    when (powerRes) {
                        is ApiResult.Success -> next = next.copy(power = powerRes.data)
                        else -> Unit
                    }
                    next
                }
            }

            if (_state.value.sessionGeneration != gen) return@launch
            when (_state.value.activeTab) {
                MainTab.APPS -> refreshAppsTab()
                MainTab.OPS -> refreshOpsTab()
                else -> Unit
            }
        }
    }

    fun refreshAppsTab() {
        val snap = _state.value
        if (!snap.isUnlocked) return
        val gen = snap.sessionGeneration
        val baseUrl = snap.connectedBaseUrl
        val token = snap.authToken
        if (token.isBlank()) {
            _state.update {
                it.copy(errorMessage = "Provide your dashboard token to inspect and manage apps.")
            }
            return
        }

        viewModelScope.launch {
            coroutineScope {
                val deployedDeferred = async { api.getDeployedApps(baseUrl, token) }
                val upgradesDeferred = async { api.getAppUpgrades(baseUrl, token) }

                val deployedRes = deployedDeferred.await()
                val upgradesRes = upgradesDeferred.await()

                if (_state.value.sessionGeneration != gen) return@coroutineScope

                if (deployedRes is ApiResult.Unauthorized) {
                    lock("Token rejected while loading apps.")
                    return@coroutineScope
                }

                _state.update { cur ->
                    if (cur.sessionGeneration != gen) return@update cur
                    var next = cur
                    when (deployedRes) {
                        is ApiResult.Success -> next = next.copy(deployedApps = deployedRes.data)
                        is ApiResult.Error -> next = next.copy(errorMessage = deployedRes.message)
                        is ApiResult.Forbidden -> next = next.copy(errorMessage = deployedRes.message)
                        is ApiResult.NotFound -> next = next.copy(deployedApps = emptyList())
                        is ApiResult.Unauthorized -> Unit
                    }
                    when (upgradesRes) {
                        is ApiResult.Success -> next = next.copy(
                            appUpgrades = upgradesRes.data.associateBy { it.app },
                            upgradesSupported = true,
                        )
                        is ApiResult.NotFound -> next = next.copy(
                            appUpgrades = emptyMap(),
                            upgradesSupported = false,
                        )
                        else -> Unit
                    }
                    next
                }
            }
        }
    }

    fun loadCatalog(force: Boolean = false) {
        val snap = _state.value
        if (!snap.isUnlocked || (snap.catalogLoading && !force)) return
        val gen = snap.sessionGeneration
        val baseUrl = snap.connectedBaseUrl
        val token = snap.authToken
        if (token.isBlank()) {
            _state.update { it.copy(errorMessage = "Dashboard token is required to browse the catalog.") }
            return
        }

        _state.update { it.copy(catalogLoading = true) }
        viewModelScope.launch {
            val res = api.getAppCatalog(baseUrl, token)
            if (_state.value.sessionGeneration != gen) return@launch
            when (res) {
                is ApiResult.Success -> _state.update {
                    it.copy(
                        catalogProfiles = res.data,
                        catalogLoaded = true,
                        catalogLoading = false,
                    )
                }
                is ApiResult.Unauthorized -> lock("Token rejected while loading catalog.")
                is ApiResult.Error -> _state.update {
                    it.copy(catalogLoading = false, errorMessage = res.message)
                }
                is ApiResult.Forbidden -> _state.update {
                    it.copy(catalogLoading = false, errorMessage = res.message)
                }
                is ApiResult.NotFound -> _state.update {
                    it.copy(catalogLoading = false, catalogProfiles = emptyList(), catalogLoaded = true)
                }
            }
        }
    }

    fun refreshOpsTab() {
        val snap = _state.value
        if (!snap.isUnlocked) return
        val gen = snap.sessionGeneration
        val baseUrl = snap.connectedBaseUrl
        val token = snap.authToken
        if (token.isBlank()) {
            _state.update { it.copy(errorMessage = "Dashboard token is required for Ops panels.") }
            return
        }

        viewModelScope.launch {
            coroutineScope {
                val volumesDeferred = async { api.getStorageVolumes(baseUrl, token) }
                val selfTestDeferred = async { api.getSelfTest(baseUrl, token) }
                val reliabilityDeferred = async { api.getReliability(baseUrl, token) }
                val logsDeferred = async {
                    api.getRecentLogs(
                        baseUrl,
                        token,
                        tail = 80,
                        limit = 120,
                        level = snap.logLevelFilter.takeIf { it != "ALL" },
                    )
                }

                val volumesRes = volumesDeferred.await()
                val selfTestRes = selfTestDeferred.await()
                val reliabilityRes = reliabilityDeferred.await()
                val logsRes = logsDeferred.await()

                if (_state.value.sessionGeneration != gen) return@coroutineScope

                if (volumesRes is ApiResult.Unauthorized || selfTestRes is ApiResult.Unauthorized) {
                    lock("Token rejected while loading Ops data.")
                    return@coroutineScope
                }

                _state.update { cur ->
                    if (cur.sessionGeneration != gen) return@update cur
                    var next = cur
                    next = when (volumesRes) {
                        is ApiResult.Success -> next.copy(volumes = volumesRes.data)
                        is ApiResult.NotFound -> next.copy(
                            volumes = VolumeUsageReport(
                                supported = false,
                                volumes = emptyList(),
                                totalBytes = 0L,
                                totalMb = 0.0,
                                nodesChecked = emptyList(),
                                nodesSkipped = emptyList(),
                                warnings = emptyList(),
                            )
                        )
                        else -> next
                    }
                    next = when (selfTestRes) {
                        is ApiResult.Success -> next.copy(selfTest = selfTestRes.data)
                        is ApiResult.NotFound -> next.copy(
                            selfTest = SelfTestReport(
                                supported = false,
                                running = false,
                                dryRun = true,
                                node = "",
                                ok = null,
                                passed = 0,
                                failed = 0,
                                skipped = 0,
                                startedAt = null,
                                finishedAt = null,
                                error = "",
                                steps = emptyList(),
                            )
                        )
                        else -> next
                    }
                    next = when (reliabilityRes) {
                        is ApiResult.Success -> next.copy(reliability = reliabilityRes.data)
                        is ApiResult.NotFound -> next.copy(
                            reliability = ReliabilityReport(
                                supported = false,
                                backupsEnabled = false,
                                failoverEnabled = false,
                                backupPolicyError = "",
                                failoverPolicyError = "",
                                canRestore = false,
                                offsiteConfigured = false,
                                heldMovesCount = 0,
                                pendingCount = 0,
                                backupApps = emptyList(),
                                failoverEvents = emptyList(),
                            )
                        )
                        else -> next
                    }
                    next = when (logsRes) {
                        is ApiResult.Success -> next.copy(recentLogs = logsRes.data, logsSupported = true)
                        is ApiResult.NotFound -> next.copy(recentLogs = emptyList(), logsSupported = false)
                        else -> next
                    }
                    next
                }

                if (_state.value.selfTest?.running == true) {
                    startSelfTestPolling(gen)
                }
            }
        }
    }

    fun refreshRecentLogs() {
        val snap = _state.value
        if (!snap.isUnlocked || snap.authToken.isBlank()) return
        val gen = snap.sessionGeneration
        val level = snap.logLevelFilter.takeIf { it != "ALL" }
        viewModelScope.launch {
            val res = api.getRecentLogs(snap.connectedBaseUrl, snap.authToken, tail = 80, limit = 120, level = level)
            if (_state.value.sessionGeneration != gen) return@launch
            when (res) {
                is ApiResult.Success -> _state.update { it.copy(recentLogs = res.data, logsSupported = true) }
                is ApiResult.NotFound -> _state.update { it.copy(recentLogs = emptyList(), logsSupported = false) }
                is ApiResult.Unauthorized -> lock("Token rejected while loading logs.")
                is ApiResult.Error -> _state.update { it.copy(errorMessage = res.message) }
                is ApiResult.Forbidden -> _state.update { it.copy(errorMessage = res.message) }
            }
        }
    }

    fun runSelfTest(dryRun: Boolean) {
        val snap = _state.value
        if (!snap.isUnlocked) return
        if (snap.authToken.isBlank()) {
            _state.update { it.copy(errorMessage = "Dashboard token is required to run self-test.") }
            return
        }
        val gen = snap.sessionGeneration
        val label = if (dryRun) "Running dry-run self-test..." else "Running full self-test..."
        _state.update { it.copy(actionInProgress = label, errorMessage = null, actionMessage = null) }

        viewModelScope.launch {
            val res = api.runSelfTest(snap.connectedBaseUrl, snap.authToken, dryRun = dryRun)
            if (_state.value.sessionGeneration != gen) return@launch
            when (res) {
                is ApiResult.Success -> {
                    _state.update {
                        it.copy(
                            actionInProgress = null,
                            selfTest = res.data,
                            actionMessage = if (res.data.running) "Self-test started." else "Self-test finished.",
                        )
                    }
                    if (res.data.running) {
                        startSelfTestPolling(gen)
                    }
                }
                is ApiResult.NotFound -> _state.update {
                    it.copy(
                        actionInProgress = null,
                        selfTest = SelfTestReport(
                            supported = false,
                            running = false,
                            dryRun = dryRun,
                            node = "",
                            ok = null,
                            passed = 0,
                            failed = 0,
                            skipped = 0,
                            startedAt = null,
                            finishedAt = null,
                            error = "",
                            steps = emptyList(),
                        ),
                        errorMessage = "Self-test API (/api/selftest) is not available on this Master version.",
                    )
                }
                is ApiResult.Unauthorized -> lock("Token rejected while starting self-test.")
                is ApiResult.Forbidden -> _state.update {
                    it.copy(actionInProgress = null, errorMessage = res.message)
                }
                is ApiResult.Error -> _state.update {
                    it.copy(actionInProgress = null, errorMessage = res.message)
                }
            }
        }
    }

    private fun startSelfTestPolling(gen: Long) {
        selfTestPollJob?.cancel()
        selfTestPollJob = viewModelScope.launch {
            repeat(60) {
                delay(1_500L)
                val cur = _state.value
                if (!cur.isUnlocked || cur.sessionGeneration != gen) return@launch
                val res = api.getSelfTest(cur.connectedBaseUrl, cur.authToken)
                if (_state.value.sessionGeneration != gen) return@launch
                if (res is ApiResult.Success) {
                    _state.update { it.copy(selfTest = res.data) }
                    if (!res.data.running) return@launch
                } else {
                    return@launch
                }
            }
        }
    }

    fun performAppAction(name: String, action: String, nodeId: String?) {
        val snap = _state.value
        if (!snap.isUnlocked) return
        if (snap.authToken.isBlank()) {
            _state.update { it.copy(errorMessage = "Dashboard token is required for app actions.") }
            return
        }
        val gen = snap.sessionGeneration
        _state.update { it.copy(actionInProgress = "$action $name...", errorMessage = null) }
        viewModelScope.launch {
            val res = api.appAction(snap.connectedBaseUrl, snap.authToken, name = name, action = action, nodeId = nodeId)
            if (_state.value.sessionGeneration != gen) return@launch
            when (res) {
                is ApiResult.Success -> {
                    _state.update { it.copy(actionInProgress = null, actionMessage = res.data) }
                    refreshAppsTab()
                    refreshAll(forceLiveFresh = true)
                }
                is ApiResult.Unauthorized -> lock("Token rejected during app $action.")
                is ApiResult.Forbidden -> _state.update { it.copy(actionInProgress = null, errorMessage = res.message) }
                is ApiResult.NotFound -> _state.update { it.copy(actionInProgress = null, errorMessage = res.message) }
                is ApiResult.Error -> _state.update { it.copy(actionInProgress = null, errorMessage = res.message) }
            }
        }
    }

    fun deployCatalogApp(profile: CatalogProfile, targetNodeId: String?, expose: Boolean) {
        val snap = _state.value
        if (!snap.isUnlocked) return
        if (snap.authToken.isBlank()) {
            _state.update { it.copy(errorMessage = "Dashboard token is required to deploy apps.") }
            return
        }
        val gen = snap.sessionGeneration
        _state.update {
            it.copy(
                pendingDeployProfile = null,
                actionInProgress = "Deploying ${profile.name}...",
                errorMessage = null,
            )
        }
        viewModelScope.launch {
            val res = api.deployApp(
                snap.connectedBaseUrl,
                snap.authToken,
                name = profile.name,
                nodeId = targetNodeId,
                expose = expose,
            )
            if (_state.value.sessionGeneration != gen) return@launch
            when (res) {
                is ApiResult.Success -> {
                    _state.update {
                        it.copy(
                            actionInProgress = null,
                            actionMessage = res.data,
                            appsSubTab = AppsSubTab.DEPLOYED,
                        )
                    }
                    refreshAppsTab()
                    refreshAll(forceLiveFresh = true)
                }
                is ApiResult.Unauthorized -> lock("Token rejected during deploy.")
                is ApiResult.Forbidden -> _state.update { it.copy(actionInProgress = null, errorMessage = res.message) }
                is ApiResult.NotFound -> _state.update { it.copy(actionInProgress = null, errorMessage = res.message) }
                is ApiResult.Error -> _state.update { it.copy(actionInProgress = null, errorMessage = res.message) }
            }
        }
    }

    fun upgradeApp(appName: String) {
        val snap = _state.value
        if (!snap.isUnlocked) return
        if (snap.authToken.isBlank()) {
            _state.update { it.copy(errorMessage = "Dashboard token is required to upgrade apps.") }
            return
        }
        val gen = snap.sessionGeneration
        _state.update { it.copy(actionInProgress = "Starting upgrade for $appName...", errorMessage = null) }
        viewModelScope.launch {
            val res = api.upgradeApp(snap.connectedBaseUrl, snap.authToken, app = appName)
            if (_state.value.sessionGeneration != gen) return@launch
            when (res) {
                is ApiResult.Success -> {
                    _state.update { it.copy(actionInProgress = null, actionMessage = res.data) }
                    refreshAppsTab()
                }
                is ApiResult.Unauthorized -> lock("Token rejected during upgrade.")
                is ApiResult.Forbidden -> _state.update { it.copy(actionInProgress = null, errorMessage = res.message) }
                is ApiResult.NotFound -> _state.update { it.copy(actionInProgress = null, errorMessage = res.message) }
                is ApiResult.Error -> _state.update { it.copy(actionInProgress = null, errorMessage = res.message) }
            }
        }
    }

    fun toggleNodeCordon(nodeId: String, wantCordoned: Boolean) {
        val snap = _state.value
        if (!snap.isUnlocked) return
        if (snap.authToken.isBlank()) {
            _state.update { it.copy(errorMessage = "Dashboard token is required to cordon or uncordon a phone.") }
            return
        }
        val gen = snap.sessionGeneration
        val label = if (wantCordoned) "Cordoning $nodeId..." else "Uncordoning $nodeId..."
        _state.update { it.copy(actionInProgress = label, errorMessage = null) }
        viewModelScope.launch {
            val res = api.setNodeCordon(snap.connectedBaseUrl, snap.authToken, nodeId = nodeId, cordoned = wantCordoned)
            if (_state.value.sessionGeneration != gen) return@launch
            when (res) {
                is ApiResult.Success -> {
                    _state.update { it.copy(actionInProgress = null, actionMessage = res.data) }
                    refreshAll(forceLiveFresh = true)
                }
                is ApiResult.Unauthorized -> lock("Token rejected while updating cordon.")
                is ApiResult.Forbidden -> _state.update { it.copy(actionInProgress = null, errorMessage = res.message) }
                is ApiResult.NotFound -> _state.update { it.copy(actionInProgress = null, errorMessage = res.message) }
                is ApiResult.Error -> _state.update { it.copy(actionInProgress = null, errorMessage = res.message) }
            }
        }
    }

    fun toggleNodeNoBattery(nodeId: String, wantNoBattery: Boolean) {
        val snap = _state.value
        if (!snap.isUnlocked) return
        if (snap.authToken.isBlank()) {
            _state.update { it.copy(errorMessage = "Dashboard token is required to change no-battery mode.") }
            return
        }
        val gen = snap.sessionGeneration
        _state.update { it.copy(actionInProgress = "Updating battery mode for $nodeId...", errorMessage = null) }
        viewModelScope.launch {
            val res = api.setNodeNoBattery(snap.connectedBaseUrl, snap.authToken, nodeId = nodeId, noBattery = wantNoBattery)
            if (_state.value.sessionGeneration != gen) return@launch
            when (res) {
                is ApiResult.Success -> {
                    _state.update { it.copy(actionInProgress = null, actionMessage = res.data) }
                    refreshAll(forceLiveFresh = true)
                }
                is ApiResult.Unauthorized -> lock("Token rejected while updating no-battery mode.")
                is ApiResult.Forbidden -> _state.update { it.copy(actionInProgress = null, errorMessage = res.message) }
                is ApiResult.NotFound -> _state.update { it.copy(actionInProgress = null, errorMessage = res.message) }
                is ApiResult.Error -> _state.update { it.copy(actionInProgress = null, errorMessage = res.message) }
            }
        }
    }

    private fun restartAutoRefreshLoop() {
        autoRefreshJob?.cancel()
        autoRefreshJob = null
        val snap = _state.value
        val intervalMs = snap.refreshInterval.millis ?: return
        if (!snap.isUnlocked) return
        val gen = snap.sessionGeneration

        autoRefreshJob = viewModelScope.launch {
            while (isActive) {
                delay(intervalMs)
                // The screen stops collecting while the app is in the background. Nobody sees new numbers then.
                _state.subscriptionCount.first { it > 0 }
                val cur = _state.value
                if (!cur.isUnlocked || cur.sessionGeneration != gen) break
                if (!cur.isRefreshing) {
                    refreshAll(forceLiveFresh = false)
                }
            }
        }
    }
}
