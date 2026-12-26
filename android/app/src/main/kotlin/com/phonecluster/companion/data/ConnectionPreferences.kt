package com.phonecluster.companion.data

import android.content.Context
import com.phonecluster.companion.state.AppThemeMode
import com.phonecluster.companion.state.RefreshInterval

interface PreferencesStore {
    fun loadTheme(): AppThemeMode
    fun saveTheme(theme: AppThemeMode)
    fun loadRefreshInterval(): RefreshInterval
    fun saveRefreshInterval(interval: RefreshInterval)
    fun isRememberConnectionEnabled(): Boolean
    fun loadRememberedUrl(): String
    fun loadRememberedToken(): String
    fun saveConnection(remember: Boolean, url: String, token: String)
    fun clearRememberedConnection()
}

class ConnectionPreferences(context: Context) : PreferencesStore {
    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    override fun loadTheme(): AppThemeMode {
        val raw = prefs.getString(KEY_THEME, AppThemeMode.NIGHT.name)
        return AppThemeMode.entries.firstOrNull { it.name == raw } ?: AppThemeMode.NIGHT
    }

    override fun saveTheme(theme: AppThemeMode) {
        prefs.edit().putString(KEY_THEME, theme.name).apply()
    }

    override fun loadRefreshInterval(): RefreshInterval {
        val raw = prefs.getString(KEY_REFRESH, RefreshInterval.NORMAL_10S.name)
        return RefreshInterval.entries.firstOrNull { it.name == raw } ?: RefreshInterval.NORMAL_10S
    }

    override fun saveRefreshInterval(interval: RefreshInterval) {
        prefs.edit().putString(KEY_REFRESH, interval.name).apply()
    }

    override fun isRememberConnectionEnabled(): Boolean =
        prefs.getBoolean(KEY_REMEMBER, false)

    override fun loadRememberedUrl(): String =
        if (isRememberConnectionEnabled()) prefs.getString(KEY_URL, "") ?: "" else ""

    override fun loadRememberedToken(): String =
        if (isRememberConnectionEnabled()) prefs.getString(KEY_TOKEN, "") ?: "" else ""

    override fun saveConnection(remember: Boolean, url: String, token: String) {
        if (remember) {
            prefs.edit()
                .putBoolean(KEY_REMEMBER, true)
                .putString(KEY_URL, url)
                .putString(KEY_TOKEN, token)
                .apply()
        } else {
            clearRememberedConnection()
        }
    }

    override fun clearRememberedConnection() {
        prefs.edit()
            .putBoolean(KEY_REMEMBER, false)
            .remove(KEY_URL)
            .remove(KEY_TOKEN)
            .apply()
    }

    companion object {
        private const val PREFS_NAME = "phonecluster_companion_prefs"
        private const val KEY_THEME = "theme_mode"
        private const val KEY_REFRESH = "refresh_interval"
        private const val KEY_REMEMBER = "remember_connection"
        private const val KEY_URL = "saved_master_url"
        private const val KEY_TOKEN = "saved_dashboard_token"
    }
}
