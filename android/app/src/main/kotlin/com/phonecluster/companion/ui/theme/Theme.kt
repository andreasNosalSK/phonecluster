package com.phonecluster.companion.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import com.phonecluster.companion.state.AppThemeMode

@Immutable
data class StatusColors(
    val ok: Color,
    val okContainer: Color,
    val warn: Color,
    val warnContainer: Color,
    val bad: Color,
    val badContainer: Color,
    val info: Color,
    val infoContainer: Color,
    val isHighContrast: Boolean = false,
)

val LocalStatusColors = staticCompositionLocalOf {
    StatusColors(
        ok = StatusOkDark,
        okContainer = Color(0xFF133322),
        warn = StatusWarnDark,
        warnContainer = Color(0xFF3A2A10),
        bad = StatusBadDark,
        badContainer = Color(0xFF3E181B),
        info = StatusInfoDark,
        infoContainer = Color(0xFF143144),
    )
}

private val NightColorScheme = darkColorScheme(
    primary = EmberPrimary,
    onPrimary = Color.White,
    primaryContainer = EmberContainer,
    onPrimaryContainer = EmberOnContainer,
    secondary = NightSecondary,
    onSecondary = Color(0xFF072130),
    secondaryContainer = NightSecondaryContainer,
    onSecondaryContainer = NightOnSecondaryContainer,
    background = NightBackground,
    onBackground = NightOnBackground,
    surface = NightSurface,
    onSurface = NightOnBackground,
    surfaceVariant = NightSurfaceVariant,
    onSurfaceVariant = NightOnSurfaceVariant,
    outline = NightOutline,
    outlineVariant = Color(0xFF233344),
    error = StatusBadDark,
    onError = Color(0xFF2B0609),
    errorContainer = Color(0xFF47151A),
    onErrorContainer = Color(0xFFFFD8DB),
)

private val DaylightColorScheme = lightColorScheme(
    primary = DayEmberPrimary,
    onPrimary = Color.White,
    primaryContainer = DayEmberContainer,
    onPrimaryContainer = DayEmberOnContainer,
    secondary = DaySecondary,
    onSecondary = Color.White,
    secondaryContainer = DaySecondaryContainer,
    onSecondaryContainer = DayOnSecondaryContainer,
    background = DayBackground,
    onBackground = DayOnBackground,
    surface = DaySurface,
    onSurface = DayOnBackground,
    surfaceVariant = DaySurfaceVariant,
    onSurfaceVariant = DayOnSurfaceVariant,
    outline = DayOutline,
    outlineVariant = Color(0xFFD3DDE6),
    error = StatusBadLight,
    onError = Color.White,
    errorContainer = Color(0xFFFFDAD8),
    onErrorContainer = Color(0xFF410004),
)

private val HighContrastColorScheme = darkColorScheme(
    primary = ContrastPrimary,
    onPrimary = ContrastOnPrimary,
    primaryContainer = ContrastPrimaryContainer,
    onPrimaryContainer = ContrastPrimary,
    secondary = ContrastSecondary,
    onSecondary = ContrastOnSecondary,
    secondaryContainer = Color(0xFF003737),
    onSecondaryContainer = ContrastSecondary,
    tertiary = ContrastEmber,
    onTertiary = Color.Black,
    background = ContrastBackground,
    onBackground = Color.White,
    surface = ContrastSurface,
    onSurface = Color.White,
    surfaceVariant = ContrastSurfaceVariant,
    onSurfaceVariant = Color(0xFFE5E5E5),
    outline = ContrastOutline,
    outlineVariant = Color(0xFFBDBDBD),
    error = StatusBadContrast,
    onError = Color.Black,
    errorContainer = Color(0xFF4D0000),
    onErrorContainer = Color.White,
)

private val NightStatus = StatusColors(
    ok = StatusOkDark,
    okContainer = Color(0xFF133322),
    warn = StatusWarnDark,
    warnContainer = Color(0xFF3A2A10),
    bad = StatusBadDark,
    badContainer = Color(0xFF3E181B),
    info = StatusInfoDark,
    infoContainer = Color(0xFF143144),
)

private val DaylightStatus = StatusColors(
    ok = StatusOkLight,
    okContainer = Color(0xFFD7F3E3),
    warn = StatusWarnLight,
    warnContainer = Color(0xFFFFEBC7),
    bad = StatusBadLight,
    badContainer = Color(0xFFFFDAD8),
    info = StatusInfoLight,
    infoContainer = Color(0xFFD2ECFA),
)

private val ContrastStatus = StatusColors(
    ok = StatusOkContrast,
    okContainer = Color(0xFF002B14),
    warn = StatusWarnContrast,
    warnContainer = Color(0xFF332D00),
    bad = StatusBadContrast,
    badContainer = Color(0xFF3D0000),
    info = StatusInfoContrast,
    infoContainer = Color(0xFF002D2D),
    isHighContrast = true,
)

@Composable
fun PhoneClusterCompanionTheme(
    themeMode: AppThemeMode = AppThemeMode.NIGHT,
    content: @Composable () -> Unit,
) {
    val colorScheme = when (themeMode) {
        AppThemeMode.NIGHT -> NightColorScheme
        AppThemeMode.DAYLIGHT -> DaylightColorScheme
        AppThemeMode.HIGH_CONTRAST -> HighContrastColorScheme
    }
    val statusColors = when (themeMode) {
        AppThemeMode.NIGHT -> NightStatus
        AppThemeMode.DAYLIGHT -> DaylightStatus
        AppThemeMode.HIGH_CONTRAST -> ContrastStatus
    }

    CompositionLocalProvider(LocalStatusColors provides statusColors) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = Typography,
            content = content,
        )
    }
}
