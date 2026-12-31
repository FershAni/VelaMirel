package app.velamirel.xraylab

import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.res.Configuration
import android.util.DisplayMetrics
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalViewConfiguration
import androidx.compose.ui.platform.ViewConfiguration
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowCompat

private const val APPEARANCE = "app.velamirel.xraylab.appearance"

enum class InterfaceScale(val key: String) {
    AUTO("auto"), COMPACT("compact"), STANDARD("standard"), LARGE("large"), SYSTEM("system");

    companion object {
        const val PREFS_NAME = "vela_mirel_prefs"
        const val KEY_SCALE = "ui_interface_scale"
        const val KEY_LARGE_FONT = "ui_large_font"

        fun fromKey(key: String?) = entries.find { it.key == key } ?: AUTO
    }

    fun factor(widthDp: Int, tv: Boolean, stableRatio: Float, fontScale: Float): Float {
        if (widthDp <= 0) return 1f
        val requested = when (this) {
            AUTO -> when {
                tv -> 1f
                widthDp < 360 && fontScale <= 1f -> (widthDp / 360f).coerceAtLeast(0.94f)
                else -> 1f
            }
            COMPACT -> 0.92f
            STANDARD -> stableRatio.coerceIn(0.92f, 1.12f)
            LARGE -> 1.12f
            SYSTEM -> 1f
        }
        return requested.coerceAtMost(maxOf(1f, widthDp / 320f))
    }
}

@Composable
fun VelaInterfaceScale(mode: InterfaceScale, largeFont: Boolean, content: @Composable () -> Unit) {
    val system = LocalDensity.current
    val config = LocalConfiguration.current
    val fontScale = system.fontScale * if (largeFont) 1.15f else 1f
    val factor = mode.factor(
        config.screenWidthDp,
        config.uiMode and Configuration.UI_MODE_TYPE_MASK == Configuration.UI_MODE_TYPE_TELEVISION,
        DisplayMetrics.DENSITY_DEVICE_STABLE / (DisplayMetrics.DENSITY_DEFAULT * system.density),
        fontScale,
    )
    val density = Density(system.density * factor, fontScale)
    val view = LocalViewConfiguration.current
    val touch = remember(view, factor) {
        if (factor >= 1f) view else object : ViewConfiguration by view {
            override val minimumTouchTargetSize = DpSize(
                view.minimumTouchTargetSize.width / factor,
                view.minimumTouchTargetSize.height / factor,
            )
        }
    }
    CompositionLocalProvider(LocalDensity provides density, LocalViewConfiguration provides touch, content = content)
}

// The notification opens a second private activity without extras. Both activities
// and the non-sticky VPN service share one process. Keep only the presentation data.
private class ImportAppearance(data: Bundle) {
    val light = data.getBoolean("light")
    val largeFont = data.getBoolean("large")
    val colors = data.importColors(light)
}

private var lastAppearance: ImportAppearance? = null

internal const val IMPORT_ONLY = "app.velamirel.xraylab.IMPORT_ONLY"

fun xrayImportIntent(
    context: Context, colors: ColorScheme, isLight: Boolean, largeFont: Boolean,
    importOnly: Boolean = false,
): Intent {
    val appearance = Bundle().apply {
        putBoolean("light", isLight)
        putBoolean("large", largeFont)
        putInt("background", colors.background.toArgb())
        putInt("surface", colors.surface.toArgb())
        putInt("elevated", colors.surfaceVariant.toArgb())
        putInt("text", colors.onSurface.toArgb())
        putInt("muted", colors.onSurfaceVariant.toArgb())
        putInt("border", colors.outlineVariant.toArgb())
        putInt("selected", colors.secondaryContainer.toArgb())
        putInt("accent", colors.primary.toArgb())
        putInt("onAccent", colors.onPrimary.toArgb())
        putInt("danger", colors.error.toArgb())
    }
    return Intent(context, XrayActivity::class.java).putExtra(APPEARANCE, appearance).putExtra(IMPORT_ONLY, importOnly)
}

private fun Color.readableOn(surface: Color): Color {
    val base = surface.luminance() + 0.05f
    val target = if (base > 0.23f) Color.Black else Color.White
    for (step in 0..9) {
        val candidate = if (step == 0) this else lerp(this, target, step / 10f)
        val value = candidate.luminance() + 0.05f
        if (maxOf(base, value) >= 4.5f * minOf(base, value)) return candidate
    }
    return target
}

private fun Bundle.importColors(light: Boolean): ColorScheme {
    val base = if (light) lightColorScheme() else darkColorScheme()
    // Android can restore the standalone activity before the host has supplied a palette.
    fun tone(key: String, night: Long, day: Long) =
        Color(getInt(key, (if (light) day else night).toInt()))
    val bg = tone("background", 0xFF131D39, 0xFFFDE8D7)
    val surface = tone("surface", 0xFF141C34, 0xFFFFFBF6)
    val elevated = tone("elevated", 0xFF2B304A, 0xFFFFF0E4)
    val selected = tone("selected", 0xFF3C3040, 0xFFFFEBDA)
    val text = tone("text", 0xFFFFF7ED, 0xFF30211D)
    val muted = tone("muted", 0xFFC3C9DF, 0xFF64524B).readableOn(elevated)
    val accent = tone("accent", 0xFFFFCE96, 0xFFA9391A).readableOn(elevated)
    val onAccent = tone("onAccent", 0xFF141C34, 0xFFFFFBF6).readableOn(accent)
    return base.copy(
        background = bg, onBackground = text, surface = surface, onSurface = text,
        surfaceVariant = elevated, onSurfaceVariant = muted, surfaceTint = accent,
        primaryContainer = selected, onPrimaryContainer = text.readableOn(selected),
        secondaryContainer = selected, onSecondaryContainer = accent.readableOn(selected),
        secondary = accent, onSecondary = onAccent,
        surfaceContainerLowest = bg, surfaceContainerLow = surface,
        surfaceContainer = surface, surfaceContainerHigh = elevated, surfaceContainerHighest = elevated,
        outline = muted, outlineVariant = tone("border", 0xFF343C56, 0xFFEADFD5),
        primary = accent, onPrimary = onAccent,
        error = tone("danger", 0xFFFFA79F, 0xFFAA241A).readableOn(elevated),
    )
}

private val importShapes = Shapes(small = RoundedCornerShape(12.dp), medium = RoundedCornerShape(20.dp))
private val importTypography = Typography().let {
    it.copy(
        titleLarge = it.titleLarge.copy(fontSize = 20.sp, lineHeight = 26.sp, fontWeight = FontWeight.Bold),
        titleMedium = it.titleMedium.copy(fontSize = 18.sp, fontWeight = FontWeight.SemiBold),
        labelSmall = it.labelSmall.copy(fontWeight = FontWeight.Bold, letterSpacing = 1.1.sp),
    )
}

@Composable
internal fun VelaImportTheme(intent: Intent, content: @Composable () -> Unit) {
    val appearance = remember(intent) {
        intent.getBundleExtra(APPEARANCE)?.let(::ImportAppearance) ?: lastAppearance ?: ImportAppearance(Bundle.EMPTY)
    }
    val light = appearance.light
    val colors = appearance.colors
    val window = LocalActivity.current?.window
    LaunchedEffect(window, appearance) {
        lastAppearance = appearance
        if (window != null) {
            @Suppress("DEPRECATION")
            window.statusBarColor = colors.background.toArgb()
            @Suppress("DEPRECATION")
            window.navigationBarColor = if (light && Build.VERSION.SDK_INT < 26) Color.Black.toArgb()
                else colors.background.toArgb()
            WindowCompat.getInsetsController(window, window.decorView).apply {
                isAppearanceLightStatusBars = light
                isAppearanceLightNavigationBars = light
            }
        }
    }
    // Notification launches can omit extras. Also follow host changes in multi-window mode.
    val context = LocalContext.current
    val prefs = remember(context) {
        context.getSharedPreferences(InterfaceScale.PREFS_NAME, Context.MODE_PRIVATE)
    }
    fun readScale() = InterfaceScale.fromKey(prefs.getString(InterfaceScale.KEY_SCALE, null)) to
        prefs.getBoolean(InterfaceScale.KEY_LARGE_FONT, appearance.largeFont)
    val scale = remember(prefs, appearance) { mutableStateOf(readScale()) }
    DisposableEffect(prefs, appearance) {
        val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
            if (key == null || key == InterfaceScale.KEY_SCALE || key == InterfaceScale.KEY_LARGE_FONT) {
                scale.value = readScale()
            }
        }
        prefs.registerOnSharedPreferenceChangeListener(listener)
        scale.value = readScale()
        onDispose { prefs.unregisterOnSharedPreferenceChangeListener(listener) }
    }
    VelaInterfaceScale(scale.value.first, scale.value.second) {
        MaterialTheme(colorScheme = colors, shapes = importShapes, typography = importTypography, content = content)
    }
}
