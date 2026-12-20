package app.velamirel.client.ui.mirrly

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.VelaAccentPreset

data class VelaUiPalette(
    val surfaceTheme: SurfaceTheme,
    val accent: VelaAccentPreset,
    val bg: Color,
    val border: Color,
    val textPrimary: Color,
    val textMuted: Color,
    val primary: Color,
    val glow: Color,
    val onPrimary: Color,
    val warning: Color,
    val danger: Color,
    val sheetSurface: Color,
    val sheetScrim: Color,
    val isLight: Boolean,
)

val LocalVelaPalette = staticCompositionLocalOf {
    buildPalette(SurfaceTheme.OCEAN, VelaAccentPreset.CYAN_PRISM)
}

fun buildPalette(surfaceTheme: SurfaceTheme, accent: VelaAccentPreset): VelaUiPalette {
    val rawPrimary = Color(accent.primaryArgb)
    val rawGlow = Color(accent.glowArgb)
    val adaptedPrimary = if (surfaceTheme.isLight) {
        // Deepen luminous neon accents on daylight surfaces for legible text & border contrast
        lerp(rawPrimary, Color(0xFF0A1420), 0.36f)
    } else {
        rawPrimary
    }
    val adaptedGlow = if (surfaceTheme.isLight) {
        lerp(rawGlow, Color(0xFF0A1420), 0.28f)
    } else {
        rawGlow
    }
    val adaptedOnPrimary = if (surfaceTheme.isLight) Color.White else Color(accent.onAccentArgb)

    return VelaUiPalette(
        surfaceTheme = surfaceTheme,
        accent = accent,
        bg = Color(surfaceTheme.bgArgb),
        border = if (surfaceTheme == SurfaceTheme.AMOLED) Color(0xFF222226) else Color(surfaceTheme.strokeArgb),
        textPrimary = Color(surfaceTheme.textPrimaryArgb),
        textMuted = if (surfaceTheme == SurfaceTheme.AMOLED) Color(0xFF888894) else Color(surfaceTheme.textSecondaryArgb),
        primary = adaptedPrimary,
        glow = adaptedGlow,
        onPrimary = adaptedOnPrimary,
        warning = if (surfaceTheme.isLight) Color(0xFFB45309) else Color(0xFFF59E0B),
        danger = if (surfaceTheme.isLight) Color(0xFFDC2626) else Color(0xFFFF1744),
        sheetSurface = Color(surfaceTheme.bgArgb).copy(alpha = if (surfaceTheme.isLight) 0.96f else 0.92f),
        sheetScrim = Color(surfaceTheme.bgArgb).copy(alpha = 0.62f),
        isLight = surfaceTheme.isLight,
    )
}

@Composable
fun VelaMirelTheme(
    surfaceTheme: SurfaceTheme,
    accentPreset: VelaAccentPreset,
    content: @Composable () -> Unit,
) {
    val rawPalette = buildPalette(surfaceTheme, accentPreset)
    val animSpec = tween<Color>(durationMillis = 420, easing = FastOutSlowInEasing)
    val animBg by animateColorAsState(rawPalette.bg, animSpec, label = "paletteBg")
    val animBorder by animateColorAsState(rawPalette.border, animSpec, label = "paletteBorder")
    val animTextPrimary by animateColorAsState(rawPalette.textPrimary, animSpec, label = "paletteTextPrimary")
    val animTextMuted by animateColorAsState(rawPalette.textMuted, animSpec, label = "paletteTextMuted")
    val animPrimary by animateColorAsState(rawPalette.primary, animSpec, label = "palettePrimary")
    val animGlow by animateColorAsState(rawPalette.glow, animSpec, label = "paletteGlow")
    val animWarning by animateColorAsState(rawPalette.warning, animSpec, label = "paletteWarning")
    val animSheetSurface by animateColorAsState(rawPalette.sheetSurface, animSpec, label = "paletteSheetSurface")
    val animSheetScrim by animateColorAsState(rawPalette.sheetScrim, animSpec, label = "paletteSheetScrim")
    val palette = rawPalette.copy(
        bg = animBg,
        border = animBorder,
        textPrimary = animTextPrimary,
        textMuted = animTextMuted,
        primary = animPrimary,
        glow = animGlow,
        warning = animWarning,
        sheetSurface = animSheetSurface,
        sheetScrim = animSheetScrim,
    )
    val colorScheme = if (palette.isLight) {
        lightColorScheme(
            primary = palette.primary,
            onPrimary = palette.onPrimary,
            secondary = palette.glow,
            background = palette.bg,
            surface = Color(surfaceTheme.surfaceArgb),
            onBackground = palette.textPrimary,
            onSurface = palette.textPrimary,
            outline = palette.border,
            error = palette.danger,
        )
    } else {
        darkColorScheme(
            primary = palette.primary,
            onPrimary = palette.onPrimary,
            secondary = palette.glow,
            background = palette.bg,
            surface = Color(surfaceTheme.surfaceArgb),
            onBackground = palette.textPrimary,
            onSurface = palette.textPrimary,
            outline = palette.border,
            error = palette.danger,
        )
    }

    CompositionLocalProvider(LocalVelaPalette provides palette) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = Typography(),
            content = content,
        )
    }
}
