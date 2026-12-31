package app.velamirel.client.ui.mirrly

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.luminance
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

internal class TideColors(val light: Boolean) {
    val background = if (light) Color(0xFFFDE8D7) else Color(0xFF131D39)
    val paper = if (light) Color(0xFFFFFBF6) else Color(0xFF141C34)
    val ink = if (light) Color(0xFF30211D) else Color(0xFFFFF7ED)
    val muted = if (light) Color(0xFF64524B) else Color(0xFFC3C9DF)
    val accent = if (light) Color(0xFFA9391A) else Color(0xFFFFCE96)
    val selected = if (light) Color(0xFFFFEBDA) else Color(0xFF3C3040)
    val example = if (light) Color(0xFFFFF0E4) else Color(0xFF2B304A)
    val border = if (light) Color(0xFFEADFD5) else Color(0xFF343C56)
}

val LocalVelaPalette = staticCompositionLocalOf {
    buildPalette(SurfaceTheme.OCEAN, VelaAccentPreset.CYAN_PRISM)
}

// Test the preset on the least contrasting Tide surface, including selected rows.
private fun Color.readableAccent(tide: TideColors): Color {
    val backdrop = if (tide.light) tide.background else tide.selected
    val base = backdrop.luminance() + .05f
    val target = if (tide.light) Color.Black else Color.White
    for (step in 0..9) {
        val tone = if (step == 0) this else lerp(this, target, step / 10f)
        val value = tone.luminance() + .05f
        if (maxOf(base, value) >= 4.6f * minOf(base, value)) return tone
    }
    return target
}

private val SurfaceTheme.usesTideSurfaces: Boolean
    get() = this == SurfaceTheme.OCEAN || this == SurfaceTheme.DAYLIGHT

fun buildPalette(surfaceTheme: SurfaceTheme, accent: VelaAccentPreset): VelaUiPalette {
    val light = surfaceTheme.isLight
    val tide = TideColors(light)
    val nativeDark = !surfaceTheme.usesTideSurfaces
    val bg = if (nativeDark) Color(surfaceTheme.bgArgb) else tide.background
    val paper = if (nativeDark) Color(surfaceTheme.surfaceArgb) else tide.paper
    // Keep the original stored key for the default accent after an in-place update.
    val standard = accent == VelaAccentPreset.CYAN_PRISM
    return VelaUiPalette(
        surfaceTheme = surfaceTheme,
        accent = accent,
        bg = bg,
        border = if (nativeDark) Color(surfaceTheme.strokeArgb) else tide.border,
        textPrimary = if (nativeDark) Color(surfaceTheme.textPrimaryArgb) else tide.ink,
        textMuted = if (nativeDark) Color(surfaceTheme.textSecondaryArgb) else tide.muted,
        primary = if (standard) tide.accent else Color(accent.primaryArgb).readableAccent(tide),
        glow = when {
            !standard -> Color(accent.glowArgb).readableAccent(tide)
            light -> Color(0xFF146B62)
            else -> Color(0xFF86E5D1)
        },
        onPrimary = paper,
        warning = if (light) Color(0xFF944209) else Color(0xFFFFAC8E),
        danger = if (light) Color(0xFFAA241A) else Color(0xFFFFA79F),
        sheetSurface = paper,
        sheetScrim = Color(0xFF101429).copy(alpha = if (light) .34f else .66f),
        isLight = light,
    )
}

private fun VelaUiPalette.materialColors(): ColorScheme {
    val base = if (isLight) lightColorScheme() else darkColorScheme()
    val tide = TideColors(isLight)
    val raised = if (surfaceTheme.usesTideSurfaces) tide.example else Color(surfaceTheme.elevatedArgb)
    val chosen = if (surfaceTheme.usesTideSurfaces && accent == VelaAccentPreset.CYAN_PRISM) {
        tide.selected
    } else {
        lerp(sheetSurface, primary, .1f)
    }
    val secondaryPanel = lerp(sheetSurface, glow, .1f)
    return base.copy(
        primary = primary, onPrimary = onPrimary,
        primaryContainer = chosen, onPrimaryContainer = primary,
        secondary = glow, onSecondary = onPrimary,
        secondaryContainer = chosen, onSecondaryContainer = primary,
        tertiary = glow, onTertiary = onPrimary,
        tertiaryContainer = secondaryPanel, onTertiaryContainer = glow,
        error = danger, onError = onPrimary,
        errorContainer = lerp(sheetSurface, danger, .12f), onErrorContainer = danger,
        background = bg, onBackground = textPrimary,
        surface = sheetSurface, onSurface = textPrimary,
        surfaceVariant = raised, onSurfaceVariant = textMuted, surfaceTint = primary,
        surfaceDim = if (isLight) bg else sheetSurface,
        surfaceBright = if (isLight) sheetSurface else raised,
        surfaceContainerLowest = bg, surfaceContainerLow = sheetSurface,
        surfaceContainer = sheetSurface, surfaceContainerHigh = raised,
        surfaceContainerHighest = raised,
        outline = textMuted, outlineVariant = border,
        inverseSurface = textPrimary, inverseOnSurface = sheetSurface,
        inversePrimary = TideColors(!isLight).accent,
    )
}

@Composable
fun VelaMirelTheme(
    surfaceTheme: SurfaceTheme,
    accentPreset: VelaAccentPreset,
    content: @Composable () -> Unit,
) {
    // Swap both palettes together. Interpolating foreground and background separately
    // briefly makes text disappear when switching between dark and light surfaces.
    val palette = remember(surfaceTheme, accentPreset) { buildPalette(surfaceTheme, accentPreset) }
    val colorScheme = remember(palette) { palette.materialColors() }
    CompositionLocalProvider(LocalVelaPalette provides palette) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = Typography(),
            content = content,
        )
    }
}
