package app.velamirel.client.ui

/**
 * Surface palettes supported across dark, true-black AMOLED, and daylight themes.
 */
enum class SurfaceTheme(
    val key: String,
    val isLight: Boolean,
    val bgArgb: Int,
    val surfaceArgb: Int,
    val elevatedArgb: Int,
    val strokeArgb: Int,
    val textPrimaryArgb: Int,
    val textSecondaryArgb: Int,
    val primaryArgb: Int,
    val onPrimaryArgb: Int,
    val secondaryArgb: Int,
    val activeGreenArgb: Int,
) {
    OCEAN(
        key = "ocean",
        isLight = false,
        bgArgb = 0xFF030914.toInt(),
        surfaceArgb = 0xFF081426.toInt(),
        elevatedArgb = 0xFF0F2038.toInt(),
        strokeArgb = 0xFF1A3656.toInt(),
        textPrimaryArgb = 0xFFEBF6FF.toInt(),
        textSecondaryArgb = 0xFF83A7C9.toInt(),
        primaryArgb = 0xFF00D4FF.toInt(),
        onPrimaryArgb = 0xFF021A24.toInt(),
        secondaryArgb = 0xFF58A8FF.toInt(),
        activeGreenArgb = 0xFF00D4FF.toInt(),
    ),
    OBSIDIAN(
        key = "obsidian",
        isLight = false,
        bgArgb = 0xFF0E131A.toInt(),
        surfaceArgb = 0xFF161E29.toInt(),
        elevatedArgb = 0xFF1E2938.toInt(),
        strokeArgb = 0xFF2B3A4E.toInt(),
        textPrimaryArgb = 0xFFECF2F8.toInt(),
        textSecondaryArgb = 0xFFA4B4C6.toInt(),
        primaryArgb = 0xFF5CE1E6.toInt(),
        onPrimaryArgb = 0xFF062528.toInt(),
        secondaryArgb = 0xFF8FA8C8.toInt(),
        activeGreenArgb = 0xFF3DD68C.toInt(),
    ),
    AMOLED(
        key = "amoled",
        isLight = false,
        bgArgb = 0xFF000000.toInt(),
        surfaceArgb = 0xFF080C10.toInt(),
        elevatedArgb = 0xFF111820.toInt(),
        strokeArgb = 0xFF1F2B3A.toInt(),
        textPrimaryArgb = 0xFFF2F6FA.toInt(),
        textSecondaryArgb = 0xFF98A8BA.toInt(),
        primaryArgb = 0xFF5CE1E6.toInt(),
        onPrimaryArgb = 0xFF042023.toInt(),
        secondaryArgb = 0xFF8FA8C8.toInt(),
        activeGreenArgb = 0xFF3DD68C.toInt(),
    ),
    DAYLIGHT(
        key = "daylight",
        isLight = true,
        bgArgb = 0xFFF3F6FA.toInt(),
        surfaceArgb = 0xFFFFFFFF.toInt(),
        elevatedArgb = 0xFFE8EEF5.toInt(),
        strokeArgb = 0xFFCBD5E1.toInt(),
        textPrimaryArgb = 0xFF0F1722.toInt(),
        textSecondaryArgb = 0xFF475569.toInt(),
        primaryArgb = 0xFF007A82.toInt(),
        onPrimaryArgb = 0xFFFFFFFF.toInt(),
        secondaryArgb = 0xFF334155.toInt(),
        activeGreenArgb = 0xFF15803D.toInt(),
    );

    fun next(): SurfaceTheme = entries[(ordinal + 1) % entries.size]

    companion object {
        fun fromKey(raw: String?): SurfaceTheme =
            entries.firstOrNull { it.key == raw } ?: OCEAN
    }
}

/**
 * Dynamic primary & glow accent presets matching MirrlyUI Dogma 3 customization harmony.
 */
enum class VelaAccentPreset(
    val key: String,
    val primaryArgb: Int,
    val glowArgb: Int,
    val onAccentArgb: Int,
) {
    CYAN_PRISM(
        key = "cyan_prism",
        primaryArgb = 0xFF00D8FF.toInt(),
        glowArgb = 0xFF58B4FF.toInt(),
        onAccentArgb = 0xFF021A24.toInt(),
    ),
    WARP_AMBER(
        key = "warp_amber",
        primaryArgb = 0xFFFFA000.toInt(),
        glowArgb = 0xFFFFBD22.toInt(),
        onAccentArgb = 0xFF211400.toInt(),
    ),
    CYBER_RUBY(
        key = "cyber_ruby",
        primaryArgb = 0xFFFF2A5F.toInt(),
        glowArgb = 0xFFFF658B.toInt(),
        onAccentArgb = 0xFFFFFFFF.toInt(),
    ),
    ACID_LIME(
        key = "acid_lime",
        primaryArgb = 0xFF3DD68C.toInt(),
        glowArgb = 0xFF00FF87.toInt(),
        onAccentArgb = 0xFF041F13.toInt(),
    ),
    COBALT_ICE(
        key = "cobalt_ice",
        primaryArgb = 0xFF4D96FF.toInt(),
        glowArgb = 0xFF7CB4FF.toInt(),
        onAccentArgb = 0xFF06162E.toInt(),
    ),
    VIOLET_PULSE(
        key = "violet_pulse",
        primaryArgb = 0xFFB388FF.toInt(),
        glowArgb = 0xFFD0B8FF.toInt(),
        onAccentArgb = 0xFF1A0933.toInt(),
    );

    companion object {
        fun fromKey(raw: String?): VelaAccentPreset =
            entries.firstOrNull { it.key == raw } ?: CYAN_PRISM
    }
}
