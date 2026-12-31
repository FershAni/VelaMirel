package app.velamirel.client.ui.screens

import android.content.Context

/** Only the explicit idle hybrid target, not a tunnel session or startup instruction. */
internal object HybridTargetPreference {
    private const val NAME = "vela_hybrid_ui"
    private const val TARGET = "target"

    fun read(context: Context): HybridTarget =
        when (context.applicationContext.getSharedPreferences(NAME, Context.MODE_PRIVATE).getString(TARGET, null)) {
            "mixed" -> HybridTarget.MIXED
            "xray" -> HybridTarget.XRAY
            else -> HybridTarget.WARP
        }

    fun save(context: Context, target: HybridTarget) {
        val key = when (target) {
            HybridTarget.WARP -> "warp"
            HybridTarget.MIXED -> "mixed"
            HybridTarget.XRAY -> "xray"
        }
        context.applicationContext.getSharedPreferences(NAME, Context.MODE_PRIVATE)
            .edit().putString(TARGET, key).apply()
    }
}

