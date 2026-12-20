package app.velamirel.client.ui

import android.app.UiModeManager
import android.content.Context
import android.content.pm.PackageManager
import android.content.res.Configuration
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow

data class FocusVisualStyle(
    val strokeColor: Int,
    val strokeWidthDp: Int,
    val scale: Float,
)

/**
 * Android TV & D-pad focus contrast helper ensuring remote navigation is always unmistakably visible
 * regardless of button fill color (`Lessons.md` #8).
 */
object TvFocusHelper {
    private const val COLOR_WHITE_ARGB: Int = 0xFFFFFFFF.toInt()
    private const val COLOR_AMBER_ARGB: Int = 0xFFFFD166.toInt()
    private const val COLOR_DEEP_INK_ARGB: Int = 0xFF0B1017.toInt()

    fun isTvOrTouchlessDevice(context: Context): Boolean {
        val uiMode = context.getSystemService(Context.UI_MODE_SERVICE) as? UiModeManager
        if (uiMode?.currentModeType == Configuration.UI_MODE_TYPE_TELEVISION) return true
        val pm = context.packageManager
        return pm.hasSystemFeature(PackageManager.FEATURE_LEANBACK) ||
            !pm.hasSystemFeature(PackageManager.FEATURE_TOUCHSCREEN)
    }

    fun resolvePowerFocusStyle(
        focused: Boolean,
        buttonFillColor: Int,
        surfaceColor: Int,
        idleStrokeColor: Int,
    ): FocusVisualStyle {
        if (!focused) {
            return FocusVisualStyle(
                strokeColor = idleStrokeColor,
                strokeWidthDp = 2,
                scale = 1.0f,
            )
        }
        val candidates = intArrayOf(COLOR_WHITE_ARGB, COLOR_AMBER_ARGB, COLOR_DEEP_INK_ARGB)
        val ringColor = candidates.maxBy { c ->
            min(contrastRatio(c, buttonFillColor), contrastRatio(c, surfaceColor))
        }
        return FocusVisualStyle(
            strokeColor = ringColor,
            strokeWidthDp = 4,
            scale = 1.03f,
        )
    }

    /** Computes a visible focus ring contrast stroke against card/accordion backgrounds on dark & light themes. */
    fun resolveCardFocusStroke(
        focused: Boolean,
        surfaceColor: Int,
        idleStrokeColor: Int,
    ): Pair<Int, Int> {
        if (!focused) {
            return idleStrokeColor to 1
        }
        val candidates = intArrayOf(COLOR_WHITE_ARGB, COLOR_AMBER_ARGB, COLOR_DEEP_INK_ARGB)
        val best = candidates.maxBy { c -> contrastRatio(c, surfaceColor) }
        return best to 3
    }

    internal fun contrastRatio(c1: Int, c2: Int): Double {
        val l1 = relativeLuminance(c1)
        val l2 = relativeLuminance(c2)
        val lighter = max(l1, l2)
        val darker = min(l1, l2)
        return (lighter + 0.05) / (darker + 0.05)
    }

    private fun relativeLuminance(color: Int): Double {
        fun channel(v: Int): Double {
            val s = (v and 0xFF) / 255.0
            return if (s <= 0.03928) s / 12.92 else ((s + 0.055) / 1.055).pow(2.4)
        }
        val r = channel(color ushr 16)
        val g = channel(color ushr 8)
        val b = channel(color)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
    }
}
