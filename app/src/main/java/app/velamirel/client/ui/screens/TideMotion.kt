package app.velamirel.client.ui.screens

import androidx.compose.animation.core.withInfiniteAnimationFrameNanos
import android.content.Context
import androidx.compose.foundation.Canvas
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableDoubleStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Modifier
import androidx.compose.ui.MotionDurationScale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.isActive
import kotlin.math.sin

internal data class TideMotionChoice(
    val enabled: Boolean,
    val reduced: Boolean,
    val onChange: (Boolean) -> Unit,
)

/**
 * Leave the ordinary animation preference untouched when Android requests less motion.
 * In this case the appearance switch is a separate, opt-in exception for the illustration only.
 */
@Composable
internal fun rememberTideMotionChoice(
    reduced: Boolean,
    enabled: Boolean,
    onChange: (Boolean) -> Unit,
): TideMotionChoice {
    val context = LocalContext.current.applicationContext
    val preferences = remember(context) { context.getSharedPreferences("tide_appearance", Context.MODE_PRIVATE) }
    val key = "landscape_when_reduced"
    var allowLandscape by remember(preferences) { mutableStateOf(preferences.getBoolean(key, false)) }
    if (!reduced) return TideMotionChoice(enabled, false, onChange)
    return TideMotionChoice(allowLandscape, true) { allow ->
        preferences.edit().putBoolean(key, allow).apply()
        allowLandscape = allow
    }
}

/** Matches the 360 × 640 viewBox of the two tide_home illustrations. */
@Composable
internal fun TideMotion(light: Boolean, modifier: Modifier = Modifier) {
    val time = remember { mutableDoubleStateOf(0.0) }
    val owner = LocalLifecycleOwner.current
    val window = LocalWindowInfo.current
    var visible by remember { mutableStateOf(false) }
    LaunchedEffect(owner, window) {
        val speed = coroutineContext[MotionDurationScale]
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            snapshotFlow {
                if (visible && window.isWindowFocused) speed?.scaleFactor?.takeIf { it > 0f } ?: 1f else 0f
            }
                .collectLatest { durationScale ->
                    if (durationScale <= 0f) {
                        time.doubleValue = 0.0
                        return@collectLatest
                    }
                    var previous = withInfiniteAnimationFrameNanos { it }
                    while (isActive) {
                        // A slow seascape doesn't need 120 updates per second on high refresh displays.
                        delay(32)
                        val frame = withInfiniteAnimationFrameNanos { it }
                        time.doubleValue += (frame - previous).coerceIn(0L, 100_000_000L) / 1e9 / durationScale
                        previous = frame
                    }
                }
        }
    }

    val wings = remember { Path() }
    val outline = remember { Stroke(width = 1.2f, cap = StrokeCap.Round) }
    // Reading the clock only in draw keeps the controls and static scene out of the frame loop.
    Canvas(modifier.onGloballyPositioned { visible = !it.boundsInWindow().isEmpty }.graphicsLayer { clip = true }) {
        val t = time.doubleValue.toFloat()
        if (t == 0f) return@Canvas
        scale(size.width / 360f, size.height / 640f, pivot = Offset.Zero) {
            val fade = t.coerceAtMost(1f)
            if (light) {
                gull(t, 0f, 206f, 8.5f, wings, outline, fade)
                gull(t, 29f, 195f, 5.5f, wings, outline, fade)
            } else {
                // Highlights follow the existing stars, leaving the status and toolbar clear.
                glint(44f, 171f, t * 1.5f, fade)
                glint(310f, 212f, t * 1.9f + 2f, fade)
                glint(322f, 134f, t * 1.2f + 4f, fade)
                glint(38f, 83f, t * 1.7f + 1f, fade)
            }
            ripples(t, light, fade)
        }
    }
}

private fun DrawScope.gull(
    t: Float, offset: Float, altitude: Float, span: Float, path: Path, stroke: Stroke, fade: Float,
) {
    val x = 380f - (t * 22f + 40f - offset) % 420f
    val y = altitude + 7f * sin(t * .78f + offset)
    val lift = span * (.37f + .34f * sin(6f * t + offset))
    path.reset()
    path.moveTo(x - span, y - lift)
    path.quadraticTo(x - .44f * span, y - .85f * span, x, y)
    path.quadraticTo(x + .44f * span, y - .76f * span, x + span, y - lift + 1f)
    drawPath(path, Color(0xFF774B56), alpha = .78f * fade, style = stroke)
}

private fun DrawScope.glint(x: Float, y: Float, phase: Float, fade: Float) {
    val intensity = (.5f + .5f * sin(phase)).let { it * it * fade }
    val radius = 2f + intensity * 4f
    val color = Color(0xFFFFF1C5).copy(alpha = intensity * .87f)
    drawCircle(color, radius * 1.6f, Offset(x, y), alpha = .10f)
    drawLine(color, Offset(x, y - radius), Offset(x, y + radius), 1.1f, StrokeCap.Round)
    drawLine(color, Offset(x - radius * .7f, y), Offset(x + radius * .7f, y), 1f, StrokeCap.Round)
}

private fun DrawScope.ripples(t: Float, light: Boolean, fade: Float) {
    val foam = if (light) Color(0xFFFFF8DD) else Color(0xFFCCDFFF)
    for (i in 0 until 30) {
        // The bow, hull and sails occupy x=109..224 above y=474. Keep the wake behind them.
        val reflection = i >= 22
        val baseY = if (reflection) 477f + (i - 22) * 5.6f else 406f + (i * 37 % 107)
        val baseX = if (reflection) 141f + i * 43 % 66
            else (if (i % 2 == 0) 18f else 264f) + i * 47 % 65
        val phase = i * 2.4f + t * (1.25f + (i % 4) * .29f)
        val shimmer = .5f + .5f * sin(phase)
        val x = baseX + 7f * sin(phase * .52f)
        val y = baseY + 1.35f * sin(phase * .74f)
        val width = (4f + (i % 5) * 2.1f) * (.55f + shimmer)
        val color = if (reflection) Color(0xFFFFE6B1) else foam
        drawLine(
            color, Offset(x - width, y), Offset(x + width, y),
            strokeWidth = if (reflection) 1.8f else 1.2f,
            cap = StrokeCap.Round, alpha = shimmer * fade * if (reflection) .9f else .72f,
        )
    }
}
