package app.velamirel.client.ui.mirrly

import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.widthIn
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import app.velamirel.client.ui.TvFocusHelper

/**
 * Zero-allocation vertical edge fade so scrollable content dissolves smoothly behind
 * the status header and bottom navigation dock (`mirrly-ui` §3.1).
 */
fun Modifier.fadingEdges(
    topFadeHeight: Dp = 18.dp,
    bottomFadeHeight: Dp = 32.dp,
): Modifier = this
    .graphicsLayer(compositingStrategy = CompositingStrategy.Offscreen)
    .drawWithContent {
        drawContent()
        val h = size.height
        if (h <= 2f) return@drawWithContent
        val topStop = (topFadeHeight.toPx() / h).coerceIn(0f, 0.25f)
        val bottomStop = (1f - (bottomFadeHeight.toPx() / h).coerceIn(0f, 0.30f))
        drawRect(
            brush = Brush.verticalGradient(
                0.0f to Color.Transparent,
                topStop to Color.Black,
                bottomStop to Color.Black,
                1.0f to Color.Transparent,
            ),
            blendMode = BlendMode.DstIn,
        )
    }

/**
 * Spring-physics tactile click (`mirrly-ui` §3.2) without breaking vertical scroll gestures.
 */
fun Modifier.springPress(
    enabled: Boolean = true,
    onClick: () -> Unit,
): Modifier = composed {
    val context = LocalContext.current
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed && enabled) 0.968f else 1.0f,
        animationSpec = spring(
            dampingRatio = Spring.DampingRatioMediumBouncy,
            stiffness = Spring.StiffnessMediumLow,
        ),
        label = "springPress",
    )
    this
        .graphicsLayer {
            scaleX = scale
            scaleY = scale
        }
        .clickable(
            interactionSource = interactionSource,
            indication = null,
            enabled = enabled,
        ) {
            VelaHaptics.playTick(context)
            onClick()
        }
}

/**
 * High-contrast Android TV D-Pad border reacting dynamically against surface contrast.
 */
fun Modifier.velaFocusBorder(
    shape: Shape,
    idleBorderColor: Color,
    idleWidth: Dp = 1.dp,
): Modifier = composed {
    val palette = LocalVelaPalette.current
    var focused by remember { mutableStateOf(false) }
    val (ringArgb, widthDp) = TvFocusHelper.resolveCardFocusStroke(
        focused = focused,
        surfaceColor = palette.bg.toArgb(),
        idleStrokeColor = idleBorderColor.toArgb(),
    )
    val effectiveColor = if (focused) Color(ringArgb) else idleBorderColor
    val effectiveWidth = if (focused) widthDp.dp else idleWidth
    this
        .onFocusChanged { focused = it.isFocused }
        .then(if (effectiveWidth > 0.dp) Modifier.border(effectiveWidth, effectiveColor, shape) else Modifier)
}

/**
 * Caps wide tablet and Android TV screens at comfortable single-hand focal width (`mirrly-ui` §6).
 */
fun Modifier.adaptiveMaxWidth(maxWidth: Dp = 480.dp): Modifier =
    this.widthIn(max = maxWidth)
