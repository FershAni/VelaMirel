package app.velamirel.client.ui.mirrly

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableDoubleStateOf
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import app.velamirel.client.R
import app.velamirel.client.ui.TvFocusHelper
import kotlin.math.exp
import kotlin.math.sin

enum class OrbVisualState {
    IDLE,
    PROBING,
    CONNECTED,
    WARNING,
}

/**
 * 168dp outline-only central Prism-Sail hero button obeying `mirrly-icons`
 * (pre-allocated `Path`, lifecycle battery guard, multi-state physics, TV D-Pad contrast ring).
 */
@Composable
fun VelaPrismOrbButton(
    orbState: OrbVisualState,
    animationsEnabled: Boolean,
    onClick: () -> Unit,
    tiltRollDeg: Float = 0f,
    modifier: Modifier = Modifier,
) {
    val palette = LocalVelaPalette.current
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var isResumed by remember { mutableStateOf(true) }
    var isFocused by remember { mutableStateOf(false) }

    DisposableEffect(lifecycleOwner) {
        val obs = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_PAUSE, Lifecycle.Event.ON_STOP -> isResumed = false
                Lifecycle.Event.ON_RESUME, Lifecycle.Event.ON_START -> isResumed = true
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(obs)
        onDispose { lifecycleOwner.lifecycle.removeObserver(obs) }
    }

    var elapsedSec by remember { mutableDoubleStateOf(0.0) }
    var smoothRollDeg by remember { mutableFloatStateOf(0f) }
    val currentTiltRoll by rememberUpdatedState(tiltRollDeg)
    LaunchedEffect(isResumed, animationsEnabled) {
        if (!isResumed || !animationsEnabled) {
            smoothRollDeg = 0f
            return@LaunchedEffect
        }
        var prevNs = withFrameNanos { it }
        while (isResumed && animationsEnabled) {
            val nowNs = withFrameNanos { it }
            val dt = ((nowNs - prevNs).coerceIn(0L, 50_000_000L)) / 1_000_000_000.0
            prevNs = nowNs
            val k = (1.0 - exp(-dt * 6.0)).toFloat()
            smoothRollDeg += (currentTiltRoll - smoothRollDeg) * k
            elapsedSec += dt
        }
    }

    // Pre-allocate Path objects outside DrawScope (zero GC per frame)
    val orbClipPath = remember { Path() }
    val backWaveFillPath = remember { Path() }
    val backWaveCrestPath = remember { Path() }
    val frontWaveFillPath = remember { Path() }
    val frontWaveCrestPath = remember { Path() }
    val mainSailPath = remember { Path() }
    val jibSailPath = remember { Path() }
    val hullPath = remember { Path() }
    val cabinPath = remember { Path() }
    val hullLinePath = remember { Path() }
    val beaconPath = remember { Path() }

    val probingBlue = if (palette.isLight) {
        lerp(palette.glow, Color(0xFF1D4ED8), 0.30f)
    } else {
        lerp(palette.glow, Color(0xFF4F9CFF), 0.35f)
    }
    val isStorm = orbState == OrbVisualState.PROBING || orbState == OrbVisualState.WARNING
    val targetRingTint = when (orbState) {
        OrbVisualState.CONNECTED -> palette.primary
        OrbVisualState.PROBING -> probingBlue
        OrbVisualState.WARNING -> palette.warning
        OrbVisualState.IDLE -> palette.border
    }
    val targetSailTint = when (orbState) {
        OrbVisualState.CONNECTED -> palette.primary
        OrbVisualState.PROBING -> probingBlue
        OrbVisualState.WARNING -> palette.warning
        OrbVisualState.IDLE -> palette.textPrimary.copy(alpha = 0.88f)
    }
    val targetSecondaryTint = when (orbState) {
        OrbVisualState.IDLE -> palette.textMuted
        OrbVisualState.WARNING -> palette.warning.copy(alpha = 0.78f)
        OrbVisualState.PROBING -> lerp(probingBlue, Color(0xFF93C5FD), 0.35f)
        OrbVisualState.CONNECTED -> palette.glow
    }
    val targetLabelColor = when (orbState) {
        OrbVisualState.CONNECTED -> palette.primary
        OrbVisualState.PROBING -> probingBlue
        OrbVisualState.WARNING -> palette.warning
        OrbVisualState.IDLE -> palette.textPrimary
    }
    val targetHaloAlpha = when {
        orbState == OrbVisualState.IDLE -> 0f
        palette.isLight -> 0.08f
        else -> 0.14f
    }
    val targetSweepAlpha = if (orbState == OrbVisualState.CONNECTED || orbState == OrbVisualState.PROBING) 0.88f else 0f
    val targetSailFillAlpha = when (orbState) {
        OrbVisualState.CONNECTED -> 0.22f
        OrbVisualState.PROBING -> 0.14f
        OrbVisualState.WARNING -> 0.12f
        OrbVisualState.IDLE -> 0.05f
    }
    val targetWaveAmpDp = when {
        isStorm -> 4.2f
        orbState == OrbVisualState.CONNECTED -> 2.8f
        else -> 1.9f
    }
    val targetWaveAlpha = if (orbState == OrbVisualState.IDLE) 0.58f else 0.90f
    val targetOceanFillAlpha = when {
        palette.isLight && orbState == OrbVisualState.IDLE -> 0.14f
        palette.isLight -> 0.24f
        orbState == OrbVisualState.IDLE -> 0.20f
        isStorm -> 0.34f
        else -> 0.32f
    }

    val colorSpec = tween<Color>(durationMillis = 650, easing = FastOutSlowInEasing)
    val floatSpec = tween<Float>(durationMillis = 650, easing = FastOutSlowInEasing)
    val animRingTint by animateColorAsState(targetRingTint, colorSpec, label = "orbRingTint")
    val animSailTint by animateColorAsState(targetSailTint, colorSpec, label = "orbSailTint")
    val animSecondaryTint by animateColorAsState(targetSecondaryTint, colorSpec, label = "orbSecondaryTint")
    val animLabelColor by animateColorAsState(targetLabelColor, colorSpec, label = "orbLabelColor")
    val animHaloAlpha by animateFloatAsState(targetHaloAlpha, floatSpec, label = "orbHaloAlpha")
    val animSweepAlpha by animateFloatAsState(targetSweepAlpha, floatSpec, label = "orbSweepAlpha")
    val animSailFillAlpha by animateFloatAsState(targetSailFillAlpha, floatSpec, label = "orbSailFillAlpha")
    val animWaveAmpDp by animateFloatAsState(targetWaveAmpDp, floatSpec, label = "orbWaveAmpDp")
    val animWaveAlpha by animateFloatAsState(targetWaveAlpha, floatSpec, label = "orbWaveAlpha")
    val animOceanFillAlpha by animateFloatAsState(targetOceanFillAlpha, floatSpec, label = "orbOceanFillAlpha")

    val focusStyle = TvFocusHelper.resolvePowerFocusStyle(
        focused = isFocused,
        buttonFillColor = palette.bg.toArgb(),
        surfaceColor = palette.bg.toArgb(),
        idleStrokeColor = targetRingTint.toArgb(),
    )

    val actionLabel = when (orbState) {
        OrbVisualState.CONNECTED -> stringResource(R.string.action_disconnect)
        OrbVisualState.PROBING -> stringResource(R.string.status_probing)
        OrbVisualState.WARNING -> stringResource(R.string.action_disconnect)
        OrbVisualState.IDLE -> stringResource(R.string.action_connect)
    }

    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = modifier,
    ) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .size(164.dp)
                .clip(CircleShape)
                .onFocusChanged { isFocused = it.isFocused }
                .springPress {
                    if (orbState == OrbVisualState.CONNECTED || orbState == OrbVisualState.WARNING) {
                        VelaHaptics.playDisconnect(context)
                    } else {
                        VelaHaptics.playConnectBurst(context)
                    }
                    onClick()
                },
        ) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val w = size.width
                val h = size.height
                val cx = w * 0.5f
                val cy = h * 0.5f
                val t = if (animationsEnabled) (elapsedSec % 628.3185307179586).toFloat() else 0f

                val outerRadius = (w.coerceAtMost(h) * 0.45f)
                val ringColor = if (isFocused) Color(focusStyle.strokeColor) else animRingTint
                val strokePx = (if (isFocused) focusStyle.strokeWidthDp.toFloat() else 1.6f).dp.toPx()
                val innerRadius = (outerRadius - strokePx * 0.5f).coerceAtLeast(1f)

                val tiltOffset = if (animationsEnabled) smoothRollDeg else 0f
                val liftPx = when (orbState) {
                    OrbVisualState.IDLE -> sin(t * 1.15f) * 1.4.dp.toPx()
                    OrbVisualState.PROBING -> sin(t * 3.6f) * 2.2.dp.toPx()
                    OrbVisualState.CONNECTED -> (-1.6.dp.toPx()) + sin(t * 1.9f) * 1.8.dp.toPx()
                    OrbVisualState.WARNING -> sin(t * 3.2f) * 2.0.dp.toPx()
                }
                val bankDeg = when (orbState) {
                    OrbVisualState.CONNECTED -> sin(t * 1.35f) * 1.9f
                    OrbVisualState.PROBING -> sin(t * 3.0f) * 5.0f
                    OrbVisualState.WARNING -> sin(t * 2.7f) * 4.6f
                    OrbVisualState.IDLE -> sin(t * 0.9f) * 1.0f
                } + tiltOffset * 0.32f

                val beaconAlpha = when {
                    orbState == OrbVisualState.IDLE -> 0.62f
                    isStorm -> 0.66f + 0.34f * (0.5f + 0.5f * sin(t * 8.5f))
                    else -> 0.98f
                }
                val s = outerRadius * 0.56f
                val strokeMain = Stroke(
                    width = 1.65.dp.toPx(),
                    cap = StrokeCap.Round,
                    join = StrokeJoin.Round,
                )
                val strokeFine = Stroke(
                    width = 1.3.dp.toPx(),
                    cap = StrokeCap.Round,
                    join = StrokeJoin.Round,
                )

                // Clip interior strictly inside the circular orb ring for seamless edge-to-edge ocean
                orbClipPath.reset()
                orbClipPath.addOval(
                    Rect(
                        left = cx - innerRadius,
                        top = cy - innerRadius,
                        right = cx + innerRadius,
                        bottom = cy + innerRadius,
                    )
                )
                clipPath(orbClipPath) {
                    // Subtle interior night-ocean ambient glow
                    if (animHaloAlpha > 0.005f) {
                        drawCircle(
                            color = animRingTint.copy(alpha = animHaloAlpha * 0.85f),
                            radius = outerRadius,
                            center = Offset(cx, cy),
                        )
                    }

                    // Full-circle tilted liquid ocean (oversized span guarantees zero abrupt edges or gaps)
                    val waveStartX = cx - outerRadius * 1.45f
                    val waveEndX = cx + outerRadius * 1.45f
                    val waveBottomY = cy + outerRadius * 1.50f
                    val backWaveY = cy + 0.34f * outerRadius
                    val frontWaveY = cy + 0.43f * outerRadius
                    val waveAmp = animWaveAmpDp.dp.toPx()
                    val waveSpeed = if (isStorm) 3.0f else if (orbState == OrbVisualState.CONNECTED) 1.9f else 0.85f
                    val segments = 28
                    val stepX = (waveEndX - waveStartX) / segments.toFloat()

                    rotate(degrees = tiltOffset * 0.85f, pivot = Offset(cx, cy)) {
                        backWaveCrestPath.reset()
                        frontWaveCrestPath.reset()
                        var prevWx = waveStartX
                        var prevBackWy = backWaveY
                        var prevFrontWy = frontWaveY
                        for (st in 0..segments) {
                            val norm = st / segments.toFloat()
                            val wx = waveStartX + st * stepX
                            val backWy = backWaveY + sin(norm * 6.2831855f * 1.65f - t * waveSpeed * 0.72f + 1.3f) * (waveAmp * 0.85f)
                            val frontWy = frontWaveY + sin(norm * 6.2831855f * 1.85f + t * waveSpeed) * waveAmp
                            if (st == 0) {
                                backWaveCrestPath.moveTo(wx, backWy)
                                frontWaveCrestPath.moveTo(wx, frontWy)
                            } else {
                                backWaveCrestPath.quadraticTo(prevWx, prevBackWy, (prevWx + wx) * 0.5f, (prevBackWy + backWy) * 0.5f)
                                frontWaveCrestPath.quadraticTo(prevWx, prevFrontWy, (prevWx + wx) * 0.5f, (prevFrontWy + frontWy) * 0.5f)
                            }
                            prevWx = wx
                            prevBackWy = backWy
                            prevFrontWy = frontWy
                        }
                        backWaveCrestPath.lineTo(prevWx, prevBackWy)
                        frontWaveCrestPath.lineTo(prevWx, prevFrontWy)

                        backWaveFillPath.reset()
                        backWaveFillPath.addPath(backWaveCrestPath)
                        backWaveFillPath.lineTo(waveEndX, waveBottomY)
                        backWaveFillPath.lineTo(waveStartX, waveBottomY)
                        backWaveFillPath.close()
                        drawPath(
                            path = backWaveFillPath,
                            color = animSecondaryTint.copy(alpha = if (palette.isLight) 0.14f else animOceanFillAlpha * 0.55f),
                        )
                        drawPath(
                            path = backWaveCrestPath,
                            color = animSecondaryTint.copy(alpha = animWaveAlpha * 0.42f),
                            style = Stroke(width = 1.0.dp.toPx(), cap = StrokeCap.Round),
                        )

                        frontWaveFillPath.reset()
                        frontWaveFillPath.addPath(frontWaveCrestPath)
                        frontWaveFillPath.lineTo(waveEndX, waveBottomY)
                        frontWaveFillPath.lineTo(waveStartX, waveBottomY)
                        frontWaveFillPath.close()
                        drawPath(
                            path = frontWaveFillPath,
                            color = animRingTint.copy(alpha = animOceanFillAlpha),
                        )
                        drawPath(
                            path = frontWaveCrestPath,
                            color = animRingTint.copy(alpha = animWaveAlpha),
                            style = Stroke(width = 1.7.dp.toPx(), cap = StrokeCap.Round),
                        )
                    }

                    // Active wake slipstream dots drifting beneath the yacht inside the ocean
                    if (orbState == OrbVisualState.CONNECTED && animationsEnabled) {
                        val blend = if (palette.isLight) BlendMode.SrcOver else BlendMode.Plus
                        for (k in 0..3) {
                            val phase = ((t * 0.85f + k * 0.25f) % 1f)
                            val px = cx + (k - 1.5f) * 14.dp.toPx()
                            val py = frontWaveY + 4.dp.toPx() + phase * 18.dp.toPx()
                            drawCircle(
                                color = animSailTint.copy(alpha = (1f - phase) * 0.68f),
                                radius = 1.6.dp.toPx(),
                                center = Offset(px, py),
                                blendMode = blend,
                            )
                        }
                    }

                    // Sleek sailboat floating right on the front wave crest (matching Vela Mirel flagship icon)
                    translate(left = cx, top = cy + liftPx - 2.dp.toPx()) {
                        rotate(degrees = bankDeg, pivot = Offset.Zero) {
                            // 4-point Polaris guiding star above mast tip
                            val starCx = 0.04f * s
                            val starCy = -1.04f * s
                            val starR = 0.145f * s
                            val starIn = 0.036f * s
                            beaconPath.reset()
                            beaconPath.moveTo(starCx, starCy - starR)
                            beaconPath.quadraticTo(starCx + starIn, starCy - starIn, starCx + starR, starCy)
                            beaconPath.quadraticTo(starCx + starIn, starCy + starIn, starCx, starCy + starR)
                            beaconPath.quadraticTo(starCx - starIn, starCy + starIn, starCx - starR, starCy)
                            beaconPath.quadraticTo(starCx - starIn, starCy - starIn, starCx, starCy - starR)
                            beaconPath.close()

                            if (orbState != OrbVisualState.IDLE) {
                                drawCircle(
                                    color = animSailTint.copy(alpha = 0.24f * beaconAlpha),
                                    radius = starR * 1.85f,
                                    center = Offset(starCx, starCy),
                                )
                            }

                            // Tall swept-back curved mainsail (left)
                            mainSailPath.reset()
                            mainSailPath.moveTo(-0.34f * s, -0.82f * s)
                            mainSailPath.cubicTo(
                                0.02f * s, -0.50f * s,
                                0.22f * s, -0.04f * s,
                                0.24f * s, 0.34f * s,
                            )
                            mainSailPath.cubicTo(
                                -0.06f * s, 0.24f * s,
                                -0.44f * s, 0.24f * s,
                                -0.78f * s, 0.34f * s,
                            )
                            mainSailPath.cubicTo(
                                -0.40f * s, -0.04f * s,
                                -0.24f * s, -0.44f * s,
                                -0.34f * s, -0.82f * s,
                            )
                            mainSailPath.close()

                            // Graceful overlapping curved forward jib sail (right)
                            jibSailPath.reset()
                            jibSailPath.moveTo(0.08f * s, -0.56f * s)
                            jibSailPath.cubicTo(
                                0.44f * s, -0.30f * s,
                                0.68f * s, 0.02f * s,
                                0.72f * s, 0.34f * s,
                            )
                            jibSailPath.cubicTo(
                                0.46f * s, 0.25f * s,
                                0.16f * s, 0.25f * s,
                                -0.08f * s, 0.37f * s,
                            )
                            jibSailPath.cubicTo(
                                0.15f * s, 0.08f * s,
                                0.22f * s, -0.24f * s,
                                0.08f * s, -0.56f * s,
                            )
                            jibSailPath.close()

                            // Streamlined tapered yacht hull with upturned bow
                            hullPath.reset()
                            hullPath.moveTo(-0.88f * s, 0.48f * s)
                            hullPath.quadraticTo(0.10f * s, 0.50f * s, 0.90f * s, 0.34f * s)
                            hullPath.cubicTo(
                                0.76f * s, 0.56f * s,
                                0.58f * s, 0.66f * s,
                                0.34f * s, 0.67f * s,
                            )
                            hullPath.lineTo(-0.62f * s, 0.64f * s)
                            hullPath.quadraticTo(-0.78f * s, 0.62f * s, -0.88f * s, 0.48f * s)
                            hullPath.close()

                            // Subtle low cabin crown resting cleanly on hull deck
                            cabinPath.reset()
                            cabinPath.moveTo(-0.40f * s, 0.48f * s)
                            cabinPath.lineTo(-0.26f * s, 0.38f * s)
                            cabinPath.lineTo(0.18f * s, 0.37f * s)
                            cabinPath.lineTo(0.32f * s, 0.46f * s)
                            cabinPath.close()

                            // Subtle hull waterline sheen
                            hullLinePath.reset()
                            hullLinePath.moveTo(-0.56f * s, 0.56f * s)
                            hullLinePath.quadraticTo(0.08f * s, 0.58f * s, 0.66f * s, 0.46f * s)

                            val sailFill = animSailFillAlpha.coerceAtLeast(0.14f)
                            drawPath(path = mainSailPath, color = animSailTint.copy(alpha = sailFill * 1.15f))
                            drawPath(path = jibSailPath, color = animSecondaryTint.copy(alpha = sailFill * 0.92f))
                            drawPath(path = cabinPath, color = animSecondaryTint.copy(alpha = sailFill * 0.85f))
                            drawPath(path = hullPath, color = animSailTint.copy(alpha = sailFill * 0.95f))

                            drawPath(path = beaconPath, color = animSailTint.copy(alpha = beaconAlpha))
                            drawPath(path = mainSailPath, color = animSailTint, style = strokeMain)
                            drawPath(path = jibSailPath, color = animSecondaryTint, style = strokeFine)
                            drawPath(path = cabinPath, color = animSecondaryTint.copy(alpha = 0.72f), style = strokeFine)
                            drawPath(path = hullPath, color = animSailTint.copy(alpha = 0.96f), style = strokeMain)
                            drawPath(
                                path = hullLinePath,
                                color = animSecondaryTint.copy(alpha = 0.48f),
                                style = Stroke(width = 0.95.dp.toPx(), cap = StrokeCap.Round),
                            )
                        }
                    }
                }

                // Crisp circular outer ring + TV focus ring
                drawCircle(
                    color = ringColor.copy(alpha = if (orbState == OrbVisualState.IDLE && !isFocused) 0.85f else 1f),
                    radius = outerRadius,
                    center = Offset(cx, cy),
                    style = Stroke(width = strokePx),
                )

                // Kinetic sweep arc during active / probing state (smooth alpha fade)
                if (animSweepAlpha > 0.01f) {
                    val arcTopLeft = Offset(cx - outerRadius, cy - outerRadius)
                    val arcSize = Size(outerRadius * 2f, outerRadius * 2f)
                    val speedDeg = if (orbState == OrbVisualState.PROBING) 170f else 62f
                    drawArc(
                        color = animSecondaryTint.copy(alpha = animSweepAlpha),
                        startAngle = (t * speedDeg) % 360f,
                        sweepAngle = if (orbState == OrbVisualState.PROBING) 88f else 58f,
                        useCenter = false,
                        topLeft = arcTopLeft,
                        size = arcSize,
                        style = Stroke(width = 2.4.dp.toPx(), cap = StrokeCap.Round),
                    )
                }
            }
        }

        Spacer(Modifier.height(10.dp))
        Text(
            text = actionLabel,
            color = animLabelColor,
            fontSize = 16.sp,
            fontWeight = FontWeight.SemiBold,
        )
    }
}
