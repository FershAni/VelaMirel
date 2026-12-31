package app.velamirel.client.ui.mirrly

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import kotlin.math.exp
import kotlin.math.max
import kotlin.math.sin

private const val STAR_COUNT = 38
private const val FLOATS_PER_STAR = 6 // 0:nx, 1:ny, 2:vx, 3:vy, 4:phase, 5:radiusDp

/**
 * Zero-allocation procedural starfield & constellation canvas (`android-particle-physics`, `mirrly-ui`).
 * Halts frame loop cleanly on `ON_PAUSE`/`ON_STOP` or when animations are disabled.
 */
@Composable
fun VelaStarfieldCanvas(
    animationsEnabled: Boolean,
    vpnActive: Boolean,
    orbState: OrbVisualState = OrbVisualState.IDLE,
    tiltRollDeg: Float = 0f,
    tiltPitchNorm: Float = 0f,
    modifier: Modifier = Modifier,
) {
    val palette = LocalVelaPalette.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var isResumed by remember { mutableStateOf(true) }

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

    // Flat FloatArray pool allocated once -> zero GC in DrawScope
    val starPool = remember {
        FloatArray(STAR_COUNT * FLOATS_PER_STAR).also { arr ->
            var seed = 0x5E4A_91B3L
            fun nextUnit(): Float {
                seed = seed * 6364136223846793005L + 1442695040888963407L
                return (((seed ushr 33) and 0x7FFF_FFFFL).toFloat() / 0x7FFF_FFFFL.toFloat())
            }
            for (i in 0 until STAR_COUNT) {
                val base = i * FLOATS_PER_STAR
                arr[base + 0] = nextUnit()
                arr[base + 1] = nextUnit()
                arr[base + 2] = (nextUnit() - 0.5f) * 0.012f
                arr[base + 3] = -0.008f - nextUnit() * 0.014f
                arr[base + 4] = nextUnit() * 6.2831855f
                arr[base + 5] = 1.0f + nextUnit() * 1.4f
            }
        }
    }

    var elapsedSec by remember { mutableDoubleStateOf(0.0) }
    var smoothRollDeg by remember { mutableFloatStateOf(0f) }
    var smoothPitchNorm by remember { mutableFloatStateOf(0f) }
    val currentVpnActive by rememberUpdatedState(vpnActive)
    val currentOrbState by rememberUpdatedState(orbState)
    val currentTiltRoll by rememberUpdatedState(tiltRollDeg)
    val currentTiltPitch by rememberUpdatedState(tiltPitchNorm)
    LaunchedEffect(isResumed, animationsEnabled) {
        if (!isResumed || !animationsEnabled) {
            smoothRollDeg = 0f
            smoothPitchNorm = 0f
            return@LaunchedEffect
        }
        var prevNs = withFrameNanos { it }
        while (isResumed && animationsEnabled) {
            val nowNs = withFrameNanos { it }
            val dt = ((nowNs - prevNs).coerceIn(0L, 50_000_000L)) / 1_000_000_000.0
            prevNs = nowNs
            val speedBoost = when {
                currentOrbState == OrbVisualState.PROBING || currentOrbState == OrbVisualState.WARNING -> 1.8f
                currentVpnActive -> 1.45f
                else -> 1.0f
            }
            val dtF = dt.toFloat()
            val k = (1.0 - exp(-dt * 6.5)).toFloat()
            smoothRollDeg += (currentTiltRoll - smoothRollDeg) * k
            smoothPitchNorm += (currentTiltPitch - smoothPitchNorm) * k
            for (i in 0 until STAR_COUNT) {
                val base = i * FLOATS_PER_STAR
                var nx = starPool[base + 0] + starPool[base + 2] * dtF * speedBoost
                var ny = starPool[base + 1] + starPool[base + 3] * dtF * speedBoost
                if (nx < 0f) nx += 1f else if (nx > 1f) nx -= 1f
                if (ny < 0f) ny += 1f else if (ny > 1f) ny -= 1f
                starPool[base + 0] = nx
                starPool[base + 1] = ny
            }
            elapsedSec += dt
        }
    }

    var canvasSize by remember { mutableStateOf(IntSize.Zero) }
    val wavePath0 = remember { Path() }
    val wavePath1 = remember { Path() }
    val wavePath2 = remember { Path() }
    val waveFillPath = remember { Path() }
    val isStorm = orbState == OrbVisualState.PROBING || orbState == OrbVisualState.WARNING
    val probingBlue = if (palette.isLight) {
        lerp(palette.glow, Color(0xFF1D4ED8), 0.30f)
    } else {
        lerp(palette.glow, Color(0xFF4F9CFF), 0.35f)
    }
    val targetHaloTint = when (orbState) {
        OrbVisualState.WARNING -> palette.warning
        OrbVisualState.PROBING -> probingBlue
        OrbVisualState.CONNECTED -> palette.primary
        OrbVisualState.IDLE -> palette.glow
    }
    val targetDotTint = when {
        orbState == OrbVisualState.WARNING -> palette.warning
        orbState == OrbVisualState.PROBING -> probingBlue
        vpnActive -> palette.primary
        else -> palette.textMuted
    }
    val targetWaveTint = when {
        orbState == OrbVisualState.WARNING -> palette.warning
        orbState == OrbVisualState.PROBING -> probingBlue
        vpnActive -> palette.primary
        else -> palette.glow
    }
    val targetOceanTint = when (orbState) {
        OrbVisualState.WARNING -> palette.warning
        OrbVisualState.PROBING -> probingBlue
        else -> palette.primary
    }
    val targetHaloAlpha = when {
        palette.isLight && vpnActive -> 0.08f
        palette.isLight -> 0.03f
        isStorm -> 0.16f
        vpnActive -> 0.14f
        else -> 0.06f
    }
    val targetOceanMidAlpha = if (palette.isLight) 0.05f else if (vpnActive || isStorm) 0.11f else 0.04f
    val targetOceanBottomAlpha = if (palette.isLight) 0.09f else if (vpnActive || isStorm) 0.18f else 0.07f
    val targetHorizonAlpha = if (palette.isLight) 0.08f else if (isStorm || vpnActive) 0.16f else 0.08f
    val targetAmpDp = when {
        isStorm -> 12.5f
        orbState == OrbVisualState.CONNECTED -> 8.5f
        else -> 5f
    }
    val targetWaveAlpha = when {
        palette.isLight && isStorm -> 0.24f
        palette.isLight && orbState == OrbVisualState.CONNECTED -> 0.20f
        palette.isLight -> 0.10f
        isStorm -> 0.36f
        orbState == OrbVisualState.CONNECTED -> 0.34f
        else -> 0.18f
    }

    val colorSpec = tween<Color>(durationMillis = 750, easing = FastOutSlowInEasing)
    val floatSpec = tween<Float>(durationMillis = 750, easing = FastOutSlowInEasing)
    val animHaloTint by animateColorAsState(targetHaloTint, colorSpec, label = "skyHaloTint")
    val animDotTint by animateColorAsState(targetDotTint, colorSpec, label = "skyDotTint")
    val animWaveTint by animateColorAsState(targetWaveTint, colorSpec, label = "oceanWaveTint")
    val animOceanTint by animateColorAsState(targetOceanTint, colorSpec, label = "oceanFillTint")
    val animHaloAlpha by animateFloatAsState(targetHaloAlpha, floatSpec, label = "skyHaloAlpha")
    val animOceanMidAlpha by animateFloatAsState(targetOceanMidAlpha, floatSpec, label = "oceanMidAlpha")
    val animOceanBottomAlpha by animateFloatAsState(targetOceanBottomAlpha, floatSpec, label = "oceanBotAlpha")
    val animHorizonAlpha by animateFloatAsState(targetHorizonAlpha, floatSpec, label = "horizonAlpha")
    val animAmpDp by animateFloatAsState(targetAmpDp, floatSpec, label = "waveAmpDp")
    val animWaveAlpha by animateFloatAsState(targetWaveAlpha, floatSpec, label = "waveAlpha")

    val cachedHaloBrush = remember(animHaloTint, animHaloAlpha, canvasSize) {
        val w = canvasSize.width.toFloat()
        val h = canvasSize.height.toFloat()
        if (w <= 1f || h <= 1f) {
            null
        } else {
            val glowRadius = max(w, h) * 0.65f
            Brush.radialGradient(
                colors = listOf(
                    animHaloTint.copy(alpha = animHaloAlpha),
                    Color.Transparent,
                ),
                center = Offset(w * 0.5f, h * 0.24f),
                radius = glowRadius,
            )
        }
    }
    val cachedOceanBrush = remember(animOceanTint, animOceanMidAlpha, animOceanBottomAlpha, canvasSize) {
        val w = canvasSize.width.toFloat()
        val h = canvasSize.height.toFloat()
        if (h <= 1f) {
            null
        } else {
            Brush.verticalGradient(
                colors = listOf(
                    Color.Transparent,
                    animOceanTint.copy(alpha = animOceanMidAlpha),
                    animOceanTint.copy(alpha = animOceanBottomAlpha),
                ),
                startY = h * 0.60f,
                endY = h + w * 0.30f,
            )
        }
    }

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(palette.bg)
    ) {
        Canvas(
            modifier = Modifier
                .fillMaxSize()
                .onSizeChanged { canvasSize = it },
        ) {
            val w = size.width
            val h = size.height
            if (w <= 1f || h <= 1f) return@Canvas

            val glowRadius = max(w, h) * 0.65f
            cachedHaloBrush?.let { halo ->
                drawCircle(
                    brush = halo,
                    center = Offset(w * 0.5f, h * 0.24f),
                    radius = glowRadius,
                )
            }

            val tDouble = if (animationsEnabled) elapsedSec else 0.0
            val twinkleT = (tDouble % 628.3185307179586).toFloat()
            val skyBottomY = h * 0.62f
            val linkThresholdSq = (w * 0.21f) * (w * 0.21f)
            val blend = if (palette.isLight) BlendMode.SrcOver else BlendMode.Plus
            val starShiftX = if (animationsEnabled) -smoothRollDeg * 0.55.dp.toPx() else 0f
            val starShiftY = if (animationsEnabled) smoothPitchNorm * 6.dp.toPx() else 0f

            // Upper constellation sky (0..62% height) with subtle tilt parallax
            for (i in 0 until STAR_COUNT) {
                val bi = i * FLOATS_PER_STAR
                val x1 = starPool[bi + 0] * w + starShiftX
                val y1 = (starPool[bi + 1] * skyBottomY + starShiftY).coerceIn(0f, skyBottomY)
                val twinkle = if (animationsEnabled) {
                    0.35f + 0.65f * (0.5f + 0.5f * sin(twinkleT * 1.4f + starPool[bi + 4]))
                } else {
                    0.55f
                }
                val dotAlpha = (if (palette.isLight) 0.09f else 0.135f) * twinkle

                drawCircle(
                    color = animDotTint.copy(alpha = dotAlpha),
                    radius = starPool[bi + 5].dp.toPx(),
                    center = Offset(x1, y1),
                    blendMode = blend,
                )

                val neighborLimit = (i + 4).coerceAtMost(STAR_COUNT - 1)
                for (j in (i + 1)..neighborLimit) {
                    val bj = j * FLOATS_PER_STAR
                    val x2 = starPool[bj + 0] * w + starShiftX
                    val y2 = (starPool[bj + 1] * skyBottomY + starShiftY).coerceIn(0f, skyBottomY)
                    val dx = x1 - x2
                    val dy = y1 - y2
                    val distSq = dx * dx + dy * dy
                    if (distSq < linkThresholdSq) {
                        val proximity = 1f - (distSq / linkThresholdSq)
                        drawLine(
                            color = animDotTint.copy(alpha = (if (palette.isLight) 0.06f else 0.10f) * proximity),
                            start = Offset(x1, y1),
                            end = Offset(x2, y2),
                            strokeWidth = 0.8.dp.toPx(),
                        )
                    }
                }
            }

            // Tilt-reactive horizon & lower Vela ocean (oversized span prevents clipped corners)
            val rollDeg = if (animationsEnabled) smoothRollDeg else 0f
            val pitchPx = if (animationsEnabled) smoothPitchNorm * 14.dp.toPx() else 0f
            val waveStartX = -w * 0.32f
            val waveEndX = w * 1.32f
            val waveBottomY = h + w * 0.45f
            val speed = when {
                isStorm -> 1.95
                orbState == OrbVisualState.CONNECTED -> 1.10
                else -> 0.55
            }

            rotate(degrees = rollDeg, pivot = Offset(w * 0.5f, h * 0.74f)) {
                drawLine(
                    color = animWaveTint.copy(alpha = animHorizonAlpha * .55f),
                    start = Offset(waveStartX, skyBottomY + pitchPx),
                    end = Offset(waveEndX, skyBottomY + pitchPx),
                    strokeWidth = 1.dp.toPx(),
                )

                val segments = 44
                val dxStep = (waveEndX - waveStartX) / segments.toFloat()
                val wavePaths = arrayOf(wavePath0, wavePath1, wavePath2)
                val waveOffsets = floatArrayOf(0.72f, 0.80f, 0.89f)
                val waveFreqs = floatArrayOf(2.1f, 2.75f, 1.75f)
                val wavePhases = floatArrayOf(0.0f, 1.9f, 3.6f)
                val waveStrokes = floatArrayOf(1.4f, 1.1f, 0.9f)

                for (layer in 0..2) {
                    val path = wavePaths[layer]
                    path.reset()
                    val baseY = h * waveOffsets[layer] + pitchPx
                    val ampPx = (animAmpDp * (1f - layer * 0.16f)).dp.toPx()
                    val freq = waveFreqs[layer]
                    val phase = (((tDouble * speed * (1.0 + layer * 0.22)) + wavePhases[layer]) % 628.3185307179586).toFloat()
                    var prevX = waveStartX
                    var prevY = baseY
                    for (step in 0..segments) {
                        val x = waveStartX + step * dxStep
                        val norm = step.toFloat() / segments.toFloat()
                        val harmonic = if (isStorm) {
                            sin(norm * 6.2831855f * freq * 1.9f - phase * 1.4f) * 0.32f
                        } else {
                            sin(norm * 6.2831855f * (freq * 0.55f) - phase * 0.6f) * 0.18f
                        }
                        val y = baseY + (sin(norm * 6.2831855f * freq + phase) + harmonic) * ampPx
                        if (step == 0) {
                            path.moveTo(x, y)
                        } else {
                            val midX = (prevX + x) * 0.5f
                            val midY = (prevY + y) * 0.5f
                            path.quadraticTo(prevX, prevY, midX, midY)
                        }
                        prevX = x
                        prevY = y
                    }
                    path.lineTo(prevX, prevY)
                    if (layer == 0 && cachedOceanBrush != null) {
                        waveFillPath.reset()
                        waveFillPath.addPath(path)
                        waveFillPath.lineTo(waveEndX, waveBottomY)
                        waveFillPath.lineTo(waveStartX, waveBottomY)
                        waveFillPath.close()
                        drawPath(path = waveFillPath, brush = cachedOceanBrush)
                    }
                    drawPath(
                        path = path,
                        color = animWaveTint.copy(alpha = (animWaveAlpha * .46f * (1f - layer * 0.28f)).coerceAtLeast(0.022f)),
                        style = Stroke(width = waveStrokes[layer].dp.toPx(), cap = StrokeCap.Round),
                        blendMode = blend,
                    )
                }
            }
        }
    }
}
