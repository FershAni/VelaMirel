package app.velamirel.client.ui.mirrly

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import app.velamirel.client.R
import app.velamirel.client.ui.TvFocusHelper
import app.velamirel.xraylab.SailScene
import kotlin.math.exp

enum class OrbVisualState { IDLE, PROBING, CONNECTED, WARNING }

/** The sail and action share one click and one D-pad focus stop. */
@Composable
fun VelaPrismOrbButton(
    sceneHeight: Dp,
    orbState: OrbVisualState,
    isProxyMode: Boolean,
    animationsEnabled: Boolean,
    onClick: () -> Unit,
    title: String,
    detail: String,
    stopping: Boolean,
    actionLabel: String? = null,
    waiting: Boolean = false,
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

    val active = orbState != OrbVisualState.IDLE
    val accent by animateColorAsState(
        when (orbState) {
            OrbVisualState.WARNING -> palette.warning
            OrbVisualState.PROBING -> palette.glow
            else -> palette.primary
        }, tween(if (animationsEnabled) 390 else 0), label = "sailTint",
    )
    val label = when {
        stopping -> R.string.home_xray_stopping
        isProxyMode && active -> R.string.action_socks_stop
        isProxyMode -> R.string.action_socks_start
        active -> R.string.action_disconnect
        else -> R.string.action_connect
    }
    val shape = RoundedCornerShape(14.dp)
    val fill = lerp(palette.sheetSurface, accent, if (stopping) .04f else .105f)
    val focus = TvFocusHelper.resolvePowerFocusStyle(isFocused, fill.toArgb(), palette.bg.toArgb(), accent.toArgb())
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = modifier.fillMaxWidth()
            .onFocusChanged { isFocused = it.isFocused }
            .semantics { role = Role.Button }
            .springPress(enabled = !stopping && !waiting) {
                if (active) VelaHaptics.playDisconnect(context) else VelaHaptics.playConnectBurst(context)
                onClick()
            },
    ) {
        SailScene(
            Modifier.fillMaxWidth().height(sceneHeight), accent, palette.bg, palette.isLight,
            connected = orbState == OrbVisualState.CONNECTED, probing = orbState == OrbVisualState.PROBING,
            time = { if (animationsEnabled) (elapsedSec % 3600.0).toFloat() else 0f },
            tilt = { if (animationsEnabled) smoothRollDeg else 0f },
        )
        Text(title, color = palette.textPrimary, fontSize = 22.sp, fontWeight = FontWeight.Bold,
            letterSpacing = (-.5).sp, lineHeight = 26.sp, textAlign = TextAlign.Center)
        if (detail.isNotEmpty()) Row(Modifier.padding(horizontal = 10.dp, vertical = 7.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(7.dp).background(if (active) accent else palette.textMuted, CircleShape))
            Spacer(Modifier.width(8.dp))
            Text(detail, color = if (orbState == OrbVisualState.WARNING) accent else palette.textMuted,
                fontSize = 13.sp, lineHeight = 17.sp, textAlign = TextAlign.Center)
        }
        Surface(
            shape = shape, color = fill,
            border = if (isFocused) BorderStroke(focus.strokeWidthDp.dp, Color(focus.strokeColor))
                else BorderStroke(1.dp, accent.copy(alpha = .29f)),
            modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
        ) {
            Box(Modifier.heightIn(min = 48.dp).padding(horizontal = 12.dp, vertical = 8.dp),
                contentAlignment = Alignment.Center) {
                Text(actionLabel ?: stringResource(label), color = if (stopping || waiting) palette.textMuted else accent,
                    fontWeight = FontWeight.SemiBold, fontSize = 15.sp, textAlign = TextAlign.Center)
            }
        }
    }
}
