package app.velamirel.client.ui.screens

import android.content.res.Configuration
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.ui.mirrly.LocalClassicAppearance
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.OrbVisualState
import app.velamirel.client.ui.mirrly.VelaHaptics
import app.velamirel.client.ui.mirrly.TideColors
import app.velamirel.client.ui.mirrly.adaptiveMaxWidth
import app.velamirel.client.ui.mirrly.fadingEdges
import app.velamirel.client.ui.mirrly.springPress
import app.velamirel.client.ui.mirrly.velaFocusBorder

@Composable
internal fun tideOnPhone(): Boolean {
    val config = LocalConfiguration.current
    return config.uiMode and Configuration.UI_MODE_TYPE_MASK != Configuration.UI_MODE_TYPE_TELEVISION &&
        config.touchscreen != Configuration.TOUCHSCREEN_NOTOUCH
}

@Composable
internal fun tideEnabled(): Boolean = tideOnPhone() && !LocalClassicAppearance.current

@Composable
internal fun HomeScroll(
    tide: Boolean,
    hero: @Composable (viewport: Dp, split: Boolean) -> Unit,
    header: @Composable ColumnScope.() -> Unit,
    content: @Composable ColumnScope.() -> Unit,
) {
    val touch = tideOnPhone()
    BoxWithConstraints(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        val viewport = maxHeight
        val expanded = touch && maxWidth >= 600.dp && viewport >= 480.dp
        val split = expanded && maxWidth >= 840.dp && maxWidth >= viewport
        val width = if (expanded) Modifier else Modifier.adaptiveMaxWidth(if (tide) 540.dp else 480.dp)
        val surface = if (tide) Modifier.background(LocalVelaPalette.current.bg)
            else Modifier.fadingEdges(topFadeHeight = 10.dp, bottomFadeHeight = 28.dp)
        val body = Modifier.adaptiveMaxWidth(640.dp).fillMaxWidth()
            .padding(horizontal = if (split) 24.dp else 16.dp, vertical = 12.dp)
        Row(width.fillMaxSize().then(surface)) {
            Column(
                Modifier.weight(1f).fillMaxHeight().verticalScroll(rememberScrollState()),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = if (split && !tide) Arrangement.Center else Arrangement.Top,
            ) {
                if (tide) hero(viewport, split)
                if (!split || !tide) Column(body, horizontalAlignment = Alignment.CenterHorizontally) {
                    header()
                    if (!split) content()
                }
            }
            if (split) Column(
                Modifier.weight(1f).fillMaxHeight().verticalScroll(rememberScrollState()),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                Column(body, horizontalAlignment = Alignment.CenterHorizontally) {
                    if (tide) header()
                    content()
                }
            }
        }
    }
}

/** Only real controller state drives the label and action. Opening the picker never starts a service. */
@Composable
internal fun TideHome(
    viewport: Dp,
    title: String,
    detail: String,
    state: OrbVisualState,
    action: String,
    enabled: Boolean,
    compact: Boolean,
    animationsEnabled: Boolean,
    onPower: () -> Unit,
    powerModifier: Modifier,
    onDiagnostics: () -> Unit,
    onTheme: (() -> Unit)?,
    picker: @Composable () -> Unit,
) {
    val light = LocalVelaPalette.current.isLight
    val colors = remember(light) { TideColors(light) }
    val scale = LocalDensity.current.fontScale
    val signal = when (state) {
        OrbVisualState.CONNECTED -> if (light) Color(0xFF087157) else Color(0xFF9DF6DA)
        OrbVisualState.WARNING -> if (light) Color(0xFFA42D17) else Color(0xFFFFAC8E)
        OrbVisualState.PROBING -> colors.accent
        OrbVisualState.IDLE -> if (light) Color(0xFF817972) else Color(0xFFB9BFD4)
    }
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        val height = (if (compact) minOf(viewport - 160.dp, 528.dp) else viewport - 8.dp)
            .coerceIn(464.dp, maxOf(464.dp, maxWidth * 2.02f))
        val diameter = minOf(maxWidth - 62.dp, (height * .275f).coerceIn(156.dp, 254.dp) *
            scale.coerceIn(1f, if (compact) 1.37f else 1.08f))
        val half = diameter / 2
        val top = maxOf(94.dp, height * .39f - half)
        // Keep the mast below the outer ring even when the status occupies several lines.
        val water = maxOf(
            (top + diameter) * .7f - 55.dp,
            height - top - diameter - 100.dp,
        )
        Image(
            painterResource(if (light) R.drawable.tide_home_day else R.drawable.tide_home_night),
            null, Modifier.matchParentSize(), contentScale = ContentScale.FillBounds,
        )
        if (animationsEnabled) TideMotion(light, Modifier.matchParentSize().testTag("tide_motion"))
        Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
            Column(
                Modifier.fillMaxWidth().heightIn(min = top).padding(horizontal = 16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Row(
                    Modifier.fillMaxWidth().padding(top = 5.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(painterResource(R.drawable.ic_tide_sail), null, Modifier.size(28.dp), colors.accent)
                    Text(stringResource(R.string.app_name), Modifier.weight(1f).padding(start = 7.dp),
                        color = colors.ink, fontWeight = FontWeight.Bold, fontSize = 18.sp, lineHeight = 22.sp)
                    IconButton(onClick = onDiagnostics) {
                        Icon(painterResource(R.drawable.ic_vela_diagnostics),
                            stringResource(R.string.diagnostics_title), tint = colors.ink)
                    }
                    if (onTheme != null) IconButton(onClick = onTheme, modifier = Modifier.testTag("tide_theme")) {
                        Icon(
                            painterResource(if (light) R.drawable.ic_tide_night else R.drawable.ic_tide_day),
                            stringResource(if (light) R.string.tide_night else R.string.tide_day), tint = colors.ink,
                        )
                    }
                }
                Column(
                    Modifier.heightIn(min = (top - 53.dp).coerceAtLeast(0.dp)).padding(top = 5.dp, bottom = 25.dp),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(Modifier.size(9.dp).background(signal, CircleShape))
                        Spacer(Modifier.width(10.dp))
                        Text(title, Modifier.semantics { heading() }, color = colors.ink,
                            fontSize = 26.sp, lineHeight = 30.sp, fontWeight = FontWeight.Bold,
                            letterSpacing = (-.5).sp, textAlign = TextAlign.Center)
                    }
                    if (detail.isNotBlank()) Text(detail, Modifier.padding(top = 4.dp),
                        color = colors.ink, fontSize = 14.sp, lineHeight = 18.sp, textAlign = TextAlign.Center)
                }
            }
            TidePower(diameter, action, state, signal, light, enabled, onPower, powerModifier)
            Spacer(Modifier.height(water))
            Box(Modifier.padding(horizontal = 18.dp, vertical = 8.dp)) { picker() }
        }
    }
}

@Composable
private fun TidePower(
    diameter: Dp,
    label: String,
    state: OrbVisualState,
    signal: Color,
    light: Boolean,
    enabled: Boolean,
    onPower: () -> Unit,
    modifier: Modifier,
) {
    val context = LocalContext.current
    val ink = if (light) Color(0xFF71351C) else Color(0xFF632E21)
    val fill = if (light) Brush.linearGradient(listOf(Color(0xFFFFFCE0), Color(0xFFFFE8B6), Color(0xFFFFBC72)))
        else Brush.radialGradient(0f to Color(0xFFFFFEF3), .72f to Color(0xFFFFEDCD), 1f to Color(0xFFF7CB98))
    Column(
        modifier.size(diameter).testTag("tide_power")
            .drawBehind {
                val radius = size.minDimension / 2f
                val glow = radius * 1.68f
                drawCircle(Brush.radialGradient(listOf(Color(0xBCFFBF6A), Color(0x00FFD58E)), radius = glow), glow)
                drawCircle(Color(0xAFFFF6DC), radius + 18.dp.toPx(), style = Stroke(1.dp.toPx()))
                val idle = state == OrbVisualState.IDLE
                drawCircle(if (idle) Color(0xDFFFF6DC) else signal, radius + 9.dp.toPx(),
                    style = Stroke(if (idle) 1.5.dp.toPx() else 3.dp.toPx()))
            }
            .velaFocusBorder(CircleShape, Color(0xEAFFFEEC), 2.dp)
            .clip(CircleShape).background(fill)
            .semantics { role = Role.Button }
            .springPress(enabled = enabled) {
                if (state == OrbVisualState.IDLE) VelaHaptics.playConnectBurst(context)
                else VelaHaptics.playDisconnect(context)
                onPower()
            }
            .padding(horizontal = diameter * .09f),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        val size = (diameter * .245f).coerceAtMost(50.dp)
        Box(Modifier.size(size).drawBehind {
            val stroke = Stroke(this.size.width * .077f, cap = StrokeCap.Round)
            drawArc(ink, -53f, 286f, false, Offset(this.size.width * .1f, this.size.height * .1f),
                this.size * .8f, style = stroke)
            drawLine(ink, Offset(center.x, 0f), center, stroke.width, StrokeCap.Round)
        })
        Spacer(Modifier.height(10.dp))
        Text(label, color = ink, fontSize = 16.sp, lineHeight = 19.sp, fontWeight = FontWeight.Bold,
            textAlign = TextAlign.Center)
    }
}
