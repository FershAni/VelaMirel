package app.velamirel.client.ui.screens

import android.content.res.Configuration
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.BiasAlignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.ScaleFactor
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
import androidx.compose.ui.text.rememberTextMeasurer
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
internal fun tideEnabled(): Boolean = !LocalClassicAppearance.current

// A landscape phone can have only 320–380 dp left after the system bars and dock.
internal fun wideVelaWindow(width: Dp, height: Dp): Boolean =
    width >= 840.dp && width >= height && height >= 280.dp

private fun landscapePhone(width: Dp, height: Dp) =
    width >= 560.dp && height < 480.dp && width > height

// The sail is at 71% of the original width. Anchor the right edge and
// keep the mast in the gap between panels without stretching the image.
private object HarbourScale : ContentScale {
    override fun computeScaleFactor(srcSize: Size, dstSize: Size): ScaleFactor {
        val zoom = maxOf(dstSize.width * 1.74f / srcSize.width, dstSize.height / srcSize.height)
        return ScaleFactor(zoom, zoom)
    }
}

@Composable
private fun HarbourBackdrop(modifier: Modifier, compact: Boolean) {
    val light = LocalVelaPalette.current.isLight
    val sky = if (light) Color(0xFFFFF1DB) else Color(0xFF0D1733)
    Image(
        painterResource(if (light) R.drawable.tide_header_day else R.drawable.tide_header_night),
        contentDescription = null, modifier = modifier.testTag("tide_harbour"),
        alignment = if (compact) BiasAlignment(1f, .22f) else Alignment.CenterEnd,
        contentScale = HarbourScale,
    )
    Box(modifier.background(Brush.verticalGradient(
        0f to sky.copy(alpha = .90f), .23f to sky.copy(alpha = .61f),
        .56f to sky.copy(alpha = 0f), 1f to sky.copy(alpha = .44f),
    )).background(Brush.horizontalGradient(
        0f to sky.copy(alpha = .55f), .37f to sky.copy(alpha = 0f),
    )))
}

@Composable
internal fun HomeScroll(
    tide: Boolean,
    modePicker: @Composable (Boolean) -> Unit,
    hero: @Composable (viewport: Dp, split: Boolean) -> Unit,
    header: @Composable ColumnScope.(shortViewport: Dp?) -> Unit,
    content: @Composable ColumnScope.() -> Unit,
) {
    val touch = tideOnPhone()
    BoxWithConstraints(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        val viewport = maxHeight
        val short = touch && landscapePhone(maxWidth, viewport)
        val split = short || wideVelaWindow(maxWidth, viewport)
        val expanded = split || (touch && maxWidth >= 600.dp && viewport >= 480.dp)
        val itemWidth = if (expanded) 640.dp else if (tide) 540.dp else 480.dp
        val harbour = tide && split
        val palette = LocalVelaPalette.current
        if (harbour) HarbourBackdrop(Modifier.matchParentSize(), short)
        val surface = if (harbour) Modifier else if (tide) Modifier.background(palette.bg)
            else Modifier.fadingEdges(topFadeHeight = 10.dp, bottomFadeHeight = 28.dp)
        val body = Modifier.adaptiveMaxWidth(itemWidth).fillMaxWidth()
            .padding(horizontal = if (split && !short) 24.dp else 16.dp, vertical = if (short) 6.dp else 12.dp)
        val inset = when {
            !harbour -> 0.dp
            short -> (maxWidth * .5f - 312.dp).coerceIn(0.dp, maxWidth * .12f)
            else -> maxWidth * .12f
        }
        // Paint behind the camera and accept swipes at either edge. Only inset the controls.
        val cutout = WindowInsets.displayCutout
        Row(Modifier.fillMaxSize().then(surface)) {
            Column(
                Modifier.weight(1f).fillMaxHeight().verticalScroll(rememberScrollState())
                    .windowInsetsPadding(if (split) cutout.only(WindowInsetsSides.Start) else cutout),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = if (split && !tide) Arrangement.Center else Arrangement.Top,
            ) {
                if (tide) Box(if (expanded) Modifier.fillMaxWidth().padding(end = inset) else Modifier.adaptiveMaxWidth(itemWidth)) {
                    hero(viewport, split)
                }
                if (!split || !tide) Column(body, horizontalAlignment = Alignment.CenterHorizontally) {
                    header(viewport.takeIf { short })
                    if (!split) content()
                }
            }
            if (split) Column(
                Modifier.weight(1f).fillMaxHeight()
                    .then(if (harbour && !short) Modifier else Modifier.verticalScroll(rememberScrollState()))
                    .windowInsetsPadding(cutout.only(WindowInsetsSides.End)),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                val panel = if (harbour) {
                    val shape = RoundedCornerShape(28.dp)
                    val margin = if (short) 8.dp else 14.dp
                    Modifier.padding(start = inset, end = if (short) 12.dp else 18.dp, top = margin, bottom = margin)
                        .adaptiveMaxWidth(itemWidth).fillMaxWidth()
                        .background(palette.bg.copy(alpha = .88f), shape)
                        .border(1.dp, palette.textPrimary.copy(alpha = .16f), shape)
                        .padding(if (short) 8.dp else 12.dp)
                } else body
                Column(panel, horizontalAlignment = Alignment.CenterHorizontally) {
                    if (harbour && short) {
                        // Scroll the entire pane, including the outer margins and the mode card.
                        modePicker(true)
                        header(null)
                        content()
                    } else if (harbour) {
                        // Keep the mode within reach while the list moves. On very short
                        // windows both scroll together so large text cannot hide the list.
                        val pinMode = viewport >= 330.dp * LocalDensity.current.fontScale.coerceAtLeast(1f)
                        if (pinMode) modePicker(true)
                        Column(
                            Modifier.fillMaxWidth().weight(1f, fill = false).verticalScroll(rememberScrollState()),
                            horizontalAlignment = Alignment.CenterHorizontally,
                        ) {
                            if (!pinMode) modePicker(true)
                            header(null)
                            content()
                        }
                    } else content()
                }
            }
        }
    }
}

/** Only real controller state drives the label and action. Opening the picker never starts a service. */
@Composable
internal fun TideHome(
    viewport: Dp,
    sharedScenery: Boolean,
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
        val short = sharedScenery && tideOnPhone() && viewport < 480.dp
        val height = (if (compact) minOf(viewport - 160.dp, 528.dp) else viewport - 8.dp)
            .coerceIn(464.dp, maxOf(464.dp, maxWidth * 2.02f))
        val diameter = minOf(maxWidth - 62.dp, if (short) {
            (viewport * .4f).coerceIn(134.dp, 150.dp) * scale.coerceIn(1f, 1.22f)
        } else {
            (height * .275f).coerceIn(156.dp, 254.dp) * scale.coerceIn(1f, if (compact) 1.37f else 1.08f)
        })
        val half = diameter / 2
        val top = when {
            short -> maxOf(92.dp, viewport * .54f - half)
            sharedScenery -> maxOf(108.dp, viewport * .5f - half)
            else -> maxOf(94.dp, height * .39f - half)
        }
        // Keep the mast below the outer ring even when the status occupies several lines.
        val water = maxOf(
            (top + diameter) * .7f - 55.dp,
            height - top - diameter - 100.dp,
        )
        if (!sharedScenery) {
            Image(
                painterResource(if (light) R.drawable.tide_home_day else R.drawable.tide_home_night),
                null, Modifier.matchParentSize(), contentScale = ContentScale.FillBounds,
            )
        }
        if (animationsEnabled) TideMotion(light, Modifier.matchParentSize().testTag("tide_motion"))
        val controls = if (sharedScenery) Modifier.fillMaxWidth().heightIn(min = viewport).padding(bottom = 24.dp)
            else Modifier.fillMaxWidth()
        Column(controls, horizontalAlignment = Alignment.CenterHorizontally) {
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
                    Modifier.heightIn(min = (top - 53.dp).coerceAtLeast(0.dp))
                        .padding(top = 5.dp, bottom = if (short) 22.dp else 25.dp),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(Modifier.size(9.dp).background(signal, CircleShape))
                        Spacer(Modifier.width(10.dp))
                        Text(title, Modifier.semantics { heading() }, color = colors.ink,
                            fontSize = if (short) 22.sp else 26.sp,
                            lineHeight = if (short) 26.sp else 30.sp, fontWeight = FontWeight.Bold,
                            letterSpacing = (-.5).sp, textAlign = TextAlign.Center)
                    }
                    if (detail.isNotBlank()) Text(detail, Modifier.padding(top = 4.dp),
                        color = colors.ink, fontSize = 14.sp, lineHeight = 18.sp, textAlign = TextAlign.Center)
                }
            }
            TidePower(diameter, action, state, signal, light, enabled, onPower, powerModifier, short)
            if (!sharedScenery) {
                Spacer(Modifier.height(water))
                Box(Modifier.padding(horizontal = 18.dp, vertical = 8.dp)) { picker() }
            }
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
    short: Boolean,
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
        // Respect the font scale up to the point where a word would split inside the circle.
        val labelSize = if (short) {
            val density = LocalDensity.current
            val measurer = rememberTextMeasurer()
            val style = LocalTextStyle.current
            remember(diameter, label, style, density, measurer) {
                val width = with(density) { (diameter * .82f).toPx() } - 2f
                val words = label.replace(' ', '\n')
                (16 downTo 9).firstOrNull { size ->
                    measurer.measure(words, style.copy(fontSize = size.sp, fontWeight = FontWeight.Bold),
                        softWrap = false).size.width <= width
                }?.sp ?: 9.sp
            }
        } else 16.sp
        Text(label, color = ink, fontSize = labelSize, lineHeight = labelSize * (19f / 16f), fontWeight = FontWeight.Bold,
            textAlign = TextAlign.Center)
    }
}
