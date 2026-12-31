package app.velamirel.client.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import app.velamirel.client.R
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.TideColors
import app.velamirel.client.ui.mirrly.velaFocusBorder

private enum class PickerPage { Closed, Modes, Hybrid }

private val ModeChoice.isPair get() = this == ModeChoice.WARP || this == ModeChoice.MIXED
private val mainModes = listOf(ModeChoice.DPI, ModeChoice.AWG, ModeChoice.MASQUE, ModeChoice.XRAY)
private val pairs = listOf(ModeChoice.WARP, ModeChoice.MIXED)

private val ModeChoice.summary get() = when (this) {
    ModeChoice.DPI -> R.string.tide_mode_dpi_short
    ModeChoice.AWG -> R.string.tide_mode_awg_short
    ModeChoice.MASQUE -> R.string.tide_mode_masque_short
    ModeChoice.XRAY -> R.string.tide_mode_xray_short
    ModeChoice.WARP -> R.string.tide_mode_warp_short
    ModeChoice.MIXED -> R.string.tide_mode_mixed_short
}

private val ModeChoice.description get() = when (this) {
    ModeChoice.DPI -> R.string.tide_mode_dpi
    ModeChoice.AWG -> R.string.tide_mode_awg
    ModeChoice.MASQUE -> R.string.tide_mode_masque
    ModeChoice.XRAY -> R.string.tide_mode_xray
    ModeChoice.WARP -> R.string.tide_mode_warp
    ModeChoice.MIXED -> R.string.tide_mode_mixed
}

@Composable
internal fun TideModePicker(
    selected: ModeChoice,
    onSelect: (ModeChoice) -> Unit,
    modifier: Modifier = Modifier,
) {
    val light = LocalVelaPalette.current.isLight
    val colors = remember(light) { TideColors(light) }
    var page by rememberSaveable { mutableStateOf(PickerPage.Closed) }
    val trigger = remember { FocusRequester() }
    val keyboard = LocalInputModeManager.current.inputMode == InputMode.Keyboard
    var returnFocus by remember { mutableStateOf(false) }
    LaunchedEffect(page) {
        if (page == PickerPage.Closed && returnFocus && keyboard) trigger.requestFocus()
        returnFocus = page != PickerPage.Closed
    }
    val shape = RoundedCornerShape(21.dp)
    Row(
        modifier.fillMaxWidth().heightIn(min = 84.dp).testTag("tide_mode_open")
            .focusRequester(trigger).velaFocusBorder(shape, colors.ink.copy(alpha = .12f))
            .clip(shape).background(colors.paper)
            .clickable(role = Role.Button) { page = PickerPage.Modes }
            .padding(horizontal = 15.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(11.dp),
    ) {
        Badge(if (selected.isPair) ModeChoice.WARP else selected, colors)
        Labels(stringResource(R.string.tide_mode_current, stringResource(selected.label)),
            stringResource(selected.summary), colors, Modifier.weight(1f))
        Symbol(CHEVRON, colors.muted)
    }
    if (page == PickerPage.Closed) return
    val hybrid = page == PickerPage.Hybrid
    var fromHybrid by remember { mutableStateOf(false) }
    val back = {
        fromHybrid = hybrid
        page = if (hybrid) PickerPage.Modes else PickerPage.Closed
    }
    Dialog(
        onDismissRequest = back,
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false),
    ) {
        val modesScroll = rememberScrollState()
        val target = remember { FocusRequester() }
        val input = LocalInputModeManager.current
        LaunchedEffect(page) {
            if (input.inputMode == InputMode.Keyboard) target.requestFocus()
        }
        Box(Modifier.fillMaxSize().background(colors.paper).safeDrawingPadding(), contentAlignment = Alignment.TopCenter) {
            key(page) {
                val items = if (hybrid) pairs else mainModes
                val focus = when {
                    hybrid -> selected.takeIf { it.isPair } ?: ModeChoice.WARP
                    fromHybrid || selected.isPair -> null
                    else -> selected
                }
                Column(
                    Modifier.widthIn(max = 480.dp).fillMaxWidth()
                        .verticalScroll(if (hybrid) rememberScrollState() else modesScroll),
                    verticalArrangement = Arrangement.spacedBy((-28).dp),
                ) {
                    Image(
                        painterResource(if (light) R.drawable.tide_header_day else R.drawable.tide_header_night),
                        null, Modifier.fillMaxWidth().aspectRatio(360f / 171f), contentScale = ContentScale.FillBounds,
                    )
                    Column(
                        Modifier.fillMaxWidth().background(colors.paper, RoundedCornerShape(topStart = 30.dp, topEnd = 30.dp))
                            .padding(horizontal = 14.dp, vertical = 16.dp),
                    ) {
                        PickerHeading(hybrid, colors, back)
                        items.forEachIndexed { index, mode ->
                            if (index > 0 && selected != mode && selected != items[index - 1]) DividerLine(colors)
                            Option(
                                mode, selected == mode, stringResource(mode.description), colors,
                                if (mode == focus) Modifier.focusRequester(target) else Modifier,
                            ) {
                                page = PickerPage.Closed
                                if (mode != selected) onSelect(mode)
                            }
                        }
                        if (hybrid) {
                            HybridExample(colors)
                        } else {
                            if (!selected.isPair && selected != mainModes.last()) DividerLine(colors)
                            Option(
                                null, selected.isPair,
                                stringResource(if (selected.isPair) selected.label else R.string.tide_mode_hybrid),
                                colors, if (focus == null) Modifier.focusRequester(target) else Modifier,
                            ) { page = PickerPage.Hybrid }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PickerHeading(hybrid: Boolean, colors: TideColors, back: () -> Unit) {
    val action = stringResource(if (hybrid) R.string.tide_mode_back else R.string.action_close)
    val backButton: @Composable () -> Unit = {
        Box(
            Modifier.size(48.dp).testTag("tide_mode_back").semantics { contentDescription = action }
                .velaFocusBorder(CircleShape, Color.Transparent, 0.dp).clip(CircleShape)
                .clickable(role = Role.Button, onClick = back),
            contentAlignment = Alignment.Center,
        ) {
            Symbol(if (hybrid) "M20 12H4m7-7-7 7 7 7" else "M6 6l12 12M18 6L6 18", colors.ink, 23.dp)
        }
    }
    Row(Modifier.fillMaxWidth().padding(bottom = 8.dp), verticalAlignment = Alignment.CenterVertically) {
        if (hybrid) backButton()
        Text(
            stringResource(if (hybrid) R.string.mode_short_hybrid else R.string.tide_mode_title),
            Modifier.weight(1f).padding(start = 7.dp).semantics { heading() },
            color = colors.ink, fontSize = 22.sp, lineHeight = 27.sp, fontWeight = FontWeight.Bold,
        )
        if (!hybrid) backButton()
    }
    if (hybrid) Text(
        stringResource(R.string.tide_mode_intro), Modifier.padding(horizontal = 8.dp, vertical = 6.dp),
        color = colors.muted, fontSize = 16.sp, lineHeight = 23.sp,
    )
}

@Composable
private fun DividerLine(colors: TideColors) {
    HorizontalDivider(Modifier.padding(start = 62.dp, end = 10.dp), color = colors.ink.copy(alpha = .12f))
}

@Composable
private fun Labels(title: String, hint: String, colors: TideColors, modifier: Modifier) {
    Column(modifier, verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Text(title, color = colors.ink, fontSize = 17.sp, lineHeight = 22.sp, fontWeight = FontWeight.Bold)
        Text(hint, color = colors.muted, fontSize = 14.sp, lineHeight = 19.sp)
    }
}

// A null choice opens the hybrid submenu. It never selects a transport by itself.
@Composable
private fun Option(
    choice: ModeChoice?,
    chosen: Boolean,
    hint: String,
    colors: TideColors,
    modifier: Modifier,
    onClick: () -> Unit,
) {
    val shape = RoundedCornerShape(18.dp)
    val id = choice?.name?.lowercase() ?: "hybrid"
    Row(
        modifier.fillMaxWidth().heightIn(min = 88.dp).testTag("tide_select_$id")
            .velaFocusBorder(shape, Color.Transparent, 0.dp)
            .clip(shape).background(if (chosen) colors.selected else Color.Transparent)
            .selectable(chosen, role = if (choice == null) Role.Button else Role.RadioButton, onClick = onClick)
            .padding(horizontal = 9.dp, vertical = 13.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(11.dp),
    ) {
        Badge(choice ?: ModeChoice.WARP, colors)
        Labels(stringResource(choice?.label ?: R.string.mode_short_hybrid), hint, colors, Modifier.weight(1f))
        if (chosen) {
            Box(Modifier.size(23.dp).background(colors.accent, CircleShape), contentAlignment = Alignment.Center) {
                Symbol("M4 12l5 5L20 6", colors.paper, 16.dp, 2.7f)
            }
        } else if (choice != null) {
            Box(Modifier.size(21.dp).border(1.5.dp, colors.muted, CircleShape))
        }
        if (choice == null) Symbol(CHEVRON, colors.muted)
    }
}

@Composable
private fun HybridExample(colors: TideColors) {
    var expanded by rememberSaveable { mutableStateOf(false) }
    val shape = RoundedCornerShape(18.dp)
    Column(
        Modifier.fillMaxWidth().padding(horizontal = 6.dp, vertical = 12.dp)
            .background(colors.example, shape).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(stringResource(R.string.tide_mode_example), color = colors.ink, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
        ExampleRow("M2 8q0-3 3-3h14q3 0 3 3v8q0 3-3 3H5q-3 0-3-3ZM10 9l5 3-5 3Z",
            R.string.tide_mode_video, R.string.mode_short_dpi, colors)
        ExampleRow("M6 3H4c-1 0-1.5 1-1.3 2.2C4 14 11 20 19 21.3Q21 21.4 21 19.5V16L15.5 14L13 16Q10 15 8 11L10 8.5L7 3Z",
            R.string.tide_mode_calls, R.string.tide_mode_via_warp, colors)
    }
    val action = stringResource(if (expanded) R.string.tide_mode_hide else R.string.tide_mode_show)
    Row(
        Modifier.fillMaxWidth().heightIn(min = 48.dp).velaFocusBorder(shape, Color.Transparent, 0.dp)
            .clip(shape).clickable(role = Role.Button, onClickLabel = action) { expanded = !expanded }
            .padding(horizontal = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Box(Modifier.rotate(if (expanded) 90f else 0f)) { Symbol(CHEVRON, colors.accent) }
        Text(stringResource(R.string.tide_mode_about), color = colors.accent, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
    }
    if (expanded) Text(
        stringResource(R.string.tide_mode_rules), Modifier.padding(10.dp),
        color = colors.muted, fontSize = 15.sp, lineHeight = 21.sp,
    )
}

@Composable
private fun ExampleRow(icon: String, label: Int, route: Int, colors: TideColors) {
    Row(
        Modifier.fillMaxWidth().semantics(mergeDescendants = true) {},
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Symbol(icon, colors.accent)
        Text(stringResource(label), Modifier.weight(1f), color = colors.ink, fontSize = 15.sp, lineHeight = 20.sp)
        Symbol(CHEVRON, colors.accent, 16.dp)
        Text(stringResource(route), color = colors.ink, fontSize = 15.sp, fontWeight = FontWeight.Bold)
    }
}

private const val CHEVRON = "M9 6l6 6-6 6"
private const val SUN = "M3 14h18M7 14a5 5 0 1 1 10 0M12 3v2M4 6l1.5 1.5m13 0L20 6M3 18q2 -1.4 4.5 0t4.5 0 4.5 0 4.5 0M7 21h10"
private const val SHIELD = "M12 2.5c2 1.5 5.5 2.5 8 3V12c0 4.8-4.8 8-8 9.5C9 20 4 17 4 12V5.5Q9 5 12 2.5ZM8 13l4-6 4 6-4-1.5ZM12 12v4.5"
private const val CLOUD = "M8 18.5H6.7A4.7 4.7 0 0 1 6 9.2a6 6 0 0 1 11.7 0.9 4.2 4.2 0 0 1 0.2 8.4H16M9 14l3-3 3 3M12 11v10"
private const val SERVER = "M5 4h14q2 0 2 2v3q0 2-2 2H5Q3 11 3 9V6Q3 4 5 4ZM5 14h14q2 0 2 2v3q0 2-2 2H5Q3 21 3 19v-3q0-2 2-2ZM7 7.5h0.2M7 17.5h0.2M16 7.5h1M16 17.5h1"
private const val FORK = "M12 21v-3c0-7-7-5-7-11V4M2 7l3-3 3 3M12 18c0-7 7-5 7-11V4M16 7l3-3 3 3"

@Composable
private fun Badge(choice: ModeChoice, colors: TideColors) {
    if (minOf(480, LocalConfiguration.current.screenWidthDp) < 290 * LocalDensity.current.fontScale) return
    val light = colors.light
    val (path, color) = when (choice) {
        ModeChoice.DPI -> SUN to colors.accent
        ModeChoice.AWG -> SHIELD to if (light) Color(0xFF225D9E) else Color(0xFF9CCDFF)
        ModeChoice.MASQUE -> CLOUD to if (light) Color(0xFF146B62) else Color(0xFF86E5D1)
        ModeChoice.XRAY, ModeChoice.MIXED -> SERVER to if (light) Color(0xFF6942A3) else Color(0xFFC9B4FF)
        ModeChoice.WARP -> FORK to if (light) Color(0xFFAC3D3A) else Color(0xFFFFACA5)
    }
    Box(
        Modifier.size(42.dp).background(color.copy(alpha = .11f), RoundedCornerShape(14.dp)),
        contentAlignment = Alignment.Center,
    ) { Symbol(path, color, 25.dp, 1.65f) }
}

@Composable
private fun Symbol(data: String, color: Color, side: Dp = 19.dp, weight: Float = 1.8f) {
    val path = remember(data) { PathParser().parsePathString(data).toPath() }
    Canvas(Modifier.size(side)) {
        scale(size.width / 24f, pivot = Offset.Zero) {
            drawPath(path, color, style = Stroke(weight, cap = StrokeCap.Round, join = StrokeJoin.Round))
        }
    }
}
