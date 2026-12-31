package app.velamirel.xraylab

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** Shared by the integrated hub and the standalone catalog, including notification entry. */
@Composable
internal fun TideHubHeader(
    title: String,
    onBack: () -> Unit,
    backLabel: String,
    modifier: Modifier = Modifier,
    actions: @Composable RowScope.() -> Unit = {},
) {
    val config = LocalConfiguration.current
    val fontScale = LocalDensity.current.fontScale
    val compact = LocalCompactHubHeader.current || config.screenHeightDp < 600 || fontScale > 1.6f
    Column(modifier.fillMaxWidth().padding(vertical = if (compact) 0.dp else 6.dp)) {
        if (!compact) TideHarbour(colors.background.luminance() > .5f)
        BoxWithConstraints(Modifier.fillMaxWidth()) {
            val narrow = maxWidth < 300.dp * fontScale
            Row(
                Modifier.fillMaxWidth().heightIn(min = if (compact) 48.dp else 52.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(onClick = onBack, modifier = Modifier.hubFocus().semantics { contentDescription = backLabel }) {
                    HubIcon(Mark.BACK)
                }
                Text(
                    title, Modifier.weight(1f).padding(horizontal = 6.dp).semantics { heading() },
                    fontWeight = FontWeight.Bold, fontSize = if (narrow) 18.sp else 22.sp,
                    lineHeight = if (narrow) 22.sp else 27.sp, color = colors.onBackground,
                )
                actions()
            }
        }
    }
}

@Composable
internal fun HubBadge(mark: Mark) {
    val light = colors.surface.luminance() > .5f
    val ink = when (mark) {
        Mark.STACK -> if (light) Color(0xFF6942A3) else Color(0xFFC9B4FF)
        Mark.SERVER -> if (light) Color(0xFF225D9E) else Color(0xFF9CCDFF)
        Mark.ROUTE -> if (light) Color(0xFF146B62) else Color(0xFF86E5D1)
        else -> colors.primary
    }
    Box(Modifier.size(36.dp).background(ink.copy(alpha = .12f), RoundedCornerShape(12.dp)),
        contentAlignment = Alignment.Center) { HubIcon(mark, ink) }
}

/** A short, text-free panorama leaves room for the server pager and large system fonts. */
@Composable
private fun TideHarbour(light: Boolean) {
    Canvas(Modifier.fillMaxWidth().height(73.dp).clip(RoundedCornerShape(19.dp))) {
        val sun = if (light) Color(0xFFFFFAC3) else Color(0xFFFFE2B5)
        val shore = if (light) Color(0xFF655876) else Color(0xFF242148)
        val sky = if (light) listOf(Color(0xFFFFEED7), Color(0xFFFFBE9D), sun)
            else listOf(Color(0xFF212D60), Color(0xFF655692), Color(0xFFF29A90))
        val water = if (light) listOf(Color(0xFFFFCA98), Color(0xFF997893))
            else listOf(Color(0xFFC388A9), Color(0xFF303C74))
        val unit = size.height / 76f
        val horizon = 46f * unit
        drawRect(Brush.verticalGradient(sky, endY = horizon))
        val disc = Offset(size.width * .46f, 37f * unit)
        drawCircle(Brush.radialGradient(listOf(sun.copy(alpha = .72f), sun.copy(alpha = 0f)),
            center = disc, radius = 50 * unit), 50 * unit, disc)
        drawCircle(sun, 11 * unit, disc)
        if (!light) for (i in 1..26) {
            drawCircle(Color(0xCCFFFFEF), (.4f + .3f * (i % 3)) * unit,
                Offset(size.width * (i * 17 % 29) / 29f, (3 + i * 7 % 20) * unit))
        }
        drawRect(Brush.verticalGradient(water, startY = horizon), Offset(0f, horizon), Size(size.width, size.height - horizon))
        scale(size.width / 360f, unit, Offset.Zero) {
            fun polygon(color: Color, vararg xy: Int) {
                val path = Path().apply {
                    moveTo(xy[0].toFloat(), xy[1].toFloat())
                    for (i in 2 until xy.size step 2) lineTo(xy[i].toFloat(), xy[i + 1].toFloat())
                    close()
                }
                drawPath(path, color)
            }
            polygon(shore.copy(alpha = .56f), 0,29, 44,35, 69,26, 87,35, 103,33, 152,46, 0,46)
            polygon(shore, 0,34, 22,37, 55,43, 72,42, 119,46, 0,47)
            polygon(shore.copy(alpha = .56f), 184,46, 235,32, 249,37, 276,25, 294,33, 324,21, 360,27, 360,46)
            polygon(shore, 237,46, 290,40, 303,42, 335,34, 360,31, 360,47)
            for (i in 0..12) {
                val x = 141f + i * 13 % 35
                val y = 47f + 2.25f * i
                drawLine(sun.copy(alpha = .78f), Offset(x, y), Offset(x + 15f + i * 11 % 27, y), 1.2f)
            }
            drawLine(shore, Offset(231f, 15f), Offset(229f, 55f), 1.1f)
            polygon(Color(0xFFF05B48), 230,18, 210,51, 229,51)
            polygon(Color(0xFFFF9172), 230,18, 210,51, 224,36)
            polygon(Color(0xFFFFF7E9), 232,21, 232,51, 250,51)
            polygon(Color(0xFFD4DFEB), 232,22, 235,50, 232,51)
            polygon(Color(0xFF172D4C), 206,53, 255,53, 249,58, 213,58)
            polygon(Color(0x99FF9A72), 211,60, 230,60, 225,69)
            drawLine(sun, Offset(201f, 59f), Offset(260f, 59f), 1f)
            drawLine(sun, Offset(220f, 63f), Offset(253f, 63f), .8f)
        }
    }
}
