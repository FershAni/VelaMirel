package app.velamirel.xraylab

import androidx.compose.foundation.Canvas
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.vector.PathParser
import kotlin.math.sin

private fun curve(d: String) = PathParser().parsePathString(d).toPath()

/** One set of geometry per canvas. Scene coordinates match the 380 × 186 design. */
private class Horizon {
    val stars = listOf(41f to 76f,68f to 40f,99f to 56f,267f to 37f,329f to 59f,300f to 91f,343f to 85f)
    val links = curve("M41 76L68 40L99 56M267 37L300 91L329 59L343 85")
    val horizon = curve("M-12 121Q39 87 121 123T281 120T410 122")
    val undertow = curve("M-18 117Q49 154 112 121T275 125T410 122")
    val water = curve("M105 121Q150 110 190 123T271 117V170H105Z")
    val reflection = curve("M106 127q35 7 87-1t81 5M145 136q35-9 91 0M168 142h46M181 148h17")
    val aperture = Path().apply { addOval(Rect(117f,20f,263f,166f)) }
    val mainsail = curve("M190 46Q193 72 153 108Q174 99 196 104Z")
    val jib = curve("M197 61q21 19 29 44-12-5-26 1z")
    val hull = curve("M144 112Q187 116 238 108L221 123Q183 128 157 123Z")
    val rail = curve("M144 112q30 10 90-1")
    val beacon = curve("M214 38l2 7 7 2-7 2-2 7-2-7-7-2 7-2Z")
    val fine = Stroke(1.15f)
    val rim = Stroke(2.4f, cap = StrokeCap.Round, join = StrokeJoin.Round)
    val dots = List(70) {
        val angle = it * Math.PI / 35
        Offset(190f + 88f * kotlin.math.cos(angle).toFloat(), 93f + 88f * sin(angle).toFloat())
    }
}

/** Draw-only. The enclosing surface owns all actions, focus and accessibility labels. */
@Composable
fun SailScene(
    modifier: Modifier,
    ink: Color,
    surface: Color,
    light: Boolean,
    connected: Boolean,
    probing: Boolean = false,
    time: () -> Float = { 0f },
    tilt: () -> Float = { 0f },
) {
    val art = remember { Horizon() }
    val star = remember(ink, light) { lerp(ink, if (light) Color.Black else Color.White, .62f) }
    val keyLight = remember(ink) { Brush.radialGradient(listOf(ink.copy(alpha = .23f), ink.copy(alpha = 0f)), Offset(190f,103f),108f) }
    val ocean = remember(ink) { Brush.verticalGradient(listOf(ink.copy(alpha = .4f), ink.copy(alpha = 0f)),114f,166f) }
    val sail = remember(ink, star) { Brush.linearGradient(listOf(star, ink), Offset(156f,58f), Offset(195f,111f)) }
    Canvas(modifier) {
        val unit = minOf(size.width / 380f, size.height / 186f)
        val t = time()
        val pivot = Offset(190f, 93f)
        translate(center.x - 190f * unit, center.y - 93f * unit) {
            scale(unit, unit, Offset.Zero) {
                with(art) {
                    drawPath(links, ink.copy(alpha = .19f), style = fine)
                    stars.forEachIndexed { i, point ->
                        drawCircle(star.copy(alpha = .8f), if (i % 3 == 0) 1.5f else 1f, Offset(point.first, point.second))
                    }
                    drawCircle(keyLight, 110f, pivot)
                    dots.forEach { drawCircle(ink.copy(alpha = .36f), .82f, it) }
                    drawCircle(ink.copy(alpha = .21f), 80f, pivot, style = fine)
                    drawCircle(ink.copy(alpha = .73f), 73f, pivot, style = fine)
                    val angle = -85f + t * when { probing -> 122f; connected -> 18f; else -> 5f }
                    val arcColor = ink.copy(alpha = if (connected || probing) 1f else .62f)
                    drawArc(arcColor, angle, 61f, false, Offset(110f,13f), Size(160f,160f), style = rim)
                    drawArc(arcColor, angle + 184f, 32f, false, Offset(110f,13f), Size(160f,160f), style = rim)
                    translate(0f, 1.8f * sin(t)) {
                        drawPath(horizon, ink.copy(alpha = .43f), style = fine)
                        drawPath(undertow, ink.copy(alpha = .25f), style = fine)
                        clipPath(aperture) {
                            drawPath(water, ocean)
                            drawPath(reflection, ink.copy(alpha = .55f), style = fine)
                        }
                        rotate(tilt() * .32f + sin(t * 1.4f) * 1.8f, Offset(190f,113f)) {
                            drawPath(mainsail, sail)
                            drawPath(mainsail, star, style = fine)
                            drawPath(jib, lerp(surface, ink, .78f))
                            drawPath(jib, ink, style = fine)
                            drawPath(hull, lerp(surface, ink, .12f))
                            drawPath(hull, star, style = rim)
                            drawPath(rail, ink, style = fine)
                        }
                    }
                    drawPath(beacon, star.copy(alpha = .85f + .15f * sin(t * 2f)))
                }
            }
        }
    }
}
