package app.velamirel.xraylab

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp

internal val LocalCompactHubHeader = compositionLocalOf { false }

/** Keep the diagnostic panel mounted while scrolling and resizing. Its disposal cancels the check. */
@Composable
internal fun HubAdaptiveLayout(
    modifier: Modifier = Modifier,
    allowSplit: Boolean = true,
    controls: @Composable ColumnScope.(wide: Boolean) -> Unit,
    content: @Composable ColumnScope.(wide: Boolean) -> Unit,
) {
    BoxWithConstraints(modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        val wide = allowSplit && maxWidth >= 840.dp && maxHeight >= 280.dp && maxWidth >= maxHeight
        val gutter = if (wide) 24.dp else 16.dp
        val compact = maxHeight < 600.dp || wide
        CompositionLocalProvider(LocalCompactHubHeader provides compact) {
            Layout(
                modifier = Modifier.widthIn(max = if (wide) 1360.dp else 840.dp).fillMaxSize()
                    .padding(horizontal = gutter, vertical = if (wide) 12.dp else 0.dp),
                content = {
                    Column(Modifier.verticalScroll(rememberScrollState())) { controls(wide) }
                    Column { content(wide) }
                },
            ) { children, bounds ->
                val width = bounds.maxWidth
                val height = bounds.maxHeight
                val gap = if (wide) gutter.roundToPx() else 0
                val panelWidth = if (wide) (width - gap) * 2 / 5 else width
                // Large text and the IME must leave a usable viewport for the list.
                val panelHeight = if (wide) height else height / 2
                val panel = children[0].measure(Constraints(panelWidth, panelWidth, 0, panelHeight))
                val x = if (wide) panelWidth + gap else 0
                val y = if (wide) 0 else panel.height
                val body = children[1].measure(Constraints.fixed(width - x, height - y))
                layout(width, height) {
                    panel.placeRelative(0, 0)
                    body.placeRelative(x, y)
                }
            }
        }
    }
}

@Composable
internal fun Modifier.hubFocus(): Modifier = finderFocus(RoundedCornerShape(14.dp))

/** Let long translated page ranges and both buttons keep their natural size at large fonts. */
@Composable
internal fun HubServerPager(
    window: ManualServerPage<Profile>,
    selectedIndex: Int,
    changePage: (Int) -> Unit,
    showSelected: () -> Unit,
) {
    if (window.pageCount <= 1) return
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        val scroll = maxWidth < 300.dp * LocalDensity.current.fontScale
        ManualServerPager(window, selectedIndex, changePage, showSelected,
            modifier = if (scroll) Modifier.horizontalScroll(rememberScrollState()) else Modifier.fillMaxWidth())
    }
}
