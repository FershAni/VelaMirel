package app.velamirel.xraylab

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

internal enum class DashboardPage(val title: Int) {
    HOME(R.string.xd_home),
    SUBSCRIPTIONS(R.string.xr_sources),
    SERVERS(R.string.xd_servers),
    IMPORT(R.string.xr_new_import);

    fun visible(active: Boolean) = if (active) HOME else this

    fun parent(hasSources: Boolean): DashboardPage? = when (this) {
        HOME -> null
        IMPORT -> if (hasSources) SUBSCRIPTIONS else HOME
        else -> HOME
    }

    fun showsRoutes(dialogOpen: Boolean) = this == HOME && !dialogOpen
}

internal enum class DashboardAction(val label: Int) {
    ADD(R.string.xd_add),
    MANAGE(R.string.xd_manage),
    CONNECT(R.string.xa_connect),
    CONTINUE(R.string.xa_continue),
}

internal fun dashboardAction(count: Int, hasSources: Boolean, unreadable: Boolean, extend: Boolean) = when {
    unreadable -> DashboardAction.MANAGE
    count == 0 -> if (hasSources) DashboardAction.MANAGE else DashboardAction.ADD
    extend -> DashboardAction.CONTINUE
    else -> DashboardAction.CONNECT
}

internal fun dashboardScope(hybrid: Boolean) = if (hybrid) R.string.xd_hybrid_scope else R.string.xr_scope

private val dashboardTabs = listOf(
    DashboardPage.HOME to null,
    DashboardPage.SUBSCRIPTIONS to Mark.STACK,
    DashboardPage.SERVERS to Mark.SERVER,
)

@Composable
internal fun DashboardNavigation(page: DashboardPage, navigate: (DashboardPage) -> Unit, vertical: Boolean) {
    val colors = MaterialTheme.colorScheme
    val dock = MaterialTheme.shapes.medium
    val frame = RoundedCornerShape(18.dp)
    BoxWithConstraints(
        Modifier.fillMaxWidth().padding(vertical = 6.dp)
            .clip(dock).background(colors.surface).border(1.dp, colors.outlineVariant, dock).padding(2.dp),
    ) {
        // Horizontal tabs have a minimum width, with room to grow for translated labels.
        val viewport = maxWidth
        val cell = if (vertical) viewport else with(LocalDensity.current) { (constraints.maxWidth / dashboardTabs.size).toDp() }
        val compact = LocalCompactHubHeader.current
        val scroll = rememberScrollState()
        val activeTab = remember { BringIntoViewRequester() }
        LaunchedEffect(page, vertical, scroll.viewportSize, scroll.maxValue) {
            if (!vertical && scroll.viewportSize > 0 && scroll.maxValue > 0) activeTab.bringIntoView()
        }
        val tabs: @Composable () -> Unit = {
            for ((tab, mark) in dashboardTabs) {
                val selected = tab == page
                val ink = if (selected) colors.onSecondaryContainer else colors.onSurfaceVariant
                val modifier = Modifier.widthIn(min = cell, max = viewport)
                    .then(if (!vertical && selected) Modifier.bringIntoViewRequester(activeTab) else Modifier)
                    .clip(frame).hubFocus()
                    .selectable(selected, role = Role.Tab) { navigate(tab) }
                    .padding(5.dp)
                    .background(if (selected) colors.secondaryContainer else Color.Transparent, RoundedCornerShape(13.dp))
                    .heightIn(min = 48.dp)
                    .padding(horizontal = if (vertical) 14.dp else 3.dp, vertical = 4.dp)
                val icon: @Composable () -> Unit = {
                    if (mark == null) DashboardHomeIcon(ink) else HubIcon(mark, ink)
                }
                val label: @Composable () -> Unit = {
                    Text(
                        stringResource(tab.title), style = MaterialTheme.typography.labelLarge, color = ink,
                        fontSize = if (vertical) 16.sp else 13.sp, lineHeight = if (vertical) 22.sp else 17.sp,
                        letterSpacing = 0.sp,
                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                        textAlign = TextAlign.Center,
                    )
                }
                if (vertical) {
                    Row(modifier, horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        icon()
                        label()
                    }
                } else {
                    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(3.dp, Alignment.CenterVertically)) {
                        if (!compact) icon()
                        label()
                    }
                }
            }
        }
        if (vertical) Column(Modifier.selectableGroup()) { tabs() }
        else Row(Modifier.fillMaxWidth().horizontalScroll(scroll).selectableGroup()) { tabs() }
    }
}

@Composable
private fun DashboardHomeIcon(ink: Color) {
    Canvas(Modifier.size(21.dp)) {
        val u = size.width / 24f
        val house = Path().apply {
            moveTo(2 * u, 10 * u)
            lineTo(12 * u, 2 * u)
            lineTo(22 * u, 10 * u)
            moveTo(4 * u, 9 * u)
            lineTo(4 * u, 21 * u)
            lineTo(10 * u, 21 * u)
            lineTo(10 * u, 14 * u)
            lineTo(14 * u, 14 * u)
            lineTo(14 * u, 21 * u)
            lineTo(20 * u, 21 * u)
            lineTo(20 * u, 9 * u)
        }
        drawPath(house, ink, style = Stroke(1.7f * u, cap = StrokeCap.Round, join = StrokeJoin.Round))
    }
}
