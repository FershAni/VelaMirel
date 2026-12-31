package app.velamirel.xraylab

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy

@Composable
internal fun FinderEntry(enabled: Boolean, open: () -> Unit) {
    val shape = RoundedCornerShape(16.dp)
    FilledTonalButton(
        onClick = open, enabled = enabled, shape = shape,
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).finderFocus(shape),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
    ) {
        val ink = LocalContentColor.current
        Canvas(Modifier.size(22.dp)) {
            val u = size.width / 22
            drawCircle(ink, 7 * u, Offset(9 * u, 9 * u), style = Stroke(2 * u))
            drawLine(ink, Offset(14 * u, 14 * u), Offset(20 * u, 20 * u), 2 * u, StrokeCap.Round)
        }
        Spacer(Modifier.width(8.dp))
        Text(stringResource(R.string.finder_title), fontWeight = FontWeight.SemiBold)
    }
}

@Composable
internal fun FinderDialog(state: FinderState, action: (FinderAction) -> Unit) {
    Dialog(
        onDismissRequest = { action(FinderAction.Back) },
        properties = DialogProperties(
            securePolicy = SecureFlagPolicy.SecureOn, usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false, dismissOnClickOutside = false,
        ),
    ) {
        val list = rememberLazyListState()
        val focus = LocalFocusManager.current
        // Keep typing and incremental progress stable. New pages and finished checks start at their actions.
        LaunchedEffect(state.tab, state.repo, state.preview, state.work, state.searched,
            state.error, state.report.results.isNotEmpty()) {
            if (state.busy) focus.clearFocus()
            list.scrollToItem(0)
        }
        Surface(Modifier.fillMaxSize(), color = colors.background) {
            Box(Modifier.safeDrawingPadding().imePadding(), contentAlignment = Alignment.TopCenter) {
                LazyColumn(
                    state = list,
                    modifier = Modifier.widthIn(max = 720.dp).fillMaxSize().testTag("finder_list"),
                    contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 24.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    item(key = "finder_frame_header") {
                        TideHubHeader(
                            title = stringResource(R.string.finder_title),
                            onBack = { action(FinderAction.Back) },
                            backLabel = stringResource(R.string.hub_back),
                        ) { FinderClose { action(FinderAction.Close) } }
                        FinderTabs(state, action)
                    }
                    item(key = "finder_frame_status") { FinderStatus(state, action) }
                    when (state.tab) {
                        FinderTab.MINE -> finderPersonal(state, action)
                        FinderTab.GITHUB -> finderPublic(state, action)
                    }
                }
            }
        }
    }
}

@Composable
private fun FinderClose(close: () -> Unit) {
    val label = stringResource(R.string.finder_close)
    IconButton(onClick = close, modifier = Modifier.finderFocus(CircleShape).semantics { contentDescription = label }) {
        val ink = colors.primary
        Canvas(Modifier.size(22.dp)) {
            val u = size.width / 22
            drawLine(ink, Offset(5 * u, 5 * u), Offset(17 * u, 17 * u), 2 * u, StrokeCap.Round)
            drawLine(ink, Offset(17 * u, 5 * u), Offset(5 * u, 17 * u), 2 * u, StrokeCap.Round)
        }
    }
}

@Composable
private fun FinderTabs(state: FinderState, action: (FinderAction) -> Unit) {
    val shape = RoundedCornerShape(16.dp)
    Row(Modifier.fillMaxWidth().selectableGroup().background(colors.surface, shape).padding(4.dp)) {
        for (tab in FinderTab.entries) {
            val selected = state.tab == tab
            val ink = if (selected) colors.onPrimary else colors.onSurface
            Box(
                Modifier.weight(1f).heightIn(min = 48.dp).finderFocus(shape).clip(shape)
                    .background(if (selected) colors.primary else Color.Transparent)
                    .selectable(selected = selected, enabled = !state.busy, role = Role.Tab) {
                        if (!selected) action(FinderAction.Tab(tab))
                    }.padding(horizontal = 4.dp, vertical = 8.dp),
                contentAlignment = Alignment.Center,
            ) {
                val label = if (tab == FinderTab.MINE) R.string.finder_mine else R.string.finder_github
                Text(stringResource(label), color = ink, fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium)
            }
        }
    }
}

@Composable
private fun FinderStatus(state: FinderState, action: (FinderAction) -> Unit) {
    val network = when (state.network) {
        TunnelNetworks.Transport.WIFI -> R.string.finder_wifi
        TunnelNetworks.Transport.CELLULAR -> R.string.finder_mobile
        TunnelNetworks.Transport.ETHERNET -> R.string.finder_ethernet
        TunnelNetworks.Transport.OTHER -> R.string.finder_other_network
        null -> null
    }
    val block = when {
        state.blocked -> FinderError.VPN
        network == null -> FinderError.OFFLINE
        else -> FinderError.NONE
    }
    Column(Modifier.fillMaxWidth().padding(horizontal = 4.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        if (network != null) {
            Text(stringResource(network), color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
        }
        FinderNotice(block)
        if (state.error != block) FinderNotice(state.error)
        if (state.busy) FinderProgress(state) { action(FinderAction.Cancel) }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FinderProgress(state: FinderState, cancel: () -> Unit) {
    val operation = when (state.work) {
        FinderWork.SEARCH -> R.string.finder_searching
        FinderWork.LINKS -> R.string.finder_reading_links
        FinderWork.PREVIEW -> R.string.finder_loading_preview
        FinderWork.CHECK -> R.string.finder_checking
        FinderWork.IDLE -> return
    }
    val counted = state.work == FinderWork.CHECK && state.total > 0
    FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(
            if (counted) stringResource(R.string.finder_progress, state.progress, state.total)
            else stringResource(operation),
            Modifier.padding(vertical = 12.dp, horizontal = 4.dp).semantics { liveRegion = LiveRegionMode.Polite },
        )
        TextButton(onClick = cancel, modifier = Modifier.heightIn(min = 48.dp).finderFocus(CircleShape)) {
            Text(stringResource(R.string.finder_cancel))
        }
    }
    if (counted) {
        LinearProgressIndicator(progress = { state.progress.toFloat() / state.total }, modifier = Modifier.fillMaxWidth())
    } else {
        LinearProgressIndicator(Modifier.fillMaxWidth())
    }
}

@Composable
private fun FinderNotice(error: FinderError) {
    val label = when (error) {
        FinderError.NONE -> return
        FinderError.OFFLINE -> R.string.finder_offline
        FinderError.VPN -> R.string.finder_vpn
        FinderError.CHANGED -> R.string.finder_changed
        FinderError.LIMIT -> R.string.finder_limit
        FinderError.UNAVAILABLE -> R.string.finder_unavailable
        FinderError.MISSING -> R.string.xa_missing
        FinderError.FORMAT -> R.string.xa_invalid
        FinderError.INVALID -> R.string.finder_invalid
        FinderError.NO_LINKS -> R.string.finder_no_links
        FinderError.NO_PROFILES -> R.string.finder_no_profiles
        FinderError.BUSY -> R.string.finder_busy
        FinderError.BAD_QUERY -> R.string.finder_bad_query
        FinderError.CANCELLED -> R.string.finder_cancelled
    }
    Text(
        stringResource(label), Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        color = if (error == FinderError.CANCELLED) colors.onSurfaceVariant else colors.error,
        style = MaterialTheme.typography.bodyMedium,
    )
}

@Composable
internal fun Modifier.finderFocus(shape: Shape): Modifier {
    var focused by remember { mutableStateOf(false) }
    val ink = if (colors.background.luminance() > .5f) Color(0xFFA24200) else Color(0xFFFFDA91)
    return onFocusChanged { focused = it.isFocused }
        .then(if (focused) Modifier.border(3.dp, ink, shape) else Modifier)
}
