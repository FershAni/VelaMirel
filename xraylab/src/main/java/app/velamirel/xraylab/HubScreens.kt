package app.velamirel.xraylab

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.focusable
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.selected as isSelected
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle

internal val colors @Composable get() = MaterialTheme.colorScheme

@Composable
internal fun hubSwitchColors() = SwitchDefaults.colors(
    checkedTrackColor = colors.primary, checkedThumbColor = colors.onPrimary,
    uncheckedThumbColor = colors.onSurfaceVariant, uncheckedTrackColor = colors.surfaceContainerHigh,
    uncheckedBorderColor = colors.onSurfaceVariant.copy(alpha = .7f),
)

@Composable
internal fun HubCard(content: @Composable ColumnScope.() -> Unit) {
    Surface(Modifier.fillMaxWidth(), shape = RoundedCornerShape(20.dp), color = colors.surface) {
        Column(content = content)
    }
}

internal enum class Mark { AUTO, SERVER, STACK, ROUTE, BACK, PULSE }

@Composable
internal fun HubIcon(mark: Mark) = HubIcon(mark, colors.primary)

@Composable
internal fun HubIcon(mark: Mark, ink: Color) {
    Canvas(Modifier.size(21.dp)) {
        val u = size.width / 24f
        fun point(x: Int, y: Int) = Offset(x * u, y * u)
        fun path(vararg points: Int) {
            val p = Path().apply {
                moveTo(points[0] * u, points[1] * u)
                for (i in 2 until points.size step 2) lineTo(points[i] * u, points[i+1] * u)
            }
            drawPath(p, ink, style = Stroke(1.7f * u, cap = StrokeCap.Round))
        }
        when (mark) {
            Mark.AUTO -> path(14,2, 4,14, 11,14, 10,22, 20,10, 13,10, 14,2)
            Mark.SERVER -> for (y in listOf(4,14)) {
                path(2,y, 22,y, 22,y+6, 2,y+6, 2,y)
                drawCircle(ink,u,point(6,y+3))
            }
            Mark.STACK -> {
                path(2,7, 12,2, 22,7, 12,12, 2,7)
                path(2,12, 12,17, 22,12)
                path(2,17, 12,22, 22,17)
            }
            Mark.ROUTE -> {
                path(5,4, 17,4, 20,8, 17,12, 7,12, 4,16, 7,20, 19,20)
                drawCircle(ink,2*u,point(4,4))
                drawCircle(ink,2*u,point(20,20))
            }
            Mark.BACK -> { path(11,5, 4,12, 11,19); path(4,12, 21,12) }
            Mark.PULSE -> path(2,12, 7,12, 10,3, 14,21, 17,12, 22,12)
        }
    }
}

@Composable
internal fun HubHeader(title: String, back: () -> Unit, diagnostics: () -> Unit, description: String) {
    TideHubHeader(title, back, stringResource(R.string.hub_back)) {
        IconButton(onClick = diagnostics, modifier = Modifier.hubFocus().semantics { contentDescription = description }) {
            HubIcon(Mark.PULSE)
        }
    }
}

@Composable
private fun XrayHub.AutoSwitch(explain: Boolean, choose: () -> Unit) {
    val enabled = editable
    Row(Modifier.fillMaxWidth().hubFocus().toggleable(automatic, enabled, Role.Switch) {
        if (it) vm.enableHomeAuto() else {
            vm.chooseHomeServer(null)
            choose()
        }
    }.heightIn(min = 58.dp).padding(horizontal = 15.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically) {
        if (LocalDensity.current.fontScale <= 1.6f) HubBadge(Mark.AUTO)
        Column(Modifier.weight(1f).padding(horizontal = 12.dp)) {
            Text(stringResource(R.string.hub_auto), fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
            if (explain) Hint(stringResource(R.string.hub_auto_desc))
        }
        Switch(automatic, onCheckedChange = null, enabled = enabled, colors = hubSwitchColors())
    }
}

@Composable
private fun LinkRow(mark: Mark, name: String, value: String, click: () -> Unit) {
    Row(Modifier.fillMaxWidth().hubFocus().clickable(onClick = click).heightIn(min = 58.dp)
        .padding(horizontal = 15.dp, vertical = 9.dp), verticalAlignment = Alignment.CenterVertically) {
        if (LocalDensity.current.fontScale <= 1.6f) HubBadge(mark)
        Column(Modifier.weight(1f).padding(horizontal = 12.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(name, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, lineHeight = 20.sp)
            Text(value, color = colors.onSurfaceVariant, fontSize = 14.sp, lineHeight = 19.sp)
        }
        Text("›", color = colors.onSurfaceVariant, fontSize = 20.sp)
    }
}

@Composable
private fun XrayHub.ServerRow(
    profile: Profile?, checked: Boolean, open: Boolean, modifier: Modifier = Modifier,
    filters: ServerFilters? = null, click: () -> Unit,
) {
    val match = profile != null && profile == vm.selected && !active
    val delay = vm.probeResult?.takeIf { match && profile?.network != "quic" && it.confirmed && it.tcpMs >= 0 }?.tcpMs
    val label = when {
        profile != null -> stringResource(R.string.xr_target, profile.host, profile.port)
        !vm.loaded -> stringResource(R.string.hub_loading)
        automatic -> stringResource(R.string.hub_server)
        else -> stringResource(R.string.hub_select)
    }
    Row(modifier.fillMaxWidth().then(if (open) Modifier else Modifier.semantics { isSelected = checked })
        .hubFocus()
        .background(if (checked) colors.primary.copy(alpha = .08f) else Color.Transparent)
        .then(if (open || editable) Modifier.clickable(onClick = click) else Modifier.focusable())
        .heightIn(min = 70.dp).padding(start = if (open) 14.dp else 4.dp, end = 12.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically) {
        if (profile != null && filters != null) filters.Favorite(profile)
        else if (LocalDensity.current.fontScale <= 1.6f) HubBadge(Mark.SERVER)
        Column(Modifier.weight(1f).padding(horizontal = if (open) 12.dp else 4.dp)) {
            Text(label, fontWeight = FontWeight.SemiBold, fontSize = 15.sp, lineHeight = 20.sp)
            if (profile != null) {
                Hint(profile.connectionLabel())
                val ping = if (open && active) {
                    val sample by currentServerSample.collectAsStateWithLifecycle()
                    sample?.takeIf { it.profile == profile }?.ping
                } else vm.quickResults[profile]
                if (ping != null) QuickReading(ping)
                else if (delay != null) Hint(stringResource(R.string.hub_ms, delay))
            } else Hint(stringResource(R.string.hub_profiles, vm.uniqueCount))
        }
        Text(if (checked) "✓" else "›", Modifier.padding(start = 7.dp), color = if (checked) colors.primary
            else colors.onSurfaceVariant, fontSize = 18.sp)
    }
}

@Composable
internal fun XrayHub.Notice() {
    if (vm.busy || !vm.loaded) LinearProgressIndicator(Modifier.fillMaxWidth())
    when {
        vm.unreadable -> Warning(R.string.xr_storage_error)
        active -> Hint(stringResource(R.string.hub_stopped))
        vm.otherVpn -> Warning(R.string.xr_other_vpn)
        vm.message != 0 -> Warning(vm.message)
    }
}

@Composable
internal fun RecoveryPrompt.RecoveryMessage(onRetry: () -> Unit) {
    Column(Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite }) {
        Warning(explanation)
        retry?.let { label ->
            OutlinedButton(onClick = onRetry, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                Text(stringResource(label))
            }
        }
    }
}

/** Place this slot next to the main power control. Retry must never replace Stop. */
@Composable
fun XrayHub.Recovery(state: LabState, live: LiveState) {
    val progress by XrayEngine.auto.collectAsStateWithLifecycle()
    val fault by XrayEngine.sessions.hybridFault.collectAsStateWithLifecycle()
    if (active) {
        state.recoveryPrompt(live, progress, fault)?.RecoveryMessage(vm::recheckVPN)
    } else {
        Notice()
        if (state == LabState.ERROR && vm.sameSessionCatalog && vm.message == 0 && !vm.otherVpn && !vm.unreadable) {
            Warning(progress.stage.visibleStage(state, live)?.stageMessageRes ?: R.string.xr_not_started)
        }
    }
}

@Composable
fun XrayHub.Home(mixed: Boolean, servers: () -> Unit, subscriptions: () -> Unit, routes: () -> Unit) {
    val state by XrayEngine.state.collectAsStateWithLifecycle()
    val progress by XrayEngine.auto.collectAsStateWithLifecycle()
    val fault by XrayEngine.sessions.hybridFault.collectAsStateWithLifecycle()
    val show = selected
    HubCard {
        ServerRow(show, checked = false, open = true, click = servers)
        HorizontalDivider()
        AutoSwitch(false, servers)
        HorizontalDivider()
        LinkRow(Mark.STACK, stringResource(R.string.xr_sources), stringResource(R.string.hub_profiles, vm.uniqueCount), subscriptions)
        HorizontalDivider()
        LinkRow(Mark.ROUTE, stringResource(R.string.hub_routing),
            when {
                !mixed -> stringResource(R.string.hub_only)
                count == 0 -> stringResource(R.string.hub_new_rules)
                else -> stringResource(R.string.hub_routes, count)
            }, routes)
    }
    val stage = progress.stage.visibleStage(state, vm.live)
    if (active) {
        VerifiedDuration(state, vm.live, stage)
        if (stage != null && stage != AutoStage.CONNECTED) {
            Hint(stringResource(stage.stageMessageRes))
            if (progress.attempt > 0 && progress.total > 0) {
                Hint(stringResource(R.string.xa_attempt, progress.attempt, progress.total))
            }
        }
        if (fault == null && vm.live == LiveState.VERIFIED && (stage == null || stage == AutoStage.CONNECTED) &&
            state.canRecheck(vm.live, progress)) {
            TextButton(onClick = vm::recheckVPN) {
                Text(stringResource(R.string.xr_vpn_recheck))
            }
        }
    } else {
        if (!automatic && selected == null) Hint(stringResource(R.string.hub_manual))
    }
}

@Composable
fun XrayHub.Servers(back: () -> Unit, subscriptions: () -> Unit, diagnostics: () -> Unit, description: String) {
    val filters = rememberServerFilters(vm)
    val catalog = vm.finderCatalog
    val source = sourceFilter.value
    DisposableEffect(sourceFilter) {
        onDispose { sourceFilter.value = null }
    }
    val members = remember(catalog, source) { source?.let { catalog.profilesFor(it).toHashSet() } }
    val visible = filters.visible(vm)
    val servers = remember(visible, members) { if (members == null) visible else visible.filter { it in members } }
    val last = catalog.successFor(source)
    val confirmedIndex = remember(servers, last) { last?.let { servers.indexOf(it.profile) } ?: -1 }
    val rowKeys = vm.manualRowKeys
    var manualPage by rememberSaveable(source, vm.transport, vm.byAddress, filters.criteria) { mutableIntStateOf(0) }
    val window = remember(servers, manualPage) { manualServerPage(servers, manualPage) }
    val scroll = rememberLazyListState()
    var focusTarget by remember(servers) { mutableStateOf<Profile?>(null) }
    val selectedIndex = remember(servers, selected) { servers.indexOf(selected) }
    fun showServer(index: Int) {
        if (index !in servers.indices) return
        focusTarget = servers[index]
        manualPage = index / MANUAL_SERVER_PAGE_SIZE
        scroll.requestScrollToItem(1 + index % MANUAL_SERVER_PAGE_SIZE)
    }
    LaunchedEffect(window.pageIndex) {
        if (manualPage != window.pageIndex) manualPage = window.pageIndex
    }
    val tools: @Composable () -> Unit = {
        HubCard { AutoSwitch(true) {} }
        Notice()
        if (source != null) {
            val index = catalog.sources.indexOfFirst { it.id == source }
            if (index >= 0) Hint(sourceTitle(index, catalog.sources[index]))
            TextButton({ sourceFilter.value = null }, Modifier.testTag("hub_source_reset").hubFocus()) {
                Text(stringResource(R.string.xr_all_profiles))
            }
        }
        if (vm.profiles.isNotEmpty()) QuickServerTools(filters, servers.size)
    }
    HubAdaptiveLayout(controls = { wide ->
        HubHeader(
            stringResource(R.string.xd_xray),
            { vm.leaveCatalogDiagnostics(); back() },
            { vm.leaveCatalogDiagnostics(); diagnostics() },
            description,
        )
        CatalogTabs(showServers = true, switch = subscriptions)
        CatalogDiagnosticPanel(vm, editable && !vm.quickRunning)
        HubServerPager(window, selectedIndex,
            changePage = { focusTarget = null; manualPage = it; scroll.requestScrollToItem(1) },
            showSelected = { showServer(selectedIndex) },
        )
        if (wide) tools()
    }) { wide ->
        LazyColumn(Modifier.weight(1f), state = scroll, contentPadding = PaddingValues(bottom = 12.dp)) {
            // Both layouts retain one preamble so paging and focus use the same row index.
            item {
                if (!wide) tools()
                if (last != null && confirmedIndex >= 0) {
                    Hint(stringResource(R.string.xr_last_success, shortDate(last.time)))
                    Text(stringResource(R.string.xr_target, last.profile.host, last.profile.port), color = colors.onSurface)
                    val chosen = selected == last.profile
                    TextButton(onClick = {
                        if (!chosen) vm.chooseHomeServer(last.profile)
                        showServer(confirmedIndex)
                    }, modifier = Modifier.testTag("hub_last_success").hubFocus(), enabled = editable) {
                        val label = if (chosen) R.string.xr_show_confirmed else R.string.xr_select_confirmed
                        Text(stringResource(label, confirmedIndex + 1))
                    }
                }
            }
            if (servers.isEmpty()) item {
                Hint(stringResource(when {
                    vm.profiles.isNotEmpty() -> R.string.qs_empty
                    vm.sources.isEmpty() -> R.string.xd_empty
                    else -> R.string.xd_none
                }))
            }
            itemsIndexed(window.items, key = { _, profile -> rowKeys.getValue(profile) }) { index, profile ->
                val current = selected == profile
                val top = if (index == 0) 20.dp else 0.dp
                val bottom = if (index == window.items.lastIndex) 20.dp else 0.dp
                Surface(Modifier.fillMaxWidth(), shape = RoundedCornerShape(top, top, bottom, bottom), color = colors.surface) {
                    Column {
                        val rowFocus = remember { FocusRequester() }
                        if (focusTarget == profile) LaunchedEffect(profile) {
                            rowFocus.requestFocus()
                            focusTarget = null
                        }
                        ServerRow(profile, current, open = false, modifier = Modifier.focusRequester(rowFocus), filters = filters) {
                            vm.chooseHomeServer(profile)
                        }
                        if (current && !active) {
                            Column(Modifier.padding(horizontal = 14.dp)) {
                                vm.probeResult?.let { ProbeDetails(it, profile) }
                                TextButton(onClick = vm::probe, modifier = Modifier.hubFocus(), enabled = editable && !vm.otherVpn) {
                                    Text(stringResource(R.string.xr_check))
                                }
                            }
                        }
                        if (index < window.items.lastIndex) HorizontalDivider()
                    }
                }
            }
            item {
                Spacer(Modifier.height(12.dp))
                if (!active && servers.isNotEmpty()) Hint(stringResource(R.string.hub_manual))
                OutlinedButton(back, Modifier.fillMaxWidth().padding(vertical = 12.dp).heightIn(min = 48.dp).hubFocus(),
                    shape = RoundedCornerShape(14.dp)) { Text(stringResource(R.string.hub_home)) }
            }
        }
    }
}

@Composable
fun XrayHub.Routes(mixed: Boolean, back: () -> Unit, diagnostics: () -> Unit, description: String, applied: (Boolean) -> Unit) {
    var editing by rememberSaveable { mutableStateOf(false) }
    HubAdaptiveLayout(controls = { wide ->
        HubHeader(stringResource(R.string.hub_routing), back, diagnostics, description)
        if (wide) {
            Notice()
            TextButton(back, Modifier.hubFocus()) { Text(stringResource(R.string.hub_home)) }
        }
    }) { wide ->
        LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp), contentPadding = PaddingValues(bottom = 16.dp)) {
            if (!wide) item { Notice() }
            item {
                HubCard {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            HubBadge(Mark.ROUTE)
                            Text(stringResource(if (mixed) R.string.xd_hybrid else R.string.hub_full),
                                fontSize = 17.sp, lineHeight = 22.sp, fontWeight = FontWeight.Bold)
                        }
                        Hint(stringResource(if (mixed && count == 0) R.string.xh_empty else dashboardScope(mixed)))
                        if (mixed && count > 0) Text(stringResource(R.string.hub_routes, count))
                        if (!active) Button({ editing = true }, Modifier.fillMaxWidth().heightIn(min = 48.dp).hubFocus(),
                            enabled = editable, shape = RoundedCornerShape(16.dp)) {
                            Text(stringResource(if (mixed && count > 0) R.string.hub_edit else R.string.hub_new_rules))
                        }
                    }
                }
            }
            if (!wide) item { TextButton(back) { Text(stringResource(R.string.hub_home)) } }
        }
    }
    if (editing && editable) RouteEditor(vm.routing, dismiss = { editing = false }) { rules ->
        vm.saveRouting(rules).also { if (it) applied(rules.enabled) }
    }
}
