package app.velamirel.xraylab

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ContentResolver
import android.net.VpnService
import android.os.Bundle
import android.os.SystemClock
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.border
import androidx.compose.foundation.focusable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.flow
import java.text.DateFormat
import java.util.Date
import java.util.Locale

class XrayActivity : ComponentActivity() {
    private val vm: XrayViewModel by viewModels()
    private val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        vm.consent(ConsentResult.returned(visible = true, allowed = it.resultCode == Activity.RESULT_OK))
    }
    private val documentPicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            if (uri.scheme == ContentResolver.SCHEME_CONTENT) vm.readDocument(uri) else vm.txtUnavailable()
        }
    }

    private fun openDocument() {
        try {
            // Providers frequently classify both BPF and OVPN as application/octet-stream.
            documentPicker.launch(arrayOf("*/*"))
        } catch (_: ActivityNotFoundException) {
            vm.txtUnavailable()
        } catch (_: SecurityException) {
            vm.txtUnavailable()
        }
    }

    private var ownsSecureFlag = false

    private fun protectImport(required: Boolean) {
        val secure = WindowManager.LayoutParams.FLAG_SECURE
        if (required && window.attributes.flags and secure == 0) {
            window.addFlags(secure)
            ownsSecureFlag = true
        } else if (!required && ownsSecureFlag) {
            window.clearFlags(secure)
            ownsSecureFlag = false
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val importOnly = intent.getBooleanExtra(IMPORT_ONLY, false)
        // The restored page is known only after rememberSaveable runs.
        protectImport(importOnly || savedInstanceState != null)
        setContent {
            VelaImportTheme(intent) {
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    LabScreen(vm, ::finish, ::connect, ::openDocument, importOnly, ::protectImport)
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        vm.refreshNetwork()
    }

    private fun connect(automatic: Boolean, extended: Boolean) {
        if (!vm.requestConsent(automatic, extended)) {
            if (!vm.otherVpn) vm.startFailure(R.string.xr_not_started)
            return
        }
        try {
            val intent = VpnService.prepare(this)
            if (intent != null) consent.launch(intent) else vm.consent(ConsentResult.GRANTED)
        } catch (_: Exception) {
            vm.consent(ConsentResult.FAILED)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun LabScreen(
    vm: XrayViewModel, back: () -> Unit, connect: (Boolean, Boolean) -> Unit,
    openDocument: () -> Unit, importOnly: Boolean, protectImport: (Boolean) -> Unit,
) {
    val state by XrayEngine.state.collectAsStateWithLifecycle()
    val auto by XrayEngine.auto.collectAsStateWithLifecycle()
    val fault by XrayEngine.sessions.hybridFault.collectAsStateWithLifecycle()
    val activeProfile by XrayEngine.currentProfile.collectAsStateWithLifecycle()
    val live = vm.live
    val status = state.connectionMessage(live)
    val active = status != null
    val stage = auto.stage.visibleStage(state, live)?.takeIf { active || vm.sameSessionCatalog }
    val recovery = state.recoveryPrompt(live, auto, fault)
    val editable = !active && !vm.busy && !vm.awaitingConsent
    val ready = editable && !vm.otherVpn && !vm.unreadable && vm.pendingDocument == null
    val hybrid = vm.routing.enabled
    val sources = vm.sources
    var requested by rememberSaveable { mutableStateOf(if (importOnly) DashboardPage.IMPORT else DashboardPage.HOME) }
    val page = requested.visible(active)
    val editing = page == DashboardPage.IMPORT
    val privateContent = importOnly || editing || vm.pendingDocument != null
    SideEffect { protectImport(privateContent) }
    val qrImport = if (editing) rememberQrImportAction(vm) else null
    var managing by rememberSaveable { mutableStateOf(false) }
    var clearDialog by remember { mutableStateOf(false) }
    var removing by remember { mutableStateOf<String?>(null) }
    var finding by remember(page) { mutableStateOf(false) }
    val dialogOpen = finding || clearDialog || removing != null || vm.pendingDocument != null || vm.awaitingConsent
    val list = rememberLazyListState()
    val profiles = vm.profiles
    val rowKeys = vm.manualRowKeys
    var manualPage by rememberSaveable(page, vm.filterId, vm.transport, vm.byAddress) { mutableIntStateOf(0) }
    val window = remember(profiles, manualPage, page) {
        manualServerPage(if (page == DashboardPage.SERVERS) profiles else emptyList(), manualPage)
    }
    var jumpTo by remember(profiles, page) { mutableIntStateOf(-1) }
    var focusServer by remember(profiles, page) { mutableStateOf<Profile?>(null) }
    val last = vm.lastSuccess
    val position = remember(profiles, last) { last?.profile?.let(profiles::indexOf) ?: -1 }
    val selectedIndex = remember(profiles, vm.selected) { profiles.indexOf(vm.selected) }
    val warningVisible = vm.unreadable || vm.message != 0 || (!active && vm.otherVpn) || (vm.busy && !vm.checking)
    // Only the controls, optional warning and last confirmation precede manual rows.
    val firstServer = 1 + (if (warningVisible) 1 else 0) + (if (position >= 0) 1 else 0)
    val showServer: (Int) -> Unit = { index ->
        if (index in profiles.indices) {
            manualPage = index / MANUAL_SERVER_PAGE_SIZE
            focusServer = if (editable) profiles[index] else null
            jumpTo = index
        }
    }
    LaunchedEffect(window.pageIndex) {
        if (manualPage != window.pageIndex) manualPage = window.pageIndex
    }
    LaunchedEffect(window.pageIndex, jumpTo, firstServer) {
        if (page == DashboardPage.SERVERS && jumpTo >= window.startIndex &&
            jumpTo - window.startIndex < window.items.size) {
            list.requestScrollToItem(firstServer + jumpTo - window.startIndex)
            jumpTo = -1
        }
    }
    val probeArea = remember { BringIntoViewRequester() }
    val navigate: (DashboardPage) -> Unit = { target ->
        if (page == DashboardPage.SERVERS && target != page) vm.leaveCatalogDiagnostics()
        if (target != page) vm.clearStartFailure()
        requested = target
        managing = target == DashboardPage.SUBSCRIPTIONS
        list.requestScrollToItem(0)
    }
    val add = {
        vm.changeDraft("")
        navigate(DashboardPage.IMPORT)
    }
    val leave: () -> Unit = {
        val parent = page.parent(sources.isNotEmpty())
        when {
            importOnly || parent == null -> back()
            editing && vm.busy -> back()
            else -> {
                if (editing) vm.changeDraft("")
                navigate(parent)
            }
        }
    }
    if (finding) SubscriptionFinder(vm, dismiss = { finding = false }) { profile ->
        vm.filter(null)
        vm.select(profile)
        navigate(DashboardPage.SERVERS)
    }
    BackHandler(enabled = page != DashboardPage.HOME && !dialogOpen, onBack = leave)
    LaunchedEffect(vm.notice) {
        if (editing && vm.notice?.failed == 0) {
            if (importOnly) back() else navigate(DashboardPage.SUBSCRIPTIONS)
        }
    }
    LaunchedEffect(vm.probeResult) {
        if (page == DashboardPage.SERVERS && vm.probeResult != null) probeArea.bringIntoView()
    }
    LaunchedEffect(state) { vm.refreshNetwork() }
    LaunchedEffect(active) {
        if (active) {
            if (importOnly) back() else navigate(DashboardPage.HOME)
        }
    }
    LaunchedEffect(vm.message, vm.otherVpn, vm.unreadable) {
        if (vm.message != 0 || vm.otherVpn || vm.unreadable) list.scrollToItem(0)
    }

    Column(Modifier.fillMaxSize().safeDrawingPadding().imePadding(), horizontalAlignment = Alignment.CenterHorizontally) {
        val header = Modifier.widthIn(max = 680.dp).fillMaxWidth()
        if (!editing) {
            TideHubHeader(
                title = stringResource(if (page == DashboardPage.HOME) R.string.xr_title else page.title),
                onBack = leave,
                backLabel = stringResource(R.string.xr_back),
                modifier = header.padding(horizontal = 16.dp),
            ) {
                if (page == DashboardPage.SERVERS && profiles.isNotEmpty()) {
                    ServerHelp(hybrid) { CheckScope(hybrid) }
                }
            }
        } else {
            // Keep space for the editor and keyboard.
            Row(header.padding(horizontal = 12.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                ImportBackButton(leave)
                Text(
                    stringResource(page.title),
                    Modifier.weight(1f).padding(horizontal = 8.dp).semantics { heading() },
                    style = MaterialTheme.typography.titleLarge,
                )
            }
        }
        if (page == DashboardPage.SERVERS) {
            CatalogDiagnosticPanel(vm, ready, Modifier.widthIn(max = 680.dp).padding(horizontal = 12.dp))
            ManualServerPager(window, selectedIndex, changePage = {
                manualPage = it
                focusServer = null
                jumpTo = it * MANUAL_SERVER_PAGE_SIZE
            }, showSelected = { showServer(selectedIndex) },
                modifier = Modifier.widthIn(max = 680.dp).fillMaxWidth())
        }
        LazyColumn(
            modifier = Modifier.widthIn(max = 680.dp).fillMaxWidth().weight(1f),
            state = list,
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = if (page == DashboardPage.HOME || editing) 14.dp else 6.dp),
            verticalArrangement = Arrangement.spacedBy(if (page == DashboardPage.SERVERS) 8.dp else 12.dp),
        ) {
            if (warningVisible) {
                item("xr-warning") {
                    Column(Modifier.semantics { liveRegion = LiveRegionMode.Polite }) {
                        if (!active && vm.otherVpn) Warning(R.string.xr_other_vpn)
                        if (vm.unreadable) Warning(R.string.xr_storage_error)
                        if (vm.message != 0 && (!vm.permissionRetry || (!active && !vm.otherVpn))) {
                            Warning(vm.message)
                            if (vm.permissionRetry && page == DashboardPage.SERVERS && vm.selected != null) {
                                vm.selected?.let { Hint(stringResource(R.string.xr_target, it.host, it.port)) }
                                OutlinedButton(onClick = { connect(false, false) }, enabled = ready) {
                                    Text(stringResource(R.string.xr_permission_retry))
                                }
                            }
                        }
                        if (vm.busy && !vm.checking) LinearProgressIndicator(Modifier.fillMaxWidth().padding(top = 8.dp))
                    }
                }
            }
            if (page == DashboardPage.HOME) {
                item("xr-connection") {
                    if (recovery != null) recovery.RecoveryMessage(vm::recheckVPN)
                    if (status != null) {
                        if (stage != null) {
                            SmartStatus(auto, stage, hybrid)
                        } else if (recovery == null) {
                            val label = when {
                                status != R.string.xr_vpn_verified -> stringResource(status)
                                hybrid -> stringResource(R.string.xd_hybrid_verified)
                                else -> stringResource(status, CHECK_BYTES / 1024)
                            }
                            Text(
                                label,
                                Modifier.padding(vertical = 10.dp).semantics { liveRegion = LiveRegionMode.Polite },
                                style = MaterialTheme.typography.titleMedium,
                                color = when (status) {
                                    R.string.xr_vpn_limited -> MaterialTheme.colorScheme.error
                                    R.string.xr_vpn_verified -> MaterialTheme.colorScheme.primary
                                    else -> MaterialTheme.colorScheme.onSurface
                                },
                            )
                        }
                        val current = if (stage == null) activeProfile else auto.profile
                        if (state != LabState.STOPPING) current?.let { profile ->
                            Text(stringResource(R.string.xr_target, profile.host, profile.port), style = MaterialTheme.typography.titleSmall)
                            Hint(stringResource(R.string.xa_protocol, profile.connectionLabel()))
                        }
                        if (recovery == null) VerifiedDuration(state, live, stage)
                        if (fault != null) {
                            if (fault == HybridFault.BUSY) Hint(stringResource(R.string.hybrid_dpi_busy))
                        } else if (recovery == null && (stage == null || stage == AutoStage.CONNECTED) &&
                            state.canRecheck(live, auto)) OutlinedButton(onClick = { vm.recheckVPN() }) {
                            Text(stringResource(R.string.xr_vpn_recheck))
                        }
                        Hint(stringResource(dashboardScope(hybrid)))
                        CheckScope(hybrid)
                    } else {
                        if (state == LabState.ERROR && vm.sameSessionCatalog && vm.message == 0) {
                            if (stage != null) SmartStatus(auto, stage, hybrid) else Warning(R.string.xr_not_started)
                        }
                        val action = dashboardAction(
                            vm.uniqueCount, sources.isNotEmpty(), vm.unreadable,
                            extend = stage == AutoStage.EXHAUSTED && auto.attempt < auto.total,
                        )
                        ImportGroup {
                            val setup = action == DashboardAction.ADD || action == DashboardAction.MANAGE
                            CatalogHeading(
                                if (setup) Mark.STACK else Mark.AUTO,
                                stringResource(if (setup) R.string.xd_xray else R.string.xa_title),
                            )
                            val description = when (action) {
                                DashboardAction.ADD -> stringResource(R.string.xd_empty)
                                DashboardAction.MANAGE -> if (!vm.unreadable) stringResource(R.string.xd_none) else null
                                else -> stringResource(R.string.xa_scope, stringResource(R.string.xr_servers, vm.uniqueCount))
                            }
                            if (description != null) {
                                Text(description, style = MaterialTheme.typography.bodyMedium, color = colors.onSurfaceVariant)
                            }
                            Button(
                                onClick = {
                                    when (action) {
                                        DashboardAction.ADD -> add()
                                        DashboardAction.MANAGE -> navigate(DashboardPage.SUBSCRIPTIONS)
                                        else -> connect(true, action == DashboardAction.CONTINUE)
                                    }
                                },
                                enabled = if (setup) editable else ready,
                                shape = MaterialTheme.shapes.medium,
                                modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp),
                            ) {
                                val retry = vm.permissionRetry && ready && !setup
                                Text(stringResource(if (retry) R.string.xr_permission_retry else action.label),
                                    textAlign = TextAlign.Center)
                            }
                        }
                    }
                }
                if (page.showsRoutes(dialogOpen)) item("xr-routing") {
                    var focused by remember { mutableStateOf(false) }
                    val border = if (focused) Modifier.border(2.dp, MaterialTheme.colorScheme.primary,
                        MaterialTheme.shapes.medium) else Modifier
                    // While connected the controls are read-only. Keep live counters reachable by D-pad.
                    Box(border.onFocusChanged { focused = it.isFocused }.focusable(enabled = active)) {
                        ImportGroup {
                            CatalogHeading(Mark.ROUTE, stringResource(R.string.hub_routing))
                            HybridPanel(vm, editable)
                            if (!active) Hint(stringResource(dashboardScope(hybrid)))
                            HybridCounters()
                        }
                    }
                }
                if (!active) item("xr-privacy") { Hint(stringResource(R.string.xa_privacy)) }
            }
            if (page == DashboardPage.SUBSCRIPTIONS || editing) {
                if (vm.unreadable) {
                    item("xr-clear") {
                        TextButton(onClick = { clearDialog = true }, enabled = editable) {
                            Text(stringResource(R.string.xr_clear_all))
                        }
                    }
                } else if (editing) {
                    item("xr-document") { ImportPanel(vm, editable, openDocument, leave, qrImport) }
                } else if (sources.isEmpty()) {
                    item("xr-empty") {
                        EmptyCatalog(true, stringResource(R.string.xd_empty), editable, add)
                    }
                } else {
                    item("xr-subscriptions") {
                        SubscriptionHeader(
                            vm, editable, managing, toggle = { managing = !managing },
                            add = add, openDocument = openDocument, clear = { clearDialog = true },
                        )
                    }
                }
                if (!editing && vm.loaded && !vm.unreadable) {
                    item("xr-finder") { FinderEntry(!vm.busy && !vm.awaitingConsent) { finding = true } }
                }
                vm.notice?.let { notice -> item("xr-notice") { ManagerResult(notice) } }
                if (!editing || (vm.notice?.failed ?: 0) > 0) vm.report?.let { report ->
                    item("xr-report") { ImportSummary(report, retained = report.accepted == 0 && vm.uniqueCount > 0) }
                }
                if (managing && !editing && !vm.unreadable) {
                    itemsIndexed(sources, key = { _, row -> "xr-source-${row.id}" }) { index, row ->
                        SubscriptionRow(index, row, editable, vm.filterId == row.id,
                            show = {
                                vm.filter(row.id)
                                navigate(DashboardPage.SERVERS)
                            },
                            setEnabled = { vm.setSourceEnabled(row.id, it) },
                            refresh = { vm.refreshOne(row.id) }, remove = { removing = row.id },
                        )
                    }
                }
            }
            if (page == DashboardPage.SERVERS && profiles.isEmpty()) {
                item("xr-no-servers") {
                    val hint = when {
                        vm.unreadable -> null
                        sources.isEmpty() -> stringResource(R.string.tide_server_origin)
                        else -> stringResource(R.string.xd_none)
                    }
                    EmptyCatalog(false, hint, enabled = true) { navigate(DashboardPage.SUBSCRIPTIONS) }
                }
            }
            if (page == DashboardPage.SERVERS) {
                item("xr-manual") {
                    val filter = sources.indexOfFirst { it.id == vm.filterId }
                    if (filter >= 0) {
                        val host = sources[filter].host
                        val label = if (host != null) stringResource(R.string.xd_selected_source, filter + 1, host)
                        else stringResource(R.string.xr_local)
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(label, style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(vertical = 12.dp))
                            TextButton(onClick = { vm.filter(null) }, enabled = editable) {
                                Text(stringResource(R.string.xr_all_profiles))
                            }
                        }
                    }
                    if (profiles.isNotEmpty()) ServerFilters(vm, profiles.size, editable)
                }
            }
            if (page == DashboardPage.SERVERS && profiles.isNotEmpty()) {
                if (last != null && position >= 0) item("xr-last-confirmed") {
                    HubCard {
                        Column(Modifier.padding(start = 14.dp, top = 12.dp, end = 14.dp, bottom = 4.dp)) {
                            Hint(stringResource(R.string.xr_last_success, shortDate(last.time)))
                            Text(stringResource(R.string.xr_target, last.profile.host, last.profile.port),
                                style = MaterialTheme.typography.titleSmall, color = colors.onSurface)
                            val selected = vm.selected == last.profile
                            TextButton(enabled = editable, onClick = {
                                if (!selected) vm.select(last.profile)
                                showServer(position)
                            }) {
                                val label = if (selected) R.string.xr_show_confirmed else R.string.xr_select_confirmed
                                Text(stringResource(label, position + 1))
                            }
                        }
                    }
                }
                itemsIndexed(window.items, key = { _, server -> rowKeys.getValue(server) }) { index, server ->
                    val selected = vm.selected == server
                    val rowFocus = remember { FocusRequester() }
                    var focused by remember { mutableStateOf(false) }
                    if (server == focusServer && editable) LaunchedEffect(server) {
                        rowFocus.requestFocus()
                        focusServer = null
                    }
                    TideServerRow(
                        server = server, position = window.startIndex + index + 1,
                        selected = selected, editable = editable, focused = focused,
                        modifier = Modifier.focusRequester(rowFocus).onFocusChanged { focused = it.isFocused },
                        select = { vm.select(server) },
                    ) {
                        Column(Modifier.fillMaxWidth().bringIntoViewRequester(probeArea)) {
                            if (vm.checking) LinearProgressIndicator(Modifier.fillMaxWidth())
                            vm.probeResult?.let { ProbeDetails(it, server) }
                            ServerActions(ready, probe = vm::probe, connect = { connect(false, false) })
                        }
                    }
                }
            }
        }
        if (active) {
            OutlinedButton(
                onClick = { XrayEngine.stop() }, enabled = state != LabState.STOPPING,
                shape = MaterialTheme.shapes.medium,
                modifier = Modifier.widthIn(max = 680.dp).fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 8.dp).heightIn(min = 50.dp),
            ) {
                Text(stringResource(if (state == LabState.STOPPING) R.string.xr_stopping else R.string.xr_stop))
            }
        } else if (!editing) {
            DashboardNavigation(page, navigate)
        }
    }

    vm.pendingDocument?.let { document ->
        val capacity = vm.capacity(document)
        DocumentConfirmation(document, capacity, editable && !vm.unreadable, dismiss = vm::dismissDocument) {
            vm.acceptDocument(capacity)
            if (!editing) navigate(DashboardPage.SUBSCRIPTIONS) else list.requestScrollToItem(0)
        }
    }
    if (removing != null) {
        val index = sources.indexOfFirst { it.id == removing }
        if (index >= 0) {
            val row = sources[index]
            RemoveSourceDialog(index, row, editable, dismiss = { removing = null }, remove = {
                removing = null
                if (sources.size == 1) managing = false
                vm.remove(row.id)
            })
        }
    }
    if (clearDialog) AlertDialog(
        title = { Text(stringResource(R.string.xr_clear_confirm)) },
        text = { Text(stringResource(R.string.xr_clear_info)) },
        onDismissRequest = { clearDialog = false },
        confirmButton = {
            TextButton(enabled = editable, onClick = {
                clearDialog = false
                navigate(DashboardPage.HOME)
                vm.clear()
            }) { Text(stringResource(R.string.xr_clear_all)) }
        },
        dismissButton = {
            TextButton(onClick = { clearDialog = false }) { Text(stringResource(R.string.xr_cancel)) }
        },
    )
}

@Composable
private fun CatalogHeading(mark: Mark, title: String) {
    Row(
        Modifier.fillMaxWidth().semantics { heading() },
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        HubBadge(mark)
        Text(title, Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
    }
}

internal fun shortDate(time: Long): String =
    DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(time))

@Composable
private fun ImportSummary(report: ImportReport, retained: Boolean) {
    val skipped = report.counts.values.sum()
    val json = report.json
    var expanded by remember(report) { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite }) {
        Text(stringResource(R.string.xr_import_latest), style = MaterialTheme.typography.titleMedium)
        val totals = when {
            json -> R.string.xr_json_totals
            report.partialTextCounts -> R.string.xr_import_totals_partial
            else -> R.string.xr_import_totals
        }
        Text(stringResource(totals, report.total, report.accepted), style = MaterialTheme.typography.bodyMedium)
        val duplicates = report.counts[ImportReason.DUPLICATE] ?: 0
        Text(stringResource(R.string.xr_import_skipped, skipped, duplicates), style = MaterialTheme.typography.bodyMedium)
        if (report.truncated) {
            if (json) {
                val overflow = report.counts[ImportReason.LIMIT] ?: 0
                Hint(stringResource(R.string.xr_json_limit, Vless.MAX_PROFILES, overflow))
            } else {
                val limit = if (report.confirmedOverflow) R.string.xr_import_limit else R.string.xr_import_capacity
                Hint(stringResource(limit, Vless.MAX_PROFILES))
            }
        }
        if (retained) Hint(stringResource(R.string.xr_import_retained))
    }
    if (skipped == 0) return
    TextButton(onClick = { expanded = !expanded }) {
        val details = if (json) R.string.xr_json_details else R.string.xr_import_details
        Text(stringResource(if (expanded) R.string.xr_import_collapse else details))
    }
    if (!expanded) return
    if (json) Hint(stringResource(R.string.xr_json_numbering))
    if (report.skipped.size < skipped) {
        val sample = if (json) R.string.xr_json_sample else R.string.xr_import_sample
        Hint(stringResource(sample, report.skipped.size))
    }
    val positions = if (json) R.string.xr_json_numbers else R.string.xr_import_lines
    remember(report) { report.details() }.forEach { detail ->
        Text(
            stringResource(R.string.xr_import_reason_count, stringResource(detail.reason.labelRes(json)), detail.count),
            Modifier.padding(top = 6.dp),
            style = MaterialTheme.typography.labelLarge,
        )
        detail.lines.forEach { numbers ->
            var focused by remember { mutableStateOf(false) }
            Text(
                stringResource(positions, numbers),
                Modifier.fillMaxWidth().onFocusChanged { focused = it.isFocused }.focusable(),
                style = MaterialTheme.typography.bodyMedium,
                color = if (focused) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

internal fun verifiedDuration(
    state: LabState, live: LiveState, stage: AutoStage?, since: Long, now: Long,
): String? {
    if (state != LabState.RUNNING || since <= 0L || now < since) return null
    if (live != LiveState.VERIFIED && live != LiveState.CHECKING) return null
    if (stage != null && stage != AutoStage.CONNECTED && stage != AutoStage.VERIFYING) return null
    val seconds = (now - since) / 1000L
    return String.format(Locale.ROOT, "%02d:%02d:%02d", seconds / 3600, seconds / 60 % 60, seconds % 60)
}

@Composable
internal fun VerifiedDuration(state: LabState, live: LiveState, stage: AutoStage?) {
    val since by XrayEngine.connectedAt.collectAsStateWithLifecycle()
    if (since <= 0L || state != LabState.RUNNING) return
    // Only the visible label ticks. Sleep and Activity recreation never reset the service clock.
    val ticks = remember(since) {
        flow {
            while (true) {
                val now = SystemClock.elapsedRealtime()
                emit(now)
                delay(1_000L - (now - since).coerceAtLeast(0L) % 1_000L)
            }
        }
    }
    val now by ticks.collectAsStateWithLifecycle(initialValue = SystemClock.elapsedRealtime())
    verifiedDuration(state, live, stage, since, now)?.let { Hint(stringResource(R.string.xa_duration, it)) }
}

@Composable
private fun CheckScope(hybrid: Boolean) {
    Hint(stringResource(R.string.xr_vpn_hint, CHECK_BYTES / 1024))
    if (hybrid) Hint(stringResource(R.string.xd_hybrid_check))
}

@Composable
private fun SmartStatus(progress: AutoProgress, stage: AutoStage, hybrid: Boolean) {
    val failure = stage == AutoStage.DEGRADED || stage == AutoStage.EXHAUSTED ||
        stage == AutoStage.ERROR || stage == AutoStage.PORTAL
    Column(Modifier.fillMaxWidth().padding(vertical = 10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(
            stringResource(if (hybrid && stage == AutoStage.CONNECTED) R.string.xd_hybrid_verified else stage.stageMessageRes),
            Modifier.semantics { liveRegion = LiveRegionMode.Polite },
            style = MaterialTheme.typography.titleMedium,
            color = when {
                failure -> MaterialTheme.colorScheme.error
                stage == AutoStage.CONNECTED -> MaterialTheme.colorScheme.primary
                else -> MaterialTheme.colorScheme.onSurface
            },
        )
        if (stage == AutoStage.ANALYZING || stage == AutoStage.SEARCHING ||
            stage == AutoStage.VERIFYING || stage == AutoStage.RECONNECTING
        ) LinearProgressIndicator(Modifier.fillMaxWidth())
        if (progress.attempt > 0 && progress.total > 0) {
            Hint(stringResource(R.string.xa_attempt, progress.attempt, progress.total))
        }
        if (stage != progress.stage) return@Column
        if (stage == AutoStage.EXHAUSTED) {
            val remaining = (progress.total - progress.attempt).coerceAtLeast(0)
            if (remaining > 0) Hint(stringResource(
                if (progress.timedOut) R.string.xa_time_limit else R.string.xa_batch_limit, remaining,
            ))
        }
        val measured = stage == AutoStage.CONNECTED || stage == AutoStage.DEGRADED
        val network = if (measured && progress.before == null) NetworkEnvironmentState.UNKNOWN else progress.network
        network?.let { if (it.networkMessageRes != stage.stageMessageRes) Hint(stringResource(it.networkMessageRes)) }
        if (measured) {
            val before = progress.before
            val after = progress.after
            val total = ProofTarget.entries.size
            if (after != null) {
                if (before == null) Hint(stringResource(R.string.xa_vpn_only, after, total))
                else Hint(stringResource(R.string.xa_comparison, before, after, total))
            }
            if (!hybrid && stage.showsRestoration(before, after, progress.restored, progress.degraded)) {
                Text(stringResource(R.string.xa_restored, progress.restored),
                    color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodyMedium)
            }
            if (progress.degraded > 0) Hint(stringResource(R.string.xa_lost, progress.degraded))
            if (progress.elapsedMs > 0L) Hint(stringResource(R.string.xa_check_time, progress.elapsedMs))
        }
    }
}

@Composable
internal fun ProbeDetails(result: ProbeResult, profile: Profile) {
    val resources = LocalContext.current.resources
    val quic = profile.network == "quic"
    Column(Modifier.padding(vertical = 6.dp).semantics { liveRegion = LiveRegionMode.Polite }) {
        Text(
            stringResource(result.stage.probeMessage(quic)),
            style = MaterialTheme.typography.bodyMedium,
            color = if (result.confirmed) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
        )
        result.summary(quic) { id, value -> resources.getString(id, value) }.forEach { Hint(it) }
    }
}

@Composable
internal fun Hint(text: String) {
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
internal fun Warning(message: Int) {
    Text(stringResource(message), Modifier.padding(top = 10.dp), style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.error)
}
