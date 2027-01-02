package app.velamirel.client.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.listSaver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.core.CustomStrategyProbeResult
import app.velamirel.client.core.DomainProbeItem
import app.velamirel.client.core.NetworkModeProbe
import app.velamirel.client.core.ProbeLink
import app.velamirel.client.core.VelaNative
import app.velamirel.client.dpi.BatchStrategyTestState
import app.velamirel.client.dpi.BatchTestStatus
import app.velamirel.client.dpi.DpiSnippetCategory
import app.velamirel.client.dpi.DpiStrategyCatalog
import app.velamirel.client.dpi.CatalogSaveException
import app.velamirel.client.dpi.CatalogStore
import app.velamirel.client.dpi.SavedCatalog
import app.velamirel.client.dpi.RemoteStrategyCatalog
import app.velamirel.client.dpi.SavedDpiStrategy
import app.velamirel.client.dpi.StrategyProbeProfile
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyBottomSheet
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.MirrlyGroupHeader
import app.velamirel.client.ui.mirrly.MirrlyHairlineDivider
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill
import app.velamirel.client.ui.mirrly.MirrlySwitchRow
import app.velamirel.client.ui.mirrly.springPress
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private enum class StudioModeTab {
    EDITOR,
    CATALOG,
}

private const val BATCH_CONCURRENCY = 4
private const val BATCH_MULTI_DOMAIN_CONCURRENCY = 3
private const val BATCH_PROBE_TIMEOUT_MS = 4_500
private const val BATCH_MULTI_DOMAIN_TIMEOUT_MS = 10_000
private const val SINGLE_PROBE_TIMEOUT_MS = 9_000
private const val SINGLE_MULTI_DOMAIN_TIMEOUT_MS = 16_000
private const val FAST_TEST_PQ_TARGET = 5

/** Separate drafts survive a slot change. Only Apply or the manual switch writes settings. */
internal class StudioDrafts(
    mobile: Boolean,
    wifiName: String,
    wifiArgs: String,
    mobileName: String,
    mobileArgs: String,
) {
    var editingMobile by mutableStateOf(mobile)
        private set
    private val wifiName = mutableStateOf(wifiName)
    private val wifiArgs = mutableStateOf(wifiArgs)
    private val mobileName = mutableStateOf(mobileName)
    private val mobileArgs = mutableStateOf(mobileArgs)
    val name get() = if (editingMobile) mobileName else wifiName
    val args get() = if (editingMobile) mobileArgs else wifiArgs

    // Clicks from the previous frame must not commit an older Rust inspection.
    fun matches(mobile: Boolean, inspectedInput: String): Boolean =
        editingMobile == mobile && args.value == inspectedInput

    fun replace(mobile: Boolean, newName: String, newArgs: String): Boolean {
        if (editingMobile != mobile) return false
        name.value = newName
        args.value = newArgs
        return true
    }

    fun select(mobile: Boolean): Boolean {
        if (editingMobile == mobile) return false
        editingMobile = mobile
        return true
    }

    companion object {
        val saver = listSaver<StudioDrafts, Any>(
            save = { listOf(it.editingMobile, it.wifiName.value, it.wifiArgs.value, it.mobileName.value, it.mobileArgs.value) },
            restore = { StudioDrafts(it[0] as Boolean, it[1] as String, it[2] as String, it[3] as String, it[4] as String) },
        )
    }
}

internal data class StudioProbeKey(
    val networkMobile: Boolean,
    val slotMobile: Boolean,
    val profile: StrategyProbeProfile,
    val domains: List<String>,
    val link: ProbeLink? = null,
)

// Fast mode cancels outstanding requests once it has enough winners. They remain untested.
internal suspend fun <T> studioProbeOrNull(block: suspend () -> T?): T? = try {
    block()
} catch (cancelled: CancellationException) {
    throw cancelled
} catch (_: Exception) {
    null
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DpiStrategyStudioSheet(
    visible: Boolean,
    tuning: VelaTuningSettings,
    initialDraftName: String? = null,
    initialDraftArgs: String? = null,
    initialIsMobile: Boolean = false,
    onTestStrategy: (suspend (String, Int, List<String>) -> CustomStrategyProbeResult?)? = null,
    onDismiss: () -> Unit,
    onCopyText: (String, String) -> Unit,
    onSaveTuning: (VelaTuningSettings) -> Unit,
) {
    val palette = LocalVelaPalette.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val configuration = LocalConfiguration.current
    val isRu = remember(configuration) {
        val loc = if (!configuration.locales.isEmpty) configuration.locales[0] else Locale.getDefault()
        loc.language.lowercase(Locale.US).startsWith("ru")
    }

    var studioTab by rememberSaveable(visible) { mutableStateOf(StudioModeTab.EDITOR) }
    val drafts = rememberSaveable(visible, initialDraftName, initialDraftArgs, saver = StudioDrafts.saver) {
        val mobile = tuning.dpiSplitByNetwork && initialIsMobile
        val preload = !initialDraftArgs.isNullOrBlank()
        StudioDrafts(
            mobile = mobile,
            wifiName = if (preload && !mobile) initialDraftName.orEmpty() else tuning.dpiActiveStrategyName,
            wifiArgs = if (preload && !mobile) initialDraftArgs.orEmpty() else tuning.dpiCustomArgs,
            mobileName = if (preload && mobile) initialDraftName.orEmpty() else tuning.dpiMobileActiveStrategyName,
            mobileArgs = if (preload && mobile) initialDraftArgs.orEmpty() else tuning.dpiMobileCustomArgs,
        )
    }
    val editingMobileSlot = drafts.editingMobile
    val slotIsMobile = tuning.dpiSplitByNetwork && editingMobileSlot
    val slotManualActive = if (slotIsMobile) tuning.dpiMobileManualStrategyActive else tuning.dpiManualStrategyActive
    val slotStrategyName = if (slotIsMobile) tuning.dpiMobileActiveStrategyName else tuning.dpiActiveStrategyName
    val slotCustomArgs = if (slotIsMobile) tuning.dpiMobileCustomArgs else tuning.dpiCustomArgs
    fun copyWithSlotStrategy(
        base: VelaTuningSettings,
        args: String,
        name: String,
        active: Boolean,
    ): VelaTuningSettings = if (base.dpiSplitByNetwork && editingMobileSlot) {
        base.copy(
            dpiMobileCustomArgs = args,
            dpiMobileActiveStrategyName = name,
            dpiMobileManualStrategyActive = active && args.isNotBlank(),
        )
    } else {
        base.copy(
            dpiCustomArgs = args,
            dpiActiveStrategyName = name,
            dpiManualStrategyActive = active && args.isNotBlank(),
        )
    }

    var draftName by drafts.name
    var draftArgs by drafts.args
    var selectedCategory by remember { mutableStateOf(DpiSnippetCategory.SPLIT) }
    var showFlagHelp by remember { mutableStateOf(false) }
    var probeProfile by rememberSaveable { mutableStateOf(StrategyProbeProfile.FAST) }
    var domainsEdited by rememberSaveable(visible) { mutableStateOf(false) }
    var customDomainsText by rememberSaveable {
        mutableStateOf(RemoteStrategyCatalog.YOUTUBE_PROBE_DOMAINS.joinToString("\n"))
    }
    val activeDomains = remember(probeProfile, customDomainsText) {
        RemoteStrategyCatalog.domainsForProfile(probeProfile, customDomainsText)
    }
    var observedLink by remember(visible) { mutableStateOf<ProbeLink?>(null) }
    val probeKey = StudioProbeKey(initialIsMobile, slotIsMobile, probeProfile, activeDomains, observedLink)
    suspend fun stillOnProbeLink(): Boolean {
        val current = studioProbeOrNull { NetworkModeProbe.currentLink(context) }
        if (current != probeKey.link) observedLink = current
        return current != null && current == probeKey.link
    }
    fun currentProbeInputs() = drafts.editingMobile == editingMobileSlot &&
        probeProfile == probeKey.profile &&
        RemoteStrategyCatalog.domainsForProfile(probeProfile, customDomainsText) == probeKey.domains
    val singleProbe = remember(visible, initialDraftArgs, probeKey) { StudioProbeState<CustomStrategyProbeResult>() }
    val isTesting = singleProbe.running
    val probeResult = singleProbe.result
    val probeStatus = RemoteStrategyCatalog.probeStatus(activeDomains, probeResult)
    val tlsOnly = RemoteStrategyCatalog.checksTlsOnly(activeDomains)
    var editorDetailsExpanded by remember(visible, probeKey) { mutableStateOf(false) }
    var expandedCatalogIds by remember(visible, probeKey) { mutableStateOf<Set<String>>(emptySet()) }

    var customCatalogUrl by remember(visible) { mutableStateOf("") }
    var catalogSourceReady by remember(visible) { mutableStateOf(false) }
    var catalog by remember(visible) { mutableStateOf(SavedCatalog("")) }
    var refreshJob by remember(visible) { mutableStateOf<Job?>(null) }
    var catalogLoading by remember(visible) { mutableStateOf(false) }
    var catalogError by remember(visible) { mutableStateOf<Int?>(null) }
    var batchResults by remember(visible, probeKey) { mutableStateOf<Map<String, BatchStrategyTestState>>(emptyMap()) }
    var batchRunning by remember(visible, probeKey) { mutableStateOf(false) }
    var batchJob by remember { mutableStateOf<Job?>(null) }
    var singleTestJob by remember { mutableStateOf<Job?>(null) }
    val batchRunSeq = remember { AtomicLong(0L) }

    // Track the physical link independently of the Wi-Fi and cellular draft slots.
    LaunchedEffect(visible) {
        while (visible && onTestStrategy != null) {
            observedLink = studioProbeOrNull { NetworkModeProbe.currentLink(context) }
            delay(1_000)
        }
    }

    fun resetEditorProbe() {
        singleProbe.reset()
        singleTestJob?.cancel()
        singleTestJob = null
    }

    val catalogEntries = catalog.snapshot?.entries.orEmpty()
    val sortedBatchItems = remember(catalogEntries, batchResults) {
        RemoteStrategyCatalog.sortBatchResults(
            catalogEntries.map { entry ->
                batchResults[entry.id] ?: BatchStrategyTestState(entry = entry)
            }
        )
    }

    fun stopBatchTest() {
        batchRunSeq.incrementAndGet()
        batchJob?.cancel()
        batchJob = null
        batchResults = batchResults.mapValues { (_, st) ->
            if (st.status == BatchTestStatus.TESTING) {
                st.copy(status = BatchTestStatus.PENDING)
            } else {
                st
            }
        }
        batchRunning = false
    }

    fun launchCatalogRefresh() {
        if (!catalogSourceReady || catalogLoading) return
        stopBatchTest()
        val targetUrl = customCatalogUrl.trim()
        catalogLoading = true
        catalogError = null
        refreshJob = scope.launch {
            val result = withContext(Dispatchers.IO) {
                CatalogStore(context.filesDir).refresh(targetUrl)
            }
            result.onSuccess { saved ->
                catalog = saved
                customCatalogUrl = saved.selectedUrl
                expandedCatalogIds = emptySet()
                batchResults = saved.snapshot?.entries.orEmpty().associate {
                    it.id to BatchStrategyTestState(entry = it)
                }
            }.onFailure { err ->
                catalogError = if (err is CatalogSaveException) {
                    R.string.studio_catalog_save_error
                } else {
                    R.string.studio_catalog_fetch_error
                }
            }
            catalogLoading = false
        }
    }

    fun launchBatchTest(fastStopPqTarget: Int?) {
        val tester = onTestStrategy ?: return
        if (catalogEntries.isEmpty() || batchRunning || catalogLoading || !currentProbeInputs()) return
        resetEditorProbe()
        batchJob?.cancel()
        val myRunId = batchRunSeq.incrementAndGet()
        val entriesToTest = catalogEntries
        val domainsSnapshot = activeDomains
        val saveCustom = probeProfile == StrategyProbeProfile.CUSTOM
        val customRawToSave = customDomainsText
        val probeTimeoutMs = if (domainsSnapshot.isEmpty()) BATCH_PROBE_TIMEOUT_MS else BATCH_MULTI_DOMAIN_TIMEOUT_MS
        val maxConcurrency = if (domainsSnapshot.isEmpty()) BATCH_CONCURRENCY else BATCH_MULTI_DOMAIN_CONCURRENCY
        expandedCatalogIds = emptySet()
        batchResults = entriesToTest.associate { it.id to BatchStrategyTestState(entry = it) }
        batchRunning = true
        val nextIdx = AtomicInteger(0)
        val pqOkCount = AtomicInteger(0)
        val job = scope.launch {
            try {
                if (saveCustom) {
                    withContext(Dispatchers.IO) {
                        RemoteStrategyCatalog.saveCustomProbeDomains(context, customRawToSave)
                    }
                }
                coroutineScope {
                    val workerCount = maxConcurrency.coerceAtMost(entriesToTest.size)
                    val workers = List(workerCount) {
                        launch {
                            while (batchRunSeq.get() == myRunId) {
                                val idx = nextIdx.getAndIncrement()
                                if (idx >= entriesToTest.size) break
                                val entry = entriesToTest[idx]
                                if (batchRunSeq.get() != myRunId) break
                                batchResults = batchResults + (
                                    entry.id to BatchStrategyTestState(
                                        entry = entry,
                                        status = BatchTestStatus.TESTING,
                                    )
                                )
                                if (!stillOnProbeLink()) break
                                val res = studioProbeOrNull {
                                    tester(entry.args, probeTimeoutMs, domainsSnapshot)
                                }
                                if (batchRunSeq.get() != myRunId || !stillOnProbeLink()) break
                                val status = RemoteStrategyCatalog.probeStatus(domainsSnapshot, res)
                                batchResults = batchResults + (
                                    entry.id to BatchStrategyTestState(
                                        entry = entry,
                                        status = status,
                                        result = res,
                                    )
                                )
                                if (fastStopPqTarget != null &&
                                    status == BatchTestStatus.OK_PQ &&
                                    !entry.validation.hasOob &&
                                    pqOkCount.incrementAndGet() >= fastStopPqTarget
                                ) {
                                    if (batchRunSeq.get() == myRunId) {
                                        batchJob?.cancel()
                                    }
                                    break
                                }
                            }
                        }
                    }
                    workers.joinAll()
                }
            } finally {
                if (batchRunSeq.get() == myRunId) {
                    val cleaned = batchResults.mapValues { (_, st) ->
                        if (st.status == BatchTestStatus.TESTING) {
                            st.copy(status = BatchTestStatus.PENDING)
                        } else {
                            st
                        }
                    }
                    batchResults = cleaned
                    batchRunning = false
                    batchJob = null
                }
            }
        }
        batchJob = job
    }

    LaunchedEffect(visible) {
        if (!visible) return@LaunchedEffect
        val (saved, savedDomains) = withContext(Dispatchers.IO) {
            CatalogStore(context.filesDir).load(RemoteStrategyCatalog.loadSavedSourceUrl(context)) to
                RemoteStrategyCatalog.loadCustomProbeDomains(context)
        }
        catalog = saved
        customCatalogUrl = saved.selectedUrl
        if (!domainsEdited && savedDomains.isNotBlank() && savedDomains != customDomainsText) {
            if (probeProfile == StrategyProbeProfile.CUSTOM) resetEditorProbe()
            customDomainsText = savedDomains
        }
        batchResults = saved.snapshot?.entries.orEmpty().associate {
            it.id to BatchStrategyTestState(entry = it)
        }
        catalogSourceReady = true
    }

    LaunchedEffect(visible, studioTab, catalogSourceReady) {
        if (visible && catalogSourceReady &&
            studioTab == StudioModeTab.CATALOG &&
            (catalog.snapshot == null || !catalog.matches(catalog.selectedUrl)) &&
            customCatalogUrl == catalog.selectedUrl &&
            !catalogLoading &&
            catalogError == null
        ) {
            launchCatalogRefresh()
        }
    }

    DisposableEffect(visible) {
        onDispose { refreshJob?.cancel() }
    }

    DisposableEffect(visible, singleProbe) {
        onDispose {
            batchRunSeq.incrementAndGet()
            batchJob?.cancel()
            batchJob = null
            batchRunning = false
            resetEditorProbe()
        }
    }

    val inspectedInput = draftArgs
    val normalizedDraft = remember(inspectedInput) { DpiStrategyCatalog.sanitizeArgs(inspectedInput) }
    var inspection by remember(visible, studioTab, normalizedDraft) {
        mutableStateOf<VelaNative.DpiStrategyInspection?>(null)
    }
    var inspectionFinished by remember(visible, studioTab, normalizedDraft) { mutableStateOf(false) }
    LaunchedEffect(visible, studioTab, normalizedDraft) {
        if (!visible || studioTab != StudioModeTab.EDITOR || normalizedDraft.isBlank()) return@LaunchedEffect
        delay(150)
        inspection = withContext(Dispatchers.Default) { VelaNative.inspectDpiStrategy(normalizedDraft) }
        inspectionFinished = true
    }
    val canApplyDraft = inspection?.canApply == true
    fun canCommitDraft() = canApplyDraft && drafts.matches(editingMobileSlot, inspectedInput)
    val categoryChips = remember(selectedCategory) {
        DpiStrategyCatalog.CATEGORIZED_SNIPPETS.filter { it.category == selectedCategory }
    }

    val fieldColors = OutlinedTextFieldDefaults.colors(
        focusedTextColor = palette.textPrimary,
        unfocusedTextColor = palette.textPrimary,
        focusedBorderColor = palette.primary,
        unfocusedBorderColor = palette.border,
        cursorColor = palette.primary,
        focusedContainerColor = palette.bg,
        unfocusedContainerColor = palette.bg,
    )

    val studioScroll = rememberScrollState()
    MirrlyBottomSheet(
        visible = visible,
        onDismiss = onDismiss,
        title = stringResource(R.string.studio_title),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .height(540.dp)
                .verticalScroll(studioScroll),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // Compact 2-pill mode switcher: Editor | ByeByeDPI Catalog
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                MirrlyOutlinePill(
                    label = stringResource(R.string.studio_tab_editor),
                    active = studioTab == StudioModeTab.EDITOR,
                    onClick = { studioTab = StudioModeTab.EDITOR },
                )
                MirrlyOutlinePill(
                    label = if (catalogEntries.isNotEmpty()) {
                        stringResource(R.string.studio_tab_catalog_count, catalogEntries.size)
                    } else {
                        stringResource(R.string.studio_tab_catalog)
                    },
                    active = studioTab == StudioModeTab.CATALOG,
                    onClick = { studioTab = StudioModeTab.CATALOG },
                )
            }

            if (studioTab == StudioModeTab.EDITOR) {
            // Active toggle + optional Wi-Fi/Mobile slot split + authority note
            MirrlyGroupCard {
                MirrlySwitchRow(
                    iconRes = R.drawable.ic_vela_dpi,
                    title = stringResource(R.string.studio_active_toggle),
                    checked = slotManualActive,
                    enabled = slotManualActive || canApplyDraft,
                    subtitle = when {
                        slotManualActive || canApplyDraft -> null
                        normalizedDraft.isBlank() -> stringResource(R.string.studio_enter_first)
                        !inspectionFinished -> stringResource(R.string.studio_inspection_pending)
                        inspection == null -> stringResource(R.string.studio_inspection_unavailable)
                        else -> stringResource(R.string.studio_correct_first)
                    },
                    onCheckedChange = { checked ->
                        if (drafts.editingMobile != editingMobileSlot || (checked && !canCommitDraft())) return@MirrlySwitchRow
                        onSaveTuning(
                            copyWithSlotStrategy(
                                base = tuning,
                                args = if (checked) normalizedDraft else slotCustomArgs,
                                name = if (checked) {
                                    DpiStrategyCatalog.sanitizeName(draftName)
                                } else {
                                    slotStrategyName
                                },
                                active = checked && draftArgs.isNotBlank(),
                            )
                        )
                    },
                )
                MirrlyHairlineDivider()
                MirrlySwitchRow(
                    iconRes = R.drawable.ic_vela_settings,
                    title = stringResource(R.string.studio_split_by_network),
                    checked = tuning.dpiSplitByNetwork,
                    onCheckedChange = { split ->
                        onSaveTuning(tuning.copy(dpiSplitByNetwork = split))
                        drafts.select(split && initialIsMobile)
                        resetEditorProbe()
                    },
                )
                AnimatedVisibility(visible = tuning.dpiSplitByNetwork) {
                    FlowRow(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        MirrlyOutlinePill(
                            label = stringResource(R.string.studio_slot_wifi),
                            active = !editingMobileSlot,
                            onClick = {
                                if (drafts.select(false)) resetEditorProbe()
                            },
                        )
                        MirrlyOutlinePill(
                            label = stringResource(R.string.studio_slot_mobile),
                            active = editingMobileSlot,
                            onClick = {
                                if (tuning.dpiSplitByNetwork && drafts.select(true)) resetEditorProbe()
                            },
                        )
                    }
                }
                MirrlyHairlineDivider()
                Text(
                    text = stringResource(R.string.studio_authority_hint),
                    color = palette.textMuted,
                    fontSize = 11.5.sp,
                    lineHeight = 15.sp,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                )
            }

            // Editor block
            MirrlyGroupHeader(title = stringResource(R.string.studio_editor_header))
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = draftName,
                    onValueChange = { draftName = it.take(DpiStrategyCatalog.MAX_STRATEGY_NAME_LEN) },
                    singleLine = true,
                    placeholder = {
                        Text(
                            text = stringResource(R.string.studio_name_hint),
                            color = palette.textMuted,
                            fontSize = 12.5.sp,
                        )
                    },
                    textStyle = TextStyle(fontSize = 13.sp, color = palette.textPrimary),
                    shape = RoundedCornerShape(10.dp),
                    colors = fieldColors,
                    modifier = Modifier.fillMaxWidth(),
                )

                OutlinedTextField(
                    value = draftArgs,
                    onValueChange = {
                        draftArgs = it.take(DpiStrategyCatalog.MAX_STRATEGY_ARGS_LEN)
                        resetEditorProbe()
                    },
                    minLines = 3,
                    maxLines = 6,
                    placeholder = {
                        Text(
                            text = "-r1+s -s0+sm -At,r -f-1 --autottl 2:3-4 -n www.google.com",
                            color = palette.textMuted,
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                        )
                    },
                    textStyle = TextStyle(
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                        color = palette.textPrimary,
                        lineHeight = 16.sp,
                    ),
                    shape = RoundedCornerShape(10.dp),
                    colors = fieldColors,
                    modifier = Modifier.fillMaxWidth(),
                )

                // Domain probe profile selector (shared with Catalog tab)
                if (onTestStrategy != null) {
                    DomainProbeProfileBar(
                        profile = probeProfile,
                        customDomainsText = customDomainsText,
                        fieldColors = fieldColors,
                        enabled = !isTesting && !batchRunning,
                        onSelectProfile = {
                            if (probeProfile != it) resetEditorProbe()
                            probeProfile = it
                        },
                        onCustomDomainsChange = {
                            resetEditorProbe()
                            domainsEdited = true
                            customDomainsText = it.take(800)
                        },
                    )
                }

                if (onTestStrategy != null && observedLink == null) {
                    Text(stringResource(R.string.net_offline), color = palette.textMuted, fontSize = 12.sp)
                }

                // Utility pills: Paste / Copy / Clear / Test
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    MirrlyOutlinePill(
                        label = stringResource(R.string.studio_paste),
                        active = false,
                        onClick = {
                            val clip = context.pasteEditorText()?.trim() ?: return@MirrlyOutlinePill
                            if (clip.length > DpiStrategyCatalog.MAX_STRATEGY_ARGS_LEN) {
                                android.widget.Toast.makeText(
                                    context, R.string.studio_paste_too_long, android.widget.Toast.LENGTH_SHORT,
                                ).show()
                            } else {
                                draftArgs = clip
                                resetEditorProbe()
                            }
                        },
                    )
                    MirrlyOutlinePill(
                        label = stringResource(R.string.studio_copy),
                        active = false,
                        enabled = draftArgs.isNotBlank(),
                        onClick = { onCopyText("VelaMirel Strategy", draftArgs.trim()) },
                    )
                    MirrlyOutlinePill(
                        label = stringResource(R.string.action_clear_logs),
                        active = false,
                        enabled = draftArgs.isNotBlank() || draftName.isNotBlank(),
                        onClick = {
                            draftArgs = ""
                            draftName = ""
                            resetEditorProbe()
                        },
                    )
                    if (onTestStrategy != null) {
                        MirrlyOutlinePill(
                            label = stringResource(
                                if (isTesting) R.string.studio_testing else R.string.studio_test,
                            ),
                            active = isTesting || probeStatus == BatchTestStatus.OK_PQ || probeStatus == BatchTestStatus.OK_TLS,
                            enabled = observedLink != null && canApplyDraft && !isTesting && !batchRunning,
                            onClick = {
                                if (!canCommitDraft() || !currentProbeInputs() || singleProbe.running || batchRunning) {
                                    return@MirrlyOutlinePill
                                }
                                singleTestJob?.cancel()
                                val mySingleId = singleProbe.start()
                                val domainsSnapshot = activeDomains
                                val saveCustom = probeProfile == StrategyProbeProfile.CUSTOM
                                val customRawToSave = customDomainsText
                                val probeTimeoutMs = if (domainsSnapshot.isEmpty()) {
                                    SINGLE_PROBE_TIMEOUT_MS
                                } else {
                                    SINGLE_MULTI_DOMAIN_TIMEOUT_MS
                                }
                                editorDetailsExpanded = false
                                singleTestJob = scope.launch {
                                    try {
                                        if (saveCustom) {
                                            withContext(Dispatchers.IO) {
                                                RemoteStrategyCatalog.saveCustomProbeDomains(context, customRawToSave)
                                            }
                                        }
                                        if (!stillOnProbeLink()) return@launch
                                        val res = studioProbeOrNull {
                                            onTestStrategy(normalizedDraft, probeTimeoutMs, domainsSnapshot)
                                        }
                                        if (stillOnProbeLink() && singleProbe.complete(mySingleId, res)) {
                                            if ((res?.domains?.size ?: 0) > 0) {
                                                editorDetailsExpanded = true
                                            }
                                        }
                                    } finally {
                                        if (singleProbe.finish(mySingleId)) {
                                            singleTestJob = null
                                        }
                                    }
                                }
                            },
                        )
                    }
                }

                if (normalizedDraft.isNotBlank()) {
                    StrategyInspectionSummary(inspection, inspectionFinished)
                }

                // Live canary test result banner with expandable per-domain details
                probeResult?.let { res ->
                    val kb = (res.bodyBytes / 1024L).coerceAtLeast(0L)
                    val ratioSuffix = if (res.domainsTotal > 0) {
                        val pct = (res.domainsPassed * 100) / res.domainsTotal
                        " · ${res.domainsPassed}/${res.domainsTotal} ($pct%)"
                    } else {
                        ""
                    }
                    val text = if (tlsOnly && res.domainsTotal > 0) {
                        stringResource(R.string.studio_tls_probe_count, res.domainsPassed, maxOf(activeDomains.size, res.domainsTotal))
                    } else if (res.ok) {
                        val pqTag = if (res.pqTlsOk) "PQ-TLS" else "TLS"
                        stringResource(R.string.studio_test_ok, pqTag, res.handshakeMs, kb) + ratioSuffix
                    } else {
                        stringResource(
                            R.string.studio_test_fail,
                            res.error.ifBlank { "blocked" },
                        ) + ratioSuffix
                    }
                    val bannerColor = when (probeStatus) {
                        BatchTestStatus.PARTIAL -> palette.warning
                        BatchTestStatus.FAILED -> palette.danger
                        else -> palette.primary
                    }
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = bannerColor.copy(alpha = 0.12f),
                        border = BorderStroke(1.dp, bannerColor.copy(alpha = 0.45f)),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 10.dp, vertical = 7.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Text(
                                    text = text,
                                    color = bannerColor,
                                    fontSize = 11.5.sp,
                                    fontFamily = FontFamily.Monospace,
                                    modifier = Modifier.weight(1f),
                                )
                                if (res.domains.isNotEmpty()) {
                                    Text(
                                        text = if (editorDetailsExpanded) {
                                            stringResource(R.string.studio_details_hide) + " ▴"
                                        } else {
                                            stringResource(
                                                R.string.studio_details_show,
                                                res.domainsPassed,
                                                res.domainsTotal,
                                            ) + " ▾"
                                        },
                                        color = palette.textPrimary,
                                        fontSize = 10.5.sp,
                                        fontWeight = FontWeight.Medium,
                                        modifier = Modifier.springPress {
                                            editorDetailsExpanded = !editorDetailsExpanded
                                        },
                                    )
                                }
                            }
                            AnimatedVisibility(visible = editorDetailsExpanded && res.domains.isNotEmpty()) {
                                DomainProbeDetailsBlock(
                                    domains = res.domains,
                                    onCopyReport = {
                                        val report = RemoteStrategyCatalog.formatDomainProbeReport(
                                            strategyName = DpiStrategyCatalog.sanitizeName(draftName).ifBlank { "Custom" },
                                            args = normalizedDraft,
                                            res = res,
                                        )
                                        onCopyText("VelaMirel Probe Report", report)
                                    },
                                )
                            }
                        }
                    }
                }

                // Categorized ByeDPI / Flowseal prefix palette
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    for (cat in DpiSnippetCategory.entries) {
                        MirrlyOutlinePill(
                            label = stringResource(categoryLabelRes(cat)),
                            active = selectedCategory == cat,
                            onClick = { selectedCategory = cat },
                        )
                    }
                    MirrlyOutlinePill(
                        label = stringResource(R.string.studio_help_toggle),
                        active = showFlagHelp,
                        onClick = { showFlagHelp = !showFlagHelp },
                    )
                }

                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    for (chip in categoryChips) {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = palette.bg,
                            border = BorderStroke(1.dp, palette.border),
                            modifier = Modifier.springPress {
                                draftArgs = DpiStrategyCatalog.insertSnippetSmart(draftArgs, chip)
                                resetEditorProbe()
                            },
                        ) {
                            Text(
                                text = chip.label,
                                color = palette.textPrimary,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp),
                            )
                        }
                    }
                }

                AnimatedVisibility(visible = showFlagHelp) {
                    MirrlyGroupCard {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            for (chip in categoryChips) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Text(
                                        text = chip.token,
                                        color = palette.primary,
                                        fontSize = 10.5.sp,
                                        fontFamily = FontFamily.Monospace,
                                        maxLines = 1,
                                        modifier = Modifier.width(120.dp),
                                    )
                                    Text(
                                        text = if (isRu) chip.hintRu else chip.hintEn,
                                        color = palette.textMuted,
                                        fontSize = 10.5.sp,
                                        lineHeight = 14.sp,
                                        modifier = Modifier.weight(1f),
                                    )
                                }
                            }
                        }
                    }
                }

                // Apply & Save actions
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    MirrlyOutlinePill(
                        label = stringResource(R.string.studio_save),
                        active = false,
                        enabled = canApplyDraft,
                        onClick = {
                            if (!canCommitDraft()) return@MirrlyOutlinePill
                            val cleanName = DpiStrategyCatalog.sanitizeName(draftName)
                                .ifBlank { "Custom ${tuning.savedDpiStrategies.size + 1}" }
                            val existingIdx = tuning.savedDpiStrategies.indexOfFirst {
                                it.name.equals(cleanName, ignoreCase = true)
                            }
                            val updatedList = tuning.savedDpiStrategies.toMutableList()
                            if (existingIdx >= 0) {
                                val old = updatedList[existingIdx]
                                updatedList[existingIdx] = old.copy(name = cleanName, args = normalizedDraft)
                            } else {
                                updatedList.add(
                                    0,
                                    SavedDpiStrategy(
                                        id = "s_${System.currentTimeMillis()}",
                                        name = cleanName,
                                        args = normalizedDraft,
                                    ),
                                )
                            }
                            onSaveTuning(
                                tuning.copy(
                                    savedDpiStrategies = updatedList.take(DpiStrategyCatalog.MAX_SAVED_STRATEGIES),
                                )
                            )
                        },
                    )
                    MirrlyOutlinePill(
                        label = stringResource(R.string.studio_apply),
                        active = canApplyDraft,
                        enabled = canApplyDraft,
                        onClick = {
                            if (!canCommitDraft()) return@MirrlyOutlinePill
                            val cleanName = DpiStrategyCatalog.sanitizeName(draftName)
                                .ifBlank { "Custom" }
                            onSaveTuning(
                                copyWithSlotStrategy(
                                    base = tuning,
                                    args = normalizedDraft,
                                    name = cleanName,
                                    active = true,
                                )
                            )
                            onDismiss()
                        },
                    )
                }
            }

            // Saved user strategies
            if (tuning.savedDpiStrategies.isNotEmpty()) {
                MirrlyGroupHeader(title = stringResource(R.string.studio_saved_header))
                MirrlyGroupCard {
                    tuning.savedDpiStrategies.forEachIndexed { idx, item ->
                        if (idx > 0) MirrlyHairlineDivider()
                        val isActive = slotManualActive && slotCustomArgs == item.args
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = item.name,
                                    color = if (isActive) palette.primary else palette.textPrimary,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = item.args,
                                    color = palette.textMuted,
                                    fontSize = 10.5.sp,
                                    fontFamily = FontFamily.Monospace,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            MirrlyOutlinePill(
                                label = stringResource(R.string.studio_use),
                                active = false,
                                onClick = {
                                    if (!drafts.replace(editingMobileSlot, item.name, item.args)) return@MirrlyOutlinePill
                                    resetEditorProbe()
                                    scope.launch { studioScroll.scrollTo(0) }
                                },
                            )
                            Spacer(Modifier.width(4.dp))
                            Surface(
                                shape = RoundedCornerShape(8.dp),
                                color = palette.bg,
                                border = BorderStroke(1.dp, palette.border),
                                modifier = Modifier.springPress {
                                    onSaveTuning(
                                        tuning.copy(
                                            savedDpiStrategies = tuning.savedDpiStrategies.filterNot { it.id == item.id },
                                        )
                                    )
                                },
                            ) {
                                Text(
                                    text = "✕",
                                    color = palette.danger,
                                    fontSize = 12.sp,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp),
                                )
                            }
                        }
                    }
                }
            }

            // Curated templates
            MirrlyGroupHeader(title = stringResource(R.string.studio_templates_header))
            MirrlyGroupCard {
                DpiStrategyCatalog.BUILT_IN_TEMPLATES.forEachIndexed { idx, tpl ->
                    if (idx > 0) MirrlyHairlineDivider()
                    val tName = if (isRu) tpl.nameRu else tpl.nameEn
                    val tDesc = if (isRu) tpl.descRu else tpl.descEn
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .springPress {
                                if (drafts.replace(editingMobileSlot, tName, tpl.args)) resetEditorProbe()
                            }
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = tName,
                                color = palette.textPrimary,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Medium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = tDesc,
                                color = palette.textMuted,
                                fontSize = 11.sp,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        Spacer(Modifier.width(6.dp))
                        MirrlyOutlinePill(
                            label = stringResource(R.string.studio_use),
                            active = false,
                            onClick = {
                                if (drafts.replace(editingMobileSlot, tName, tpl.args)) resetEditorProbe()
                            },
                        )
                    }
                }
            }
            } else {
                // Catalog Tab: Remote ByeByeDPI strategy list + live parallel batch tester
                val testedCount = sortedBatchItems.count {
                    it.status == BatchTestStatus.OK_PQ ||
                        it.status == BatchTestStatus.OK_TLS ||
                        it.status == BatchTestStatus.PARTIAL ||
                        it.status == BatchTestStatus.FAILED
                }
                val pqCount = sortedBatchItems.count { it.status == BatchTestStatus.OK_PQ }
                val okCount = sortedBatchItems.count {
                    it.status == BatchTestStatus.OK_PQ || it.status == BatchTestStatus.OK_TLS
                }

                OutlinedTextField(
                    value = customCatalogUrl,
                    enabled = catalogSourceReady && !catalogLoading,
                    onValueChange = {
                        customCatalogUrl = it.take(300)
                        catalogError = null
                    },
                    singleLine = true,
                    placeholder = {
                        Text(
                            text = stringResource(R.string.studio_catalog_url_hint),
                            color = palette.textMuted,
                            fontSize = 11.5.sp,
                        )
                    },
                    textStyle = TextStyle(
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                        color = palette.textPrimary,
                    ),
                    shape = RoundedCornerShape(10.dp),
                    colors = fieldColors,
                    modifier = Modifier.fillMaxWidth(),
                )

                if (onTestStrategy != null) {
                    DomainProbeProfileBar(
                        profile = probeProfile,
                        customDomainsText = customDomainsText,
                        fieldColors = fieldColors,
                        enabled = !isTesting && !batchRunning,
                        onSelectProfile = {
                            if (probeProfile != it) resetEditorProbe()
                            probeProfile = it
                        },
                        onCustomDomainsChange = {
                            resetEditorProbe()
                            domainsEdited = true
                            customDomainsText = it.take(800)
                        },
                    )
                }

                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    MirrlyOutlinePill(
                        label = stringResource(
                            if (catalogLoading) R.string.studio_catalog_loading else R.string.studio_catalog_refresh,
                        ),
                        active = catalogLoading,
                        enabled = catalogSourceReady && !catalogLoading,
                        onClick = { launchCatalogRefresh() },
                    )
                    if (onTestStrategy != null) {
                        MirrlyOutlinePill(
                            label = stringResource(R.string.studio_catalog_fast_test),
                            active = false,
                            enabled = observedLink != null && catalogEntries.isNotEmpty() && !batchRunning && !catalogLoading,
                            onClick = { launchBatchTest(FAST_TEST_PQ_TARGET) },
                        )
                        MirrlyOutlinePill(
                            label = stringResource(R.string.studio_catalog_full_test),
                            active = false,
                            enabled = observedLink != null && catalogEntries.isNotEmpty() && !batchRunning && !catalogLoading,
                            onClick = { launchBatchTest(null) },
                        )
                    }
                    if (batchRunning) {
                        MirrlyOutlinePill(
                            label = stringResource(R.string.studio_catalog_stop),
                            active = true,
                            onClick = { stopBatchTest() },
                        )
                    }
                }

                if (onTestStrategy != null && observedLink == null) {
                    Text(stringResource(R.string.net_offline), color = palette.textMuted, fontSize = 12.sp)
                }
                catalog.snapshot?.let { snap ->
                    Text(
                        text = stringResource(
                            R.string.studio_catalog_meta,
                            snap.sourceLabel,
                            snap.entries.size,
                        ),
                        color = palette.textMuted,
                        fontSize = 11.5.sp,
                    )
                    if (catalog.recovered) {
                        Text(
                            text = stringResource(R.string.studio_catalog_recovered),
                            color = palette.textMuted,
                            fontSize = 12.sp,
                        )
                    }
                    if (!catalog.matches(customCatalogUrl)) {
                        Text(
                            text = stringResource(R.string.studio_catalog_different),
                            color = palette.textMuted,
                            fontSize = 12.sp,
                        )
                    }
                }

                catalogError?.let { err ->
                    Text(
                        text = stringResource(err),
                        color = palette.danger,
                        fontSize = 11.5.sp,
                        lineHeight = 15.sp,
                    )
                }

                if (batchRunning || testedCount > 0) {
                    Text(
                        text = stringResource(
                            R.string.studio_catalog_progress,
                            testedCount,
                            catalogEntries.size,
                            okCount,
                            pqCount,
                        ),
                        color = if (pqCount > 0) palette.primary else palette.textMuted,
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.Medium,
                    )
                }

                if (batchRunning && catalogEntries.isNotEmpty()) {
                    LinearProgressIndicator(
                        progress = { testedCount.toFloat() / catalogEntries.size.coerceAtLeast(1).toFloat() },
                        color = palette.primary,
                        trackColor = palette.border,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(2.dp),
                    )
                }

                if (catalogEntries.isEmpty() && !catalogLoading) {
                    Text(
                        text = stringResource(R.string.studio_catalog_empty),
                        color = palette.textMuted,
                        fontSize = 12.sp,
                        lineHeight = 16.sp,
                        modifier = Modifier.padding(vertical = 8.dp),
                    )
                } else if (sortedBatchItems.isNotEmpty()) {
                    MirrlyGroupCard {
                        sortedBatchItems.forEachIndexed { idx, item ->
                            key(item.entry.id) {
                                if (idx > 0) MirrlyHairlineDivider()
                                val hasSWarning = item.entry.validation.warnings.any { it.contains("-S") }
                                val res = item.result
                                val kb = ((res?.bodyBytes ?: 0L) / 1024L).coerceAtLeast(0L)
                                val hasDomainStats = (res?.domainsTotal ?: 0) > 0
                                val pct = if (hasDomainStats && res != null) {
                                    (res.domainsPassed * 100) / res.domainsTotal
                                } else {
                                    0
                                }
                                val msLabel = if (isRu) "мс" else "ms"
                                val kbLabel = if (isRu) "КБ" else "KB"
                                val statusLabel = when (item.status) {
                                    BatchTestStatus.OK_PQ -> if (hasDomainStats && res != null) {
                                        val kbPart = if (kb > 0L) " · $kb $kbLabel" else ""
                                        "OK PQ · ${res.domainsPassed}/${res.domainsTotal} ($pct%) · ${res.handshakeMs} $msLabel$kbPart"
                                    } else {
                                        stringResource(
                                            R.string.studio_catalog_status_pq,
                                            res?.handshakeMs ?: 0,
                                            kb,
                                        )
                                    }
                                    BatchTestStatus.OK_TLS -> if (hasDomainStats && res != null) {
                                        val kbPart = if (kb > 0L) " · $kb $kbLabel" else ""
                                        "OK TLS · ${res.domainsPassed}/${res.domainsTotal} ($pct%) · ${res.handshakeMs} $msLabel$kbPart"
                                    } else {
                                        stringResource(
                                            R.string.studio_catalog_status_tls,
                                            res?.handshakeMs ?: 0,
                                            kb,
                                        )
                                    }
                                    BatchTestStatus.PARTIAL -> stringResource(
                                        R.string.studio_tls_probe_count,
                                        res?.domainsPassed ?: 0,
                                        maxOf(activeDomains.size, res?.domainsTotal ?: 0),
                                    )
                                    BatchTestStatus.TESTING -> stringResource(R.string.studio_testing)
                                    BatchTestStatus.FAILED -> {
                                        val errTxt = res?.error?.ifBlank { "err" } ?: "err"
                                        if (hasDomainStats && res != null) {
                                            "✕ ${res.domainsPassed}/${res.domainsTotal} · $errTxt"
                                        } else {
                                            "✕ $errTxt"
                                        }
                                    }
                                    BatchTestStatus.PENDING -> buildList {
                                        if (item.entry.validation.hasTlsRec) add("TLSRec")
                                        if (item.entry.validation.hasFake) add("Fake")
                                        if (item.entry.validation.hasOob) add("OOB")
                                        if (item.entry.validation.hasAnti16kb) add("16KB")
                                    }.joinToString(" · ")
                                }
                                val isExpanded = item.entry.id in expandedCatalogIds &&
                                    !res?.domains.isNullOrEmpty()
                                val statusColor = when (item.status) {
                                    BatchTestStatus.OK_PQ -> palette.primary
                                    BatchTestStatus.OK_TLS, BatchTestStatus.PARTIAL -> palette.warning
                                    BatchTestStatus.FAILED -> palette.danger
                                    BatchTestStatus.TESTING, BatchTestStatus.PENDING -> palette.textMuted
                                }
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 12.dp, vertical = 9.dp),
                                    verticalArrangement = Arrangement.spacedBy(5.dp),
                                ) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    ) {
                                        Text(
                                            text = item.entry.name,
                                            color = palette.textPrimary,
                                            fontSize = 12.sp,
                                            fontWeight = FontWeight.SemiBold,
                                        )
                                        if (hasSWarning) {
                                            Text(
                                                text = "⚠ -S",
                                                color = palette.warning,
                                                fontSize = 10.5.sp,
                                                fontFamily = FontFamily.Monospace,
                                            )
                                        }
                                        if (item.entry.validation.hasOob) {
                                            Text(
                                                text = "⚠ OOB",
                                                color = palette.warning,
                                                fontSize = 10.5.sp,
                                                fontFamily = FontFamily.Monospace,
                                            )
                                        }
                                    }
                                    if (statusLabel.isNotEmpty()) {
                                        Text(
                                            text = statusLabel,
                                            color = statusColor,
                                            fontSize = 10.5.sp,
                                            fontFamily = FontFamily.Monospace,
                                            modifier = Modifier.fillMaxWidth(),
                                        )
                                    }
                                    Text(
                                        text = item.entry.args,
                                        color = palette.textMuted,
                                        fontSize = 11.sp,
                                        lineHeight = 14.sp,
                                        fontFamily = FontFamily.Monospace,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    FlowRow(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalArrangement = Arrangement.spacedBy(6.dp),
                                        horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.End),
                                    ) {
                                        if (res != null && res.domains.isNotEmpty()) {
                                            MirrlyOutlinePill(
                                                label = if (isExpanded) {
                                                    stringResource(R.string.studio_details_hide) + " ▴"
                                                } else {
                                                    stringResource(
                                                        R.string.studio_details_show,
                                                        res.domainsPassed,
                                                        res.domainsTotal,
                                                    ) + " ▾"
                                                },
                                                active = isExpanded,
                                                onClick = {
                                                    expandedCatalogIds = if (isExpanded) {
                                                        expandedCatalogIds - item.entry.id
                                                    } else {
                                                        expandedCatalogIds + item.entry.id
                                                    }
                                                },
                                            )
                                        }
                                        MirrlyOutlinePill(
                                            label = stringResource(R.string.studio_use),
                                            active = false,
                                            onClick = {
                                                val name = "ByeByeDPI ${item.entry.name}"
                                                if (!drafts.replace(editingMobileSlot, name, item.entry.args)) {
                                                    return@MirrlyOutlinePill
                                                }
                                                resetEditorProbe()
                                                editorDetailsExpanded = false
                                                studioTab = StudioModeTab.EDITOR
                                                scope.launch { studioScroll.scrollTo(0) }
                                            },
                                        )
                                    }
                                    AnimatedVisibility(visible = isExpanded) {
                                        if (res != null && res.domains.isNotEmpty()) {
                                            DomainProbeDetailsBlock(
                                                domains = res.domains,
                                                onCopyReport = {
                                                    val report = RemoteStrategyCatalog.formatDomainProbeReport(
                                                        strategyName = "ByeByeDPI ${item.entry.name}",
                                                        args = item.entry.args,
                                                        res = res,
                                                    )
                                                    onCopyText("VelaMirel Probe Report", report)
                                                },
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun StrategyInspectionSummary(
    inspection: VelaNative.DpiStrategyInspection?,
    finished: Boolean,
) {
    val palette = LocalVelaPalette.current
    val statusText = when {
        !finished -> stringResource(R.string.studio_inspection_pending)
        inspection == null -> stringResource(R.string.studio_inspection_unavailable)
        inspection.canApply -> stringResource(R.string.studio_valid_groups, inspection.groups)
        else -> stringResource(R.string.studio_invalid_syntax, inspection.error.orEmpty())
    }
    val statusColor = when {
        !finished -> palette.textMuted
        inspection?.canApply == true -> palette.primary
        else -> palette.danger
    }
    Text(statusText, color = statusColor, fontSize = 11.5.sp, fontWeight = FontWeight.Medium)
    if (inspection == null) return

    if (inspection.accepted.isNotEmpty()) {
        Text(stringResource(R.string.studio_inspection_accepted), color = palette.textPrimary, fontSize = 11.5.sp)
        Text(
            text = inspection.accepted.joinToString(" · "),
            color = palette.textMuted,
            fontSize = 11.sp,
            lineHeight = 15.sp,
            fontFamily = FontFamily.Monospace,
        )
    }
    if (inspection.inactive.isNotEmpty()) {
        Text(stringResource(R.string.studio_inspection_inactive), color = palette.warning, fontSize = 11.5.sp)
        Text(
            text = inspection.inactive.distinct().joinToString(" · "),
            color = palette.warning,
            fontSize = 11.sp,
            lineHeight = 15.sp,
            fontFamily = FontFamily.Monospace,
        )
    }
    if (inspection.effective.any { values ->
        values.any { it.startsWith("udp_fake_count = ") || it == "quic_rand = true" }
    }) {
        Text(stringResource(R.string.studio_udp_decoy_scope), color = palette.textMuted, fontSize = 11.sp)
    }
    if (inspection.httpReplacements.isNotEmpty()) {
        Text(stringResource(R.string.studio_inspection_replacements), color = palette.warning, fontSize = 11.5.sp)
        for (replacement in inspection.httpReplacements) {
            Text(
                stringResource(
                    R.string.studio_inspection_replacement,
                    replacement.group,
                    replacement.option,
                    replacement.removed.joinToString(", "),
                ),
                color = palette.warning,
                fontSize = 11.sp,
                lineHeight = 15.sp,
            )
        }
    }
    if (inspection.effective.any { it.isNotEmpty() }) {
        Text(stringResource(R.string.studio_inspection_effective), color = palette.textPrimary, fontSize = 11.5.sp)
        inspection.effective.forEachIndexed { index, values ->
            if (values.isEmpty()) return@forEachIndexed
            if (inspection.effective.size > 1) {
                Text(stringResource(R.string.studio_inspection_group, index + 1), color = palette.textMuted, fontSize = 11.sp)
            }
            Text(
                text = values.joinToString("\n"),
                color = palette.textMuted,
                fontSize = 11.sp,
                lineHeight = 15.sp,
                fontFamily = FontFamily.Monospace,
            )
        }
    }
    if (inspection.warnings.isNotEmpty()) {
        Text(stringResource(R.string.studio_inspection_warnings), color = palette.warning, fontSize = 11.5.sp)
        for (warning in inspection.warnings) {
            Text(warning, color = palette.warning, fontSize = 11.sp, lineHeight = 15.sp)
        }
    }
}

private fun categoryLabelRes(category: DpiSnippetCategory): Int = when (category) {
    DpiSnippetCategory.SPLIT -> R.string.studio_cat_split
    DpiSnippetCategory.FAKE -> R.string.studio_cat_fake
    DpiSnippetCategory.OOB_HTTP_16KB -> R.string.studio_cat_oob_http
    DpiSnippetCategory.POSITIONS -> R.string.studio_cat_positions
    DpiSnippetCategory.GROUPS_FILTERS -> R.string.studio_cat_groups
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DomainProbeProfileBar(
    profile: StrategyProbeProfile,
    customDomainsText: String,
    fieldColors: androidx.compose.material3.TextFieldColors,
    enabled: Boolean,
    onSelectProfile: (StrategyProbeProfile) -> Unit,
    onCustomDomainsChange: (String) -> Unit,
) {
    val palette = LocalVelaPalette.current
    val showCustomFallback = remember(profile, customDomainsText) {
        RemoteStrategyCatalog.usesCustomDomainFallback(profile, customDomainsText)
    }
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            MirrlyOutlinePill(
                label = stringResource(R.string.studio_profile_fast),
                active = profile == StrategyProbeProfile.FAST,
                enabled = enabled,
                onClick = { onSelectProfile(StrategyProbeProfile.FAST) },
            )
            MirrlyOutlinePill(
                label = stringResource(R.string.studio_profile_youtube),
                active = profile == StrategyProbeProfile.YOUTUBE,
                enabled = enabled,
                onClick = { onSelectProfile(StrategyProbeProfile.YOUTUBE) },
            )
            MirrlyOutlinePill(
                label = stringResource(R.string.studio_profile_github),
                active = profile == StrategyProbeProfile.GITHUB,
                enabled = enabled,
                onClick = { onSelectProfile(StrategyProbeProfile.GITHUB) },
            )
            MirrlyOutlinePill(
                label = stringResource(R.string.studio_profile_full),
                active = profile == StrategyProbeProfile.FULL,
                enabled = enabled,
                onClick = { onSelectProfile(StrategyProbeProfile.FULL) },
            )
            MirrlyOutlinePill(
                label = stringResource(R.string.studio_profile_custom),
                active = profile == StrategyProbeProfile.CUSTOM,
                enabled = enabled,
                onClick = { onSelectProfile(StrategyProbeProfile.CUSTOM) },
            )
        }
        if (profile == StrategyProbeProfile.GITHUB) {
            Text(
                text = stringResource(R.string.studio_github_probe_hint),
                color = palette.textMuted,
                fontSize = 12.sp,
                lineHeight = 16.sp,
            )
        }
        AnimatedVisibility(visible = profile == StrategyProbeProfile.CUSTOM) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                OutlinedTextField(
                    value = customDomainsText,
                    onValueChange = onCustomDomainsChange,
                    enabled = enabled,
                    minLines = 2,
                    maxLines = 4,
                    placeholder = {
                        Text(
                            text = stringResource(R.string.studio_custom_domains_hint),
                            color = palette.textMuted,
                            fontSize = 11.5.sp,
                        )
                    },
                    textStyle = TextStyle(
                        fontSize = 11.5.sp,
                        fontFamily = FontFamily.Monospace,
                        color = palette.textPrimary,
                        lineHeight = 15.sp,
                    ),
                    shape = RoundedCornerShape(10.dp),
                    colors = fieldColors,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (showCustomFallback) {
                    Text(
                        text = stringResource(R.string.studio_custom_domains_fallback),
                        color = palette.warning,
                        fontSize = 11.sp,
                        lineHeight = 14.sp,
                    )
                }
            }
        }
    }
}

@Composable
private fun DomainProbeDetailsBlock(
    domains: List<DomainProbeItem>,
    onCopyReport: () -> Unit,
) {
    val palette = LocalVelaPalette.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 4.dp),
        verticalArrangement = Arrangement.spacedBy(3.dp),
    ) {
        MirrlyHairlineDivider()
        Spacer(Modifier.height(2.dp))
        for (item in domains) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = item.host,
                    color = palette.textPrimary,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                val rightText = if (item.ok) {
                    stringResource(R.string.studio_domain_ok_ms, item.rttMs)
                } else if (item.error.isNotBlank()) {
                    stringResource(R.string.studio_domain_fail_reason, item.error)
                } else {
                    stringResource(R.string.studio_domain_fail)
                }
                Text(
                    text = rightText,
                    color = if (item.ok) palette.primary else palette.danger,
                    fontSize = 10.5.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1,
                )
            }
        }
        Spacer(Modifier.height(2.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.End,
        ) {
            MirrlyOutlinePill(
                label = stringResource(R.string.studio_copy_report),
                active = false,
                onClick = onCopyReport,
            )
        }
    }
}
