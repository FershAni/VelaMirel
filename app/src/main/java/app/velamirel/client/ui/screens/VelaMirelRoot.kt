package app.velamirel.client.ui.screens

import android.content.Intent
import android.os.Build
import android.util.DisplayMetrics
import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import androidx.compose.animation.Crossfade
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.displayCutoutPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.activity.compose.BackHandler
import app.velamirel.xraylab.Home
import app.velamirel.xraylab.Routes
import app.velamirel.xraylab.Servers
import app.velamirel.xraylab.Subscriptions
import app.velamirel.xraylab.rememberXrayHub
import app.velamirel.xraylab.Recovery
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.focus.focusRequester
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.listSaver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.MotionDurationScale
import androidx.compose.ui.draw.blur
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.graphics.drawable.toBitmap
import app.velamirel.client.BuildConfig
import app.velamirel.client.R
import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.core.AutoSetupBackupSnapshot
import app.velamirel.client.core.AutoSetupProbePlan
import app.velamirel.client.core.CustomStrategyProbeResult
import app.velamirel.client.core.DpiPreset
import app.velamirel.client.core.TunTelemetrySnapshot
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.core.NetworkTestReport
import app.velamirel.client.core.NetworkModeProbe
import app.velamirel.client.core.forNetwork
import app.velamirel.client.core.ProbeTransport
import app.velamirel.client.core.PrimaryControl
import app.velamirel.client.tg.RotationResult
import app.velamirel.client.core.ProblemAction
import app.velamirel.client.core.ProblemAnalysisReport
import app.velamirel.client.core.ProblemCode
import app.velamirel.client.core.ProblemSeverity
import app.velamirel.client.core.VelaDiagnosticsFormatter
import app.velamirel.client.core.XrayProofIssue
import app.velamirel.client.core.latestXrayProofIssue
import app.velamirel.client.core.VelaNative
import app.velamirel.client.core.VelaProblemAnalyzer
import app.velamirel.client.dpi.DpiProxyUiState
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.settings.BackupImportSummary
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.tg.TelegramProxyState
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.VelaAccentPreset
import app.velamirel.client.ui.XrayStatus
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyBottomSheet
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.MirrlyHairlineDivider
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill
import app.velamirel.client.ui.mirrly.MirrlySwitchRow
import app.velamirel.client.ui.mirrly.OrbVisualState
import app.velamirel.client.ui.mirrly.VelaMirelTheme
import app.velamirel.client.ui.mirrly.VelaStarfieldCanvas
import app.velamirel.client.ui.mirrly.adaptiveMaxWidth
import app.velamirel.client.ui.mirrly.rememberDeviceTilt
import app.velamirel.client.ui.mirrly.springPress
import app.velamirel.client.ui.mirrly.velaFocusBorder
import app.velamirel.client.update.AppUpdateState
import app.velamirel.client.update.UpdateReleaseInfo
import app.velamirel.client.vpn.OemBackgroundHelper
import app.velamirel.client.vpn.VelaVpnService
import app.velamirel.client.vpn.countInstalledVpnApps
import app.velamirel.client.warp.WarpUiState
import app.velamirel.xraylab.LabState
import app.velamirel.xraylab.LiveState
import com.mirrly.tgproxy.service.masque.MasqueNativeEngine
import java.io.File
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class VelaTab(
    @param:StringRes val labelRes: Int,
    @param:DrawableRes val iconRes: Int,
) {
    HOME(R.string.nav_home, R.drawable.ic_vela_home),
    AUTOPILOT(R.string.nav_autopilot, R.drawable.ic_vela_autopilot),
    SETTINGS(R.string.nav_settings, R.drawable.ic_vela_settings),
    SERVERS(R.string.vmh_servers, R.drawable.ic_vela_servers),
    ROUTES(R.string.vmh_routes, R.drawable.ic_vela_routes),
    SUBSCRIPTIONS(R.string.vmh_subs, R.drawable.ic_vela_dpi),
}

internal enum class HybridTarget(val title: Int) {
    WARP(R.string.vmh_warp), MIXED(R.string.vmh_xray), XRAY(R.string.vmh_only)
}

private val mainTabs = listOf(VelaTab.HOME, VelaTab.AUTOPILOT, VelaTab.SETTINGS)
private val xrayTabs = listOf(VelaTab.HOME, VelaTab.SERVERS, VelaTab.ROUTES, VelaTab.SETTINGS)

internal fun visibleHybridTarget(
    control: PrimaryControl, mode: TunnelRoutingMode, hybridActive: Boolean, requested: HybridTarget,
): HybridTarget = when {
    control.xray -> if (hybridActive) HybridTarget.MIXED else HybridTarget.XRAY
    control != PrimaryControl.VPN_OFF || mode != TunnelRoutingMode.HYBRID_WARP_SPLIT -> HybridTarget.WARP
    else -> requested
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun VelaMirelRoot(
    tuning: VelaTuningSettings,
    vpnActive: Boolean,
    labState: LabState,
    xrayHealth: LiveState,
    hybridActive: Boolean,
    tunSnap: TunTelemetrySnapshot?,
    warpState: WarpUiState,
    autopilotState: AutopilotUiState,
    dpiState: DpiProxyUiState,
    tgState: TelegramProxyState,
    strictPrivateDnsHost: String? = null,
    batteryUnrestricted: Boolean = true,
    batteryBannerDismissed: Boolean = false,
    backgroundAccess: app.velamirel.client.vpn.BackgroundAccess = app.velamirel.client.vpn.BackgroundAccess(),
    onSetBatteryReviewed: (Boolean) -> Unit = {},
    notificationsGranted: Boolean = true,
    showPermissionsOnboarding: Boolean = false,
    showBackgroundSetup: Boolean = false,
    entryNotice: VpnEntryNotice? = null,
    entryEvent: Int = 0,
    onDismissEntry: () -> Unit = {},
    onRequestVpn: () -> Unit = {},
    onStopForSwitch: (Boolean) -> Unit = {},
    autostartReviewed: Boolean = false,
    backupNotice: String?,
    customAwgNotice: String? = null,
    customAwgNoticeIsError: Boolean = false,
    onPickCustomAwgFile: () -> Unit = {},
    awgEditor: AwgConfigDraft,
    onImportCustomAwgText: () -> Unit,
    onDeleteCustomAwgConfig: () -> Unit = {},
    onCopyText: (String, String) -> Unit,
    onToggleVpn: () -> Unit,
    onSelectMode: (TunnelRoutingMode) -> Unit,
    onOpenPrivateDnsSettings: () -> Unit = {},
    onSwitchToWarpRescue: () -> Unit,
    onDismissWarpRescue: () -> Unit,
    onSetAutopilotEnabled: (Boolean) -> Unit,
    onRescanAutopilot: (switchToAutomatic: Boolean, expectedMobile: Boolean) -> Unit,
    onClearAutopilotCache: () -> Unit,
    onSelectManualPreset: (DpiPreset) -> Unit,
    onToggleTg: () -> Unit,
    onConnectTgDirect: () -> Unit,
    onAddTgPort: (Int) -> Unit,
    onCopyTgLink: () -> Unit,
    onToggleSocks5: () -> Unit,
    onSaveTuning: (VelaTuningSettings) -> Unit,
    onAddQuickTile: () -> Unit,
    onSelectTheme: (SurfaceTheme) -> Unit,
    onSelectAccent: (VelaAccentPreset) -> Unit,
    onToggleAnimations: (Boolean) -> Unit,
    onRefreshWarpKey: () -> Unit,
    onBindWarpLicense: (String, (Boolean, String?) -> Unit) -> Unit,
    onUnbindWarpLicense: ((Boolean, String?) -> Unit) -> Unit,
    onRotateTgSecret: suspend () -> RotationResult,
    onResetWarpOverrides: () -> Unit,
    onOpenBatterySettings: () -> Unit,
    onOpenOemBackgroundSettings: () -> Unit = {},
    onRequestNotifications: () -> Unit = {},
    onOpenAutostartSettings: () -> Unit = {},
    onSetAutostartReviewed: (Boolean) -> Unit = {},
    onDismissPermissionsOnboarding: () -> Unit = {},
    onOpenPermissionsWizard: () -> Unit = {},
    onDismissBatteryBanner: () -> Unit = {},
    onClearVelaCaches: () -> Unit,
    onOpenAppInfo: (String) -> Unit,
    onOpenExternalUrl: (String, String) -> Unit,
    onImportBackup: () -> Unit,
    onExportBackup: () -> Unit,
    onSaveLogFile: (String) -> Unit,
    onSaveHealthReport: (String) -> Unit = {},
    onClearLogs: suspend () -> Unit,
    onTestCustomStrategy: (suspend (String, Int, List<String>) -> CustomStrategyProbeResult?)? = null,
    onRunNetworkTest: (suspend () -> NetworkTestReport)? = null,
    onRunAutoSetupProbe: (suspend () -> AutoSetupProbePlan)? = null,
    onApplyAutoSetup: ((AutoSetupProbePlan, Boolean) -> AutoSetupBackupSnapshot?)? = null,
    onRollbackAutoSetup: ((AutoSetupBackupSnapshot) -> Unit)? = null,
    updateState: AppUpdateState = AppUpdateState.Idle,
    showWhatsNewSheet: Boolean = false,
    showUpdateSheet: Boolean = false,
    onDismissWhatsNew: () -> Unit = {},
    onOpenWhatsNew: () -> Unit = {},
    onCheckUpdates: () -> Unit = {},
    onOpenUpdateSheet: () -> Unit = {},
    onDismissUpdateSheet: () -> Unit = {},
    onDismissUpdateBanner: () -> Unit = {},
    onDownloadUpdate: (UpdateReleaseInfo) -> Unit = {},
    onInstallUpdate: (File) -> Unit = {},
    backupReview: BackupImportSummary? = null,
    onResolveBackup: (throughWarp: Boolean?) -> Unit = {},
) {
    val appContext = LocalContext.current.applicationContext
    val appearance = remember(appContext) { app.velamirel.client.ui.VelaAppearance(appContext) }
    val classic = appearance.classic
    app.velamirel.xraylab.VelaInterfaceScale(tuning.interfaceScale, tuning.largeFont) {
    VelaMirelTheme(
        surfaceTheme = tuning.surfaceTheme,
        accentPreset = tuning.accentPreset,
        classic = classic,
    ) {
        val palette = LocalVelaPalette.current
        val scope = rememberCoroutineScope()
        val batteryExemption = batteryUnrestricted.takeUnless { backgroundAccess.batteryUnavailable || backgroundAccess.confirmingBattery }
        fun saveDiagnostics(copyPreview: Boolean = false) {
            scope.launch {
                val report = withContext(Dispatchers.IO) {
                    diagnosticSection("export") {
                        buildDiagnosticsReport(
                            vpnActive, tuning, tunSnap, warpState, autopilotState, dpiState,
                            tgState, batteryExemption, fullLogHistory = !copyPreview,
                            physicalLink = NetworkModeProbe.physical(appContext)?.second,
                            batteryWarningAcknowledged = batteryBannerDismissed,
                        )
                    }
                }
                if (report != null && copyPreview) onCopyText("VelaMirel Diagnostics", report)
                else if (report != null) onSaveLogFile(report)
                else android.widget.Toast.makeText(appContext, R.string.diag_export_failed, android.widget.Toast.LENGTH_SHORT).show()
            }
        }
        var rotateOpen by remember { mutableStateOf(false) }
        var rotating by remember { mutableStateOf(false) }
        var rotationResult by remember { mutableStateOf<RotationResult?>(null) }
        if (rotateOpen) {
            val reconnect = rotationResult == RotationResult.ACTIVE && tgState.running
            MirrlyBottomSheet(true, { if (!rotating) rotateOpen = false }, stringResource(R.string.action_rotate_tg_secret), headerClose = false) {
                Text(
                    stringResource(when (rotationResult) {
                        null -> if (rotating) R.string.key_busy else R.string.key_confirm
                        RotationResult.ACTIVE -> if (reconnect) R.string.key_active else R.string.key_saved
                        RotationResult.SAVED -> R.string.key_saved
                        RotationResult.RESTORED -> R.string.key_restored
                        RotationResult.ERROR -> R.string.key_error
                    }),
                    color = palette.textPrimary, fontSize = 14.sp,
                )
                Spacer(Modifier.height(16.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (rotationResult == null) {
                        MirrlyOutlinePill(
                            label = stringResource(R.string.action_rotate_tg_secret), active = true,
                            enabled = !rotating,
                            onClick = {
                                if (!rotating) {
                                    rotating = true
                                    scope.launch {
                                        try { rotationResult = onRotateTgSecret() }
                                        finally { rotating = false }
                                    }
                                }
                            },
                        )
                    } else if (reconnect) {
                        MirrlyOutlinePill(
                            label = stringResource(R.string.action_connect_tg_full), active = true,
                            onClick = { rotateOpen = false; onConnectTgDirect() },
                        )
                    }
                    MirrlyOutlinePill(
                        label = stringResource(if (rotationResult == null) android.R.string.cancel else R.string.action_close),
                        active = false, enabled = !rotating, onClick = { rotateOpen = false },
                    )
                }
            }
        }
        var currentTab by rememberSaveable { mutableStateOf(VelaTab.HOME) }
        var focusTelegram by rememberSaveable { mutableStateOf(false) }
        val revealTelegram: () -> Unit = {
            currentTab = VelaTab.HOME
            focusTelegram = true
        }
        var proposedMode by rememberSaveable { mutableStateOf<ModeChoice?>(null) }
        var selectAfterStop by rememberSaveable { mutableStateOf<ModeChoice?>(null) }
        var showDiagnosticsSheet by rememberSaveable { mutableStateOf(false) }
        var showTgBackupPortsSheet by rememberSaveable { mutableStateOf(false) }
        var showAppFilterScreen by rememberSaveable { mutableStateOf(false) }
        var showSiteFilterSheet by rememberSaveable { mutableStateOf(false) }
        var showCustomAwgSheet by rememberSaveable { mutableStateOf(false) }
        var showNetworkTestSheet by rememberSaveable { mutableStateOf(false) }
        var showAutoSetupSheet by rememberSaveable { mutableStateOf(false) }
        var showStrategyStudioSheet by rememberSaveable { mutableStateOf(false) }
        var studioPreloadName by rememberSaveable { mutableStateOf<String?>(null) }
        var studioPreloadArgs by rememberSaveable { mutableStateOf<String?>(null) }
        var requestedSettingsSection by remember { mutableStateOf<SettingsSection?>(null) }

        LaunchedEffect(tgState.running) {
            if (!tgState.running) showTgBackupPortsSheet = false
        }

        val anySheetOpen = backupReview != null || showDiagnosticsSheet ||
            rotateOpen || proposedMode != null ||
            showTgBackupPortsSheet ||
            showAppFilterScreen ||
            showSiteFilterSheet ||
            showCustomAwgSheet ||
            showNetworkTestSheet ||
            showAutoSetupSheet ||
            showStrategyStudioSheet ||
            showWhatsNewSheet ||
            showUpdateSheet ||
            showPermissionsOnboarding
        val blurModifier = if (anySheetOpen && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            Modifier.blur(16.dp)
        } else {
            Modifier
        }

        val primaryControl = PrimaryControl.resolve(tuning.vpnMode, vpnActive, dpiState.running, labState)
        val physicalAvailable by VelaVpnService.physicalAvailable.collectAsStateWithLifecycle()
        val health = rememberHealthCheck(
            enabled = vpnActive && primaryControl == PrimaryControl.VPN_ON &&
                warpState.runtimeMode == TunnelRoutingMode.DPI_ONLY && physicalAvailable == true,
            visible = showDiagnosticsSheet,
        )
        val xrayStatus = XrayStatus.resolve(primaryControl, xrayHealth)
        var requestedHybrid by rememberSaveable { mutableStateOf(HybridTargetPreference.read(appContext)) }
        val target = visibleHybridTarget(primaryControl, warpState.mode, hybridActive, requestedHybrid)
        val mixed = target == HybridTarget.MIXED
        val hub = rememberXrayHub(target != HybridTarget.WARP, primaryControl.xray)
        val home: () -> Unit = { currentTab = VelaTab.HOME }
        val servers: () -> Unit = { currentTab = VelaTab.SERVERS }
        val routes: () -> Unit = { currentTab = VelaTab.ROUTES }
        val subscriptions: () -> Unit = { currentTab = VelaTab.SUBSCRIPTIONS }
        val diagnostics: () -> Unit = { showDiagnosticsSheet = true }
        val diagnosticsTitle = stringResource(R.string.diagnostics_title)
        // Only an unreadable catalog needs the separate recovery screen.
        val recoverCatalog = xrayLauncher(tuning.largeFont)
        val openImport = xrayLauncher(tuning.largeFont, importOnly = true)
        val addSource: () -> Unit = {
            hub?.beforeImport()
            openImport()
        }
        LaunchedEffect(entryEvent, entryNotice, primaryControl) {
            if (entryNotice != null) {
                if (primaryControl.active || primaryControl.socks) onDismissEntry()
                else {
                    requestedHybrid = HybridTarget.WARP
                    home()
                }
            }
        }
        val selectMode: (ModeChoice) -> Unit = { choice ->
            onDismissEntry()
            requestedHybrid = choice.variant
            if (choice.mode == TunnelRoutingMode.HYBRID_WARP_SPLIT) {
                HybridTargetPreference.save(appContext, choice.variant)
            }
            if (choice.variant == HybridTarget.WARP || warpState.mode != choice.mode) onSelectMode(choice.mode)
        }
        val requestMode: (ModeChoice) -> Unit = { choice ->
            val action = switchAction(primaryControl, choice)
            when {
                selectAfterStop != null || action == SwitchAction.WAIT ->
                    android.widget.Toast.makeText(appContext, R.string.entry_switch_wait, android.widget.Toast.LENGTH_SHORT).show()
                action == SwitchAction.SELECT -> selectMode(choice)
                choice == ModeChoice.from(warpState.mode, target) -> Unit
                tuning.vpnMode == "proxy" && action == SwitchAction.STOP_FIRST ->
                    android.widget.Toast.makeText(appContext, R.string.entry_select_vpn_first, android.widget.Toast.LENGTH_LONG).show()
                else -> proposedMode = choice
            }
        }
        // A stop is asynchronous. Never start or switch a different engine until the slot is free.
        LaunchedEffect(selectAfterStop, primaryControl) {
            val next = selectAfterStop ?: return@LaunchedEffect
            if (primaryControl.socks) {
                selectAfterStop = null
                android.widget.Toast.makeText(appContext, R.string.entry_select_vpn_first, android.widget.Toast.LENGTH_LONG).show()
            } else if (primaryControl == PrimaryControl.VPN_OFF) {
                selectAfterStop = null
                selectMode(next)
            } else {
                kotlinx.coroutines.delay(10_000)
                selectAfterStop = null
                android.widget.Toast.makeText(appContext, R.string.entry_switch_failed, android.widget.Toast.LENGTH_LONG).show()
            }
        }
        proposedMode?.let { choice ->
            val action = switchAction(primaryControl, choice)
            if (action == SwitchAction.SELECT || action == SwitchAction.WAIT) {
                LaunchedEffect(choice) { proposedMode = null }
            } else {
                val current = if (primaryControl.xray) target.title else
                    warpState.runtimeMode?.let { ModeChoice.from(it).label } ?: R.string.entry_switch_current
                ModeSwitchSheet(
                    current, choice, action == SwitchAction.STOP_FIRST,
                    dismiss = { proposedMode = null },
                    confirm = {
                        proposedMode = null
                        if (action == SwitchAction.STOP_FIRST) {
                            selectAfterStop = choice
                            onStopForSwitch(primaryControl.xray)
                        } else selectMode(choice)
                    },
                )
            }
        }
        LaunchedEffect(primaryControl) {
            if (!primaryControl.xray && primaryControl != PrimaryControl.VPN_OFF) requestedHybrid = HybridTarget.WARP
        }
        val hubPage = currentTab !in mainTabs
        LaunchedEffect(hubPage, hub == null) { if (hubPage && hub == null) home() }
        BackHandler(enabled = !anySheetOpen && (hubPage || (hub != null && currentTab == VelaTab.AUTOPILOT)), onBack = home)
        val openAutoSetup: () -> Unit = {
            if (primaryControl.xray) {
                android.widget.Toast.makeText(appContext, R.string.home_xray_stop_first, android.widget.Toast.LENGTH_SHORT).show()
            } else {
                showAutoSetupSheet = true
            }
        }
        val isProxyModeRoot = primaryControl.socks
        val primaryActiveRoot = primaryControl.active
        val isProbingRoot = primaryActiveRoot && autopilotState.enabled && autopilotState.snapshot.state == "probing"
        val isWarningRoot = !isProxyModeRoot && !primaryControl.xray &&
            vpnActive &&
            tuning.autopilotWarpFallback &&
            autopilotState.enabled &&
            autopilotState.snapshot.recommendWarp &&
            !autopilotState.bannerDismissed &&
            warpState.mode != TunnelRoutingMode.FULL_WARP_MASQUE &&
            warpState.mode != TunnelRoutingMode.FULL_WARP_AWG
        val rootOrbState = when {
            xrayStatus != null -> xrayStatus.orb
            !primaryActiveRoot -> OrbVisualState.IDLE
            primaryControl == PrimaryControl.VPN_ON && homeLinkLost(physicalAvailable, autopilotState) -> OrbVisualState.WARNING
            isWarningRoot -> OrbVisualState.WARNING
            isProbingRoot -> OrbVisualState.PROBING
            else -> OrbVisualState.CONNECTED
        }
        val activeIsMobile = if (vpnActive) {
            VelaVpnService.currentNetworkContext().first
        } else {
            VelaDpiProxyController.isCellularActive(LocalContext.current)
        }

        val phone = tideOnPhone()
        val tide = tideEnabled() && !(currentTab == VelaTab.HOME && primaryControl.socks)
        val motion = rememberTideMotionChoice(
            reduced = phone && !classic && scope.coroutineContext[MotionDurationScale]?.scaleFactor == 0f,
            enabled = tuning.animationsEnabled,
            onChange = onToggleAnimations,
        )
        val deviceTilt by rememberDeviceTilt(animationsEnabled = tuning.animationsEnabled && !tide)
        Box(modifier = Modifier.fillMaxSize()) {
            if (tide) {
                val sky = if (palette.isLight) Color(0xFFFFF8EB) else Color(0xFF111932)
                val backdrop = if (currentTab == VelaTab.HOME) {
                    Modifier.background(Brush.verticalGradient(listOf(sky, palette.bg)))
                } else Modifier.background(palette.bg)
                Box(Modifier.fillMaxSize().then(backdrop))
            } else VelaStarfieldCanvas(
                animationsEnabled = tuning.animationsEnabled,
                vpnActive = primaryActiveRoot,
                orbState = rootOrbState,
                tiltRollDeg = deviceTilt.rollDeg,
                tiltPitchNorm = deviceTilt.pitchNorm,
            )

            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .then(blurModifier)
                    .statusBarsPadding()
                    .navigationBarsPadding(),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .then(if (currentTab == VelaTab.HOME) Modifier else Modifier.displayCutoutPadding()),
                    contentAlignment = Alignment.TopCenter,
                ) {
                    Crossfade(
                        targetState = currentTab,
                        animationSpec = tween(if (tuning.animationsEnabled) 180 else 0),
                        label = "tabCrossfade",
                    ) { tab ->
                        when (tab) {
                            VelaTab.SERVERS -> hub?.Servers(home, subscriptions, diagnostics, diagnosticsTitle)
                            VelaTab.SUBSCRIPTIONS -> hub?.Subscriptions(home, servers, addSource, recoverCatalog, diagnostics, diagnosticsTitle)
                            VelaTab.ROUTES -> hub?.Routes(mixed, home, diagnostics, diagnosticsTitle) {
                                requestedHybrid = if (it) HybridTarget.MIXED else HybridTarget.XRAY
                                HybridTargetPreference.save(appContext, requestedHybrid)
                                home()
                            }
                            VelaTab.HOME -> HomeScreen(
                                vpnActive = vpnActive,
                                physicalAvailable = physicalAvailable,
                                batteryUnavailable = backgroundAccess.batteryUnavailable,
                                healthReport = health?.report,
                                focusTelegram = focusTelegram,
                                onTelegramFocused = { focusTelegram = false },
                                onToggleTheme = {
                                    onSelectTheme(if (tuning.surfaceTheme.isLight)
                                        VelaSettingsStore.lastDarkTheme(appContext) else SurfaceTheme.DAYLIGHT)
                                },
                                statusHints = {
                                    hub?.Recovery(labState, xrayHealth)
                                    EntryActions(
                                        notice = entryNotice.takeIf { primaryControl == PrimaryControl.VPN_OFF && hub == null },
                                        event = entryEvent,
                                        background = showBackgroundSetup,
                                        request = onRequestVpn,
                                        onOpenSetup = onOpenPermissionsWizard,
                                    )
                                },
                                tunSnap = tunSnap,
                                warpState = warpState,
                                autopilotState = autopilotState,
                                dpiState = dpiState,
                                tgState = tgState,
                                animationsEnabled = if (tide) motion.enabled else tuning.animationsEnabled,
                                showSocks5OnHome = tuning.showSocks5OnHome,
                                tiltRollDeg = deviceTilt.rollDeg,
                                primaryControl = primaryControl,
                                xrayStatus = xrayStatus,
                                hybridActive = hybridActive,
                                target = target,
                                chooseHybrid = { option ->
                                    requestMode(ModeChoice.from(TunnelRoutingMode.HYBRID_WARP_SPLIT, option))
                                },
                                xrayAction = if (hub != null && !primaryControl.active) hub.action(mixed) else null,
                                waiting = !primaryControl.active && hub?.blocked == true,
                                xrayPanel = if (hub == null) null else {
                                    { hub.Home(mixed, servers, subscriptions, routes) }
                                },
                                autopilotWarpFallback = tuning.autopilotWarpFallback,
                                tgSyncWithVpn = tuning.tgSyncWithVpn,
                                strictPrivateDnsHost = strictPrivateDnsHost,
                                batteryUnrestricted = batteryUnrestricted,
                                batteryBannerDismissed = batteryBannerDismissed || showBackgroundSetup,
                                onToggleVpn = {
                                    if (hub == null || primaryControl.active) onToggleVpn()
                                    else hub.power(mixed, addSource, subscriptions, servers, routes, recoverCatalog)
                                },
                                onSelectMode = { mode ->
                                    if (mode != TunnelRoutingMode.HYBRID_WARP_SPLIT || hub == null) {
                                        requestMode(ModeChoice.from(mode))
                                    }
                                },
                                onOpenPrivateDnsSettings = onOpenPrivateDnsSettings,
                                onOpenPermissionsWizard = onOpenPermissionsWizard,
                                onDismissBatteryBanner = onDismissBatteryBanner,
                                onOpenAutopilotTab = { currentTab = VelaTab.AUTOPILOT },
                                onSwitchToWarpRescue = onSwitchToWarpRescue,
                                onDismissWarpRescue = onDismissWarpRescue,
                                onToggleTg = onToggleTg,
                                onConnectTgDirect = onConnectTgDirect,
                                onOpenTgBackupPorts = { showTgBackupPortsSheet = true },
                                onToggleSocks5 = onToggleSocks5,
                                onOpenDiagnostics = { showDiagnosticsSheet = true },
                                onOpenNetworkTest = { showNetworkTestSheet = true },
                                onOpenAutoSetup = openAutoSetup,
                                updateState = updateState,
                                onOpenUpdateSheet = onOpenUpdateSheet,
                                onDismissUpdateBanner = onDismissUpdateBanner,
                            )
                            VelaTab.AUTOPILOT -> AutopilotScreen(
                                autopilotState = autopilotState,
                                currentMode = warpState.mode,
                                currentManualPreset = dpiState.preset,
                                engineActive = vpnActive || dpiState.running,
                                vpnActive = vpnActive,
                                autopilotWarpFallback = tuning.autopilotWarpFallback,
                                manualStrategyActive = VelaDpiProxyController.isManualCustomStrategyActive(tuning, activeIsMobile),
                                manualStrategyName = VelaDpiProxyController.effectiveStrategyName(tuning, activeIsMobile),
                                onOpenStrategyStudio = {
                                    studioPreloadName = null
                                    studioPreloadArgs = null
                                    showStrategyStudioSheet = true
                                },
                                onOpenSynthesizedInStudio = { name, args ->
                                    studioPreloadName = name
                                    studioPreloadArgs = args
                                    showStrategyStudioSheet = true
                                },
                                onCopyText = onCopyText,
                                onSetEnabled = onSetAutopilotEnabled,
                                onRescanNow = { onRescanAutopilot(false, activeIsMobile) },
                                onSwitchToAutomatic = { onRescanAutopilot(true, activeIsMobile) },
                                onClearCache = onClearAutopilotCache,
                                onSelectManualPreset = onSelectManualPreset,
                                onSwitchToWarp = onSwitchToWarpRescue,
                                onOpenNetworkTest = { showNetworkTestSheet = true },
                            )
                            VelaTab.SETTINGS -> SettingsScreen(
                                tuning = tuning,
                                onClassicAppearanceChange = appearance::setClassic,
                                xrayActive = primaryControl.xray,
                                socksActive = dpiState.running,
                                warpState = warpState,
                                backupNotice = backupNotice,
                                backgroundAccess = backgroundAccess,
                                batteryUnrestricted = batteryUnrestricted,
                                notificationsGranted = notificationsGranted,
                                autostartReviewed = autostartReviewed,
                                onSaveTuning = onSaveTuning,
                                onSelectTheme = onSelectTheme,
                                onSelectAccent = onSelectAccent,
                                onToggleAnimations = onToggleAnimations,
                                tideMotion = motion.takeUnless { classic },
                                onRefreshWarpKey = onRefreshWarpKey,
                                onBindWarpLicense = onBindWarpLicense,
                                onUnbindWarpLicense = onUnbindWarpLicense,
                                onRotateTgSecret = { rotationResult = null; rotateOpen = true },
                                onCopyTgLink = onCopyTgLink,
                                onResetWarpOverrides = onResetWarpOverrides,
                                onOpenBatterySettings = onOpenBatterySettings,
                                onOpenOemBackgroundSettings = onOpenOemBackgroundSettings,
                                onOpenPermissionsWizard = onOpenPermissionsWizard,
                                onAddQuickTile = onAddQuickTile,
                                onOpenAutopilot = { currentTab = VelaTab.AUTOPILOT },
                                onOpenStrategyStudio = {
                                    studioPreloadName = null
                                    studioPreloadArgs = null
                                    showStrategyStudioSheet = true
                                },
                                onOpenExcludedAppsPicker = { showAppFilterScreen = true },
                                onOpenSiteFilter = { showSiteFilterSheet = true },
                                onOpenCustomAwgConfig = {
                                    showCustomAwgSheet = true
                                },
                                onClearVelaCaches = onClearVelaCaches,
                                onOpenAppInfo = onOpenAppInfo,
                                onImportBackup = onImportBackup,
                                onExportBackup = onExportBackup,
                                onOpenDiagnostics = { showDiagnosticsSheet = true },
                                onSaveLogFile = { saveDiagnostics() },
                                onOpenExternalUrl = onOpenExternalUrl,
                                vpnActive = vpnActive,
                                requestedSection = requestedSettingsSection,
                                onConsumeRequestedSection = { requestedSettingsSection = null },
                                updateState = updateState,
                                onCheckUpdates = onCheckUpdates,
                                onOpenWhatsNew = onOpenWhatsNew,
                                onOpenAutoSetup = openAutoSetup,
                            )
                        }
                    }
                }

                FloatingOutlineNavDock(
                    currentTab = if (currentTab == VelaTab.SUBSCRIPTIONS) VelaTab.SERVERS else currentTab,
                    tabs = if (hub == null) mainTabs else xrayTabs,
                    onSelectTab = { currentTab = it },
                )
            }

            TelegramBackupPortsSheet(
                visible = showTgBackupPortsSheet && tgState.running,
                activePort = tgState.listenPort,
                onAddPort = onAddTgPort,
                onDismiss = { showTgBackupPortsSheet = false },
            )

            // Zero-Popup Problem Analyzer & Diagnostics Log Sheet
            MirrlyBottomSheet(
                visible = showDiagnosticsSheet,
                onDismiss = { showDiagnosticsSheet = false },
                title = stringResource(R.string.diagnostics_title),
            ) {
                var diagTab by rememberSaveable { mutableStateOf(0) }
                var logResetNonce by remember { mutableStateOf(0) }
                var clearing by remember { mutableStateOf(false) }
                var reportPreview by remember { mutableStateOf("") }
                var loaded by remember { mutableStateOf(false) }
                var analysisReport by remember { mutableStateOf<ProblemAnalysisReport?>(null) }
                var xrayIssue by remember { mutableStateOf<XrayProofIssue?>(null) }
                val oemBgKiller = OemBackgroundHelper.currentProfile().aggressiveBgKiller
                LaunchedEffect(
                    showDiagnosticsSheet,
                    diagTab,
                    logResetNonce,
                    vpnActive,
                    labState,
                    xrayHealth,
                    tuning,
                    tunSnap,
                    warpState,
                    autopilotState,
                    dpiState,
                    tgState,
                    strictPrivateDnsHost,
                    batteryExemption,
                    batteryBannerDismissed,
                ) {
                    if (!showDiagnosticsSheet) return@LaunchedEffect
                    val (analysis, report, issue) = withContext<Triple<ProblemAnalysisReport?, String?, XrayProofIssue?>>(Dispatchers.IO) {
                        val link = diagnosticSection("network") { NetworkModeProbe.physical(appContext)?.second }
                        // The log formatter runs its own analysis and gathers device information.
                        // Build it only for the journal or an explicit copy/export.
                        if (diagTab == 1) {
                            val preview = diagnosticSection("preview") {
                                buildDiagnosticsReport(
                                    vpnActive = vpnActive,
                                    tuning = tuning,
                                    tunSnap = tunSnap,
                                    warpState = warpState,
                                    autopilotState = autopilotState,
                                    dpiState = dpiState,
                                    tgState = tgState,
                                    batteryUnrestricted = batteryExemption,
                                    fullLogHistory = false,
                                    physicalLink = link,
                                    batteryWarningAcknowledged = batteryBannerDismissed,
                                )
                            }
                            return@withContext Triple(null, preview, null)
                        }
                        val logSnapshot = VelaNative.snapshotLogsForAnalysis()
                        val analyzed = diagnosticSection("analysis") {
                            val recentLogs = logSnapshot.logs
                            VelaProblemAnalyzer.analyze(
                                vpnActive = vpnActive,
                                tuning = tuning,
                                tunSnap = tunSnap,
                                warpState = warpState,
                                autopilotState = autopilotState.forNetwork(link?.networkKey),
                                physicalTransport = link?.transport,
                                physicalNetworkKey = link?.networkKey,
                                dpiState = dpiState,
                                tgState = tgState,
                                logs = recentLogs,
                                crashLogs = recentLogs,
                                strictPrivateDnsHost = strictPrivateDnsHost,
                                batteryUnrestricted = batteryExemption,
                                oemAggressiveBgKiller = oemBgKiller,
                                batteryWarningAcknowledged = batteryBannerDismissed,
                            )
                        }
                        Triple(analyzed, null, latestXrayProofIssue(
                            logSnapshot.logs, logSnapshot.processStartIndex,
                        ))
                    }
                    analysisReport = analysis
                    xrayIssue = issue
                    reportPreview = report.orEmpty()
                    loaded = true
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    MirrlyOutlinePill(
                        label = stringResource(R.string.diag_tab_analyzer),
                        active = diagTab == 0,
                        onClick = { diagTab = 0 },
                    )
                    MirrlyOutlinePill(
                        label = stringResource(R.string.diag_tab_logs),
                        active = diagTab == 1,
                        onClick = { diagTab = 1 },
                    )
                }
                Spacer(Modifier.height(10.dp))
                if (diagTab == 0) {
                    val curReport = analysisReport
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f, fill = false)
                            .heightIn(max = 330.dp)
                            .verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        if (health != null) {
                            DpiHealthCard(
                                health.report, health.running, health.failure,
                                onRun = health::start,
                                onExport = { health.export(onSaveHealthReport) },
                                traffic = tunSnap?.takeIf { it.running },
                            )
                        }
                        xrayIssue?.let { issue ->
                            MirrlyGroupCard {
                                Column(Modifier.fillMaxWidth().padding(14.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(stringResource(R.string.diag_xray_proof_title),
                                        color = palette.primary, fontSize = 13.5.sp,
                                        fontWeight = FontWeight.SemiBold)
                                    val detail = when (issue) {
                                        XrayProofIssue.DnsTimeout -> stringResource(R.string.diag_xray_dns_timeout_desc)
                                        XrayProofIssue.DownloadContent -> stringResource(R.string.diag_xray_download_content)
                                        XrayProofIssue.DownloadTimeout -> stringResource(R.string.diag_xray_download_timeout)
                                        is XrayProofIssue.DownloadHttp ->
                                            stringResource(R.string.diag_xray_download_http, issue.status)
                                    }
                                    Text(detail,
                                        color = palette.textMuted, fontSize = 12.sp, lineHeight = 16.5.sp)
                                }
                            }
                        }
                        if (curReport == null) {
                            MirrlyGroupCard {
                                Text(
                                    text = stringResource(if (loaded) R.string.diag_unavailable else R.string.diag_analyzing),
                                    color = palette.textMuted,
                                    fontSize = 13.sp,
                                    modifier = Modifier.padding(14.dp),
                                )
                            }
                        } else {
                            curReport.findings.forEach { finding ->
                                val accentColor = when (finding.severity) {
                                    ProblemSeverity.ERROR, ProblemSeverity.WARNING -> palette.warning
                                    ProblemSeverity.INFO, ProblemSeverity.OK -> palette.primary
                                }
                                val (titleRes, descRes) = problemTexts(finding.code)
                                val titleText = when (finding.code) {
                                    ProblemCode.STRICT_PRIVATE_DNS,
                                    ProblemCode.APP_WHITELIST_ACTIVE,
                                    ProblemCode.RECENT_APP_CRASHES -> stringResource(titleRes, finding.detail)
                                    else -> stringResource(titleRes)
                                }
                                MirrlyGroupCard {
                                    Column(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(horizontal = 14.dp, vertical = 11.dp),
                                        verticalArrangement = Arrangement.spacedBy(6.dp),
                                    ) {
                                        Text(
                                            text = titleText,
                                            color = accentColor,
                                            fontSize = 13.5.sp,
                                            fontWeight = FontWeight.SemiBold,
                                        )
                                        Text(
                                            text = stringResource(descRes),
                                            color = palette.textMuted,
                                            fontSize = 12.sp,
                                            lineHeight = 16.5.sp,
                                        )
                                        if (finding.action != ProblemAction.NONE &&
                                            (finding.action != ProblemAction.RUN_NETWORK_TEST || onRunNetworkTest != null)
                                        ) {
                                            FlowRow(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                                                verticalArrangement = Arrangement.spacedBy(6.dp),
                                            ) {
                                                if (finding.action == ProblemAction.OPEN_TG_SETTINGS) {
                                                    MirrlyOutlinePill(
                                                        label = stringResource(
                                                            if (tgState.running) R.string.diag_action_proxy_port
                                                            else R.string.diag_action_proxy_home,
                                                        ),
                                                        modifier = Modifier.focusProperties { canFocus = true },
                                                        active = true,
                                                        accentColor = accentColor,
                                                        onClick = {
                                                            showDiagnosticsSheet = false
                                                            revealTelegram()
                                                        },
                                                    )
                                                }
                                                MirrlyOutlinePill(
                                                    label = stringResource(problemActionLabelRes(finding.action)),
                                                    active = finding.action != ProblemAction.OPEN_TG_SETTINGS,
                                                    accentColor = accentColor,
                                                    onClick = {
                                                        when (finding.action) {
                                                            ProblemAction.OPEN_PERMISSIONS_WIZARD -> {
                                                                showDiagnosticsSheet = false
                                                                onOpenPermissionsWizard()
                                                            }
                                                            ProblemAction.OPEN_PRIVATE_DNS -> onOpenPrivateDnsSettings()
                                                            ProblemAction.ENABLE_AUTOPILOT -> onSetAutopilotEnabled(true)
                                                            ProblemAction.OPEN_WARP_SETTINGS -> {
                                                                showDiagnosticsSheet = false
                                                                requestedSettingsSection = SettingsSection.WARP_TUNNELS
                                                                currentTab = VelaTab.SETTINGS
                                                            }
                                                            ProblemAction.OPEN_TG_SETTINGS -> {
                                                                showDiagnosticsSheet = false
                                                                requestedSettingsSection = SettingsSection.TELEGRAM_MIRRLY
                                                                currentTab = VelaTab.SETTINGS
                                                            }
                                                            ProblemAction.RUN_NETWORK_TEST -> {
                                                                showDiagnosticsSheet = false
                                                                showNetworkTestSheet = true
                                                            }
                                                            ProblemAction.OPEN_APP_FILTER -> {
                                                                showDiagnosticsSheet = false
                                                                showAppFilterScreen = true
                                                            }
                                                            ProblemAction.NONE -> Unit
                                                        }
                                                    },
                                                )
                                                if (finding.code == ProblemCode.BATTERY_RESTRICTED) {
                                                    MirrlyOutlinePill(
                                                        label = stringResource(R.string.battery_banner_hide),
                                                        active = false,
                                                        onClick = onDismissBatteryBanner,
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        AppCacheCard(onClearNetworkCache = onClearVelaCaches)
                    }
                } else {
                    MirrlyGroupCard(Modifier.weight(1f, fill = false)) {
                        val placeholder = stringResource(if (loaded) R.string.diag_unavailable else R.string.diag_analyzing)
                        val lines = remember(reportPreview, placeholder) {
                            reportPreview.ifBlank { placeholder }.lineSequence().flatMap { line ->
                                if (line.length <= 1024) sequenceOf(line) else line.chunked(1024).asSequence()
                            }.toList()
                        }
                        androidx.compose.foundation.lazy.LazyColumn(
                            Modifier.fillMaxWidth().height(260.dp).padding(14.dp),
                        ) {
                            items(lines.size) { index ->
                                Text(
                                    text = lines[index], color = palette.textMuted, fontSize = 11.5.sp,
                                    fontFamily = FontFamily.Monospace, lineHeight = 16.sp,
                                )
                            }
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    if (diagTab == 1) {
                        DiagnosticCleanupButton(DiagnosticCleanup.LOGS, enabled = !clearing) {
                            if (!clearing) {
                                clearing = true
                                scope.launch {
                                    try {
                                        onClearLogs()
                                        reportPreview = ""
                                        analysisReport = null
                                        xrayIssue = null
                                        loaded = false
                                        logResetNonce++
                                    } finally { clearing = false }
                                }
                            }
                        }
                    }
                    MirrlyOutlinePill(
                        label = stringResource(R.string.action_copy_diagnostics),
                        active = false,
                        enabled = !clearing && (diagTab == 0 || reportPreview.isNotBlank()),
                        onClick = {
                            if (diagTab == 0) saveDiagnostics(copyPreview = true)
                            else onCopyText("VelaMirel Diagnostics", reportPreview)
                            showDiagnosticsSheet = false
                        },
                    )
                    MirrlyOutlinePill(
                        label = stringResource(R.string.diag_to_file),
                        active = true,
                        enabled = !clearing,
                        onClick = {
                            saveDiagnostics()
                            showDiagnosticsSheet = false
                        },
                    )
                }
            }

            AppFilterScreen(
                visible = showAppFilterScreen,
                initialMode = tuning.appListType,
                initialBypassRu = tuning.bypassRuApps,
                initialSelected = tuning.excludedPackages,
                onDismiss = { showAppFilterScreen = false },
                onApply = { nextMode, nextBypassRu, chosen ->
                    onSaveTuning(
                        tuning.copy(
                            appListType = nextMode,
                            bypassRuApps = nextBypassRu,
                            excludedPackages = chosen,
                        )
                    )
                    showAppFilterScreen = false
                },
            )

            // ByeDPI / ByeByeDPI Clean-Room Manual Strategy Studio Sheet
            DpiStrategyStudioSheet(
                visible = showStrategyStudioSheet,
                tuning = tuning,
                initialDraftName = studioPreloadName,
                initialDraftArgs = studioPreloadArgs,
                initialIsMobile = activeIsMobile,
                onTestStrategy = onTestCustomStrategy,
                onDismiss = {
                    showStrategyStudioSheet = false
                    studioPreloadName = null
                    studioPreloadArgs = null
                },
                onCopyText = onCopyText,
                onSaveTuning = onSaveTuning,
            )

            // First-run background, autostart & notifications permissions wizard
            PermissionsOnboardingSheet(
                visible = showPermissionsOnboarding,
                notificationsGranted = notificationsGranted,
                batteryUnrestricted = batteryUnrestricted,
                autostartReviewed = autostartReviewed,
                onRequestNotifications = onRequestNotifications,
                onOpenBatterySettings = onOpenBatterySettings,
                onOpenAutostartSettings = onOpenAutostartSettings,
                onSetAutostartReviewed = onSetAutostartReviewed,
                backgroundAccess = backgroundAccess,
                onSetBatteryReviewed = onSetBatteryReviewed,
                onOpenOemBackgroundSettings = onOpenOemBackgroundSettings,
                onDismiss = onDismissPermissionsOnboarding,
            )

            // 2-way per-domain Site Filter (via WARP / direct bypass)
            SiteFilterSheet(
                visible = showSiteFilterSheet,
                initialWarpDomainsCsv = tuning.customSplitDomains,
                initialBypassDomainsCsv = tuning.customBypassDomains,
                onDismiss = { showSiteFilterSheet = false },
                onApply = { warpCsv, bypassCsv ->
                    onSaveTuning(
                        tuning.copy(
                            customSplitDomains = warpCsv,
                            customBypassDomains = bypassCsv,
                        )
                    )
                    showSiteFilterSheet = false
                },
            )

            if (backupReview != null) {
                MirrlyBottomSheet(
                    visible = true,
                    onDismiss = { onResolveBackup(null) },
                    title = stringResource(R.string.action_import_backup),
                ) {
                    Column(
                        Modifier.fillMaxWidth().weight(1f, fill = false).verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        val blocked = backupReview.blockedBy
                        when {
                            backupReview.needsAwgFile -> Text(stringResource(R.string.backup_needs_awg), color = palette.textPrimary)
                            blocked != null -> {
                                Text(stringResource(R.string.site_direct_parent, blocked.parent, blocked.child), color = palette.warning)
                                Text(stringResource(R.string.backup_direct_parent), color = palette.textPrimary)
                            }
                            else -> Text(stringResource(R.string.backup_conflict), color = palette.textPrimary)
                        }
                        if (!backupReview.needsAwgFile && backupReview.conflictingSites.isNotEmpty()) {
                            Text(backupReview.conflictingSites.joinToString(", "), color = palette.textMuted)
                        }
                    }
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier.padding(top = 12.dp),
                    ) {
                        if (backupReview.needsAwgFile) {
                            MirrlyOutlinePill(stringResource(R.string.custom_awg_title), true, {
                                onResolveBackup(null)
                                showCustomAwgSheet = true
                            })
                        } else if (backupReview.blockedBy != null) {
                            MirrlyOutlinePill(stringResource(R.string.site_filter_title), true, {
                                onResolveBackup(null)
                                showSiteFilterSheet = true
                            })
                        } else {
                            MirrlyOutlinePill(stringResource(R.string.site_filter_tab_warp), false, { onResolveBackup(true) })
                            MirrlyOutlinePill(stringResource(R.string.site_filter_tab_bypass), false, { onResolveBackup(false) })
                        }
                        MirrlyOutlinePill(stringResource(android.R.string.cancel), false, { onResolveBackup(null) })
                    }
                }
            }

            // Custom WARP / AmneziaWG (.conf) import sheet
            CustomAwgConfigSheet(
                visible = showCustomAwgSheet,
                draft = awgEditor,
                tuning = tuning,
                summary = warpState.customAwgSummary,
                noticeText = customAwgNotice,
                noticeIsError = customAwgNoticeIsError,
                onDismiss = { showCustomAwgSheet = false },
                onPickConfFile = onPickCustomAwgFile,
                onImportConfText = onImportCustomAwgText,
                onToggleEnabled = { enabled ->
                    onSaveTuning(tuning.copy(customAwgConfigEnabled = enabled))
                },
                onToggleFallbackCf = { enabled ->
                    onSaveTuning(tuning.copy(customAwgFallbackCfEndpoints = enabled))
                },
                onDeleteConfig = onDeleteCustomAwgConfig,
            )

            // 1-tap parallel network probe (DPI / AWG UDP / MASQUE TLS)
            if (onRunNetworkTest != null) {
                NetworkTestSheet(
                    visible = showNetworkTestSheet,
                    onRunTest = onRunNetworkTest,
                    onDismiss = { showNetworkTestSheet = false },
                )
            }

            // Beta one-tap Auto-Setup wizard with reversible snapshot
            if (onRunAutoSetupProbe != null && onApplyAutoSetup != null && onRollbackAutoSetup != null) {
                AutoSetupSheet(
                    visible = showAutoSetupSheet,
                    tgRunning = tgState.running,
                    vpnActive = vpnActive,
                    tgSyncWithVpn = tuning.tgSyncWithVpn,
                    onRunProbe = onRunAutoSetupProbe,
                    onApplyPlan = onApplyAutoSetup,
                    onRollback = onRollbackAutoSetup,
                    onConnectTgDirect = onConnectTgDirect,
                    onOpenPrivateDnsSettings = onOpenPrivateDnsSettings,
                    onOpenBatterySettings = onOpenBatterySettings,
                    onOpenAppFilter = {
                        showAutoSetupSheet = false
                        showAppFilterScreen = true
                    },
                    onDismiss = { showAutoSetupSheet = false },
                )
            }

            // What's New changelog with direct Settings section links & opt-out toggle
            WhatsNewSheet(
                visible = showWhatsNewSheet,
                showOnUpdate = tuning.showWhatsNewOnUpdate,
                onToggleShowOnUpdate = { checked ->
                    onSaveTuning(tuning.copy(showWhatsNewOnUpdate = checked))
                },
                onOpenSection = { section ->
                    onDismissWhatsNew()
                    requestedSettingsSection = section
                    currentTab = VelaTab.SETTINGS
                },
                onDismiss = onDismissWhatsNew,
            )

            // In-app GitHub Releases updater sheet
            AppUpdateSheet(
                visible = showUpdateSheet,
                state = updateState,
                onDismiss = onDismissUpdateSheet,
                onCheckAgain = onCheckUpdates,
                onDownload = onDownloadUpdate,
                onInstall = onInstallUpdate,
                onOpenGitHub = { url -> onOpenExternalUrl("GitHub Release", url) },
            )
        }
    }
    }
}

@Composable
private fun FloatingOutlineNavDock(
    currentTab: VelaTab,
    tabs: List<VelaTab>,
    onSelectTab: (VelaTab) -> Unit,
) {
    val palette = LocalVelaPalette.current
    val dockShape = RoundedCornerShape(20.dp)
    val config = androidx.compose.ui.platform.LocalConfiguration.current
    val short = tideOnPhone() && config.screenWidthDp > config.screenHeightDp && config.screenHeightDp < 540
    val dockPadding = if (short) 2.dp else 6.dp

    Surface(
        shape = dockShape,
        color = palette.sheetSurface,
        border = BorderStroke(1.dp, palette.border),
        modifier = Modifier
            .displayCutoutPadding()
            .adaptiveMaxWidth(if (config.screenWidthDp >= 600) 760.dp else 480.dp)
            .fillMaxWidth()
            .padding(horizontal = 10.dp, vertical = dockPadding),
    ) {
        androidx.compose.foundation.layout.BoxWithConstraints(Modifier.fillMaxWidth()) {
            val titles = tabs.map { stringResource(it.labelRes) }
            val density = LocalDensity.current
            val measurer = androidx.compose.ui.text.rememberTextMeasurer(cacheSize = 24)
            val style = androidx.compose.material3.LocalTextStyle.current.copy(
                fontWeight = FontWeight.SemiBold, letterSpacing = 0.sp,
            )
            val scroll = rememberScrollState()
            val width = constraints.maxWidth
            val (labelSize, widths) = remember(width, density, titles, style, measurer) {
                with(density) {
                    // Measure all translations in the heavier, selected weight before distributing space.
                    val available = width - 6.dp.roundToPx() * 2 - 4.dp.roundToPx() * (tabs.size - 1)
                    val target = 12.sp.toPx().coerceIn(11.dp.toPx(), 18.dp.toPx())
                    val minimum = 11.dp.roundToPx()
                    var size = maxOf(target.toInt(), minimum)
                    fun measure() = titles.map { title ->
                        val text = measurer.measure(
                            title, style = style.copy(fontSize = size.toSp()), maxLines = 1, softWrap = false,
                        )
                        maxOf(48.dp.roundToPx(), text.size.width + 6.dp.roundToPx())
                    }
                    var needed = measure()
                    while (needed.sum() > available && size > minimum) {
                        size--
                        needed = measure()
                    }
                    val equal = available / titles.size
                    val extra = (available - needed.sum()).coerceAtLeast(0) / titles.size
                    val cells = if (needed.all { it <= equal }) List(titles.size) { equal } else needed.map { it + extra }
                    size.toSp() to cells.map { it.toDp() }
                }
            }
            LaunchedEffect(currentTab, widths, width) {
                val index = tabs.indexOf(currentTab).coerceAtLeast(0)
                with(density) {
                    val left = widths.take(index).sumOf { it.roundToPx() + 4.dp.roundToPx() }
                    val right = left + widths[index].roundToPx() + 12.dp.roundToPx() - width
                    scroll.scrollTo(scroll.value.coerceIn(right.coerceAtMost(left), left))
                }
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth().horizontalScroll(scroll)
                    .padding(horizontal = 6.dp, vertical = dockPadding),
                horizontalArrangement = Arrangement.spacedBy(4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                for ((index, tab) in tabs.withIndex()) {
                    val selected = tab == currentTab
                    val pillShape = RoundedCornerShape(14.dp)
                    Surface(
                        shape = pillShape,
                        color = if (selected) palette.primary.copy(alpha = 0.12f) else Color.Transparent,
                        modifier = Modifier
                            .width(widths[index])
                            .velaFocusBorder(
                                shape = pillShape,
                                idleBorderColor = Color.Transparent,
                                idleWidth = 0.dp,
                            )
                            .testTag("dock_${tab.name}")
                            .semantics {
                                this.selected = selected
                                role = Role.Tab
                            }
                            .springPress { onSelectTab(tab) },
                    ) {
                        androidx.compose.foundation.layout.BoxWithConstraints(
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            val stacked = maxWidth < 64.dp + with(LocalDensity.current) { 74.sp.toDp() }
                            val tint = if (selected) palette.primary else palette.textMuted
                            val icon: @Composable () -> Unit = {
                                Icon(painterResource(tab.iconRes), null, Modifier.size(20.dp), tint)
                            }
                            val label: @Composable () -> Unit = {
                                Text(
                                    text = titles[index],
                                    color = tint,
                                    fontSize = labelSize,
                                    lineHeight = labelSize * 1.3f,
                                    letterSpacing = 0.sp,
                                    softWrap = false,
                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                                    maxLines = 1,
                                    textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            if (stacked) {
                                Column(Modifier.padding(vertical = 5.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                                    icon()
                                    Spacer(Modifier.height(3.dp))
                                    label()
                                }
                            } else {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    icon()
                                    Spacer(Modifier.width(6.dp))
                                    label()
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

private data class InstalledAppEntry(
    val packageName: String,
    val label: String,
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AppFilterScreen(
    visible: Boolean,
    initialMode: String,
    initialBypassRu: Boolean,
    initialSelected: Set<String>,
    onDismiss: () -> Unit,
    onApply: (mode: String, bypassRu: Boolean, selected: Set<String>) -> Unit,
) {
    if (!visible) return
    val palette = LocalVelaPalette.current
    val context = LocalContext.current
    var apps by remember { mutableStateOf<List<InstalledAppEntry>>(emptyList()) }
    var loading by remember { mutableStateOf(false) }
    var query by rememberSaveable { mutableStateOf("") }
    val initialDraft = AppFilterDraft(initialMode, initialBypassRu, initialSelected)
    var draft by rememberSaveable(
        stateSaver = listSaver<AppFilterDraft, String>(
            save = { it.save() },
            restore = { AppFilterDraft.restore(it) },
        ),
    ) { mutableStateOf(initialDraft) }
    var showSystemApps by rememberSaveable { mutableStateOf(false) }
    var pendingAllowlist by remember { mutableStateOf<AppFilterValidation?>(null) }
    var allowlistRejected by rememberSaveable { mutableStateOf(false) }
    var discard by remember { mutableStateOf(false) }
    val listState = rememberLazyListState()
    val applyLatest by rememberUpdatedState(onApply)

    fun edit(next: AppFilterDraft) {
        if (discard || next == draft) return
        pendingAllowlist = null
        allowlistRejected = false
        draft = next
    }

    fun requestClose() {
        pendingAllowlist = null
        if (discard) discard = false
        else if (draft != initialDraft) discard = true
        else onDismiss()
    }

    LaunchedEffect(pendingAllowlist) {
        val request = pendingAllowlist ?: return@LaunchedEffect
        val selected = request.draft.selected
        val accepted = withContext(Dispatchers.IO) {
            context.countInstalledVpnApps(selected)
        }
        if (discard || !request.isCurrent(pendingAllowlist, draft)) return@LaunchedEffect
        pendingAllowlist = null
        if (accepted == 0) {
            allowlistRejected = true
            VelaNative.appendHostLog(
                "app_filter",
                "whitelist rejected stage=ui requested=${selected.size} accepted=0",
            )
        } else {
            applyLatest(request.draft.mode, request.draft.bypassRu, selected)
        }
    }

    LaunchedEffect(showSystemApps) {
        loading = true
        val selectedSnapshot = draft.selected
        val loaded = withContext(Dispatchers.IO) {
            val pm = context.packageManager
            val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            val resolved = runCatching { pm.queryIntentActivities(intent, 0) }.getOrDefault(emptyList())
            val seen = HashSet<String>()
            val out = ArrayList<InstalledAppEntry>(resolved.size + 4)
            fun addEntry(pkg: String, label: String) {
                if (pkg == context.packageName || !seen.add(pkg)) return
                out.add(InstalledAppEntry(packageName = pkg, label = label.ifBlank { pkg }))
            }
            for (ri in resolved) {
                val pkg = ri.activityInfo?.packageName ?: continue
                val appLabel = runCatching { ri.loadLabel(pm).toString().trim() }.getOrDefault("")
                addEntry(pkg, appLabel)
            }
            // Android Auto (Gearhead) has no LAUNCHER activity on Android 10-15 but often needs VPN exclusion.
            val alwaysProbePkgs = if (showSystemApps) {
                listOf("com.google.android.projection.gearhead", "com.google.android.gms")
            } else {
                listOf("com.google.android.projection.gearhead")
            }
            for (extraPkg in alwaysProbePkgs) {
                if (seen.contains(extraPkg)) continue
                runCatching { pm.getApplicationInfo(extraPkg, 0) }.getOrNull()?.let { ai ->
                    val label = runCatching { pm.getApplicationLabel(ai).toString().trim() }.getOrDefault("")
                    addEntry(extraPkg, label)
                }
            }
            if (showSystemApps) {
                val installed = runCatching { pm.getInstalledApplications(0) }.getOrDefault(emptyList())
                for (ai in installed) {
                    val pkg = ai.packageName.orEmpty()
                    if (pkg.isEmpty() || seen.contains(pkg)) continue
                    val label = runCatching { pm.getApplicationLabel(ai).toString().trim() }.getOrDefault("")
                    addEntry(pkg, label)
                }
            }
            out.sortWith(
                compareByDescending<InstalledAppEntry> { it.packageName in selectedSnapshot }
                    .thenBy { it.label.lowercase(Locale.US) }
            )
            out
        }
        apps = loaded
        loading = false
    }

    val needle = query.trim()
    val filtered = remember(apps, needle) {
        apps.filter { it.label.contains(needle, ignoreCase = true) || it.packageName.contains(needle, ignoreCase = true) }
    }
    val screenDensity = appFilterDensity(DisplayMetrics.DENSITY_DEVICE_STABLE, LocalDensity.current.fontScale)
    Dialog(
        onDismissRequest = ::requestClose,
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false),
    ) {
        CompositionLocalProvider(LocalDensity provides screenDensity) {
            val applyFocus = remember { FocusRequester() }
            val remote = !tideOnPhone()
            val keyboard = LocalSoftwareKeyboardController.current
            Column(
                modifier = Modifier.adaptiveMaxWidth(960.dp).fillMaxSize()
                    .background(palette.sheetSurface.copy(alpha = 1f))
                    .systemBarsPadding()
                    .imePadding()
                    .padding(horizontal = 16.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stringResource(if (discard) R.string.site_filter_unsaved else R.string.title_app_filter),
                        modifier = Modifier.weight(1f),
                        color = palette.textPrimary,
                        fontSize = 18.sp,
                        fontWeight = FontWeight.Bold,
                    )
                    if (!discard) {
                        MirrlyOutlinePill(label = stringResource(R.string.action_close), active = false, onClick = ::requestClose)
                    }
                }
                if (discard) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        MirrlyOutlinePill(stringResource(R.string.site_filter_keep), true, { discard = false })
                        MirrlyOutlinePill(stringResource(R.string.site_filter_discard), false, onDismiss)
                    }
                    return@Column
                }
                LazyColumn(state = listState, modifier = Modifier.fillMaxWidth().weight(1f)) {
                    item(key = "mode") {
                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            val modeOptions = listOf(
                                "disable" to R.string.app_filter_mode_all,
                                "blacklist" to R.string.app_filter_mode_except,
                                "whitelist" to R.string.app_filter_mode_only,
                            )
                            for ((key, resId) in modeOptions) {
                                MirrlyOutlinePill(
                                    label = stringResource(resId),
                                    active = draft.mode == key,
                                    onClick = { edit(draft.copy(mode = key)) },
                                )
                            }
                        }

                        Spacer(Modifier.height(8.dp))
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = androidx.compose.material3.MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
                            border = BorderStroke(1.dp, palette.border.copy(alpha = 0.5f)),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            val modeDescRes = when (draft.mode) {
                                "blacklist" -> R.string.app_filter_desc_except
                                "whitelist" -> R.string.app_filter_desc_only
                                else -> R.string.app_filter_desc_all
                            }
                            Text(
                                text = stringResource(modeDescRes),
                                color = palette.textMuted,
                                fontSize = 12.5.sp,
                                lineHeight = 17.sp,
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                            )
                        }
                    }
                    if (draft.mode != "whitelist") {
                        item(key = "regional") {
                            Spacer(Modifier.height(10.dp))
                            MirrlyGroupCard {
                                MirrlySwitchRow(
                                    iconRes = R.drawable.ic_vela_settings,
                                    title = stringResource(R.string.tuning_bypass_ru_apps),
                                    subtitle = stringResource(
                                        R.string.help_bypass_ru_apps_count,
                                        VelaSettingsStore.DEFAULT_RU_EXCLUDED_PACKAGES.size,
                                    ),
                                    checked = draft.bypassRu,
                                    onCheckedChange = { edit(draft.copy(bypassRu = it)) },
                                )
                            }
                        }
                    }
                    if (draft.mode != "disable") {
                        item(key = "search") {
                            Spacer(Modifier.height(10.dp))
                            OutlinedTextField(
                                value = query,
                                onValueChange = { query = it },
                                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                                keyboardActions = KeyboardActions(onDone = {
                                    keyboard?.hide()
                                    if (!discard && pendingAllowlist == null) applyFocus.requestFocus()
                                }),
                                placeholder = {
                                    Text(stringResource(R.string.hint_search_apps), fontSize = 13.sp, color = palette.textMuted)
                                },
                                singleLine = true,
                                colors = OutlinedTextFieldDefaults.colors(
                                    focusedTextColor = palette.textPrimary,
                                    unfocusedTextColor = palette.textPrimary,
                                    focusedBorderColor = palette.primary,
                                    unfocusedBorderColor = palette.border,
                                    cursorColor = palette.primary,
                                    focusedContainerColor = Color.Transparent,
                                    unfocusedContainerColor = Color.Transparent,
                                ),
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Spacer(Modifier.height(10.dp))
                            FlowRow(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                if (draft.mode == "blacklist") {
                                    MirrlyOutlinePill(
                                        label = stringResource(R.string.action_preset_ru_banks),
                                        active = false,
                                        onClick = {
                                            val installedSet = apps.map { it.packageName }.toSet()
                                            val matched = VelaSettingsStore.DEFAULT_RU_EXCLUDED_PACKAGES.intersect(installedSet)
                                            val toMerge = matched.ifEmpty { VelaSettingsStore.DEFAULT_RU_EXCLUDED_PACKAGES }
                                            edit(draft.copy(selected = draft.selected + toMerge))
                                        },
                                    )
                                }
                                MirrlyOutlinePill(
                                    label = stringResource(R.string.action_show_system_apps),
                                    active = showSystemApps,
                                    onClick = { showSystemApps = !showSystemApps },
                                )
                                MirrlyOutlinePill(
                                    label = stringResource(R.string.action_clear_selection),
                                    active = false,
                                    onClick = { edit(draft.copy(selected = emptySet())) },
                                )
                            }
                            Spacer(Modifier.height(6.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.End,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = stringResource(R.string.summary_apps_count, draft.selected.size),
                                    color = palette.textMuted,
                                    fontSize = 12.sp,
                                    fontFamily = FontFamily.Monospace,
                                )
                            }
                            Spacer(Modifier.height(10.dp))
                        }
                        if (loading) {
                            item(key = "loading") {
                                Text(
                                    text = stringResource(R.string.loading_apps_list),
                                    modifier = Modifier.padding(vertical = 16.dp),
                                    color = palette.textMuted,
                                    fontSize = 13.sp,
                                )
                            }
                        } else {
                            items(filtered, key = { "app:${it.packageName}" }) { item ->
                                val isSelected = item.packageName in draft.selected
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .focusProperties {
                                            if (remote) canFocus = true
                                            if (pendingAllowlist == null) right = applyFocus
                                        }
                                        .velaFocusBorder(RoundedCornerShape(8.dp), Color.Transparent, 0.dp)
                                        .clip(RoundedCornerShape(8.dp))
                                        .heightIn(min = 48.dp)
                                        .toggleable(value = isSelected, role = Role.Checkbox) { checked ->
                                            edit(draft.withApp(item.packageName, checked))
                                        }
                                        .padding(horizontal = 12.dp, vertical = 9.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    val appIcon by produceState<ImageBitmap?>(initialValue = null, key1 = item.packageName) {
                                        value = withContext(Dispatchers.IO) {
                                            runCatching {
                                                context.packageManager
                                                    .getApplicationIcon(item.packageName)
                                                    .toBitmap(width = 72, height = 72)
                                                    .asImageBitmap()
                                            }.getOrNull()
                                        }
                                    }
                                    if (appIcon != null) {
                                        Image(
                                            bitmap = appIcon!!,
                                            contentDescription = null,
                                            modifier = Modifier
                                                .size(34.dp)
                                                .clip(RoundedCornerShape(8.dp)),
                                        )
                                    } else {
                                        Icon(
                                            painter = painterResource(R.drawable.ic_vela_settings),
                                            contentDescription = null,
                                            tint = palette.textMuted,
                                            modifier = Modifier.size(28.dp),
                                        )
                                    }
                                    Spacer(Modifier.width(10.dp))
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = item.label,
                                            color = palette.textPrimary,
                                            fontSize = 13.5.sp,
                                            fontWeight = FontWeight.Medium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Text(
                                            text = item.packageName,
                                            color = palette.textMuted,
                                            fontSize = 11.sp,
                                            fontFamily = FontFamily.Monospace,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                    Spacer(Modifier.width(8.dp))
                                    Checkbox(
                                        checked = isSelected,
                                        onCheckedChange = null,
                                        colors = CheckboxDefaults.colors(
                                            checkedColor = palette.primary,
                                            checkmarkColor = palette.onPrimary,
                                            uncheckedColor = palette.border,
                                        ),
                                    )
                                }
                                MirrlyHairlineDivider()
                            }
                        }
                    }
                }
                MirrlyHairlineDivider()
                if (allowlistRejected) {
                    Text(
                        text = stringResource(R.string.app_filter_whitelist_empty),
                        color = palette.warning,
                        fontSize = 12.sp,
                    )
                }
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                ) {
                    MirrlyOutlinePill(
                        label = stringResource(R.string.action_apply_selection),
                        active = true,
                        modifier = Modifier.focusRequester(applyFocus).focusProperties {
                            if (remote) canFocus = pendingAllowlist == null
                        },
                        enabled = pendingAllowlist == null,
                        onClick = {
                            if (discard || pendingAllowlist != null) return@MirrlyOutlinePill
                            allowlistRejected = false
                            if (draft.mode == "whitelist") {
                                pendingAllowlist = AppFilterValidation(draft)
                            } else {
                                onApply(draft.mode, draft.bypassRu, draft.selected)
                            }
                        },
                    )
                }
                Spacer(Modifier.height(8.dp))
            }
        }
    }
}

internal fun appFilterDensity(stableDpi: Int, fontScale: Float): Density =
    Density(density = stableDpi.toFloat() / DisplayMetrics.DENSITY_DEFAULT, fontScale = fontScale)

private fun problemTexts(code: ProblemCode): Pair<Int, Int> = when (code) {
    ProblemCode.REGIONAL_WHITELIST -> R.string.diag_whitelist_title to R.string.diag_whitelist_desc
    ProblemCode.STRICT_PRIVATE_DNS -> R.string.diag_private_dns_title to R.string.diag_private_dns_desc
    ProblemCode.BATTERY_RESTRICTED -> R.string.diag_battery_title to R.string.diag_battery_desc
    ProblemCode.CUSTOM_AWG_FAIL -> R.string.diag_custom_awg_title to R.string.diag_custom_awg_desc
    ProblemCode.AWG_UNREACHABLE -> R.string.diag_awg_unreachable_title to R.string.diag_awg_unreachable_desc
    ProblemCode.MASQUE_TUNNEL_FAILED, ProblemCode.MASQUE_H3_STALL -> R.string.diag_masque_h3_title to R.string.diag_masque_h3_desc
    ProblemCode.MASQUE_DNS_SLOW -> R.string.diag_masque_dns_title to R.string.diag_masque_dns_desc
    ProblemCode.AUTOPILOT_OFF_DPI_FAIL -> R.string.diag_autopilot_off_title to R.string.diag_autopilot_off_desc
    ProblemCode.TG_BYPASS_IN_WARP -> R.string.diag_tg_warp_title to R.string.diag_tg_warp_desc
    ProblemCode.TG_PORT_BUSY -> R.string.diag_tg_busy_title to R.string.diag_tg_busy_desc
    ProblemCode.TG_START_FAILED -> R.string.diag_tg_start_title to R.string.diag_tg_start_desc
    ProblemCode.YOUTUBE_GGC_THROTTLE -> R.string.diag_yt_throttle_title to R.string.diag_yt_throttle_desc
    ProblemCode.APP_WHITELIST_ACTIVE -> R.string.diag_app_whitelist_title to R.string.diag_app_whitelist_desc
    ProblemCode.RECENT_APP_CRASHES -> R.string.diag_recent_crashes_title to R.string.diag_recent_crashes_desc
    ProblemCode.ALL_HEALTHY -> R.string.diag_healthy_title to R.string.diag_healthy_desc
}

private fun problemActionLabelRes(action: ProblemAction): Int = when (action) {
    ProblemAction.OPEN_PERMISSIONS_WIZARD -> R.string.action_permissions_wizard
    ProblemAction.OPEN_PRIVATE_DNS -> R.string.action_open_network_settings
    ProblemAction.ENABLE_AUTOPILOT -> R.string.diag_action_enable_autopilot
    ProblemAction.OPEN_WARP_SETTINGS -> R.string.diag_action_open_warp
    ProblemAction.OPEN_TG_SETTINGS -> R.string.diag_action_open_tg
    ProblemAction.RUN_NETWORK_TEST -> R.string.diag_action_retry_network
    ProblemAction.OPEN_APP_FILTER -> R.string.diag_action_open_app_filter
    ProblemAction.NONE -> R.string.action_close
}

internal fun <T> diagnosticSection(
    section: String,
    onFailure: (String) -> Unit = { VelaNative.appendHostLog("diagnostics", it) },
    load: () -> T,
): T? {
    val failure = try {
        return load()
    } catch (cancelled: kotlinx.coroutines.CancellationException) {
        throw cancelled
    } catch (error: Exception) {
        error
    } catch (error: LinkageError) {
        error
    }
    onFailure("section=$section error=${failure.javaClass.simpleName}")
    return null
}

private fun buildDiagnosticsReport(
    vpnActive: Boolean,
    tuning: VelaTuningSettings,
    tunSnap: TunTelemetrySnapshot?,
    warpState: WarpUiState,
    autopilotState: AutopilotUiState,
    dpiState: DpiProxyUiState,
    tgState: TelegramProxyState,
    batteryUnrestricted: Boolean?,
    fullLogHistory: Boolean = false,
    physicalLink: app.velamirel.client.core.ProbeLink?,
    batteryWarningAcknowledged: Boolean,
): String {
    val info = VelaNative.getCoreInfo()
    val masqueReady = MasqueNativeEngine.ensureLoaded()
    val logs = if (fullLogHistory) VelaNative.readPersistedLogs(2000) else VelaNative.snapshotLogs()
    val isMobile = physicalLink?.transport == ProbeTransport.MOBILE
    val netKey = physicalLink?.networkKey.orEmpty()
    val device = VelaDiagnosticsFormatter.collectDeviceInfo(
        appId = BuildConfig.APPLICATION_ID,
        appVersion = BuildConfig.VERSION_NAME,
    )
    return VelaDiagnosticsFormatter.buildReport(
        device = device,
        coreInfo = info,
        masqueReady = masqueReady,
        vpnActive = vpnActive,
        isMobileNetwork = isMobile,
        networkKey = netKey,
        tuning = tuning,
        tunSnap = tunSnap,
        warpState = warpState,
        autopilotState = autopilotState,
        dpiState = dpiState,
        tgState = tgState,
        logs = logs,
        strictPrivateDnsHost = VelaVpnService.strictPrivateDnsHost.value,
        batteryUnrestricted = batteryUnrestricted,
        oemAggressiveBgKiller = OemBackgroundHelper.currentProfile().aggressiveBgKiller,
        physicalTransport = physicalLink?.transport,
        batteryWarningAcknowledged = batteryWarningAcknowledged,
        logLimit = if (fullLogHistory) 2000 else VelaDiagnosticsFormatter.PREVIEW_LINES,
    )
}
