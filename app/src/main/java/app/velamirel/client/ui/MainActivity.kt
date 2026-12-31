package app.velamirel.client.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.provider.Settings
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.core.os.LocaleListCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import app.velamirel.client.BuildConfig
import app.velamirel.client.R
import app.velamirel.client.autopilot.VelaAutopilotController
import app.velamirel.client.autopilot.releaseManualStrategy
import app.velamirel.client.core.AutoSetupBackupSnapshot
import app.velamirel.client.core.ProtocolHistory
import app.velamirel.client.core.PersonalWarpStore
import app.velamirel.client.core.SniStore
import app.velamirel.client.core.PrimaryControl
import app.velamirel.client.core.xrayControl
import app.velamirel.client.core.rollbackServices
import app.velamirel.client.core.startupActions
import app.velamirel.client.core.NetworkModeProbe
import app.velamirel.client.core.NetworkTestReport
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.core.VelaAutoSetupEngine
import app.velamirel.client.core.VelaNative
import app.velamirel.xraylab.XrayEngine
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.settings.BackupImportSummary
import app.velamirel.client.settings.ConfirmedSiteRoutes
import app.velamirel.client.settings.ParsedBackupConfig
import app.velamirel.client.settings.VelaBackupManager
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.tg.VelaTelegramProxyController
import app.velamirel.client.ui.screens.AwgConfigDraft
import app.velamirel.client.ui.screens.VelaMirelRoot
import app.velamirel.client.ui.screens.VpnEntryNotice
import app.velamirel.client.ui.screens.updateIsDue
import app.velamirel.client.vpn.TileLaunch
import app.velamirel.client.update.AppUpdateState
import app.velamirel.client.update.CacheMaintenance
import app.velamirel.client.update.InstallLaunchOutcome
import app.velamirel.client.update.VelaAppUpdater
import app.velamirel.client.vpn.OemBackgroundHelper
import app.velamirel.client.vpn.OemFamily
import app.velamirel.client.vpn.BackgroundAccess
import app.velamirel.client.vpn.VelaLifecycleLog
import app.velamirel.client.vpn.VelaQuickTileService
import app.velamirel.client.vpn.VelaVpnService
import app.velamirel.client.warp.CustomAwgConfigParser
import app.velamirel.client.warp.CustomAwgImportOutcome
import app.velamirel.client.warp.VelaWarpController
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal fun hasCustomAwgProfileChange(
    prev: VelaTuningSettings,
    next: VelaTuningSettings,
): Boolean = next.customAwgConfigEnabled != prev.customAwgConfigEnabled ||
    (next.customAwgConfigEnabled && next.customAwgFallbackCfEndpoints != prev.customAwgFallbackCfEndpoints)

// A rotation may keep the pending choice, but never serialize the backup into the activity bundle.
internal class BackupReview : ViewModel() {
    var pending by mutableStateOf<Pair<ParsedBackupConfig, BackupImportSummary>?>(null)
}

class MainActivity : AppCompatActivity() {

    private var backupNoticeState by mutableStateOf<String?>(null)
    private val backupReview by lazy { ViewModelProvider(this)[BackupReview::class.java] }
    private val awgEditor by lazy { ViewModelProvider(this)[AwgConfigDraft::class.java] }
    private var pendingLogReport: String? = null
    private var pendingHealthSummary: String? = null
    private var askedPostNotifications: Boolean = false
    private val batteryUnrestrictedState = MutableStateFlow(true)
    private val backgroundAccessState = MutableStateFlow(BackgroundAccess())
    private var pendingPermissionRefresh: Job? = null
    private var batteryConfirmation: Job? = null
    private var confirmedBattery = false
    private var checkingInForeground = false
    private val batteryBannerDismissedState = MutableStateFlow(false)
    private val notificationsGrantedState = MutableStateFlow(true)
    private enum class StartupSheet { PERMISSIONS, WHATS_NEW }
    private val startupSheetState = MutableStateFlow<StartupSheet?>(null)
    private val autostartReviewedState = MutableStateFlow(false)
    private val showUpdateSheetState = MutableStateFlow(false)
    private var installVerification: Job? = null
    private var releaseBaseline = 0
    private var inlineSetup by mutableStateOf(false)
    private var entryNotice by mutableStateOf<VpnEntryNotice?>(null)
    private var entryEvent by mutableStateOf(0)
    private var consentPending = false

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        VelaVpnService.activeNotificationRefreshIfRunning(this)
        refreshPermissionStates()
    }

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        consentPending = false
        if (result.resultCode == RESULT_OK) {
            startFromHome()
        } else {
            entryNotice = VpnEntryNotice.DENIED
            entryEvent++
        }
    }

    private val importBackupLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            importBackupFromUri(uri)
        }
    }

    private val importAwgConfLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        val attempt = awgEditor.pickerResult(uri != null)
        if (uri != null && attempt != null) importAwgConfFromUri(uri, attempt)
    }

    private val exportBackupLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) {
            exportBackupToUri(uri)
        }
    }

    private val exportLogLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri ->
        val report = pendingLogReport
        pendingLogReport = null
        if (uri != null && !report.isNullOrBlank()) {
            exportLogToUri(uri, report)
        }
    }

    // Never share a pending payload or ActivityResult key with the full diagnostic log.
    private val healthSummaryLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri ->
        val summary = pendingHealthSummary
        pendingHealthSummary = null
        if (uri != null) {
            if (!summary.isNullOrBlank()) exportLogToUri(uri, summary)
            else Toast.makeText(this, R.string.diag_export_failed, Toast.LENGTH_SHORT).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        pendingHealthSummary = savedInstanceState?.getString("pending_health_summary")
        enableEdgeToEdge()
        VelaNative.initLogFile(this)
        XrayEngine.setDiagnosticSink { VelaNative.appendHostLog("xray", it) }
        lifecycleScope.launch(Dispatchers.IO) { VelaLifecycleLog.recordPreviousExit(applicationContext) }

        // Remember the install version independently from the release notes actually read.
        val prefs = getSharedPreferences(VelaSettingsStore.PREFS_NAME, MODE_PRIVATE)
        val baselineKey = "release_notes_install_version"
        releaseBaseline = prefs.getInt(baselineKey, -1)
        if (releaseBaseline < 0) {
            releaseBaseline = if (VelaSettingsStore.getLastSeenVersionCode(this) > 0 ||
                OemBackgroundHelper.isOnboardingCompleted(this)
            ) 0 else BuildConfig.VERSION_CODE
            prefs.edit().putInt(baselineKey, releaseBaseline).apply()
        }
        val initialTuning = VelaSettingsStore.load(this)
        VelaDpiProxyController.loadSavedPreset(this)
        VelaWarpController.loadSavedState(this)
        VelaAutopilotController.loadSavedEnabled(this)
        VelaVpnService.refreshStrictPrivateDns(this)
        refreshPermissionStates()
        val showPermissions = OemBackgroundHelper.shouldShowPermissionsOnboarding(
            onboardingCompleted = OemBackgroundHelper.isOnboardingCompleted(this),
            notificationsGranted = notificationsGrantedState.value,
            batteryUnrestricted = batteryUnrestrictedState.value && !backgroundAccessState.value.confirmingBattery,
            backgroundRestricted = backgroundAccessState.value.restricted == true,
            needsAutostartReview = OemBackgroundHelper.currentProfile().aggressiveBgKiller &&
                !autostartReviewedState.value,
        )
        val restoredSheet = StartupSheet.entries.firstOrNull {
            it.name == savedInstanceState?.getString("startup_sheet")
        }
        if (savedInstanceState == null) {
            handleTileEntry(intent)
        } else {
            entryNotice = VpnEntryNotice.entries.firstOrNull { it.name == savedInstanceState.getString("vpn_entry") }
            consentPending = savedInstanceState.getBoolean("vpn_consent_pending")
            askedPostNotifications = savedInstanceState.getBoolean("notifications_asked")
        }
        val news = pendingWhatsNew(initialTuning.showWhatsNewOnUpdate)
        inlineSetup = showPermissions
        startupSheetState.value = when {
            savedInstanceState != null -> restoredSheet
            entryNotice != null -> null
            news != null && showPermissions -> StartupSheet.PERMISSIONS
            else -> news
        }

        if (savedInstanceState == null) {
            val startup = startupActions(
                proxyMode = initialTuning.vpnMode == "proxy",
                autoConnect = initialTuning.autoConnect,
                vpnActive = VelaVpnService.isRunning.value || XrayEngine.state.value.xrayControl != null,
                restoreSocks = VelaDpiProxyController.wasDesiredRunning(this),
                restoreTelegram = initialTuning.tgAutostart || VelaTelegramProxyController.wasDesiredRunning(this),
                syncTelegram = initialTuning.tgSyncWithVpn,
            )
            if (startup.startTelegram) {
                VelaTelegramProxyController.startIfNotRunning(this, source = "app_start")
            }
            if (startup.startSocks) VelaDpiProxyController.startIfNotRunning(this)
            if (startup.startVpn && entryNotice == null && VpnService.prepare(this) == null) startVelaVpnService()
        }
        if (savedInstanceState == null && initialTuning.autoCheckUpdates) {
            VelaAppUpdater.checkForUpdates(applicationContext, manual = false)
        }
        if (savedInstanceState == null) {
            lifecycleScope.launch {
                try {
                    VelaAppUpdater.maintainFileCache(applicationContext, CacheMaintenance.REMOVE_EXPIRED)
                } catch (_: IOException) {
                    VelaNative.appendHostLog("cache", "update_part_cleanup result=io_error")
                } catch (_: SecurityException) {
                    VelaNative.appendHostLog("cache", "update_part_cleanup result=access_denied")
                }
            }
        }

        setContent {
            val tuning by VelaSettingsStore.state.collectAsStateWithLifecycle()
            val vpnActive by VelaVpnService.isRunning.collectAsStateWithLifecycle()
            val labState = XrayEngine.state.collectAsStateWithLifecycle().value
            val xrayHealth by XrayEngine.health.collectAsStateWithLifecycle()
            val hybridActive by XrayEngine.hybridActive.collectAsStateWithLifecycle()
            val tunSnap by VelaVpnService.tunTelemetry.collectAsStateWithLifecycle()
            val warpState by VelaWarpController.state.collectAsStateWithLifecycle()
            val autopilotState by VelaAutopilotController.state.collectAsStateWithLifecycle()
            val dpiState by VelaDpiProxyController.state.collectAsStateWithLifecycle()
            val tgState by VelaTelegramProxyController.state.collectAsStateWithLifecycle()
            val strictPrivateDnsHost by VelaVpnService.strictPrivateDnsHost.collectAsStateWithLifecycle()
            val batteryUnrestricted by batteryUnrestrictedState.collectAsStateWithLifecycle()
            val backgroundAccess by backgroundAccessState.collectAsStateWithLifecycle()
            val batteryBannerDismissed by batteryBannerDismissedState.collectAsStateWithLifecycle()
            val notificationsGranted by notificationsGrantedState.collectAsStateWithLifecycle()
            val startupSheet by startupSheetState.collectAsStateWithLifecycle()
            val autostartReviewed by autostartReviewedState.collectAsStateWithLifecycle()
            val updateState by VelaAppUpdater.state.collectAsStateWithLifecycle()
            val showUpdateSheet by showUpdateSheetState.collectAsStateWithLifecycle()

            LaunchedEffect(tuning.surfaceTheme) {
                syncSystemBars(tuning.surfaceTheme)
            }
            LaunchedEffect(tuning.appLanguage) {
                val desiredLocales = when (tuning.appLanguage) {
                    "ru" -> LocaleListCompat.forLanguageTags("ru")
                    "en" -> LocaleListCompat.forLanguageTags("en")
                    else -> LocaleListCompat.getEmptyLocaleList()
                }
                if (AppCompatDelegate.getApplicationLocales() != desiredLocales) {
                    AppCompatDelegate.setApplicationLocales(desiredLocales)
                }
            }

            VelaMirelRoot(
                tuning = tuning,
                vpnActive = vpnActive,
                labState = labState,
                xrayHealth = xrayHealth,
                hybridActive = hybridActive,
                tunSnap = tunSnap,
                warpState = warpState,
                autopilotState = autopilotState,
                dpiState = dpiState,
                tgState = tgState,
                strictPrivateDnsHost = strictPrivateDnsHost,
                batteryUnrestricted = batteryUnrestricted,
                backgroundAccess = backgroundAccess,
                batteryBannerDismissed = batteryBannerDismissed,
                notificationsGranted = notificationsGranted,
                showPermissionsOnboarding = startupSheet == StartupSheet.PERMISSIONS,
                showBackgroundSetup = inlineSetup,
                entryNotice = entryNotice,
                entryEvent = entryEvent,
                onDismissEntry = { entryNotice = null },
                onRequestVpn = { requestAndStartVpn() },
                onStopForSwitch = { xray ->
                    if (xray) {
                        if (XrayEngine.state.value.xrayControl != null) XrayEngine.stop()
                    } else if (VelaVpnService.isRunning.value) stopVelaVpnService()
                },
                autostartReviewed = autostartReviewed,
                backupNotice = backupNoticeState,
                backupReview = backupReview.pending?.second,
                onResolveBackup = { throughWarp ->
                    val pending = backupReview.pending
                    backupReview.pending = null
                    if (throughWarp != null && pending != null && !pending.second.needsAwgFile && pending.second.blockedBy == null) {
                        val choice = ConfirmedSiteRoutes(pending.second.conflictingSites, throughWarp)
                        applyBackup(choice) { pending.first }
                    }
                },
                customAwgNotice = when (val result = awgEditor.outcome) {
                    is CustomAwgImportOutcome.Success -> getString(R.string.custom_awg_import_ok, result.summary.endpoint)
                    is CustomAwgImportOutcome.Error -> formatCustomAwgError(result.code)
                    null -> if (awgEditor.deleted) getString(R.string.custom_awg_deleted) else null
                },
                customAwgNoticeIsError = awgEditor.outcome is CustomAwgImportOutcome.Error,
                awgEditor = awgEditor,
                onPickCustomAwgFile = {
                    if (awgEditor.beginPicker()) {
                        val opened = launchFilePicker { importAwgConfLauncher.launch(arrayOf("*/*", "text/plain")) }
                        if (!opened) awgEditor.pickerResult(hasFile = false)
                    }
                },
                onImportCustomAwgText = {
                    awgEditor.beginTextImport()?.let { raw ->
                        awgEditor.applyCustomAwgImport(applicationContext, raw, fileName = "")
                    }
                },
                onDeleteCustomAwgConfig = {
                    if (!awgEditor.busy) {
                        VelaWarpController.deleteCustomAwgConfig(this)
                        awgEditor.markDeleted()
                    }
                },
                onCopyText = { label, text ->
                    copyToClipboard(label, text, R.string.copied_to_clipboard)
                },
                onOpenPrivateDnsSettings = {
                    val opened = runCatching {
                        startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))
                        true
                    }.getOrDefault(false)
                    if (!opened) {
                        runCatching { startActivity(Intent(Settings.ACTION_SETTINGS)) }
                    }
                },
                onToggleVpn = {
                    // Keep a displayed stop action safe if the session has just finished.
                    val control = labState.xrayControl ?: PrimaryControl.resolve(
                        tuning.vpnMode, VelaVpnService.isRunning.value, VelaDpiProxyController.state.value.running,
                        XrayEngine.state.value,
                    )
                    when (control) {
                        PrimaryControl.XRAY_STARTING, PrimaryControl.XRAY_ON -> XrayEngine.stop()
                        PrimaryControl.XRAY_STOPPING -> Unit
                        PrimaryControl.VPN_ON -> stopVelaVpnService()
                        PrimaryControl.VPN_OFF -> requestAndStartVpn()
                        PrimaryControl.SOCKS_ON, PrimaryControl.SOCKS_OFF -> VelaDpiProxyController.toggleStandalone(this)
                    }
                },
                onSelectMode = { mode ->
                    VelaWarpController.setMode(this, mode)
                    VelaQuickTileService.requestSync(this)
                },
                onSwitchToWarpRescue = {
                    VelaAutopilotController.acceptWarpRescue(this)
                },
                onDismissWarpRescue = {
                    VelaAutopilotController.dismissWarpRescue()
                },
                onSetAutopilotEnabled = { enabled ->
                    val vpnRunning = VelaVpnService.isRunning.value
                    val curMode = VelaWarpController.state.value.mode
                    val blockedByFullWarp = vpnRunning &&
                        (curMode == TunnelRoutingMode.FULL_WARP_MASQUE || curMode == TunnelRoutingMode.FULL_WARP_AWG)
                    val standaloneRunning = VelaDpiProxyController.state.value.running
                    val (vpnMobile, netKey) = VelaVpnService.currentNetworkContext()
                    val isMobile = if (vpnRunning) vpnMobile else VelaDpiProxyController.isCellularActive(this)
                    if (enabled) {
                        val current = VelaSettingsStore.state.value
                        val automatic = current.releaseManualStrategy(isMobile)
                        if (automatic != current) VelaSettingsStore.save(this, automatic)
                    }
                    VelaAutopilotController.setEnabled(
                        context = this,
                        enabled = enabled,
                        vpnRunning = vpnRunning && !blockedByFullWarp,
                        standaloneRunning = standaloneRunning,
                        isMobile = isMobile,
                        netKey = if (vpnRunning) netKey else if (isMobile) "standalone_cell" else "standalone_wifi",
                        preferredPreset = VelaDpiProxyController.state.value.preset,
                    )
                },
                onRescanAutopilot = { switchToAutomatic, expectedMobile ->
                    VelaAutopilotController.rescanNow(this, switchToAutomatic, expectedMobile)
                },
                onClearAutopilotCache = {
                    VelaAutopilotController.clearTripletCache(this)
                },
                onSelectManualPreset = { preset ->
                    VelaDpiProxyController.setPreset(this, preset)
                },
                onToggleTg = {
                    VelaTelegramProxyController.toggle(this)
                },
                onConnectTgDirect = {
                    openTelegramProxyLink()
                },
                onAddTgPort = { port ->
                    openTelegramProxyLink(port)
                },
                onCopyTgLink = {
                    val link = VelaTelegramProxyController.buildTgProxyDeepLink()
                    if (link == null) {
                        Toast.makeText(this, R.string.tg_not_running_short, Toast.LENGTH_SHORT).show()
                    } else {
                        copyToClipboard("VelaMirel Telegram Proxy", link, R.string.tg_link_copied, sensitive = true)
                    }
                },
                onToggleSocks5 = {
                    if (XrayEngine.state.value.xrayControl == null || VelaDpiProxyController.state.value.running) {
                        VelaDpiProxyController.toggleStandalone(this)
                    }
                },
                onSaveTuning = { next ->
                    val prev = VelaSettingsStore.state.value
                    val saved = VelaSettingsStore.save(this, next)
                    if (prev.vpnMode != saved.vpnMode) VelaQuickTileService.requestSync(this)
                    val vpnRunningNow = VelaVpnService.isRunning.value
                    val (vpnMobileNow, netKeyNow) = VelaVpnService.currentNetworkContext()
                    val isMobileNow = if (vpnRunningNow) vpnMobileNow else VelaDpiProxyController.isCellularActive(this)
                    val manualNow = VelaDpiProxyController.isManualCustomStrategyActive(saved, isMobileNow)
                    val manualPrev = VelaDpiProxyController.isManualCustomStrategyActive(prev, isMobileNow)
                    val manualArgsNow = VelaDpiProxyController.effectiveCustomArgs(saved, isMobileNow)
                    val manualArgsPrev = VelaDpiProxyController.effectiveCustomArgs(prev, isMobileNow)
                    val manualJustActivated = manualNow && (!manualPrev || manualArgsNow != manualArgsPrev)
                    if (manualJustActivated && VelaAutopilotController.state.value.enabled) {
                        VelaAutopilotController.cancelAndReset()
                        // In split Wi-Fi/Mobile mode keep global Autopilot armed so the other slot stays automatic.
                        if (!saved.dpiSplitByNetwork) {
                            VelaAutopilotController.setEnabled(
                                context = this,
                                enabled = false,
                                vpnRunning = false,
                                standaloneRunning = false,
                                isMobile = isMobileNow,
                                netKey = if (vpnRunningNow) netKeyNow else if (isMobileNow) "standalone_cell" else "standalone_wifi",
                                preferredPreset = VelaDpiProxyController.state.value.preset,
                            )
                        }
                    }
                    val routingModeUnchanged = if (saved.engineOperatingMode != prev.engineOperatingMode) {
                        val mappedMode = when (saved.engineOperatingMode) {
                            "dpi_only" -> TunnelRoutingMode.DPI_ONLY
                            "warp_only" -> TunnelRoutingMode.FULL_WARP_MASQUE
                            else -> TunnelRoutingMode.HYBRID_WARP_SPLIT
                        }
                        val alreadyInTargetMode = VelaWarpController.state.value.mode == mappedMode
                        VelaWarpController.setMode(this, mappedMode)
                        VelaQuickTileService.requestSync(this)
                        alreadyInTargetMode
                    } else {
                        true
                    }
                    if (routingModeUnchanged) {
                        val addressOrTransport = prev.masqueEndpoint != saved.masqueEndpoint ||
                            prev.masqueTransport != saved.masqueTransport
                        val sni = prev.masqueSni != saved.masqueSni
                        val awg = hasCustomAwgProfileChange(prev, saved) ||
                            (!saved.customAwgConfigEnabled && hasBuiltinAwgChange(prev, saved))
                        when {
                            hasSharedVpnChange(prev, saved) || (awg && (sni || addressOrTransport)) ->
                                VelaVpnService.onLiveTuningChanged(this)
                            addressOrTransport -> VelaVpnService.onLiveTuningChanged(this, masqueProfileOnly = true)
                            sni -> VelaVpnService.onLiveTuningChanged(this, masqueSniOnly = true)
                            awg -> VelaVpnService.onLiveTuningChanged(this, awgProfileOnly = true)
                        }
                    }
                    if (hasDpiRelevantDiff(prev, saved)) {
                        VelaDpiProxyController.onLiveTuningChanged(this)
                    }
                    if (hasTgRelevantDiff(prev, saved)) {
                        VelaTelegramProxyController.onLiveTuningChanged(this)
                    }
                },
                onAddQuickTile = {
                    if (!VelaQuickTileService.requestAddTilePrompt(this)) {
                        Toast.makeText(this, R.string.tile_add_manual_hint, Toast.LENGTH_LONG).show()
                    }
                },
                onRotateTgSecret = {
                    VelaTelegramProxyController.rotateSecret(this)
                },
                onResetWarpOverrides = {
                    lifecycleScope.launch {
                        if (!withContext(Dispatchers.IO) {
                            val app = applicationContext
                            val old = SniStore.readOrNull(app) ?: return@withContext false
                            val reset = old.copy(wifi = "", mobile = "")
                            if (old != reset && !SniStore.save(app, old, reset)) return@withContext false
                            if (PersonalWarpStore.clear(app)) return@withContext true
                            // Do not discard personal AWG preferences on a failed SNI write.
                            // Restore SNI only if nothing else changed in the meantime.
                            if (old != reset && !SniStore.save(app, reset, old)) {
                                ProtocolHistory.invalidatePlans()
                                VelaVpnService.onLiveTuningChanged(app, masqueSniOnly = true)
                            }
                            false
                        }) {
                            Toast.makeText(this@MainActivity, R.string.personal_warp_error, Toast.LENGTH_SHORT).show()
                            return@launch
                        }
                        ProtocolHistory.invalidatePlans()
                        val cur = VelaSettingsStore.load(this@MainActivity)
                        VelaSettingsStore.save(
                            this@MainActivity,
                            cur.copy(
                                warpEndpointPreset = "auto",
                                masqueEndpoint = "",
                                telegramWebViaAwg = false,
                                masqueSni = "",
                                awgJunkPreset = "auto",
                                awgI1Preset = "auto",
                                warpDnsPreset = "auto",
                                customAwgConfigEnabled = false,
                                customAwgFallbackCfEndpoints = true,
                            ),
                        )
                        VelaVpnService.onLiveTuningChanged(this@MainActivity)
                    }
                },
                onOpenBatterySettings = {
                    OemBackgroundHelper.requestIgnoreBatteryOptimizations(this)
                },
                onOpenOemBackgroundSettings = {
                    OemBackgroundHelper.openOemBackgroundSettings(this)
                },
                onRequestNotifications = {
                    requestNotificationsFromOnboarding()
                },
                onOpenAutostartSettings = {
                    OemBackgroundHelper.openOemAutostartSettings(this)
                },
                onSetAutostartReviewed = { reviewed ->
                    OemBackgroundHelper.setAutostartReviewed(this, reviewed)
                    autostartReviewedState.value = reviewed
                },
                onSetBatteryReviewed = { reviewed ->
                    OemBackgroundHelper.setBatteryReviewed(this, reviewed)
                    backgroundAccessState.value = backgroundAccessState.value.copy(batteryReviewed = reviewed)
                },
                onDismissPermissionsOnboarding = {
                    if (startupSheetState.value == StartupSheet.PERMISSIONS) {
                        OemBackgroundHelper.markOnboardingCompleted(this)
                        inlineSetup = false
                        startupSheetState.value = pendingWhatsNew(VelaSettingsStore.state.value.showWhatsNewOnUpdate)
                    }
                },
                onOpenPermissionsWizard = {
                    refreshPermissionStates()
                    startupSheetState.value = StartupSheet.PERMISSIONS
                },
                onDismissBatteryBanner = {
                    OemBackgroundHelper.acknowledgeBatteryBanner(this)
                    batteryBannerDismissedState.value = true
                },
                onClearVelaCaches = {
                    VelaVpnService.clearRuntimeNetworkCaches(this)
                    Toast.makeText(this, R.string.cache_cleared_ok, Toast.LENGTH_SHORT).show()
                },
                onOpenAppInfo = { targetPkg ->
                    runCatching {
                        startActivity(
                            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                                data = Uri.fromParts("package", targetPkg, null)
                            }
                        )
                    }
                },
                onOpenExternalUrl = { label, url ->
                    val opened = runCatching {
                        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                        true
                    }.getOrDefault(false)
                    if (!opened) {
                        copyToClipboard(label, url, R.string.link_copied_fallback)
                    }
                },
                onSelectTheme = { theme ->
                    VelaSettingsStore.setSurfaceTheme(this, theme)
                },
                onSelectAccent = { accent ->
                    VelaSettingsStore.setAccentPreset(this, accent)
                },
                onToggleAnimations = { enabled ->
                    VelaSettingsStore.setAnimationsEnabled(this, enabled)
                },
                onRefreshWarpKey = {
                    VelaWarpController.refreshIdentity(this)
                },
                onBindWarpLicense = { key, onDone ->
                    VelaWarpController.bindMasqueLicense(this, key) { ok, err ->
                        runOnUiThread { onDone(ok, err) }
                    }
                },
                onUnbindWarpLicense = { onDone ->
                    VelaWarpController.unbindMasqueLicense(this) { ok, err ->
                        runOnUiThread { onDone(ok, err) }
                    }
                },
                onImportBackup = {
                    launchFilePicker { importBackupLauncher.launch(arrayOf("application/json", "text/plain", "*/*")) }
                },
                onExportBackup = {
                    launchFilePicker { exportBackupLauncher.launch("velamirel-backup-${BuildConfig.VERSION_NAME}.json") }
                },
                onSaveHealthReport = { summary ->
                    if (pendingHealthSummary == null && pendingLogReport == null) {
                        pendingHealthSummary = summary
                        if (!launchFilePicker { healthSummaryLauncher.launch("vela-network.txt") }) {
                            pendingHealthSummary = null
                        }
                    } else Toast.makeText(this, R.string.diag_export_failed, Toast.LENGTH_SHORT).show()
                },
                onSaveLogFile = save@{ reportText ->
                    if (pendingHealthSummary != null || pendingLogReport != null) {
                        Toast.makeText(this, R.string.diag_export_failed, Toast.LENGTH_SHORT).show()
                        return@save
                    }
                    pendingLogReport = reportText
                    val stamp = SimpleDateFormat("yyyyMMdd_HHmm", Locale.US).format(Date())
                    if (!launchFilePicker { exportLogLauncher.launch("velamirel_$stamp.log.txt") }) {
                        pendingLogReport = null
                    }
                },
                onClearLogs = {
                    val cleared = withContext(Dispatchers.IO) { VelaNative.clearLogs() }
                    Toast.makeText(this, if (cleared) R.string.log_cleared_ok else R.string.log_clear_failed, Toast.LENGTH_SHORT).show()
                },
                onTestCustomStrategy = { args, timeoutMs, domains ->
                    val vpnRunning = VelaVpnService.isRunning.value
                    val (vpnMobile, _) = VelaVpnService.currentNetworkContext()
                    val isMobile = if (vpnRunning) vpnMobile else VelaDpiProxyController.isCellularActive(this)
                    withContext(Dispatchers.IO) {
                        VelaNative.probeCustomDpiStrategy(
                            args = args,
                            isMobile = isMobile,
                            timeoutMs = timeoutMs,
                            domains = domains,
                        )
                    }
                },
                onRunNetworkTest = {
                    NetworkModeProbe.runParallelTest(this, VelaSettingsStore.state.value)
                },
                onRunAutoSetupProbe = {
                    val restricted = OemBackgroundHelper.readChecks(this).battery == false &&
                        !(OemBackgroundHelper.isBannerAcknowledged(this) && OemBackgroundHelper.currentProfile().aggressiveBgKiller)
                    VelaAutoSetupEngine.runProbe(
                        context = this,
                        tuning = VelaSettingsStore.state.value,
                        strictPrivateDnsHost = VelaVpnService.strictPrivateDnsHost.value,
                        batteryRestricted = restricted,
                    )
                },
                onApplyAutoSetup = applyPlan@{ plan, startTgProxy ->
                    if (XrayEngine.state.value.xrayControl != null) return@applyPlan null
                    val prevTuning = VelaSettingsStore.state.value
                    val prevMode = VelaWarpController.state.value.mode
                    val prevApEnabled = VelaAutopilotController.state.value.enabled
                    val prevTgRunning = VelaTelegramProxyController.state.value.running
                    val vpnRunningNow = VelaVpnService.isRunning.value
                    val snapshot = AutoSetupBackupSnapshot(
                        previousTuning = prevTuning,
                        previousMode = prevMode,
                        previousAutopilotEnabled = prevApEnabled,
                        previousTgRunning = prevTgRunning,
                        previousVpnRunning = vpnRunningNow,
                        previousVpnRequested = VelaVpnService.wasDesiredRunning(this),
                        startedTgProxy = !prevTgRunning && (startTgProxy || (!vpnRunningNow && prevTuning.tgSyncWithVpn)),
                    )
                    val targetMode = plan.recommendedMode ?: return@applyPlan null
                    val nextTuning = VelaAutoSetupEngine.buildAppliedTuning(prevTuning, prevMode, plan)
                    VelaAutoSetupEngine.requireCurrent(plan, NetworkModeProbe.physical(this)?.second)
                    val accepted = VelaAutoSetupEngine.saveAndRequestVpn(
                        previous = snapshot,
                        next = nextTuning,
                        mode = targetMode,
                        persist = { tuning, mode ->
                            VelaSettingsStore.save(this, tuning)
                            VelaWarpController.syncSavedModeOnly(this, mode)
                        },
                        requestStart = { startVelaVpnService(notifyFailure = false) },
                    )
                    if (!accepted) {
                        VelaQuickTileService.requestSync(this)
                        VelaNative.appendHostLog("auto_setup", "stage=apply result=start_rejected restored=true")
                        return@applyPlan null
                    }
                    val (_, netKeyNow) = VelaVpnService.currentNetworkContext()
                    val apBlocked = targetMode == TunnelRoutingMode.FULL_WARP_MASQUE ||
                        targetMode == TunnelRoutingMode.FULL_WARP_AWG
                    if (plan.enableAutopilot && !plan.keepManualDpi && !apBlocked) {
                        VelaAutopilotController.setEnabled(
                            context = this,
                            enabled = true,
                            vpnRunning = vpnRunningNow,
                            standaloneRunning = VelaDpiProxyController.state.value.running,
                            isMobile = plan.isMobile,
                            netKey = if (vpnRunningNow) netKeyNow else if (plan.isMobile) "standalone_cell" else "standalone_wifi",
                            preferredPreset = VelaDpiProxyController.state.value.preset,
                        )
                    }
                    if (vpnRunningNow) VelaVpnService.onLiveTuningChanged(this)
                    if (hasDpiRelevantDiff(prevTuning, nextTuning)) {
                        VelaDpiProxyController.onLiveTuningChanged(this)
                    }
                    val usesInVpnMirrly = vpnRunningNow &&
                        targetMode != TunnelRoutingMode.FULL_WARP_MASQUE &&
                        targetMode != TunnelRoutingMode.FULL_WARP_AWG
                    if (startTgProxy && (vpnRunningNow || !prevTuning.tgSyncWithVpn)) {
                        if (prevTgRunning) {
                            if (hasTgRelevantDiff(prevTuning, nextTuning) && !usesInVpnMirrly) {
                                VelaTelegramProxyController.onLiveTuningChanged(this)
                            }
                        } else {
                            VelaTelegramProxyController.startIfNotRunning(this)
                        }
                    } else if (hasTgRelevantDiff(prevTuning, nextTuning) && !usesInVpnMirrly) {
                        VelaTelegramProxyController.onLiveTuningChanged(this)
                    }
                    VelaQuickTileService.requestSync(this)
                    VelaNative.appendHostLog(
                        "auto_setup",
                        "applied mode=${targetMode.key} tx=${nextTuning.masqueTransport} net=${if (plan.isMobile) "mobile" else "wifi"} tgProxy=${snapshot.startedTgProxy}",
                    )
                    snapshot
                },
                onRollbackAutoSetup = { snapshot ->
                    val curTuning = VelaSettingsStore.state.value
                    // Auto setup does not own manual addresses, profile overrides or SNI.
                    VelaSettingsStore.save(
                        this,
                        snapshot.previousTuning.copy(
                            masqueSni = curTuning.masqueSni,
                            masqueEndpoint = curTuning.masqueEndpoint,
                            telegramWebViaAwg = curTuning.telegramWebViaAwg,
                            warpEndpointPreset = curTuning.warpEndpointPreset,
                            customWarpEndpoint = curTuning.customWarpEndpoint,
                            awgJunkPreset = curTuning.awgJunkPreset,
                            awgI1Preset = curTuning.awgI1Preset,
                            customAwgConfigEnabled = curTuning.customAwgConfigEnabled,
                            customAwgFallbackCfEndpoints = curTuning.customAwgFallbackCfEndpoints,
                        ),
                    )
                    val vpnRunningNow = VelaVpnService.isRunning.value
                    val rollback = rollbackServices(snapshot, vpnRunningNow || VelaVpnService.wasDesiredRunning(this))
                    val physical = NetworkModeProbe.physical(this)?.second
                    val isMobileNow = physical?.transport == app.velamirel.client.core.ProbeTransport.MOBILE
                    val restoredMode = if (physical == null) snapshot.previousMode else VelaWarpController.resolveModeForNetwork(
                        snapshot.previousTuning, isMobileNow, snapshot.previousMode,
                    )
                    VelaWarpController.syncSavedModeOnly(this, restoredMode)
                    val (_, netKeyNow) = VelaVpnService.currentNetworkContext()
                    val apBlocked = restoredMode == TunnelRoutingMode.FULL_WARP_MASQUE ||
                        restoredMode == TunnelRoutingMode.FULL_WARP_AWG
                    VelaAutopilotController.setEnabled(
                        context = this,
                        enabled = snapshot.previousAutopilotEnabled,
                        vpnRunning = vpnRunningNow && !rollback.stopVpn && !apBlocked,
                        standaloneRunning = VelaDpiProxyController.state.value.running,
                        isMobile = isMobileNow,
                        netKey = if (vpnRunningNow) netKeyNow else if (isMobileNow) "standalone_cell" else "standalone_wifi",
                        preferredPreset = VelaDpiProxyController.state.value.preset,
                    )
                    if (rollback.stopVpn) {
                        stopVelaVpnService(keepTelegram = !rollback.stopTelegram)
                    } else if (vpnRunningNow) {
                        VelaVpnService.onLiveRoutingModeChanged(this, restoredMode, forceRestart = true)
                    }
                    if (hasDpiRelevantDiff(curTuning, snapshot.previousTuning)) {
                        VelaDpiProxyController.onLiveTuningChanged(this)
                    }
                    if (rollback.stopTelegram) {
                        VelaTelegramProxyController.stopIfRunning(this)
                    } else if (hasTgRelevantDiff(curTuning, snapshot.previousTuning)) {
                        VelaTelegramProxyController.onLiveTuningChanged(this)
                    }
                    VelaQuickTileService.requestSync(this)
                    VelaNative.appendHostLog("auto_setup", "rolled back mode=${restoredMode.key} stopVpn=${rollback.stopVpn} stopTg=${rollback.stopTelegram}")
                    Toast.makeText(this, R.string.auto_setup_rolled_back_toast, Toast.LENGTH_SHORT).show()
                },
                updateState = updateState,
                showWhatsNewSheet = startupSheet == StartupSheet.WHATS_NEW,
                showUpdateSheet = showUpdateSheet,
                onDismissWhatsNew = {
                    if (startupSheetState.value == StartupSheet.WHATS_NEW) {
                        VelaSettingsStore.markWhatsNewSeen(this, BuildConfig.VERSION_CODE)
                        startupSheetState.value = null
                    }
                },
                onOpenWhatsNew = {
                    startupSheetState.value = StartupSheet.WHATS_NEW
                },
                onCheckUpdates = {
                    showUpdateSheetState.value = true
                    VelaAppUpdater.checkForUpdates(applicationContext, manual = true)
                },
                onOpenUpdateSheet = {
                    showUpdateSheetState.value = true
                },
                onDismissUpdateSheet = {
                    installVerification?.cancel()
                    showUpdateSheetState.value = false
                },
                onDismissUpdateBanner = {
                    VelaAppUpdater.dismissBanner()
                },
                onDownloadUpdate = { info ->
                    VelaAppUpdater.downloadAndVerify(applicationContext, info)
                },
                onInstallUpdate = { apkFile ->
                    if (installVerification?.isActive != true) {
                        installVerification = lifecycleScope.launch {
                            val message = when (VelaAppUpdater.launchApkInstall(this@MainActivity, apkFile)) {
                                InstallLaunchOutcome.LAUNCHED -> return@launch
                                InstallLaunchOutcome.NEEDS_UNKNOWN_SOURCES_PERMISSION -> R.string.update_install_perm_toast
                                InstallLaunchOutcome.FILE_MISSING,
                                InstallLaunchOutcome.BLOCKED -> R.string.update_err_install_blocked
                            }
                            Toast.makeText(this@MainActivity, message, Toast.LENGTH_LONG).show()
                        }
                    }
                },
            )
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleTileEntry(intent)
    }

    private fun handleTileEntry(intent: Intent) {
        entryNotice = when (intent.action) {
            TileLaunch.NEED_PERMISSION -> VpnEntryNotice.NEED_PERMISSION
            TileLaunch.START_FAILED -> VpnEntryNotice.FAILED
            else -> return
        }
        entryEvent++
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putString("pending_health_summary", pendingHealthSummary)
        outState.putString("startup_sheet", startupSheetState.value?.name)
        outState.putString("vpn_entry", entryNotice?.name)
        outState.putBoolean("vpn_consent_pending", consentPending)
        outState.putBoolean("notifications_asked", askedPostNotifications)
        super.onSaveInstanceState(outState)
    }

    override fun onResume() {
        super.onResume()
        checkingInForeground = true
        VelaVpnService.refreshStrictPrivateDns(this)
        refreshPermissionStates()
        // Settings can finish before the system service publishes the new state.
        if (startupSheetState.value == StartupSheet.PERMISSIONS) {
            pendingPermissionRefresh = lifecycleScope.launch {
                delay(900)
                if (startupSheetState.value == StartupSheet.PERMISSIONS) refreshPermissionStates()
            }
        }
    }

    override fun onPause() {
        installVerification?.cancel()
        checkingInForeground = false
        batteryConfirmation?.cancel()
        batteryConfirmation = null
        confirmedBattery = false
        pendingPermissionRefresh?.cancel()
        pendingPermissionRefresh = null
        super.onPause()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) {
            refreshPermissionStates()
        }
    }

    private fun refreshPermissionStates() {
        val sample = OemBackgroundHelper.readChecks(this)
        if (sample.battery != true) {
            batteryConfirmation?.cancel()
            batteryConfirmation = null
            confirmedBattery = false
        }
        val checks = sample.duringConfirmation(
            hyperOs = OemBackgroundHelper.currentProfile().family == OemFamily.XIAOMI_HYPEROS,
            confirmed = confirmedBattery,
        )
        if (checks.confirmingBattery && checkingInForeground && batteryConfirmation == null) {
            batteryConfirmation = lifecycleScope.launch {
                delay(15_000)
                batteryConfirmation = null
                confirmedBattery = true
                refreshPermissionStates()
            }
        }
        notificationsGrantedState.value = checks.notifications == true
        batteryUnrestrictedState.value = checks.battery == true
        backgroundAccessState.value = OemBackgroundHelper.recordChecks(this, checks)
        autostartReviewedState.value = OemBackgroundHelper.isAutostartReviewed(this)
        batteryBannerDismissedState.value = OemBackgroundHelper.isBannerAcknowledged(this)
    }

    private fun requestNotificationsFromOnboarding() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU || OemBackgroundHelper.notificationRuntimeGranted(this)) {
            OemBackgroundHelper.openNotificationSettings(this)
            return
        }
        if (!askedPostNotifications ||
            ActivityCompat.shouldShowRequestPermissionRationale(this, Manifest.permission.POST_NOTIFICATIONS)
        ) {
            askedPostNotifications = true
            runCatching { notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS) }
                .onFailure { OemBackgroundHelper.openNotificationSettings(this) }
        } else {
            OemBackgroundHelper.openNotificationSettings(this)
        }
    }

    private fun hasBuiltinAwgChange(prev: VelaTuningSettings, next: VelaTuningSettings): Boolean =
        next.warpEndpointPreset != prev.warpEndpointPreset ||
            next.awgJunkPreset != prev.awgJunkPreset ||
            next.awgI1Preset != prev.awgI1Preset ||
            (next.warpEndpointPreset == "custom" && next.customWarpEndpoint != prev.customWarpEndpoint)

    private fun hasSharedVpnChange(prev: VelaTuningSettings, next: VelaTuningSettings): Boolean =
        next.lanProxyEnabled != prev.lanProxyEnabled ||
            next.ipStackMode != prev.ipStackMode ||
            next.hostAutolearnEnabled != prev.hostAutolearnEnabled ||
            next.dpiDesyncMethod != prev.dpiDesyncMethod ||
            next.dpiTlsRecEnabled != prev.dpiTlsRecEnabled ||
            next.dpiAnti16kbEnabled != prev.dpiAnti16kbEnabled ||
            next.dpiDropSackEnabled != prev.dpiDropSackEnabled ||
            next.dpiCustomArgs != prev.dpiCustomArgs ||
            next.dpiManualStrategyActive != prev.dpiManualStrategyActive ||
            next.dpiActiveStrategyName != prev.dpiActiveStrategyName ||
            next.dpiSplitByNetwork != prev.dpiSplitByNetwork ||
            next.dpiMobileCustomArgs != prev.dpiMobileCustomArgs ||
            next.dpiMobileManualStrategyActive != prev.dpiMobileManualStrategyActive ||
            next.dpiMobileActiveStrategyName != prev.dpiMobileActiveStrategyName ||
            next.dropQuicOn443 != prev.dropQuicOn443 ||
            next.aiSplitEnabled != prev.aiSplitEnabled ||
            next.aiDotSni != prev.aiDotSni ||
            next.youtubeEuDoh != prev.youtubeEuDoh ||
            next.dohEnabled != prev.dohEnabled ||
            next.dnsProvider != prev.dnsProvider ||
            next.customDohUrl != prev.customDohUrl ||
            next.dnsFallbackIp != prev.dnsFallbackIp ||
            next.gameDnsEnabled != prev.gameDnsEnabled ||
            next.bypassRuApps != prev.bypassRuApps ||
            next.appListType != prev.appListType ||
            next.autopilotWarpFallback != prev.autopilotWarpFallback ||
            next.targetWarpSplitEnabled != prev.targetWarpSplitEnabled ||
            next.hybridYoutubeAlwaysWarp != prev.hybridYoutubeAlwaysWarp ||
            next.telegramWebViaAwg != prev.telegramWebViaAwg ||
            next.warpIpv4Only != prev.warpIpv4Only ||
            next.warpDnsPreset != prev.warpDnsPreset ||
            next.customSplitDomains != prev.customSplitDomains ||
            next.customBypassDomains != prev.customBypassDomains ||
            next.modeSplitByNetwork != prev.modeSplitByNetwork ||
            next.wifiRoutingMode != prev.wifiRoutingMode ||
            next.mobileRoutingMode != prev.mobileRoutingMode ||
            next.telegramSmartRouting != prev.telegramSmartRouting ||
            next.tgCfEnabled != prev.tgCfEnabled ||
            next.tgPoolSize != prev.tgPoolSize ||
            next.tgBufferKb != prev.tgBufferKb ||
            next.tgTlsSplit != prev.tgTlsSplit ||
            next.tgVerbose != prev.tgVerbose ||
            next.tgCfDomain != prev.tgCfDomain ||
            next.tgHttp80Enabled != prev.tgHttp80Enabled ||
            next.excludedPackages != prev.excludedPackages

    private fun hasDpiRelevantDiff(prev: VelaTuningSettings, next: VelaTuningSettings): Boolean =
        next.lanProxyEnabled != prev.lanProxyEnabled ||
            next.proxyIp != prev.proxyIp ||
            next.proxyPort != prev.proxyPort ||
            next.hostAutolearnEnabled != prev.hostAutolearnEnabled ||
            next.dpiDesyncMethod != prev.dpiDesyncMethod ||
            next.dpiTlsRecEnabled != prev.dpiTlsRecEnabled ||
            next.dpiAnti16kbEnabled != prev.dpiAnti16kbEnabled ||
            next.dpiDropSackEnabled != prev.dpiDropSackEnabled ||
            next.dpiCustomArgs != prev.dpiCustomArgs ||
            next.dpiManualStrategyActive != prev.dpiManualStrategyActive ||
            next.dpiActiveStrategyName != prev.dpiActiveStrategyName ||
            next.dpiSplitByNetwork != prev.dpiSplitByNetwork ||
            next.dpiMobileCustomArgs != prev.dpiMobileCustomArgs ||
            next.dpiMobileManualStrategyActive != prev.dpiMobileManualStrategyActive ||
            next.dpiMobileActiveStrategyName != prev.dpiMobileActiveStrategyName

    private fun hasTgRelevantDiff(prev: VelaTuningSettings, next: VelaTuningSettings): Boolean =
        next.lanProxyEnabled != prev.lanProxyEnabled ||
            next.dohEnabled != prev.dohEnabled ||
            next.dnsProvider != prev.dnsProvider ||
            next.customDohUrl != prev.customDohUrl ||
            next.tgCfEnabled != prev.tgCfEnabled ||
            next.tgPoolSize != prev.tgPoolSize ||
            next.tgBufferKb != prev.tgBufferKb ||
            next.tgTlsSplit != prev.tgTlsSplit ||
            next.tgVerbose != prev.tgVerbose ||
            next.tgCfDomain != prev.tgCfDomain ||
            next.tgHttp80Enabled != prev.tgHttp80Enabled

    private fun syncSystemBars(theme: SurfaceTheme) {
        window.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS)
        @Suppress("DEPRECATION")
        window.statusBarColor = android.graphics.Color.TRANSPARENT
        @Suppress("DEPRECATION")
        window.navigationBarColor = android.graphics.Color.TRANSPARENT
        WindowInsetsControllerCompat(window, window.decorView).apply {
            isAppearanceLightStatusBars = theme.isLight
            isAppearanceLightNavigationBars = theme.isLight
        }
    }

    private fun requestAndStartVpn() {
        if (consentPending || VelaVpnService.isRunning.value || XrayEngine.state.value.xrayControl != null) return
        entryNotice = null
        val prep = runCatching { VpnService.prepare(this) }.getOrElse {
            entryNotice = VpnEntryNotice.FAILED
            return
        }
        if (prep != null) {
            consentPending = true
            runCatching { vpnPermissionLauncher.launch(prep) }.onFailure {
                consentPending = false
                entryNotice = VpnEntryNotice.FAILED
            }
        } else {
            startFromHome()
        }
    }

    private fun startFromHome() {
        entryNotice = if (startVelaVpnService()) null else VpnEntryNotice.FAILED
    }

    private fun startVelaVpnService(notifyFailure: Boolean = true): Boolean {
        if (XrayEngine.state.value.xrayControl != null) {
            if (notifyFailure) Toast.makeText(this, R.string.home_xray_stop_first, Toast.LENGTH_SHORT).show()
            return false
        }
        val previouslyRequested = VelaVpnService.wasDesiredRunning(this)
        VelaVpnService.setDesiredRunning(this, true)
        val intent = Intent(this, VelaVpnService::class.java).setAction(VelaVpnService.ACTION_START)
        return try {
            checkNotNull(ContextCompat.startForegroundService(this, intent))
            true
        } catch (failure: RuntimeException) {
            VelaVpnService.setDesiredRunning(this, previouslyRequested)
            VelaNative.appendHostLog("vpn", "start_rejected reason=${failure.javaClass.simpleName}")
            if (notifyFailure) Toast.makeText(this, R.string.err_engine_start, Toast.LENGTH_SHORT).show()
            false
        }
    }

    private fun stopVelaVpnService(keepTelegram: Boolean = false) {
        val intent = Intent(this, VelaVpnService::class.java).setAction(VelaVpnService.ACTION_STOP)
            .putExtra(VelaVpnService.EXTRA_KEEP_TELEGRAM, keepTelegram)
        runCatching { startService(intent) }.onFailure { err ->
            Toast.makeText(this, err.message ?: getString(R.string.err_engine_start), Toast.LENGTH_SHORT).show()
        }
    }

    private fun importAwgConfFromUri(uri: Uri, attempt: AwgConfigDraft.ReadAttempt) {
        val editor = awgEditor
        val appCtx = applicationContext
        editor.viewModelScope.launch(Dispatchers.IO) {
            val loaded = runCatching {
                val displayName = appCtx.contentResolver.query(
                    uri,
                    arrayOf(OpenableColumns.DISPLAY_NAME),
                    null,
                    null,
                    null,
                )?.use { cursor ->
                    if (cursor.moveToFirst()) cursor.getString(0).orEmpty() else ""
                }.orEmpty()
                val raw = appCtx.contentResolver.openInputStream(uri)?.use { stream ->
                    val buffer = ByteArray(4096)
                    val out = ByteArrayOutputStream()
                    var total = 0
                    while (true) {
                        val read = stream.read(buffer)
                        if (read <= 0) break
                        total += read
                        if (total > CustomAwgConfigParser.MAX_CONFIG_BYTES) {
                            error("too_large")
                        }
                        out.write(buffer, 0, read)
                    }
                    String(out.toByteArray(), Charsets.UTF_8)
                }.orEmpty()
                displayName to raw
            }
            withContext(Dispatchers.Main) {
                val error = loaded.exceptionOrNull()?.let { if (it.message == "too_large") "too_large" else "io" }
                if (editor.finishRead(attempt, error)) {
                    val (name, raw) = loaded.getOrThrow()
                    editor.applyCustomAwgImport(appCtx, raw, name)
                }
            }
        }
    }

    private fun formatCustomAwgError(code: String): String = when (code) {
        "empty" -> getString(R.string.custom_awg_err_empty)
        "too_large" -> getString(R.string.custom_awg_err_size)
        "invalid_private_key" -> getString(R.string.custom_awg_err_privkey)
        "invalid_public_key" -> getString(R.string.custom_awg_err_pubkey)
        "invalid_preshared_key" -> getString(R.string.custom_awg_err_psk)
        "invalid_endpoint" -> getString(R.string.custom_awg_err_endpoint)
        "invalid_i_packet" -> getString(R.string.custom_awg_err_i_packet)
        "keystore_failed" -> getString(R.string.custom_awg_err_keystore)
        else -> getString(R.string.custom_awg_err_generic)
    }

    private fun importBackupFromUri(uri: Uri) {
        val appCtx = applicationContext
        applyBackup {
            val raw = appCtx.contentResolver.openInputStream(uri)?.use { stream ->
                val buffer = ByteArray(8192)
                val out = ByteArrayOutputStream()
                var total = 0
                while (true) {
                    val read = stream.read(buffer)
                    if (read <= 0) break
                    total += read
                    if (total > VelaBackupManager.MAX_BACKUP_BYTES) error("File exceeds 2 MiB limit")
                    out.write(buffer, 0, read)
                }
                String(out.toByteArray(), Charsets.UTF_8)
            }.orEmpty()
            VelaBackupManager.parseBackupJson(raw)
        }
    }

    private fun applyBackup(confirmed: ConfirmedSiteRoutes? = null, read: () -> ParsedBackupConfig) {
        val appCtx = applicationContext
        backupNoticeState = null
        lifecycleScope.launch(Dispatchers.IO) {
            val (parsed, outcome) = runCatching {
                val parsed = read()
                parsed to VelaBackupManager.applyParsedBackup(appCtx, parsed, confirmed)
            }.getOrElse { err ->
                withContext(Dispatchers.Main) {
                    backupNoticeState = getString(R.string.backup_io_error, err.message ?: "IO")
                }
                return@launch
            }
            if (outcome.ok) {
                VelaSettingsStore.load(appCtx)
            }
            withContext(Dispatchers.Main) {
                when {
                    outcome.needsAwgFile || outcome.conflictingSites.isNotEmpty() || outcome.blockedBy != null -> {
                        backupReview.pending = parsed to outcome
                    }
                    outcome.ok -> backupNoticeState = getString(
                        R.string.backup_import_ok, outcome.importedKeys, outcome.sourceFormat,
                    )
                    else -> backupNoticeState = getString(R.string.backup_io_error, outcome.error ?: "invalid")
                }
            }
        }
    }

    private fun exportBackupToUri(uri: Uri) {
        val appCtx = applicationContext
        lifecycleScope.launch(Dispatchers.IO) {
            val res = runCatching {
                val json = VelaBackupManager.exportVelaBackupJson(appCtx)
                appCtx.contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(json.toByteArray(Charsets.UTF_8))
                    out.flush()
                } ?: error("Cannot open output stream")
            }
            withContext(Dispatchers.Main) {
                res.onSuccess {
                    backupNoticeState = getString(R.string.backup_export_ok)
                }.onFailure { err ->
                    backupNoticeState = getString(R.string.backup_io_error, err.message ?: "IO")
                }
            }
        }
    }

    private fun exportLogToUri(uri: Uri, report: String) {
        val appCtx = applicationContext
        lifecycleScope.launch(Dispatchers.IO) {
            val res = runCatching {
                appCtx.contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(report.toByteArray(Charsets.UTF_8))
                    out.flush()
                } ?: error("Cannot open output stream")
            }
            withContext(Dispatchers.Main) {
                res.onSuccess {
                    Toast.makeText(this@MainActivity, R.string.log_export_ok, Toast.LENGTH_SHORT).show()
                }.onFailure { err ->
                    Toast.makeText(
                        this@MainActivity,
                        getString(R.string.backup_io_error, err.message ?: "IO"),
                        Toast.LENGTH_SHORT,
                    ).show()
                }
            }
        }
    }

    private fun openTelegramProxyLink(port: Int? = null) {
        val link = VelaTelegramProxyController.buildTgProxyDeepLink(port)
        if (link == null) {
            Toast.makeText(this, R.string.tg_not_running_short, Toast.LENGTH_SHORT).show()
            return
        }
        val opened = runCatching {
            startActivity(
                Intent(Intent.ACTION_VIEW, Uri.parse(link)).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
            )
        }.isSuccess
        if (!opened) {
            copyToClipboard("VelaMirel Telegram Proxy", link, R.string.tg_link_copied, sensitive = true)
        }
    }

    private fun pendingWhatsNew(showWhatsNewOnUpdate: Boolean): StartupSheet? =
        StartupSheet.WHATS_NEW.takeIf {
            updateIsDue(
                baseline = releaseBaseline,
                lastSeen = VelaSettingsStore.getLastSeenVersionCode(this),
                enabled = showWhatsNewOnUpdate,
                current = BuildConfig.VERSION_CODE,
            )
        }

    private fun launchFilePicker(open: () -> Unit): Boolean = try {
        open()
        true
    } catch (error: RuntimeException) {
        VelaNative.appendHostLog("documents", "picker_failed=${error.javaClass.simpleName}")
        Toast.makeText(this, R.string.picker_unavailable, Toast.LENGTH_SHORT).show()
        false
    }

    private fun copyToClipboard(label: String, text: String, success: Int, sensitive: Boolean = false) {
        val copied = try {
            val cm = checkNotNull(getSystemService(ClipboardManager::class.java))
            val clip = ClipData.newPlainText(label, text)
            if (sensitive) {
                clip.description.extras = android.os.PersistableBundle().apply {
                    putBoolean("android.content.extra.IS_SENSITIVE", true)
                }
            }
            cm.setPrimaryClip(clip)
            true
        } catch (error: RuntimeException) {
            VelaNative.appendHostLog("clipboard", "write_failed=${error.javaClass.simpleName}")
            false
        }
        Toast.makeText(this, if (copied) success else R.string.clipboard_unavailable, Toast.LENGTH_SHORT).show()
    }
}

// Keep the write alive through an Activity recreation without retaining the old Activity.
private fun AwgConfigDraft.applyCustomAwgImport(appCtx: Context, rawText: String, fileName: String) {
    viewModelScope.launch(Dispatchers.IO) {
        val result = try {
            VelaWarpController.importCustomAwgConfig(
                context = appCtx,
                rawText = rawText,
                fileName = fileName,
                enableImmediately = true,
            )
        } catch (cancelled: kotlinx.coroutines.CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            VelaNative.appendHostLog("awg_import", "error=${failure.javaClass.simpleName}")
            CustomAwgImportOutcome.Error("io")
        }
        withContext(Dispatchers.Main) { finishWrite(result) }
    }
}
