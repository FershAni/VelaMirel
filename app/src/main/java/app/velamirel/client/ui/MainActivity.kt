package app.velamirel.client.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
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
import app.velamirel.client.BuildConfig
import app.velamirel.client.R
import app.velamirel.client.autopilot.VelaAutopilotController
import app.velamirel.client.core.NetworkModeProbe
import app.velamirel.client.core.NetworkTestReport
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.core.VelaNative
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.settings.VelaBackupManager
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.tg.VelaTelegramProxyController
import app.velamirel.client.ui.screens.VelaMirelRoot
import app.velamirel.client.vpn.OemBackgroundHelper
import app.velamirel.client.vpn.VelaQuickTileService
import app.velamirel.client.vpn.VelaVpnService
import app.velamirel.client.warp.CustomAwgConfigParser
import app.velamirel.client.warp.CustomAwgImportOutcome
import app.velamirel.client.warp.VelaWarpController
import java.io.ByteArrayOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : AppCompatActivity() {

    private var backupNoticeState by mutableStateOf<String?>(null)
    private var customAwgNoticeState by mutableStateOf<String?>(null)
    private var customAwgNoticeIsErrorState by mutableStateOf(false)
    private var pendingLogReport: String? = null
    private var askedPostNotifications: Boolean = false
    private val batteryUnrestrictedState = MutableStateFlow(true)
    private val batteryBannerDismissedState = MutableStateFlow(false)
    private val notificationsGrantedState = MutableStateFlow(true)
    private val autostartConfirmedState = MutableStateFlow(false)
    private val showPermissionsOnboardingState = MutableStateFlow(false)
    private var pendingOemBgReturn: Boolean = false
    private var pendingAutostartReturn: Boolean = false

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        VelaVpnService.activeNotificationRefreshIfRunning(this)
        refreshPermissionStates()
    }

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVelaVpnService()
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
        if (uri != null) {
            importAwgConfFromUri(uri)
        }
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

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        VelaNative.initLogFile(this)

        val initialTuning = VelaSettingsStore.load(this)
        VelaDpiProxyController.loadSavedPreset(this)
        VelaWarpController.loadSavedState(this)
        VelaAutopilotController.loadSavedEnabled(this)
        VelaVpnService.refreshStrictPrivateDns(this)
        refreshPermissionStates()
        showPermissionsOnboardingState.value = OemBackgroundHelper.shouldShowPermissionsOnboarding(
            onboardingCompleted = OemBackgroundHelper.isOnboardingCompleted(this),
            notificationsGranted = notificationsGrantedState.value,
            batteryUnrestricted = batteryUnrestrictedState.value || batteryBannerDismissedState.value,
            autostartConfirmed = autostartConfirmedState.value,
        )

        if (savedInstanceState == null) {
            if (initialTuning.tgAutostart || VelaTelegramProxyController.wasDesiredRunning(this)) {
                VelaTelegramProxyController.startIfNotRunning(this)
            }
            if (VelaDpiProxyController.wasDesiredRunning(this) && !VelaVpnService.isRunning.value) {
                VelaDpiProxyController.startIfNotRunning(this)
            }
            if (initialTuning.autoConnect && !VelaVpnService.isRunning.value) {
                if (initialTuning.vpnMode == "proxy") {
                    if (!VelaDpiProxyController.state.value.running) {
                        VelaDpiProxyController.toggleStandalone(this)
                    }
                } else if (VpnService.prepare(this) == null) {
                    startVelaVpnService()
                }
            }
        }
        if (!showPermissionsOnboardingState.value) {
            ensureNotificationPermissionIfNeeded()
        }

        setContent {
            val tuning by VelaSettingsStore.state.collectAsStateWithLifecycle()
            val vpnActive by VelaVpnService.isRunning.collectAsStateWithLifecycle()
            val tunSnap by VelaVpnService.tunTelemetry.collectAsStateWithLifecycle()
            val warpState by VelaWarpController.state.collectAsStateWithLifecycle()
            val autopilotState by VelaAutopilotController.state.collectAsStateWithLifecycle()
            val dpiState by VelaDpiProxyController.state.collectAsStateWithLifecycle()
            val tgState by VelaTelegramProxyController.state.collectAsStateWithLifecycle()
            val strictPrivateDnsHost by VelaVpnService.strictPrivateDnsHost.collectAsStateWithLifecycle()
            val batteryUnrestricted by batteryUnrestrictedState.collectAsStateWithLifecycle()
            val batteryBannerDismissed by batteryBannerDismissedState.collectAsStateWithLifecycle()
            val notificationsGranted by notificationsGrantedState.collectAsStateWithLifecycle()
            val autostartConfirmed by autostartConfirmedState.collectAsStateWithLifecycle()
            val showPermissionsOnboarding by showPermissionsOnboardingState.collectAsStateWithLifecycle()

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
                tunSnap = tunSnap,
                warpState = warpState,
                autopilotState = autopilotState,
                dpiState = dpiState,
                tgState = tgState,
                strictPrivateDnsHost = strictPrivateDnsHost,
                batteryUnrestricted = batteryUnrestricted,
                batteryBannerDismissed = batteryBannerDismissed,
                notificationsGranted = notificationsGranted,
                autostartConfirmed = autostartConfirmed,
                showPermissionsOnboarding = showPermissionsOnboarding,
                backupNotice = backupNoticeState,
                customAwgNotice = customAwgNoticeState,
                customAwgNoticeIsError = customAwgNoticeIsErrorState,
                onPickCustomAwgFile = {
                    importAwgConfLauncher.launch(arrayOf("*/*", "text/plain"))
                },
                onImportCustomAwgText = { rawText ->
                    applyCustomAwgImport(rawText, fileName = "")
                },
                onDeleteCustomAwgConfig = {
                    VelaWarpController.deleteCustomAwgConfig(this)
                    customAwgNoticeState = getString(R.string.custom_awg_deleted)
                    customAwgNoticeIsErrorState = false
                },
                onClearCustomAwgNotice = {
                    customAwgNoticeState = null
                    customAwgNoticeIsErrorState = false
                },
                onCopyText = { label, text ->
                    copyToClipboard(label, text)
                    Toast.makeText(this, R.string.copied_to_clipboard, Toast.LENGTH_SHORT).show()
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
                    ensureNotificationPermissionIfNeeded()
                    if (tuning.vpnMode == "proxy") {
                        if (VelaVpnService.isRunning.value) {
                            stopVelaVpnService()
                        }
                        VelaDpiProxyController.toggleStandalone(this)
                    } else if (VelaVpnService.isRunning.value) {
                        stopVelaVpnService()
                    } else {
                        requestAndStartVpn()
                    }
                },
                onSelectMode = { mode ->
                    val cur = VelaSettingsStore.state.value
                    val nextOp = when (mode) {
                        TunnelRoutingMode.DPI_ONLY -> "dpi_only"
                        TunnelRoutingMode.FULL_WARP_MASQUE, TunnelRoutingMode.FULL_WARP_AWG -> "warp_only"
                        TunnelRoutingMode.HYBRID_WARP_SPLIT -> "auto_mixed"
                    }
                    val (vpnMobile, _) = VelaVpnService.currentNetworkContext()
                    val isMobileNow = if (VelaVpnService.isRunning.value) vpnMobile else VelaDpiProxyController.isCellularActive(this)
                    var updated = if (cur.engineOperatingMode != nextOp) cur.copy(engineOperatingMode = nextOp) else cur
                    if (updated.modeSplitByNetwork) {
                        updated = if (isMobileNow) {
                            updated.copy(mobileRoutingMode = mode.key)
                        } else {
                            updated.copy(wifiRoutingMode = mode.key)
                        }
                    }
                    if (updated != cur) {
                        VelaSettingsStore.save(this, updated)
                    }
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
                    if (enabled) {
                        val cur = VelaSettingsStore.state.value
                        if (cur.dpiManualStrategyActive) {
                            VelaSettingsStore.save(this, cur.copy(dpiManualStrategyActive = false))
                        }
                    }
                    val vpnRunning = VelaVpnService.isRunning.value
                    val curMode = VelaWarpController.state.value.mode
                    val blockedByFullWarp = vpnRunning &&
                        (curMode == TunnelRoutingMode.FULL_WARP_MASQUE || curMode == TunnelRoutingMode.FULL_WARP_AWG)
                    val standaloneRunning = VelaDpiProxyController.state.value.running
                    val (vpnMobile, netKey) = VelaVpnService.currentNetworkContext()
                    val isMobile = if (vpnRunning) vpnMobile else VelaDpiProxyController.isCellularActive(this)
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
                onRescanAutopilot = {
                    val vpnRunning = VelaVpnService.isRunning.value
                    val curMode = VelaWarpController.state.value.mode
                    if (vpnRunning &&
                        (curMode == TunnelRoutingMode.FULL_WARP_MASQUE || curMode == TunnelRoutingMode.FULL_WARP_AWG)
                    ) {
                        return@VelaMirelRoot
                    }
                    val (vpnMobile, netKey) = VelaVpnService.currentNetworkContext()
                    val isMobile = if (vpnRunning) vpnMobile else VelaDpiProxyController.isCellularActive(this)
                    VelaAutopilotController.rescanNow(
                        context = this,
                        isMobile = isMobile,
                        netKey = if (vpnRunning) netKey else if (isMobile) "standalone_cell" else "standalone_wifi",
                        preferredPreset = VelaDpiProxyController.state.value.preset,
                        useTunCounters = vpnRunning,
                    )
                },
                onClearAutopilotCache = {
                    VelaAutopilotController.clearTripletCache(this)
                },
                onSelectManualPreset = { preset ->
                    VelaDpiProxyController.setPreset(this, preset)
                },
                onToggleTg = {
                    ensureNotificationPermissionIfNeeded()
                    VelaTelegramProxyController.toggle(this)
                },
                onConnectTgDirect = {
                    val link = VelaTelegramProxyController.buildTgProxyDeepLink()
                    if (link == null) {
                        Toast.makeText(this, R.string.tg_not_running_short, Toast.LENGTH_SHORT).show()
                    } else {
                        val opened = runCatching {
                            startActivity(
                                Intent(Intent.ACTION_VIEW, Uri.parse(link)).apply {
                                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                }
                            )
                            true
                        }.getOrDefault(false)
                        if (!opened) {
                            copyToClipboard("VelaMirel Telegram Proxy", link)
                            Toast.makeText(this, R.string.tg_link_copied, Toast.LENGTH_SHORT).show()
                        }
                    }
                },
                onCopyTgLink = {
                    val link = VelaTelegramProxyController.buildTgProxyDeepLink()
                    if (link == null) {
                        Toast.makeText(this, R.string.tg_not_running_short, Toast.LENGTH_SHORT).show()
                    } else {
                        copyToClipboard("VelaMirel Telegram Proxy", link)
                        Toast.makeText(this, R.string.tg_link_copied, Toast.LENGTH_SHORT).show()
                    }
                },
                onToggleSocks5 = {
                    ensureNotificationPermissionIfNeeded()
                    VelaDpiProxyController.toggleStandalone(this)
                },
                onSaveTuning = { next ->
                    val prev = VelaSettingsStore.state.value
                    val saved = VelaSettingsStore.save(this, next)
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
                    val modeChanged = saved.engineOperatingMode != prev.engineOperatingMode
                    if (modeChanged) {
                        val mappedMode = when (saved.engineOperatingMode) {
                            "dpi_only" -> TunnelRoutingMode.DPI_ONLY
                            "warp_only" -> TunnelRoutingMode.FULL_WARP_MASQUE
                            else -> TunnelRoutingMode.HYBRID_WARP_SPLIT
                        }
                        val alreadyInTargetMode = VelaWarpController.state.value.mode == mappedMode
                        VelaWarpController.setMode(this, mappedMode)
                        VelaQuickTileService.requestSync(this)
                        if (alreadyInTargetMode && hasVpnRelevantDiff(prev, saved)) {
                            VelaVpnService.onLiveTuningChanged(this)
                        }
                    } else if (hasVpnRelevantDiff(prev, saved)) {
                        VelaVpnService.onLiveTuningChanged(this)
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
                    val cur = VelaSettingsStore.load(this)
                    VelaSettingsStore.save(
                        this,
                        cur.copy(
                            warpEndpointPreset = "auto",
                            customWarpEndpoint = "",
                            masqueSni = "",
                            awgJunkPreset = "auto",
                            awgI1Preset = "auto",
                            warpDnsPreset = "auto",
                            customAwgConfigEnabled = false,
                            customAwgFallbackCfEndpoints = true,
                        ),
                    )
                    VelaVpnService.onLiveTuningChanged(this)
                },
                onOpenBatterySettings = {
                    pendingOemBgReturn = true
                    OemBackgroundHelper.requestIgnoreBatteryOptimizations(this)
                },
                onOpenOemBackgroundSettings = {
                    pendingOemBgReturn = true
                    OemBackgroundHelper.openOemBackgroundSettings(this)
                },
                onRequestNotifications = {
                    requestNotificationsFromOnboarding()
                },
                onOpenAutostartSettings = {
                    pendingAutostartReturn = true
                    OemBackgroundHelper.openOemAutostartSettings(this)
                },
                onDismissPermissionsOnboarding = {
                    OemBackgroundHelper.markOnboardingCompleted(this)
                    showPermissionsOnboardingState.value = false
                },
                onOpenPermissionsWizard = {
                    refreshPermissionStates()
                    showPermissionsOnboardingState.value = true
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
                        copyToClipboard(label, url)
                        Toast.makeText(this, R.string.link_copied_fallback, Toast.LENGTH_SHORT).show()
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
                    importBackupLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
                },
                onExportBackup = {
                    exportBackupLauncher.launch("velamirel-backup-${BuildConfig.VERSION_NAME}.json")
                },
                onSaveLogFile = { reportText ->
                    pendingLogReport = reportText
                    val stamp = SimpleDateFormat("yyyyMMdd_HHmm", Locale.US).format(Date())
                    exportLogLauncher.launch("velamirel_$stamp.log.txt")
                },
                onClearLogs = {
                    VelaNative.clearLogs()
                    Toast.makeText(this, R.string.log_cleared_ok, Toast.LENGTH_SHORT).show()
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
            )
        }
    }

    override fun onResume() {
        super.onResume()
        VelaVpnService.refreshStrictPrivateDns(this)
        refreshPermissionStates()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) {
            refreshPermissionStates()
        }
    }

    private fun refreshPermissionStates() {
        val notifGranted = OemBackgroundHelper.isNotificationPermissionGranted(this)
        val unrestricted = OemBackgroundHelper.isIgnoringBatteryOptimizations(this)
        if (pendingAutostartReturn) {
            pendingAutostartReturn = false
            OemBackgroundHelper.markAutostartConfirmed(this)
        }
        if (unrestricted) {
            pendingOemBgReturn = false
        } else if (pendingOemBgReturn) {
            pendingOemBgReturn = false
            if (OemBackgroundHelper.currentProfile().aggressiveBgKiller) {
                OemBackgroundHelper.acknowledgeBatteryBanner(this)
            }
        }
        val bannerAck = OemBackgroundHelper.isBannerAcknowledged(this)
        val autostartConfirmed = OemBackgroundHelper.isAutostartConfirmed(this)
        notificationsGrantedState.value = notifGranted
        batteryUnrestrictedState.value = unrestricted
        batteryBannerDismissedState.value = bannerAck
        autostartConfirmedState.value = autostartConfirmed
        if (notifGranted && (unrestricted || bannerAck) && autostartConfirmed &&
            !OemBackgroundHelper.isOnboardingCompleted(this)
        ) {
            OemBackgroundHelper.markOnboardingCompleted(this)
            OemBackgroundHelper.acknowledgeBatteryBanner(this)
            batteryBannerDismissedState.value = true
        }
    }

    private fun requestNotificationsFromOnboarding() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            OemBackgroundHelper.isNotificationPermissionGranted(this)
        ) {
            refreshPermissionStates()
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

    private fun hasVpnRelevantDiff(prev: VelaTuningSettings, next: VelaTuningSettings): Boolean =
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
            next.masqueTransport != prev.masqueTransport ||
            next.masqueSni != prev.masqueSni ||
            next.warpIpv4Only != prev.warpIpv4Only ||
            next.warpEndpointPreset != prev.warpEndpointPreset ||
            next.awgJunkPreset != prev.awgJunkPreset ||
            next.awgI1Preset != prev.awgI1Preset ||
            next.warpDnsPreset != prev.warpDnsPreset ||
            next.customSplitDomains != prev.customSplitDomains ||
            next.customBypassDomains != prev.customBypassDomains ||
            next.modeSplitByNetwork != prev.modeSplitByNetwork ||
            next.wifiRoutingMode != prev.wifiRoutingMode ||
            next.mobileRoutingMode != prev.mobileRoutingMode ||
            next.customWarpEndpoint != prev.customWarpEndpoint ||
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
        val prep = runCatching { VpnService.prepare(this) }.getOrElse { err ->
            Toast.makeText(this, err.message ?: getString(R.string.err_engine_start), Toast.LENGTH_SHORT).show()
            return
        }
        if (prep != null) {
            runCatching { vpnPermissionLauncher.launch(prep) }.onFailure { err ->
                Toast.makeText(this, err.message ?: getString(R.string.err_engine_start), Toast.LENGTH_SHORT).show()
            }
        } else {
            startVelaVpnService()
        }
    }

    private fun startVelaVpnService() {
        val intent = Intent(this, VelaVpnService::class.java).setAction(VelaVpnService.ACTION_START)
        runCatching { ContextCompat.startForegroundService(this, intent) }.onFailure { err ->
            Toast.makeText(this, err.message ?: getString(R.string.err_engine_start), Toast.LENGTH_SHORT).show()
        }
    }

    private fun stopVelaVpnService() {
        val intent = Intent(this, VelaVpnService::class.java).setAction(VelaVpnService.ACTION_STOP)
        runCatching { startService(intent) }.onFailure { err ->
            Toast.makeText(this, err.message ?: getString(R.string.err_engine_start), Toast.LENGTH_SHORT).show()
        }
    }

    private fun importAwgConfFromUri(uri: Uri) {
        val appCtx = applicationContext
        lifecycleScope.launch(Dispatchers.IO) {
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
                loaded.onSuccess { (name, raw) ->
                    applyCustomAwgImport(raw, name)
                }.onFailure { err ->
                    val code = if (err.message == "too_large") "too_large" else "io"
                    customAwgNoticeState = formatCustomAwgError(code)
                    customAwgNoticeIsErrorState = true
                }
            }
        }
    }

    private fun applyCustomAwgImport(rawText: String, fileName: String) {
        val appCtx = applicationContext
        lifecycleScope.launch(Dispatchers.IO) {
            val outcome = VelaWarpController.importCustomAwgConfig(
                context = appCtx,
                rawText = rawText,
                fileName = fileName,
                enableImmediately = true,
            )
            withContext(Dispatchers.Main) {
                when (outcome) {
                    is CustomAwgImportOutcome.Success -> {
                        customAwgNoticeState = getString(R.string.custom_awg_import_ok, outcome.summary.endpoint)
                        customAwgNoticeIsErrorState = false
                    }
                    is CustomAwgImportOutcome.Error -> {
                        customAwgNoticeState = formatCustomAwgError(outcome.code)
                        customAwgNoticeIsErrorState = true
                    }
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
        lifecycleScope.launch(Dispatchers.IO) {
            val outcome = runCatching {
                val raw = appCtx.contentResolver.openInputStream(uri)?.use { stream ->
                    val buffer = ByteArray(8192)
                    val out = ByteArrayOutputStream()
                    var total = 0
                    while (true) {
                        val read = stream.read(buffer)
                        if (read <= 0) break
                        total += read
                        if (total > VelaBackupManager.MAX_BACKUP_BYTES) {
                            error("File exceeds 2 MiB limit")
                        }
                        out.write(buffer, 0, read)
                    }
                    String(out.toByteArray(), Charsets.UTF_8)
                }.orEmpty()
                VelaBackupManager.parseAndApplyBackupJson(appCtx, raw)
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
                backupNoticeState = if (outcome.ok) {
                    getString(R.string.backup_import_ok, outcome.importedKeys, outcome.sourceFormat)
                } else {
                    getString(R.string.backup_io_error, outcome.error ?: "invalid")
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

    private fun ensureNotificationPermissionIfNeeded() {
        if (askedPostNotifications || Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            askedPostNotifications = true
            runCatching { notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS) }
        }
    }

    private fun copyToClipboard(label: String, text: String) {
        val cm = getSystemService(ClipboardManager::class.java) ?: return
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
    }
}
