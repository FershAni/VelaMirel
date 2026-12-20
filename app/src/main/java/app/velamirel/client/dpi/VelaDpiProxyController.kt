package app.velamirel.client.dpi

import android.content.Context
import android.os.PowerManager
import app.velamirel.client.autopilot.VelaAutopilotController
import app.velamirel.client.core.DpiPreset
import app.velamirel.client.core.DpiTelemetrySnapshot
import app.velamirel.client.core.VelaNative
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.tg.VelaTelegramProxyController
import app.velamirel.client.vpn.PhysicalNetworkTracker
import app.velamirel.client.vpn.VelaProxyForegroundService
import app.velamirel.client.vpn.VelaQuickTileService
import app.velamirel.client.vpn.VelaVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

data class DpiProxyUiState(
    val running: Boolean = false,
    val listenPort: Int = 0,
    val preset: DpiPreset = DpiPreset.AUTO_BALANCED,
    val telemetry: DpiTelemetrySnapshot? = null,
    val lastError: String? = null,
)

/**
 * Non-blocking lifecycle and live-telemetry orchestrator for `vela-dpi` local SOCKS5 proxy
 * and VPN-embedded DPI cascade engine.
 */
object VelaDpiProxyController {
    private const val PREFS_NAME = "vela_mirel_prefs"
    private const val PREF_DPI_PRESET = "dpi_preset_key"
    private const val PREF_SOCKS_DESIRED_RUNNING = "socks_desired_running_v1"

    fun setDesiredRunning(context: Context, desired: Boolean) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(PREF_SOCKS_DESIRED_RUNNING, desired)
            .apply()
    }

    fun wasDesiredRunning(context: Context): Boolean =
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(PREF_SOCKS_DESIRED_RUNNING, false)

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val mutex = Mutex()
    private var monitorJob: Job? = null

    @Volatile
    private var boundHost: String = "127.0.0.1"

    @Volatile
    private var boundPreferredPort: Int = 1080

    @Volatile
    private var standaloneNetworkTracker: PhysicalNetworkTracker? = null

    private val _state = MutableStateFlow(DpiProxyUiState())
    val state: StateFlow<DpiProxyUiState> = _state.asStateFlow()

    fun loadSavedPreset(context: Context): DpiPreset {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val preset = DpiPreset.fromKey(prefs.getString(PREF_DPI_PRESET, null))
        if (_state.value.preset != preset && !_state.value.running) {
            _state.value = _state.value.copy(preset = preset)
        }
        return preset
    }

    fun cyclePreset(context: Context) {
        setPreset(context, _state.value.preset.next())
    }

    fun setPreset(context: Context, next: DpiPreset) {
        val appCtx = context.applicationContext
        appCtx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(PREF_DPI_PRESET, next.key)
            .apply()
        _state.value = _state.value.copy(preset = next)
        scope.launch {
            mutex.withLock {
                val isMobile = isCellularActive(appCtx)
                if (_state.value.running) {
                    VelaNative.reloadDpiProxy(next, isMobile)
                    val snap = VelaNative.getDpiTelemetry()
                    _state.value = _state.value.copy(preset = next, telemetry = snap)
                }
                VelaVpnService.onLiveDpiPresetChanged(appCtx, next)
            }
        }
    }

    fun toggleStandalone(context: Context) {
        val appCtx = context.applicationContext
        scope.launch {
            mutex.withLock {
                val syncTg = VelaSettingsStore.load(appCtx).tgSyncWithVpn
                if (_state.value.running) {
                    stopInternalLocked(appCtx)
                    if (syncTg) {
                        VelaTelegramProxyController.stopIfRunning(appCtx)
                    }
                } else {
                    startInternalLocked(appCtx)
                    if (syncTg) {
                        VelaTelegramProxyController.startIfNotRunning(appCtx)
                    }
                }
            }
        }
    }

    fun startIfNotRunning(context: Context) {
        val appCtx = context.applicationContext
        scope.launch {
            mutex.withLock {
                if (!_state.value.running) {
                    startInternalLocked(appCtx)
                }
            }
        }
    }

    fun stopIfRunning(context: Context, skipServiceSync: Boolean = false) {
        val appCtx = context.applicationContext
        setDesiredRunning(appCtx, false)
        scope.launch {
            mutex.withLock {
                if (_state.value.running) {
                    stopInternalLocked(appCtx, skipServiceSync = skipServiceSync)
                }
            }
        }
    }

    fun onNetworkHandover(context: Context, isMobile: Boolean) {
        val appCtx = context.applicationContext
        scope.launch {
            mutex.withLock {
                if (_state.value.running) {
                    val tuning = VelaSettingsStore.load(appCtx)
                    val manualCustom = isManualCustomStrategyActive(tuning, isMobile)
                    val apActive = !manualCustom && VelaAutopilotController.isEnabled(appCtx)
                    syncDpiUserOverrides(tuning, autopilotEnabled = apActive, isMobile = isMobile)
                    val preset = resolveEffectivePreset(loadSavedPreset(appCtx), tuning, autopilotEnabled = apActive, isMobile = isMobile)
                    VelaNative.reloadDpiProxy(preset, isMobile)
                    if (!VelaVpnService.isRunning.value) {
                        if (manualCustom) {
                            VelaAutopilotController.cancelAndReset()
                        } else {
                            VelaAutopilotController.onEngineStartedOrHandover(
                                appCtx = appCtx,
                                isMobile = isMobile,
                                netKey = standaloneNetKey(isMobile),
                                preferredPreset = preset,
                                useTunCounters = false,
                            )
                        }
                    }
                }
            }
        }
    }

    private fun startInternalLocked(appCtx: Context) {
        val savedPreset = loadSavedPreset(appCtx)
        val tuning = VelaSettingsStore.load(appCtx)
        val isMobile = isCellularActive(appCtx)
        val manualCustom = isManualCustomStrategyActive(tuning, isMobile)
        val apActive = !manualCustom && VelaAutopilotController.isEnabled(appCtx)
        syncDpiUserOverrides(tuning, autopilotEnabled = apActive, isMobile = isMobile)
        val preset = resolveEffectivePreset(savedPreset, tuning, autopilotEnabled = apActive, isMobile = isMobile)
        val host = if (tuning.lanProxyEnabled) "0.0.0.0" else tuning.proxyIp
        val boundPort = VelaNative.startDpiProxy(
            host = host,
            preferredPort = tuning.proxyPort,
            preset = preset,
            isMobile = isMobile,
        )
        if (boundPort <= 0) {
            _state.value = _state.value.copy(
                running = false,
                listenPort = 0,
                lastError = "port_busy",
            )
            return
        }
        boundHost = host
        boundPreferredPort = tuning.proxyPort
        setDesiredRunning(appCtx, true)
        _state.value = DpiProxyUiState(
            running = true,
            listenPort = boundPort,
            preset = preset,
            telemetry = VelaNative.getDpiTelemetry(),
            lastError = null,
        )
        VelaProxyForegroundService.sync(appCtx)
        VelaQuickTileService.requestSync(appCtx)
        if (!VelaVpnService.isRunning.value) {
            startStandaloneNetworkTracker(appCtx)
            if (manualCustom) {
                VelaAutopilotController.cancelAndReset()
            } else {
                VelaAutopilotController.onEngineStartedOrHandover(
                    appCtx = appCtx,
                    isMobile = isMobile,
                    netKey = standaloneNetKey(isMobile),
                    preferredPreset = preset,
                    useTunCounters = false,
                )
            }
        }
        startMonitorLocked(appCtx)
    }

    private fun startStandaloneNetworkTracker(appCtx: Context) {
        if (standaloneNetworkTracker != null) return
        val tracker = PhysicalNetworkTracker(
            context = appCtx,
            onHandover = { snap ->
                if (!VelaVpnService.isRunning.value && _state.value.running) {
                    onNetworkHandover(appCtx, snap.isMobile)
                }
            },
            onOffline = {},
        )
        tracker.start()
        standaloneNetworkTracker = tracker
    }

    private fun stopStandaloneNetworkTracker() {
        standaloneNetworkTracker?.stop()
        standaloneNetworkTracker = null
    }

    fun onLiveTuningChanged(context: Context) {
        val appCtx = context.applicationContext
        scope.launch {
            mutex.withLock {
                if (_state.value.running) {
                    val tuning = VelaSettingsStore.load(appCtx)
                    val nextHost = if (tuning.lanProxyEnabled) "0.0.0.0" else tuning.proxyIp
                    if (nextHost != boundHost || tuning.proxyPort != boundPreferredPort) {
                        stopInternalLocked(appCtx, isRestart = true)
                        startInternalLocked(appCtx)
                        return@withLock
                    }
                    val isMobile = isCellularActive(appCtx)
                    val manualCustom = isManualCustomStrategyActive(tuning, isMobile)
                    val apActive = !manualCustom && VelaAutopilotController.isEnabled(appCtx)
                    syncDpiUserOverrides(tuning, autopilotEnabled = apActive, isMobile = isMobile)
                    val effective = resolveEffectivePreset(loadSavedPreset(appCtx), tuning, autopilotEnabled = apActive, isMobile = isMobile)
                    VelaNative.reloadDpiProxy(effective, isMobile)
                    _state.value = _state.value.copy(preset = effective, telemetry = VelaNative.getDpiTelemetry())
                }
            }
        }
    }

    fun effectiveCustomArgs(tuning: VelaTuningSettings, isMobile: Boolean = false): String =
        if (tuning.dpiSplitByNetwork && isMobile) tuning.dpiMobileCustomArgs else tuning.dpiCustomArgs

    fun effectiveStrategyName(tuning: VelaTuningSettings, isMobile: Boolean = false): String =
        if (tuning.dpiSplitByNetwork && isMobile) tuning.dpiMobileActiveStrategyName else tuning.dpiActiveStrategyName

    fun isManualCustomStrategyActive(tuning: VelaTuningSettings, isMobile: Boolean = false): Boolean =
        if (tuning.dpiSplitByNetwork && isMobile) {
            tuning.dpiMobileManualStrategyActive && tuning.dpiMobileCustomArgs.isNotBlank()
        } else {
            tuning.dpiManualStrategyActive && tuning.dpiCustomArgs.isNotBlank()
        }

    fun syncDpiUserOverrides(
        tuning: VelaTuningSettings,
        autopilotEnabled: Boolean = false,
        isMobile: Boolean = false,
    ): Int {
        val cacheSuffix = if (tuning.hostAutolearnEnabled) ";host_cache" else ";no_host_cache"
        val customArgs = effectiveCustomArgs(tuning, isMobile)
        return when {
            isManualCustomStrategyActive(tuning, isMobile) -> VelaNative.applyDpiUserOverrides(
                method = "auto$cacheSuffix",
                tlsRecEnabled = true,
                anti16kbEnabled = false,
                dropSackEnabled = false,
                customArgs = customArgs,
            )
            autopilotEnabled -> VelaNative.applyDpiUserOverrides(
                method = "auto$cacheSuffix",
                tlsRecEnabled = true,
                anti16kbEnabled = false,
                dropSackEnabled = false,
                customArgs = "",
            )
            else -> VelaNative.applyDpiUserOverrides(
                method = "${tuning.dpiDesyncMethod}$cacheSuffix",
                tlsRecEnabled = tuning.dpiTlsRecEnabled,
                anti16kbEnabled = tuning.dpiAnti16kbEnabled,
                dropSackEnabled = tuning.dpiDropSackEnabled,
                customArgs = "",
            )
        }
    }

    fun resolveEffectivePreset(
        saved: DpiPreset,
        tuning: VelaTuningSettings,
        autopilotEnabled: Boolean = false,
        isMobile: Boolean = false,
    ): DpiPreset {
        val manualActive = isManualCustomStrategyActive(tuning, isMobile)
        if (autopilotEnabled && !manualActive) {
            return saved
        }
        val customArgs = effectiveCustomArgs(tuning, isMobile)
        if (tuning.dpiAnti16kbEnabled || tuning.dpiDropSackEnabled || (manualActive && customArgs.contains("--drop-sack"))) {
            return DpiPreset.AGGRESSIVE_16KB
        }
        return when (tuning.dpiDesyncMethod) {
            "hostfakesplit" -> DpiPreset.HOME_ISP
            "multisplit" -> if (tuning.dpiTlsRecEnabled) DpiPreset.AUTO_BALANCED else DpiPreset.MOBILE_LTE
            else -> saved
        }
    }

    private fun stopInternalLocked(
        appCtx: Context,
        isRestart: Boolean = false,
        skipServiceSync: Boolean = false,
    ) {
        if (!isRestart) {
            setDesiredRunning(appCtx, false)
            stopStandaloneNetworkTracker()
        }
        monitorJob?.cancel()
        monitorJob = null
        if (!isRestart && !VelaVpnService.isRunning.value) {
            VelaAutopilotController.cancelAndReset()
        }
        VelaNative.stopDpiProxy()
        _state.value = _state.value.copy(
            running = false,
            listenPort = 0,
            telemetry = null,
        )
        if (!isRestart && !skipServiceSync) {
            VelaProxyForegroundService.sync(appCtx)
        }
        if (!isRestart) {
            VelaQuickTileService.requestSync(appCtx)
        }
    }

    private fun startMonitorLocked(appCtx: Context) {
        monitorJob?.cancel()
        monitorJob = scope.launch {
            while (isActive) {
                delay(2_500L)
                val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                if (pm != null && !pm.isInteractive) continue
                val snap = VelaNative.getDpiTelemetry() ?: continue
                if (!snap.running) {
                    _state.value = _state.value.copy(
                        running = false,
                        listenPort = 0,
                        telemetry = null,
                    )
                    VelaProxyForegroundService.sync(appCtx)
                    VelaQuickTileService.requestSync(appCtx)
                    break
                }
                if (!VelaVpnService.isRunning.value) {
                    VelaAutopilotController.tickFromMonitor(useTunCounters = false)
                }
                _state.value = _state.value.copy(
                    listenPort = snap.listenPort,
                    telemetry = snap,
                )
            }
        }
    }

    private fun standaloneNetKey(isMobile: Boolean): String =
        if (isMobile) "standalone_cell" else "standalone_wifi"

    fun isCellularActive(context: Context): Boolean =
        PhysicalNetworkTracker.detectActivePhysicalLinkFlags(context).first
}
