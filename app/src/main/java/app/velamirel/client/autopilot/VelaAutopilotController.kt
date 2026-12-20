package app.velamirel.client.autopilot

import android.content.Context
import android.telephony.TelephonyManager
import app.velamirel.client.core.AutopilotStatusSnapshot
import app.velamirel.client.core.DpiPreset
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.core.VelaNative
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.vpn.VelaVpnService
import app.velamirel.client.warp.VelaWarpController
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

data class AutopilotUiState(
    val enabled: Boolean = true,
    val bannerDismissed: Boolean = false,
    val snapshot: AutopilotStatusSnapshot = AutopilotStatusSnapshot(),
)

/**
 * Off-UI-thread coordinator for `vela-autopilot`:
 * - Owns DPI strategy selection (`Single Authority`) when enabled, hiding manual preset cycling.
 * - Persists ISP/ASN + networkKey triplet memory in `filesDir/autopilot_triplets.tsv`.
 * - Surfaces a verified WARP rescue banner when all DPI/DNS bypasses fail against TSPU.
 */
object VelaAutopilotController {
    private const val PREFS_NAME = "vela_mirel_prefs"
    private const val PREF_AUTOPILOT_ENABLED = "autopilot_enabled"
    private const val TRIPLET_STORE_FILENAME = "autopilot_triplets.tsv"

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val controllerLock = Any()

    private val _state = MutableStateFlow(AutopilotUiState())
    val state: StateFlow<AutopilotUiState> = _state.asStateFlow()

    @Volatile
    private var loadedFromPrefs = false

    fun loadSavedEnabled(context: Context): Boolean {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val enabled = prefs.getBoolean(PREF_AUTOPILOT_ENABLED, true)
        loadedFromPrefs = true
        if (_state.value.enabled != enabled) {
            _state.value = _state.value.copy(enabled = enabled)
        }
        return enabled
    }

    fun isEnabled(context: Context): Boolean = loadSavedEnabled(context)

    fun setEnabled(
        context: Context,
        enabled: Boolean,
        vpnRunning: Boolean,
        standaloneRunning: Boolean = false,
        isMobile: Boolean,
        netKey: String,
        preferredPreset: DpiPreset,
    ) {
        val appCtx = context.applicationContext
        val prefs = appCtx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        if ((prefs.contains(PREF_AUTOPILOT_ENABLED) || loadedFromPrefs) && _state.value.enabled == enabled) {
            return
        }
        prefs.edit()
            .putBoolean(PREF_AUTOPILOT_ENABLED, enabled)
            .apply()
        loadedFromPrefs = true
        _state.value = _state.value.copy(enabled = enabled, bannerDismissed = false)

        if (enabled && (vpnRunning || standaloneRunning)) {
            triggerProbeAsync(
                appCtx = appCtx,
                isMobile = isMobile,
                netKey = netKey,
                preferredPreset = preferredPreset,
                forceRescan = false,
                useTunCounters = vpnRunning,
            )
        } else if (!enabled) {
            scope.launch {
                VelaNative.cancelAutopilotProbe()
                VelaDpiProxyController.syncDpiUserOverrides(
                    VelaSettingsStore.load(appCtx),
                    autopilotEnabled = false,
                    isMobile = isMobile,
                )
                if (vpnRunning) {
                    VelaVpnService.onLiveDpiPresetChanged(appCtx, preferredPreset)
                }
                if (standaloneRunning) {
                    VelaNative.reloadDpiProxy(preferredPreset, isMobile)
                }
            }
            val prev = _state.value
            _state.value = prev.copy(
                snapshot = prev.snapshot.copy(
                    state = "idle",
                    diagnosis = "idle",
                    recommendWarp = false,
                )
            )
        }
    }

    fun rescanNow(
        context: Context,
        isMobile: Boolean,
        netKey: String,
        preferredPreset: DpiPreset,
        useTunCounters: Boolean = true,
    ) {
        val appCtx = context.applicationContext
        val tuning = VelaSettingsStore.load(appCtx)
        if (!loadSavedEnabled(appCtx) || VelaDpiProxyController.isManualCustomStrategyActive(tuning, isMobile)) {
            return
        }
        _state.value = _state.value.copy(bannerDismissed = false)
        triggerProbeAsync(
            appCtx = appCtx,
            isMobile = isMobile,
            netKey = netKey,
            preferredPreset = preferredPreset,
            forceRescan = true,
            useTunCounters = useTunCounters,
        )
    }

    fun onEngineStartedOrHandover(
        appCtx: Context,
        isMobile: Boolean,
        netKey: String,
        preferredPreset: DpiPreset,
        useTunCounters: Boolean,
    ) {
        val tuning = VelaSettingsStore.load(appCtx)
        if (!loadSavedEnabled(appCtx) || VelaDpiProxyController.isManualCustomStrategyActive(tuning, isMobile)) {
            synchronized(controllerLock) { VelaNative.cancelAutopilotProbe() }
            return
        }
        _state.value = _state.value.copy(bannerDismissed = false)
        val storePath = File(appCtx.filesDir, TRIPLET_STORE_FILENAME).absolutePath
        val ispAsn = resolveIspTag(appCtx, isMobile)
        val immediate = synchronized(controllerLock) {
            VelaNative.startAutopilotProbe(
                storePath = storePath,
                networkKey = netKey,
                ispAsn = ispAsn,
                isMobile = isMobile,
                preferredPreset = preferredPreset,
                forceRescan = false,
            )
            VelaNative.tickAutopilot(useTunCounters = useTunCounters, autoEnabled = true)
        }
        if (immediate != null) {
            _state.value = _state.value.copy(snapshot = immediate)
        }
    }

    fun tickFromMonitor(useTunCounters: Boolean) {
        if (!_state.value.enabled) return
        val snap = synchronized(controllerLock) {
            VelaNative.tickAutopilot(
                useTunCounters = useTunCounters,
                autoEnabled = _state.value.enabled,
            )
        } ?: return
        _state.value = _state.value.copy(snapshot = snap)
    }

    fun cancelAndReset() {
        synchronized(controllerLock) { VelaNative.cancelAutopilotProbe() }
        val prev = _state.value
        _state.value = prev.copy(
            bannerDismissed = false,
            snapshot = prev.snapshot.copy(
                state = "idle",
                diagnosis = "idle",
                recommendWarp = false,
                handshakeMs = 0,
                probeRxBytes = 0L,
            ),
        )
    }

    fun clearTripletCache(context: Context) {
        val appCtx = context.applicationContext
        scope.launch {
            VelaNative.clearAutopilotCache()
            runCatching { File(appCtx.filesDir, TRIPLET_STORE_FILENAME).delete() }
            val prev = _state.value
            _state.value = prev.copy(
                bannerDismissed = false,
                snapshot = prev.snapshot.copy(
                    state = "idle",
                    diagnosis = "idle",
                    activeLabel = "",
                    scoreBps = 0L,
                    handshakeMs = 0,
                    probeRxBytes = 0L,
                    fromCache = false,
                    recommendWarp = false,
                    cachedTriplets = 0,
                    synthesizedArgs = "",
                    tspuProfile = "",
                ),
            )
        }
    }

    fun acceptWarpRescue(context: Context) {
        _state.value = _state.value.copy(bannerDismissed = true)
        VelaWarpController.setMode(context.applicationContext, TunnelRoutingMode.FULL_WARP_MASQUE)
    }

    fun dismissWarpRescue() {
        _state.value = _state.value.copy(bannerDismissed = true)
    }

    private fun triggerProbeAsync(
        appCtx: Context,
        isMobile: Boolean,
        netKey: String,
        preferredPreset: DpiPreset,
        forceRescan: Boolean,
        useTunCounters: Boolean,
    ) {
        scope.launch {
            val tuning = VelaSettingsStore.load(appCtx)
            if (!loadSavedEnabled(appCtx) || VelaDpiProxyController.isManualCustomStrategyActive(tuning, isMobile)) {
                return@launch
            }
            val storePath = File(appCtx.filesDir, TRIPLET_STORE_FILENAME).absolutePath
            val ispAsn = resolveIspTag(appCtx, isMobile)
            val snap = synchronized(controllerLock) {
                VelaDpiProxyController.syncDpiUserOverrides(
                    tuning,
                    autopilotEnabled = true,
                    isMobile = isMobile,
                )
                VelaNative.startAutopilotProbe(
                    storePath = storePath,
                    networkKey = netKey,
                    ispAsn = ispAsn,
                    isMobile = isMobile,
                    preferredPreset = preferredPreset,
                    forceRescan = forceRescan,
                )
                VelaNative.tickAutopilot(useTunCounters = useTunCounters, autoEnabled = true)
            }
            if (snap != null) {
                _state.value = _state.value.copy(snapshot = snap)
            }
        }
    }

    private fun resolveIspTag(appCtx: Context, isMobile: Boolean): String {
        if (!isMobile) return "wifi"
        return runCatching {
            val tm = appCtx.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
            val op = tm?.networkOperator?.trim().orEmpty()
            if (op.isNotEmpty()) "mccmnc_$op" else "mobile"
        }.getOrDefault("mobile")
    }
}
