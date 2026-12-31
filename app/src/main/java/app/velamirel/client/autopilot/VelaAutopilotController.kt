package app.velamirel.client.autopilot

import android.content.Context
import android.provider.Settings
import app.velamirel.client.core.AutopilotStatusSnapshot
import app.velamirel.client.core.DiagnosticProvider
import app.velamirel.client.core.DpiPreset
import app.velamirel.client.core.NetworkModeProbe
import app.velamirel.client.core.ProbeLink
import app.velamirel.client.core.ProbeTransport
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.core.VelaNative
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.vpn.PhysicalNetworkSnapshot
import app.velamirel.client.vpn.PhysicalNetworkTracker
import app.velamirel.client.vpn.VelaVpnService
import app.velamirel.client.warp.VelaWarpController
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.flow.updateAndGet
import kotlinx.coroutines.launch

data class AutopilotUiState(
    val enabled: Boolean = true,
    val bannerDismissed: Boolean = false,
    val snapshot: AutopilotStatusSnapshot = AutopilotStatusSnapshot(),
    internal val sessionId: Long = 0L,
) {
    internal fun endSession(clearCache: Boolean = false) = copy(
        sessionId = sessionId + 1,
        bannerDismissed = false,
        snapshot = AutopilotStatusSnapshot(cachedTriplets = if (clearCache) 0 else snapshot.cachedTriplets),
    )

    internal fun withMonitorResult(owner: Long, result: AutopilotStatusSnapshot) =
        if (enabled && owner == sessionId) copy(snapshot = result) else this

    internal fun canStart(requestedSession: Long) = enabled && sessionId == requestedSession
}

/**
 * Off-UI-thread coordinator for `vela-autopilot`:
 * - Owns DPI strategy selection (`Single Authority`) when enabled, hiding manual preset cycling.
 * - Uses a private provider profile where available and a connection-only profile otherwise.
 * - Surfaces a verified WARP rescue banner when all DPI/DNS bypasses fail against TSPU.
 */
object VelaAutopilotController {
    private const val PREFS_NAME = "vela_mirel_prefs"
    private const val PREF_AUTOPILOT_ENABLED = "autopilot_enabled"
    private const val TRIPLET_STORE_FILENAME = "autopilot_triplets.tsv"

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val controllerLock = Any()
    // Keep preference reads and writes ordered without making a UI toggle wait for a native tick.
    private val preferenceLock = Any()
    // Guarded by controllerLock. A toggle can invalidate the UI session while JNI is busy.
    private class NativeSession(val id: Long, val link: AutopilotOwnerLink)
    private var nativeSession: NativeSession? = null

    private val _state = MutableStateFlow(AutopilotUiState())
    val state: StateFlow<AutopilotUiState> = _state.asStateFlow()

    fun loadSavedEnabled(context: Context): Boolean = synchronized(preferenceLock) {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val enabled = prefs.getBoolean(PREF_AUTOPILOT_ENABLED, true)
        _state.update { state ->
            when {
                state.enabled == enabled -> state
                enabled -> state.copy(enabled = true)
                else -> state.endSession().copy(enabled = false)
            }
        }
        enabled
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
        startProbeOnEnable: Boolean = true,
    ) {
        val appCtx = context.applicationContext
        val prefs = appCtx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        synchronized(preferenceLock) {
            if (prefs.getBoolean(PREF_AUTOPILOT_ENABLED, true) == enabled && _state.value.enabled == enabled) {
                return
            }
            prefs.edit().putBoolean(PREF_AUTOPILOT_ENABLED, enabled).apply()
            _state.update { state ->
                if (enabled) state.copy(enabled = true, bannerDismissed = false)
                else state.endSession().copy(enabled = false)
            }
        }

        if (enabled && startProbeOnEnable && (vpnRunning || standaloneRunning)) {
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
                synchronized(controllerLock) {
                    if (loadSavedEnabled(appCtx)) return@launch
                    VelaNative.cancelAutopilotProbe()
                    nativeSession = null
                    val vpnNow = VelaVpnService.isRunning.value
                    val dpiNow = VelaDpiProxyController.state.value
                    val mobileNow = if (vpnNow) {
                        VelaVpnService.currentNetworkContext().first
                    } else {
                        VelaDpiProxyController.isCellularActive(appCtx)
                    }
                    VelaDpiProxyController.syncDpiUserOverrides(
                        VelaSettingsStore.load(appCtx),
                        autopilotEnabled = false,
                        isMobile = mobileNow,
                    )
                    if (vpnRunning && vpnNow) {
                        VelaVpnService.onLiveDpiPresetChanged(appCtx, dpiNow.preset)
                    }
                    if (standaloneRunning && dpiNow.running) {
                        VelaNative.reloadDpiProxy(dpiNow.preset, mobileNow)
                    }
                }
            }
        }
    }

    fun rescanNow(context: Context, switchToAutomatic: Boolean, expectedMobile: Boolean) {
        val appCtx = context.applicationContext
        val vpnRunning = VelaVpnService.isRunning.value
        val dpiState = VelaDpiProxyController.state.value
        val (vpnMobile, vpnNetworkKey) = VelaVpnService.currentNetworkContext()
        val isMobile = if (vpnRunning) vpnMobile else VelaDpiProxyController.isCellularActive(appCtx)
        if (isMobile != expectedMobile) {
            logRescan("blocked", "network_changed")
            return
        }
        val netKey = if (vpnRunning) vpnNetworkKey else if (isMobile) "standalone_cell" else "standalone_wifi"
        val tuning = VelaSettingsStore.load(appCtx)
        val blockReason = rescanBlockReason(
            vpnActive = vpnRunning,
            engineActive = vpnRunning || dpiState.running,
            mode = VelaWarpController.state.value.mode,
            manualStrategyActive = VelaDpiProxyController.isManualCustomStrategyActive(tuning, isMobile),
            autopilotEnabled = loadSavedEnabled(appCtx),
        )
        val maySwitch = switchToAutomatic && blockReason == RescanBlockReason.MANUAL_STRATEGY
        if (blockReason != null && !maySwitch) {
            logRescan("blocked", blockReason.logValue)
            return
        }
        if (maySwitch) {
            VelaSettingsStore.save(appCtx, tuning.releaseManualStrategy(isMobile))
            setEnabled(
                context = appCtx,
                enabled = true,
                vpnRunning = vpnRunning,
                standaloneRunning = dpiState.running,
                isMobile = isMobile,
                netKey = netKey,
                preferredPreset = dpiState.preset,
                startProbeOnEnable = false,
            )
            logRescan("manual_released", if (isMobile) "mobile" else "wifi")
        }
        _state.update { it.copy(bannerDismissed = false) }
        triggerProbeAsync(
            appCtx = appCtx,
            isMobile = isMobile,
            netKey = netKey,
            preferredPreset = dpiState.preset,
            forceRescan = true,
            useTunCounters = vpnRunning,
        )
    }

    internal fun reportRescanAvailability(reason: RescanBlockReason) {
        logRescan("unavailable", reason.logValue)
    }

    private fun logRescan(result: String, reason: String) {
        VelaNative.appendHostLog("autopilot", "rescan result=$result reason=$reason")
    }

    fun onEngineStartedOrHandover(
        appCtx: Context,
        isMobile: Boolean,
        netKey: String,
        preferredPreset: DpiPreset,
        useTunCounters: Boolean,
    ) {
        val requestedSession = _state.value.sessionId
        val requestedLink = currentOwnerLink(useTunCounters)
        val storePath = File(appCtx.filesDir, TRIPLET_STORE_FILENAME).absolutePath
        val initial = resolveNetworkIdentity(appCtx, useTunCounters)
        synchronized(controllerLock) {
            if (requestedSession != _state.value.sessionId || !isCurrentOwner(useTunCounters, isMobile, netKey) ||
                requestedLink != currentOwnerLink(useTunCounters)
            ) return
            val tuning = VelaSettingsStore.load(appCtx)
            if (!loadSavedEnabled(appCtx) || VelaDpiProxyController.isManualCustomStrategyActive(tuning, isMobile)) {
                cancelIfOwned(useTunCounters)
                return
            }
            // Both the VPN and SOCKS trackers may report a single handover. Resolve once more
            // if the other callback advanced the shared generation while looking up the provider.
            val identity = initial?.takeIf { it.link.generation == PhysicalNetworkTracker.currentGeneration() }
                ?: resolveNetworkIdentity(appCtx, useTunCounters)
            if (identity == null || !identity.matchesLink(currentLink(appCtx), isMobile, netKey)) {
                cancelIfOwned(useTunCounters)
                return
            }
            val revalidate = requestedLink?.changedOnSameHandle(nativeSession?.link) == true
            if (!isCurrentOwner(useTunCounters, isMobile, netKey) ||
                !beginSession(requestedSession, identity, requestedLink)
            ) return
            VelaNative.startAutopilotProbe(
                storePath = storePath,
                networkKey = identity.liveKey,
                ispAsn = identity.profileTag,
                isMobile = isMobile,
                preferredPreset = preferredPreset,
                forceRescan = revalidate,
            )
            readStatus(useTunCounters)
        }
    }

    private fun beginSession(
        requestedSession: Long,
        identity: AutopilotNetworkIdentity,
        requestedLink: AutopilotOwnerLink?,
    ): Boolean {
        if (requestedLink == null || !requestedLink.matches(identity)) return false
        while (true) {
            val before = _state.value
            if (!before.canStart(requestedSession) || requestedLink != currentOwnerLink(identity.vpn)) return false
            val next = before.endSession()
            if (_state.compareAndSet(before, next)) {
                nativeSession = NativeSession(next.sessionId, requestedLink)
                return true
            }
        }
    }

    private fun readStatus(useTunCounters: Boolean): AutopilotStatusSnapshot? {
        val session = nativeSession ?: return null
        val owner = session.id
        if (session.link.vpn != useTunCounters) return null
        val state = _state.value
        if (!state.enabled || state.sessionId != owner) return null
        val snap = session.link.readIfCurrent({ currentOwnerLink(useTunCounters) }) {
            VelaNative.tickAutopilot(useTunCounters, autoEnabled = true)
        } ?: return null
        val current = _state.updateAndGet { it.withMonitorResult(owner, snap) }
        return snap.takeIf { current.enabled && current.sessionId == owner }
    }

    fun tickFromMonitor(useTunCounters: Boolean) {
        if (!_state.value.enabled) return
        synchronized(controllerLock) { readStatus(useTunCounters) }
    }

    // Called with the owner's lifecycle mutex held. Never take that mutex from controllerLock.
    internal fun onPhysicalOffline(vpn: Boolean) {
        synchronized(controllerLock) {
            if (nativeSession?.link?.lostNetwork(currentOwnerLink(vpn)) == true) cancelAndReset()
        }
    }

    internal fun cancelIfOwned(vpn: Boolean) {
        synchronized(controllerLock) {
            if (nativeSession?.link?.vpn == vpn) cancelAndReset()
        }
    }

    internal fun hasCurrentStandaloneSession() = synchronized(controllerLock) {
        val session = nativeSession ?: return@synchronized false
        !session.link.vpn && _state.value.canStart(session.id) && session.link.isCurrent(currentOwnerLink(false))
    }

    fun cancelAndReset() {
        synchronized(controllerLock) {
            VelaNative.cancelAutopilotProbe()
            nativeSession = null
            _state.update { it.endSession() }
        }
    }

    fun clearTripletCache(context: Context) {
        val appCtx = context.applicationContext
        scope.launch {
            synchronized(controllerLock) {
                VelaNative.clearAutopilotCache()
                nativeSession = null
                runCatching { File(appCtx.filesDir, TRIPLET_STORE_FILENAME).delete() }
                _state.update { it.endSession(clearCache = true) }
            }
        }
    }

    fun acceptWarpRescue(context: Context) {
        _state.update { it.copy(bannerDismissed = true) }
        VelaWarpController.setMode(context.applicationContext, TunnelRoutingMode.FULL_WARP_MASQUE)
    }

    fun dismissWarpRescue() {
        _state.update { it.copy(bannerDismissed = true) }
    }

    private fun triggerProbeAsync(
        appCtx: Context,
        isMobile: Boolean,
        netKey: String,
        preferredPreset: DpiPreset,
        forceRescan: Boolean,
        useTunCounters: Boolean,
    ) {
        val requestedSession = _state.value.sessionId
        val requestedGeneration = PhysicalNetworkTracker.currentGeneration()
        val requestedLink = currentOwnerLink(useTunCounters)
        scope.launch {
            val storePath = File(appCtx.filesDir, TRIPLET_STORE_FILENAME).absolutePath
            val identity = resolveNetworkIdentity(appCtx, useTunCounters)
            val snap = synchronized(controllerLock) {
                val tuning = VelaSettingsStore.load(appCtx)
                val enabled = loadSavedEnabled(appCtx)
                val manual = VelaDpiProxyController.isManualCustomStrategyActive(tuning, isMobile)
                val vpnRunning = VelaVpnService.isRunning.value
                val blockReason = rescanBlockReason(
                    vpnActive = vpnRunning,
                    engineActive = vpnRunning || VelaDpiProxyController.state.value.running,
                    mode = VelaWarpController.state.value.mode,
                    manualStrategyActive = manual,
                    autopilotEnabled = enabled,
                )
                if (blockReason != null) {
                    if (forceRescan) logRescan("blocked", blockReason.logValue)
                    return@launch
                }
                if (identity == null || identity.link.generation != requestedGeneration ||
                    !identity.matchesLink(currentLink(appCtx), isMobile, netKey) ||
                    !isCurrentOwner(useTunCounters, isMobile, netKey)
                ) {
                    if (forceRescan) logRescan("blocked", "network_changed")
                    return@launch
                }
                val revalidate = requestedLink?.changedOnSameHandle(nativeSession?.link) == true
                if (!beginSession(requestedSession, identity, requestedLink)) {
                    if (forceRescan) logRescan("blocked", "session_changed")
                    return@launch
                }
                VelaDpiProxyController.syncDpiUserOverrides(
                    tuning,
                    autopilotEnabled = true,
                    isMobile = isMobile,
                )
                VelaNative.startAutopilotProbe(
                    storePath = storePath,
                    networkKey = identity.liveKey,
                    ispAsn = identity.profileTag,
                    isMobile = isMobile,
                    preferredPreset = preferredPreset,
                    forceRescan = forceRescan || revalidate,
                )
                readStatus(useTunCounters)
            }
            if (forceRescan) {
                when (snap?.state) {
                    "probing" -> logRescan("started", "probe_running")
                    "active", "warp_recommended" -> logRescan("completed", snap.state)
                    "offline", "inconclusive" -> logRescan("completed", snap.diagnosis)
                    null -> logRescan("unconfirmed", "native_status_unavailable")
                    else -> logRescan("unconfirmed", snap.state)
                }
            }
        }
    }

    private fun isCurrentOwner(vpn: Boolean, mobile: Boolean, rawKey: String): Boolean {
        if (vpn != VelaVpnService.isRunning.value) return false
        return if (vpn) VelaVpnService.currentNetworkContext() == (mobile to rawKey)
        else VelaDpiProxyController.state.value.running
    }

    internal fun currentOwnerLink(vpn: Boolean): AutopilotOwnerLink? {
        if (vpn != VelaVpnService.isRunning.value) return null
        val snapshot = if (vpn) VelaVpnService.autopilotSnapshot()
        else VelaDpiProxyController.autopilotSnapshot()
        return snapshot?.toOwnerLink(vpn)
    }

    private fun currentLink(context: Context) = runCatching { NetworkModeProbe.physical(context)?.second }.getOrNull()

    // Both entry points run on IO. Resolve the provider on the same physical network as the live key.
    private fun resolveNetworkIdentity(context: Context, vpn: Boolean): AutopilotNetworkIdentity? {
        val (network, link) = runCatching { NetworkModeProbe.physical(context) }.getOrNull() ?: return null
        val boot = runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1)
        }.getOrDefault(-1)
        return AutopilotNetworkIdentity(link, vpn, boot, DiagnosticProvider.resolve(context, network, link))
    }
}

// A second tracker may advance the global probe generation independently. For a live session
// compare only the owning tracker's local snapshot, including reconnects on the same handle.
internal fun PhysicalNetworkSnapshot.toOwnerLink(vpn: Boolean) =
    AutopilotOwnerLink(vpn, generation, network?.networkHandle, isMobile)

internal data class AutopilotOwnerLink(
    val vpn: Boolean,
    val generation: Long,
    val handle: Long?,
    val mobile: Boolean,
) {
    fun matches(identity: AutopilotNetworkIdentity): Boolean =
        handle != null && identity.link.handle == handle && vpn == identity.vpn && mobile == identity.mobile

    fun changedOnSameHandle(previous: AutopilotOwnerLink?): Boolean =
        handle != null && previous != null && vpn == previous.vpn &&
            handle == previous.handle && generation != previous.generation

    // A missing tracker is not a verdict. Only an observed link loss
    // supersedes a live status and makes a manual rescan unavailable.
    fun offlineStatus(cachedTriplets: Int): AutopilotStatusSnapshot? =
        if (handle == null) AutopilotStatusSnapshot(
            state = "offline", diagnosis = "offline", cachedTriplets = cachedTriplets,
        ) else null

    fun needsStandaloneReload(startedMobile: Boolean): Boolean =
        !vpn && handle != null && mobile != startedMobile

    fun lostNetwork(current: AutopilotOwnerLink?): Boolean =
        current != null && current.vpn == vpn && current.handle == null

    fun isCurrent(current: AutopilotOwnerLink?): Boolean = handle != null && this == current

    inline fun <T> readIfCurrent(current: () -> AutopilotOwnerLink?, read: () -> T?): T? {
        if (!isCurrent(current())) return null
        val result = read() ?: return null
        return result.takeIf { isCurrent(current()) }
    }
}

// Keep the service and forNetwork() key unchanged. Only the private JNI tag distinguishes Ethernet.
internal class AutopilotNetworkIdentity(
    val link: ProbeLink,
    val vpn: Boolean,
    boot: Int,
    provider: DiagnosticProvider,
) {
    val mobile = link.transport == ProbeTransport.MOBILE
    val rawKey = when {
        vpn -> link.networkKey ?: "wifi_${link.handle}"
        mobile -> "standalone_cell"
        else -> "standalone_wifi"
    }
    val liveKey = autopilotStoreKey(boot, link.handle, mobile, vpn)
    val profileTag: String

    init {
        val transport = when (link.transport) {
            ProbeTransport.WIFI -> "wifi"
            ProbeTransport.MOBILE -> "cell"
            ProbeTransport.ETHERNET -> "ethernet"
            ProbeTransport.OTHER -> "other"
        }
        val owner = if (vpn) "vpn" else "standalone"
        val validProvider = provider.persistent && liveKey != "default" && link.handle > 0 &&
            (mobile || link.transport == ProbeTransport.WIFI) && providerKey.matches(provider.key)
        profileTag = if (validProvider) {
            "p1:$transport:$owner:${provider.key}"
        } else {
            "s1:$transport:$owner:${DiagnosticProvider.anonymous(link).key}"
        }
    }

    fun matchesLink(current: ProbeLink?, expectedMobile: Boolean, expectedRawKey: String): Boolean =
        link.handle > 0 && link == current && mobile == expectedMobile && rawKey == expectedRawKey

    private companion object {
        val providerKey = Regex("[0-9a-f]{64}")
    }
}

internal fun autopilotStoreKey(boot: Int, handle: Long?, mobile: Boolean, vpn: Boolean): String {
    if (boot < 0 || handle == null || handle == 0L) return "default"
    val kind = if (mobile) "cell" else "wifi"
    val mode = if (vpn) "vpn" else "standalone"
    return "${kind}_${handle}_b${boot}_$mode"
}
