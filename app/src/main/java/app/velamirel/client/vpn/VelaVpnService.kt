package app.velamirel.client.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import app.velamirel.client.R
import app.velamirel.xraylab.XrayEngine
import app.velamirel.client.autopilot.VelaAutopilotController
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.core.AppliedAwgDiagnostic
import app.velamirel.client.core.DiagnosticProvider
import app.velamirel.client.core.DiagnosticSession
import app.velamirel.client.core.DpiPreset
import app.velamirel.client.core.ProtocolHistory
import app.velamirel.client.core.TelegramDiagnostics
import app.velamirel.client.core.MasqueConfigBuilder
import app.velamirel.client.core.MasqueEndpointSelector
import app.velamirel.client.core.MasqueSessionEvidence
import app.velamirel.client.core.MasqueSni
import app.velamirel.client.core.MasqueStartConfigPayload
import app.velamirel.client.core.MasqueStatusSnapshot
import app.velamirel.client.core.NetworkModeProbe
import app.velamirel.client.core.ProbeLink
import app.velamirel.client.core.ProbeTransport
import app.velamirel.client.core.SniStore
import app.velamirel.client.core.hasValidatedProxyNetwork
import app.velamirel.client.core.masqueEndpointPlan
import app.velamirel.client.core.proxyScreenPolicy
import app.velamirel.client.core.staleProxyScreenOff
import app.velamirel.client.core.warpStartFailureLabel
import app.velamirel.client.core.TunTelemetrySnapshot
import app.velamirel.client.core.TunWarpConfigPayload
import app.velamirel.client.core.PersonalWarp
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.core.VelaDiagnosticsFormatter
import app.velamirel.client.core.VelaNative
import app.velamirel.client.core.VelaSocketProtector
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.tg.VelaTelegramProxyController
import app.velamirel.client.ui.MainActivity
import app.velamirel.client.ui.TvFocusHelper
import app.velamirel.client.warp.VelaWarpController
import app.velamirel.client.warp.WarpCredentialStore
import com.mirrly.tgproxy.service.masque.MasqueNativeEngine
import com.mirrly.tgproxy.service.masque.MasqueServiceCallback
import java.io.File
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.yield

internal data class VpnRequest(val session: Long, val mode: Long)

/** Admits requests synchronously. Slow native work stays under tunnelMutex, outside this monitor. */
internal class VpnTransitions {
    @Volatile var current = VpnRequest(0L, 0L)
        private set
    @Volatile var applied = 0L
        private set

    @Volatile var restartRequired = false
        private set
    private val settled = MutableStateFlow(current)
    private data class PendingSelection(val request: VpnRequest, val undo: () -> Unit)
    private val pendingSelections = ArrayDeque<PendingSelection>()

    @Synchronized
    fun newSession(): VpnRequest {
        pendingSelections.clear()
        restartRequired = false
        current = current.copy(session = current.session + 1)
        settled.value = current
        return current
    }

    @Synchronized
    fun newMode(): VpnRequest {
        current = current.copy(mode = current.mode + 1)
        return current
    }

    /** A manual selection owns its generation before publishing any preferences or UI state. */
    @Synchronized
    fun select(
        running: () -> Boolean, undo: (() -> Unit)? = null, forceRestart: Boolean = false, save: () -> Unit,
    ): VpnRequest? {
        val request = if (running()) newMode() else null
        if (request != null) {
            if (forceRestart) restartRequired = true
            if (undo == null) pendingSelections.clear() else pendingSelections.addLast(PendingSelection(request, undo))
        }
        save()
        return request
    }

    // A newer selection cancels automatic mode changes, not delivery to the still-running engine.
    fun currentHandover(
        session: Long, snapshot: PhysicalNetworkSnapshot, latest: PhysicalNetworkSnapshot?,
    ): Boolean = session == current.session && !VelaVpnService.hasPhysicalNetworkChanged(snapshot, latest)

    @Synchronized
    fun commit(request: VpnRequest, valid: () -> Boolean = { true }, action: () -> Unit): Boolean {
        if (request != current || !valid()) return false
        action()
        return true
    }

    fun commitNetwork(
        request: VpnRequest, snapshot: PhysicalNetworkSnapshot?, latest: () -> PhysicalNetworkSnapshot?, save: () -> Unit,
    ): Boolean = commit(request, { !VelaVpnService.hasPhysicalNetworkChanged(snapshot, latest()) }, save)

    @Synchronized
    fun markApplied(request: VpnRequest, engineApplied: Boolean = true): Boolean {
        if (request.session != current.session) return false
        if (request != current) {
            // A newer choice owns publication, but an installed engine becomes the rollback baseline.
            if (engineApplied) {
                while (pendingSelections.isNotEmpty() && pendingSelections.first().request.mode <= request.mode) {
                    pendingSelections.removeFirst()
                }
            }
            return false
        }
        if (engineApplied) restartRequired = false
        pendingSelections.clear()
        applied = request.mode
        settled.value = request
        return true
    }

    // Refresh belongs to the session, even when a later mode selection is a no-op.
    // Wait outside tunnelMutex. A changed network or superseded request needs a fresh read.
    suspend fun refresh(session: Long, apply: suspend (VpnRequest) -> Boolean) {
        while (true) {
            val request = settled.first { current.session != session || it == current }
            if (request.session != session || current.session != session || apply(request)) return
            yield()
        }
    }

    // Rejecting a request must never mark its generation as installed.
    @Synchronized
    fun reject(request: VpnRequest, retained: Boolean, stop: () -> Unit, keep: () -> Unit) {
        commit(request) {
            // A -> B -> C may still have A installed when C is refused.
            while (pendingSelections.isNotEmpty()) pendingSelections.removeLast().undo()
            if (retained) {
                markApplied(newMode(), engineApplied = false)
                keep()
            } else {
                stop()
            }
        }
    }
}

/** The pending worker belongs to the installed hybrid engine, not to the last UI request. */
internal class HybridEnrollment {
    @Volatile var worker: Job? = null

    fun cancel() {
        val old = worker
        worker = null
        old?.cancel()
    }

    fun owns(job: Job?, started: VpnRequest, current: VpnRequest): Boolean =
        job != null && job === worker && job.isActive && started.session == current.session

    fun runtime(mode: TunnelRoutingMode): TunnelRoutingMode =
        if (mode == TunnelRoutingMode.HYBRID_WARP_SPLIT && worker != null) TunnelRoutingMode.DPI_ONLY else mode

    fun reusable(mode: TunnelRoutingMode, runtime: TunnelRoutingMode?): Boolean =
        runtime == mode || (mode == TunnelRoutingMode.HYBRID_WARP_SPLIT &&
            runtime == TunnelRoutingMode.DPI_ONLY && worker?.isActive == true)
}

internal fun usesAwgProfileInMode(
    mode: TunnelRoutingMode, targetWarpSplitEnabled: Boolean, telegramWebViaAwg: Boolean = false,
): Boolean =
    mode == TunnelRoutingMode.FULL_WARP_AWG ||
        (mode == TunnelRoutingMode.HYBRID_WARP_SPLIT && targetWarpSplitEnabled) ||
        (mode == TunnelRoutingMode.DPI_ONLY && telegramWebViaAwg)

/** Called under tunnelMutex. Both descriptors are borrowed, neither is closed by Kotlin. */
internal class MasqueDnsBridge(private val command: (Int) -> Int) {
    var active = false
        private set

    fun start(tunFd: Int): Int {
        check(!active && tunFd >= 0)
        val fd = command(tunFd)
        active = fd >= 0
        return if (active) fd else tunFd
    }

    fun networkChanged(online: Boolean) {
        if (active) command(if (online) -2 else -4)
    }

    fun failed(): Boolean = active && command(-3) != 1

    fun takeStall(): Boolean = active && command(-5) == 1

    fun resetStall() {
        if (active) command(-6)
    }

    fun stop(stopSession: () -> Unit) {
        try {
            stopSession()
        } finally {
            if (active) command(-1)
            active = false
        }
    }
}

/**
 * Clean-room Android `VpnService` hosting `libvelacore.so` (`vela-tun` + `vela-dns` + `vela-dpi` + `vela-awg`),
 * `libmirrlyengine.so` (in-VPN transparent Telegram DC router), and `libmasquevpn.so` (WARP MASQUE H3/H2).
 *
 * Enforces:
 * 1. `setUnderlyingNetworks(null)` so Android 13-16 tracks physical handovers seamlessly.
 * 2. `addDisallowedApplication(packageName)` + `com.android.vending` + `VpnService.protect` + `Network.bindSocket`.
 * 3. Virtual TUN DNS `192.0.2.3` / `2001:db8:1111::3` for Smart-DNS (`MBC-003`) and `::/0` IPv6 leak prevention.
 * 4. Off-UI-thread FFI startup/teardown (`mirrly-binary-contract` §3.2) and foreground QoS `<= 1` (`MBC-008`).
 * 5. Retention of `ParcelFileDescriptor` across async `MasqueNativeEngine.nativeAttachTun` (`MBC-006`).
 */
class VelaVpnService : VpnService(), MasqueServiceCallback {

    private var activeTunPfd: ParcelFileDescriptor? = null
    private var previousAttachedTunPfd: ParcelFileDescriptor? = null
    @Volatile
    private var networkTracker: PhysicalNetworkTracker? = null
    private val lastSocketBindFailureMs = AtomicLong(-2_000L)
    // Accessed under tunnelMutex. A deferred startup belongs to one VPN session and mode request.
    private var deferredMasqueStart: Pair<Long, Long>? = null
    @Volatile
    private var masqueSessionActive: Boolean = false
    // Only the explicit automatic candidate can be attributed to an IP.
    private var masqueEvidence: MasqueSessionEvidence? = null
    // Owned by the connected session under tunnelMutex, not by the latest settings draft.
    private var activeMasqueSni = ""
    private var activeMasqueEndpoint = ""
    private var activeMasqueTransportAuto = false
    private val masqueDnsBridge = MasqueDnsBridge(VelaNative::masqueDnsBridge)
    private val masqueTcpRecovery = MasqueTcpRecovery()
    private val masqueHandoverStatus = MasqueHandoverStatus()
    @Volatile
    private var masqueConnectedAtElapsedMs: Long = 0L
    @Volatile
    private var masqueNetworkGeneration: Long = 0L
    // Guard UI publication only. The native engine owns handover and recovery under tunnelMutex.
    private var awgNetworkGeneration = 0L
    private var previousAwgHandshakes: Long? = null
    @Volatile
    private var masqueForcedH2WatchdogTriggered: Boolean = false
    // Accessed under tunnelMutex together with the native MASQUE session.
    private var masqueTrafficWindow = MasqueTrafficWindow()
    @Volatile
    private var masqueStallStreak: Int = 0
    @Volatile
    private var masqueActiveTransport: String = "http3"
    private val masqueRecoveryWindow = MasqueRecoveryWindow()
    private var powerReceiverRegistered: Boolean = false
    private var monitorJob: Job? = null
    private val tvWake = TvWakeRecovery()
    private val tvDevice by lazy { TvFocusHelper.isTvOrTouchlessDevice(this) }
    private val myProtector = VelaSocketProtectorImpl()

    private val powerScreenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            val act = intent?.action ?: return
            val snap = networkTracker?.currentSnapshot
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
            fun policy() = proxyScreenPolicy(
                action = act,
                interactive = pm?.isInteractive == true,
                inDoze = Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && pm?.isDeviceIdleMode == true,
                powerSave = pm?.isPowerSaveMode == true,
            )

            if (act == Intent.ACTION_TIME_CHANGED ||
                act == Intent.ACTION_DATE_CHANGED ||
                act == Intent.ACTION_TIMEZONE_CHANGED
            ) {
                ioScope.launch {
                    VelaNative.configureTunWarp(
                        TunWarpConfigPayload(
                            clockChanged = true,
                            networkKey = snap?.networkKey ?: "default",
                            screenOn = policy().screenOn,
                        )
                    )
                    if (masqueSessionActive && MasqueNativeEngine.isLoaded) {
                        MasqueNativeEngine.nativeRequestRecovery()
                    }
                }
                return
            }

            if (act == Intent.ACTION_SCREEN_OFF) tvWake.cancel()
            if (policy().wake && tvDevice && pm != null && snap != null && _isRunning.value) {
                reconcileTvWake(pm, snap)
                return
            }
            ioScope.launch {
                if (staleProxyScreenOff(act, pm?.isInteractive == true)) return@launch
                val current = policy()
                dispatchScreenState(networkTracker?.currentSnapshot, current.screenOn, current.powerSave, current.wake)
                if (current.screenOn && _isRunning.value) pollTelemetryIfIdle()
            }
        }
    }

    private fun reconcileTvWake(pm: PowerManager, before: PhysicalNetworkSnapshot) {
        val tracker = networkTracker ?: return
        val token = transitions.current.session
        fun current() = activeServiceRef === this && _isRunning.value && token == transitions.current.session &&
            networkTracker === tracker && pm.isInteractive &&
            (Build.VERSION.SDK_INT < Build.VERSION_CODES.M || !pm.isDeviceIdleMode)
        tvWake.start(ioScope, ::current) { window ->
            tunnelMutex.withLock {
                if (!current()) return@withLock
                val snap = try {
                    tracker.refreshAfterWake()
                    tracker.currentSnapshot
                } catch (_: RuntimeException) {
                    VelaNative.appendHostLog("vpn", "tv_wake refresh_failed")
                    return@withLock
                }
                val validated = hasValidatedProxyNetwork(this, snap)
                if (!currentCoroutineContext().isActive || !current() || !isPhysicalSnapshotCurrent(snap)) return@withLock
                val changed = hasPhysicalNetworkChanged(before, snap)
                val action = window.next(changed, validated)
                VelaNative.appendHostLog(
                    "vpn", "tv_wake lan_pending=${snap.waitingForLanRoute} online=${snap.network != null} validated=$validated changed=$changed action=$action",
                )
                if (action != TvWakeRecovery.Action.NONE) {
                    dispatchScreenState(snap, true, pm.isPowerSaveMode, action == TvWakeRecovery.Action.WAKE)
                }
            }
        }
    }

    private fun dispatchScreenState(
        snap: PhysicalNetworkSnapshot?,
        screenOn: Boolean,
        powerSave: Boolean,
        isWakeEvent: Boolean,
    ) {
        val lifecycleAction = if (isWakeEvent && screenOn && hasValidatedProxyNetwork(this, snap)) {
            // Gate WarmupWsPool() strictly on validated physical connectivity (`MBC-007`)
            VelaNative.LIFECYCLE_SCREEN_WAKEUP
        } else {
            VelaNative.LIFECYCLE_SCREEN_STATE
        }
        VelaNative.notifyMirrlyLifecycle(
            action = lifecycleAction,
            screenOn = screenOn,
            powerSaveMode = powerSave,
            isMobile = snap?.isMobile ?: false,
            ipv6Only = snap?.ipv6Only ?: false,
            networkGeneration = snap?.generation ?: 1L,
        )
        VelaNative.configureTunWarp(
            TunWarpConfigPayload(
                screenStateOnly = true,
                networkKey = snap?.networkKey ?: "default",
                screenOn = screenOn,
            )
        )
        if (isWakeEvent && screenOn && masqueSessionActive && MasqueNativeEngine.isLoaded) {
            MasqueNativeEngine.nativeRequestRecovery()
        }
    }

    private var ownsVpnSlot = false

    override fun onCreate() {
        super.onCreate()
        ownsVpnSlot = XrayEngine.claimPrimaryVpn()
        if (!ownsVpnSlot) return
        synchronized(transitions) {
            activeServiceRef = this
            VelaNative.socketProtector = myProtector
        }
        VelaNative.initLogFile(this)
        ioScope.launch { VelaLifecycleLog.recordPreviousExit(applicationContext) }
        VelaNative.ensureLoaded()
        refreshStrictPrivateDns(this)
        networkTracker = PhysicalNetworkTracker(
            context = this,
            onHandover = { snap ->
                val handoverSession = transitions.current.session
                refreshPhysicalAvailability()
                ioScope.launch {
                    tunnelMutex.withLock {
                        val request = transitions.current
                        fun fresh() = activeServiceRef === this@VelaVpnService &&
                            transitions.currentHandover(handoverSession, snap, networkTracker?.currentSnapshot)
                        fun canSwitch() = request == transitions.current && request.mode == transitions.applied && fresh()
                        if (!fresh()) return@withLock
                        invalidateWarpStatusLocked()
                        VelaNative.appendHostLog("vpn", "physical handover")
                        refreshStrictPrivateDns(this@VelaVpnService)
                        VelaDpiProxyController.onNetworkHandover(this@VelaVpnService, snap)
                        lastMobileFlag = snap.isMobile
                        lastNetworkKey = snap.networkKey
                        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
                        val screenOn = pm?.isInteractive ?: true
                        val powerSave = pm?.isPowerSaveMode ?: false
                        VelaNative.notifyMirrlyLifecycle(
                            action = VelaNative.LIFECYCLE_NETWORK_HANDOVER,
                            screenOn = screenOn,
                            powerSaveMode = powerSave,
                            isMobile = snap.isMobile,
                            ipv6Only = snap.ipv6Only,
                            networkGeneration = snap.generation,
                        )
                        if (_isRunning.value) {
                            val tuning = VelaSettingsStore.load(applicationContext)
                            val resumeMasqueStart = deferredMasqueStart == (request.session to request.mode)
                            val desiredMode = VelaWarpController.resolveModeForNetwork(
                                tuning = tuning,
                                isMobile = snap.isMobile,
                                fallback = if (resumeMasqueStart) TunnelRoutingMode.FULL_WARP_MASQUE else activeRoutingMode,
                            )
                            if (canSwitch() && (tuning.modeSplitByNetwork || resumeMasqueStart) &&
                                (desiredMode != activeRoutingMode ||
                                    (resumeMasqueStart && desiredMode == TunnelRoutingMode.FULL_WARP_MASQUE && !masqueSessionActive))
                            ) {
                                VelaNative.appendHostLog(
                                    "vpn",
                                    "auto-mode handover (${if (snap.isMobile) "mobile" else "wifi"}): ${activeRoutingMode.key} -> ${desiredMode.key}",
                                )
                                val accepted = transitions.commitNetwork(request, snap, { networkTracker?.currentSnapshot }) {
                                    deferredMasqueStart = null
                                    VelaWarpController.syncSavedModeOnly(applicationContext, desiredMode)
                                }
                                val switched = accepted && canSwitch() && applyRoutingModeLocked(
                                    request = request,
                                    appCtx = applicationContext,
                                    mode = desiredMode,
                                    isMobile = snap.isMobile,
                                    ipv6Only = snap.ipv6Only,
                                    netGen = snap.generation,
                                    netKey = snap.networkKey,
                                    screenOn = screenOn,
                                    powerSave = powerSave,
                                    forceH2Transport = false,
                                )
                                if (switched) return@withLock
                            }
                        }
                        if (!fresh()) return@withLock
                        if (_isRunning.value && activeTunEngineStarted) {
                            val savedPreset = VelaDpiProxyController.loadSavedPreset(applicationContext)
                            val tuning = VelaSettingsStore.load(applicationContext)
                            val manualCustom = VelaDpiProxyController.isManualCustomStrategyActive(tuning, snap.isMobile)
                            val apActive = !manualCustom &&
                                activeRoutingMode != TunnelRoutingMode.FULL_WARP_MASQUE &&
                                activeRoutingMode != TunnelRoutingMode.FULL_WARP_AWG &&
                                VelaAutopilotController.isEnabled(applicationContext)
                            if (!fresh()) return@withLock
                            VelaDpiProxyController.syncDpiUserOverrides(tuning, autopilotEnabled = apActive, isMobile = snap.isMobile)
                            val preset = VelaDpiProxyController.resolveEffectivePreset(savedPreset, tuning, autopilotEnabled = apActive, isMobile = snap.isMobile)
                            lastPreset = preset
                            val (dohProv, dohCustom) = resolveTunDohPair(tuning, autoAwgV6Active)
                            VelaNative.reloadTunEngine(
                                mtu = TUN_MTU,
                                dpiPreset = preset,
                                isMobile = snap.isMobile,
                                mirrlySocks5Port = verifiedSocksPortLocked(tuning),
                                dropQuicOn443 = tuning.dropQuicOn443,
                                aiSplitEnabled = tuning.aiSplitEnabled,
                                aiDotSni = tuning.aiDotSni,
                                youtubeEuDoh = tuning.youtubeEuDoh,
                                dohProvider = dohProv,
                                customDohUrl = dohCustom,
                            )
                            val personalHint = PersonalWarp.currentHint(
                                applicationContext, tuning, activeRoutingMode, snap.networkKey, snap.ipv6Only,
                            )
                            if (!fresh()) return@withLock
                            if (activeRoutingMode == TunnelRoutingMode.FULL_WARP_AWG) {
                                previousAwgHandshakes = VelaNative.getTunTelemetry()?.awgHandshakes
                                awgNetworkGeneration = snap.generation
                            }
                            VelaNative.configureTunWarp(
                                TunWarpConfigPayload(
                                    handoverOnly = true,
                                    mode = if (personalHint.isEmpty()) 0 else 2,
                                    isCloudflareAnycast = personalHint.isNotEmpty(),
                                    personalWarpHint = personalHint,
                                    networkKey = snap.networkKey,
                                    screenOn = screenOn,
                                )
                            )
                            if (apActive) {
                                VelaAutopilotController.onEngineStartedOrHandover(
                                    appCtx = applicationContext,
                                    isMobile = snap.isMobile,
                                    netKey = snap.networkKey,
                                    preferredPreset = preset,
                                    useTunCounters = true,
                                )
                            } else if (manualCustom) {
                                VelaAutopilotController.cancelAndReset()
                            }
                            if (activeRoutingMode != TunnelRoutingMode.FULL_WARP_AWG) {
                                _tunTelemetry.value = VelaNative.getTunTelemetry()
                            }
                        }
                        if (masqueSessionActive && masqueNetworkGeneration != snap.generation && MasqueNativeEngine.isLoaded) {
                            masqueEvidence = null
                            masqueTcpRecovery.clear()
                            masqueConnectedAtElapsedMs = SystemClock.elapsedRealtime()
                            val stats = runCatching {
                                VelaNative.parseMasqueStatusJson(MasqueNativeEngine.nativeGetStatusJson())
                            }.getOrNull()
                            masqueTrafficWindow = MasqueTrafficWindow(
                                stats?.txBytes, stats?.rxBytes, lastPollMs = masqueConnectedAtElapsedMs,
                            )
                            masqueStallStreak = 0
                            masqueRecoveryWindow.reset()
                            val tuningNow = VelaSettingsStore.load(applicationContext)
                            val nextSni = selectedMasqueSni(tuningNow, snap)
                            val changeSni = nextSni != activeMasqueSni
                            val switchH2 = preferMasqueH2(tuningNow, snap, nextSni)
                            if (!fresh()) return@withLock
                            val restarted = if (_isRunning.value && activeRoutingMode == TunnelRoutingMode.FULL_WARP_MASQUE &&
                                canSwitch() && (changeSni || switchH2)
                            ) {
                                VelaNative.appendHostLog("masque", "handover sni_changed=$changeSni prefer_h2=$switchH2")
                                applyRoutingModeLocked(
                                    request = request,
                                    appCtx = applicationContext,
                                    mode = TunnelRoutingMode.FULL_WARP_MASQUE,
                                    isMobile = snap.isMobile,
                                    ipv6Only = snap.ipv6Only,
                                    netGen = snap.generation,
                                    netKey = snap.networkKey,
                                    screenOn = screenOn,
                                    powerSave = powerSave,
                                    forceH2Transport = switchH2 && !changeSni,
                                    allowAwgFallback = true,
                                )
                            } else false
                            if (!restarted && fresh() && masqueSessionActive) {
                                if (masqueActiveTransport == "http3") {
                                    masqueForcedH2WatchdogTriggered = false
                                }
                                masqueHandoverStatus.begin(stats)
                                MasqueNativeEngine.nativeNotifyNetworkChanged(snap.generation)
                                MasqueNativeEngine.nativeRequestRecovery()
                                masqueDnsBridge.networkChanged(online = true)
                                masqueNetworkGeneration = snap.generation
                            }
                        }
                    }
                    logProtocolHistory(snap, "handover")
                }
            },
            onOffline = {
                refreshPhysicalAvailability()
                ioScope.launch {
                    tunnelMutex.withLock {
                        val snapshot = networkTracker?.currentSnapshot
                        if (snapshot != null && snapshot.network == null) {
                            invalidateWarpStatusLocked()
                            VelaAutopilotController.onPhysicalOffline(vpn = true)
                            masqueEvidence = null
                            masqueTcpRecovery.clear()
                            masqueDnsBridge.networkChanged(online = false)
                            if (activeTunEngineStarted) {
                                VelaNative.configureTunWarp(TunWarpConfigPayload(directUdpResetOnly = true))
                            }
                            VelaNative.notifyMirrlyLifecycle(action = VelaNative.LIFECYCLE_NETWORK_OFFLINE)
                        }
                    }
                }
            },
        ).also { it.start() }
        registerPowerScreenReceiver()
    }

    // Read the latest tracker value on the service thread. An old callback may run after a
    // handover, stop or service replacement. Network presence is not an internet check.
    private fun refreshPhysicalAvailability() {
        ioScope.launch(Dispatchers.Main.immediate) {
            if (activeServiceRef !== this@VelaVpnService || !_isRunning.value) return@launch
            val available = networkTracker?.currentSnapshot?.let { it.network != null }
            if (_physicalAvailable.value != available) {
                _physicalAvailable.value = available
                updateForegroundNotification()
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!ownsVpnSlot) {
            // A tile or sticky start can race with the separate Xray session.
            // Acknowledge the foreground request without starting a tunnel.
            ensureNotificationChannel()
            startForeground(NOTIFICATION_ID, NotificationCompat.Builder(this, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle(getString(R.string.xray_stop_first))
                .setSilent(true)
                .build())
            if (intent != null && intent.action != ACTION_STOP) {
                android.widget.Toast.makeText(this, R.string.xray_stop_first, android.widget.Toast.LENGTH_LONG).show()
            }
            stopSelf(startId)
            return START_NOT_STICKY
        }
        if (intent == null) {
            val proxyMode = VelaSettingsStore.load(applicationContext).vpnMode == "proxy"
            if (shouldReviveVpn(proxyMode, wasDesiredRunning(applicationContext)) { prepare(this) == null }) {
                VelaNative.appendHostLog("vpn", "OS restarted sticky VPN service")
                promoteToForeground()
                VelaTelegramProxyController.onVpnStart(applicationContext, "vpn_os_restart")
                establishVelaTunnel(source = "os_restart")
                return START_STICKY
            }
            VelaLifecycleLog.recovery("vpn", "os_restart", "skipped_not_desired_or_not_authorized")
            requestAsyncTeardown(stopServiceAfter = true)
            return START_NOT_STICKY
        }
        return when (intent.action) {
            ACTION_STOP -> {
                VelaLifecycleLog.stop("vpn", "requested")
                setDesiredRunning(applicationContext, false)
                VelaKeepAliveReceiver.cancelVpnRevive(applicationContext)
                if (!intent.getBooleanExtra(EXTRA_KEEP_TELEGRAM, false) && VelaSettingsStore.load(applicationContext).tgSyncWithVpn) {
                    VelaTelegramProxyController.stopIfRunning(applicationContext, reason = "vpn_stop")
                }
                requestAsyncTeardown(stopServiceAfter = true)
                START_NOT_STICKY
            }
            else -> {
                val source = intent.getStringExtra(VelaLifecycleLog.EXTRA_START_SOURCE) ?: "start_request"
                setDesiredRunning(applicationContext, true)
                promoteToForeground()
                VelaTelegramProxyController.onVpnStart(applicationContext, "vpn_$source")
                establishVelaTunnel(source)
                START_STICKY
            }
        }
    }

    override fun onRevoke() {
        if (!ownsVpnSlot) return super.onRevoke()
        VelaLifecycleLog.stop("vpn", "permission_revoked")
        setDesiredRunning(applicationContext, false)
        VelaKeepAliveReceiver.cancelVpnRevive(applicationContext)
        if (VelaSettingsStore.load(applicationContext).tgSyncWithVpn) {
            VelaTelegramProxyController.stopIfRunning(applicationContext, reason = "vpn_permission_revoked")
        }
        requestAsyncTeardown(stopServiceAfter = true)
        super.onRevoke()
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        if (!ownsVpnSlot) return super.onTaskRemoved(rootIntent)
        if (wasDesiredRunning(applicationContext) && prepare(this) == null) {
            VelaKeepAliveReceiver.scheduleVpnRevive(
                applicationContext,
                VelaKeepAliveReceiver.TASK_REMOVED_REVIVE_DELAY_MS,
            )
        }
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        if (!ownsVpnSlot) return super.onDestroy()
        if (wasDesiredRunning(applicationContext)) {
            VelaLifecycleLog.stop("vpn", "service_destroyed_while_desired")
        }
        if (activeServiceRef === this) {
            activeServiceRef = null
            XrayEngine.releasePrimaryVpn()
        }
        monitorJob?.cancel()
        monitorJob = null
        unregisterPowerScreenReceiver()
        networkTracker?.stop()
        networkTracker = null
        if (wasDesiredRunning(applicationContext) && prepare(this) == null) {
            VelaKeepAliveReceiver.scheduleVpnRevive(
                applicationContext,
                VelaKeepAliveReceiver.TASK_REMOVED_REVIVE_DELAY_MS,
            )
        }
        requestAsyncTeardown(stopServiceAfter = false)
        super.onDestroy()
    }

    private fun establishVelaTunnel(source: String) {
        if (_isRunning.value) {
            VelaLifecycleLog.recovery("vpn", source, "already_running_or_starting")
            return
        }
        refreshStrictPrivateDns(applicationContext)
        val start = synchronized(transitions) {
            VelaNative.socketProtector = myProtector
            val request = transitions.newSession()
            VelaWarpController.updateRuntimeTelemetry(runtimeMode = null, warpPhase = 0, awgConnected = false)
            _physicalAvailable.value = networkTracker?.currentSnapshot?.let { it.network != null }
            _isRunning.value = true
            request
        }
        VelaProxyForegroundService.sync(applicationContext)

        val appCtx = applicationContext
        ioScope.launch {
            val startedOk = tunnelMutex.withLock {
                if (!_isRunning.value || transitions.current != start) return@withLock false
                VelaAutopilotController.cancelIfOwned(vpn = false)
                if (!VelaNative.checkDynamicBindings()) {
                    VelaNative.appendHostLog("vpn", "optional MASQUE bindings incomplete")
                }
                val snap = networkTracker?.currentSnapshot
                val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
                val screenOn = pm?.isInteractive ?: true
                val powerSave = pm?.isPowerSaveMode ?: false
                val isMobile = snap?.isMobile ?: false
                val tuning = VelaSettingsStore.load(appCtx)
                val savedMode = VelaWarpController.loadSavedState(appCtx)
                val mode = VelaWarpController.resolveModeForNetwork(tuning, isMobile, savedMode)
                if (mode != savedMode) {
                    transitions.commitNetwork(start, snap, { networkTracker?.currentSnapshot }) {
                        VelaWarpController.syncSavedModeOnly(appCtx, mode)
                    }
                }
                applyRoutingModeLocked(
                    appCtx = appCtx,
                    mode = mode,
                    isMobile = isMobile,
                    ipv6Only = snap?.ipv6Only ?: false,
                    netGen = snap?.generation ?: 1L,
                    netKey = snap?.networkKey ?: "default",
                    screenOn = screenOn,
                    powerSave = powerSave,
                    forceH2Transport = false,
                    notifyMtprotoRouteTransition = true,
                    request = start,
                )
            }

            synchronized(transitions) {
                if (!_isRunning.value || transitions.current.session != start.session) return@launch
                // A manual switch can supersede startup while native work is still in progress.
                // Its successful replacement still needs a monitor.
                startMonitorLoop(appCtx)
            }
            if (startedOk) {
                VelaLifecycleLog.recovery("vpn", source, "tunnel_started")
                VelaQuickTileService.requestSync(appCtx)
                networkTracker?.currentSnapshot?.let { logProtocolHistory(it, "start") }
            }
        }
    }

    private data class PreparedAppAllowlist(val builder: Builder, val acceptedCount: Int)

    private fun buildTunBuilder(
        useMasqueAddrs: Boolean,
        masqueV4: String?,
        masqueV6: String?,
        masqueDnsMode: String,
        ipv4Only: Boolean,
        appListType: String,
        bypassRuApps: Boolean,
        excluded: Set<String>,
        allowlist: PreparedAppAllowlist?,
    ): Builder {
        val builder = (allowlist?.builder ?: Builder())
            .setSession(getString(R.string.app_name))
            .setBlocking(false)
            .setMtu(TUN_MTU)

        val v4 = masqueV4?.takeIf { it.isNotBlank() } ?: "172.16.0.2"
        builder.addAddress(v4, 32)
        builder.addRoute("0.0.0.0", 0)
        // Always sinkhole IPv6 inside tun0 (either assigned MASQUE IPv6 or ULA sinkhole) so apps never leak carrier IPv6
        val v6Addr = if (!ipv4Only && !masqueV6.isNullOrBlank()) masqueV6 else "fd00:7761:7270::2"
        builder.addAddress(v6Addr, 128)
        builder.addRoute("::", 0)
        if (!useMasqueAddrs || MasqueConfigBuilder.shouldUseVirtualTunDns(masqueDnsMode)) {
            builder.addDnsServer(MasqueConfigBuilder.VIRTUAL_TUN_DNS_V4)
            builder.addRoute(MasqueConfigBuilder.VIRTUAL_TUN_DNS_V4, 32)
            builder.addDnsServer(MasqueConfigBuilder.VIRTUAL_TUN_DNS_V6)
            builder.addRoute(MasqueConfigBuilder.VIRTUAL_TUN_DNS_V6, 128)
        } else {
            builder.addDnsServer("1.1.1.1")
            builder.addDnsServer("1.0.0.1")
            if (!ipv4Only && !masqueV6.isNullOrBlank()) {
                builder.addDnsServer("2606:4700:4700::1111")
                builder.addDnsServer("2606:4700:4700::1001")
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
            builder.setUnderlyingNetworks(null)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }
        if (allowlist == null) {
            runCatching { builder.addDisallowedApplication(packageName) }
            // Exclude Google Play Store & captive portal probes so Play Store/captive login never stall (`mirrly-warp` §7.2)
            runCatching { builder.addDisallowedApplication("com.android.vending") }
            runCatching { builder.addDisallowedApplication("com.android.captiveportallogin") }
            runCatching { builder.addDisallowedApplication("com.google.android.captiveportallogin") }
            if (bypassRuApps) {
                VelaSettingsStore.DEFAULT_RU_EXCLUDED_PACKAGES.forEach { pkg ->
                    if (pkg != packageName) {
                        runCatching { builder.addDisallowedApplication(pkg) }
                    }
                }
            }
            if (appListType == "blacklist") {
                excluded.forEach { pkg ->
                    if (pkg != packageName) {
                        runCatching { builder.addDisallowedApplication(pkg) }
                    }
                }
            }
        }
        return builder
    }

    private suspend fun ensureTunPfdForModeLocked(
        useMasqueAddrs: Boolean,
        masqueV4: String?,
        masqueV6: String?,
        masqueDnsMode: String,
        ipv4Only: Boolean,
        appListType: String,
        bypassRuApps: Boolean,
        excluded: Set<String>,
    ): ParcelFileDescriptor? {
        val targetV4 = masqueV4?.takeIf { it.isNotBlank() } ?: "172.16.0.2"
        val targetV6 = if (!ipv4Only && !masqueV6.isNullOrBlank()) masqueV6 else "fd00:7761:7270::2"
        val targetVirtualDns = if (useMasqueAddrs) MasqueConfigBuilder.shouldUseVirtualTunDns(masqueDnsMode) else true
        val existing = activeTunPfd
        val matchesExisting = existing != null &&
            activeTunV4 == targetV4 &&
            activeTunV6 == targetV6 &&
            activeTunVirtualDns == targetVirtualDns &&
            activeAppListType == appListType &&
            activeBypassRuApps == bypassRuApps &&
            activeExcludedPackages == excluded
        if (matchesExisting) {
            if (activeTunIsMasque != useMasqueAddrs) {
                // Preserve open `tun0` (`172.16.0.2`) across `vela-tun <-> libmasquevpn.so` so active
                // WebRTC/`tgcalls` UDP sockets stay bound to `172.16.0.2` and resume in <1 s!
                // Stop the outgoing engine's `dup(fd)` cleanly before returning the shared descriptor.
                if (activeTunEngineStarted && useMasqueAddrs) {
                    runCatching { VelaNative.stopTunEngine() }
                    activeTunEngineStarted = false
                    startedTunFd = -1
                }
                if (masqueSessionActive && !useMasqueAddrs && MasqueNativeEngine.isLoaded) {
                    stopMasqueLocked()
                }
                VelaNative.appendHostLog(
                    "vpn",
                    "tun0 preserved across engine handover (masque=$activeTunIsMasque->$useMasqueAddrs v4=$targetV4 v6=$targetV6)",
                )
                activeTunIsMasque = useMasqueAddrs
            }
            return existing
        }

        val allowlist = if (appListType == "whitelist") {
            val builder = Builder()
            val accepted = countAllowedVpnApps(excluded, packageName) {
                builder.addAllowedApplication(it)
            }
            if (accepted == 0) {
                VelaNative.appendHostLog(
                    "app_filter",
                    "whitelist rejected stage=tun requested=${excluded.size} accepted=0",
                )
                return null
            }
            PreparedAppAllowlist(builder, accepted)
        } else {
            null
        }

        // Stop engines owning dup(fd) cleanly BEFORE closing/replacing the Android TUN descriptor
        if (activeTunEngineStarted) {
            runCatching { VelaNative.stopTunEngine() }
            activeTunEngineStarted = false
            startedTunFd = -1
        }
        if (masqueSessionActive && MasqueNativeEngine.isLoaded) {
            stopMasqueLocked()
        }

        val tearDownFirst = shouldTearDownTunBeforeRebuild(
            hasExisting = existing != null,
            prevIsMasque = activeTunIsMasque,
            nextIsMasque = useMasqueAddrs,
            prevV4 = activeTunV4,
            nextV4 = targetV4,
            prevV6 = activeTunV6,
            nextV6 = targetV6,
        )
        if (tearDownFirst) {
            val prevV4 = activeTunV4
            val prevMasque = activeTunIsMasque
            runCatching { previousAttachedTunPfd?.close() }
            previousAttachedTunPfd = null
            runCatching { existing?.close() }
            activeTunPfd = null
            activeTunIsMasque = false
            activeTunV4 = ""
            activeTunV6 = null
            VelaNative.appendHostLog(
                "vpn",
                "tun0 torn down for cross-engine handover (masque=$prevMasque->$useMasqueAddrs v4=$prevV4->$targetV4)",
            )
            delay(250L)
        }

        fun newTunBuilder() = buildTunBuilder(
            useMasqueAddrs = useMasqueAddrs,
            masqueV4 = masqueV4,
            masqueV6 = masqueV6,
            masqueDnsMode = masqueDnsMode,
            ipv4Only = ipv4Only,
            appListType = appListType,
            bypassRuApps = bypassRuApps,
            excluded = excluded,
            allowlist = allowlist,
        )
        val builder = newTunBuilder()
        var fresh = runCatching { builder.establish() }.getOrNull()
        if (fresh == null && tearDownFirst) {
            delay(150L)
            val retryBuilder = if (allowlist == null) newTunBuilder() else builder
            fresh = runCatching { retryBuilder.establish() }.getOrNull()
        }
        if (fresh == null) return null
        if (!tearDownFirst) {
            runCatching { previousAttachedTunPfd?.close() }
            previousAttachedTunPfd = null
            runCatching { existing?.close() }
        }
        activeTunPfd = fresh
        activeTunIsMasque = useMasqueAddrs
        activeTunV4 = targetV4
        activeTunV6 = targetV6
        activeTunVirtualDns = targetVirtualDns
        activeIpv4Only = ipv4Only
        activeAppListType = appListType
        activeBypassRuApps = bypassRuApps
        activeExcludedPackages = excluded.toSet()
        if (allowlist != null) {
            VelaNative.appendHostLog(
                "app_filter",
                "whitelist applied requested=${excluded.size} accepted=${allowlist.acceptedCount}",
            )
        }
        VelaNative.appendHostLog(
            "vpn",
            "tun0 established (masque=$useMasqueAddrs v4=$targetV4 v6=${targetV6 ?: "none"} vDns=$targetVirtualDns list=$appListType ru=$bypassRuApps excl=${excluded.size})",
        )
        return fresh
    }

    private fun selectedMasqueSni(tuning: VelaTuningSettings, snapshot: PhysicalNetworkSnapshot?): String {
        if (tuning.masqueSni.isNotEmpty()) return tuning.masqueSni
        val network = snapshot?.network ?: return ""
        val caps = runCatching {
            getSystemService(ConnectivityManager::class.java)?.getNetworkCapabilities(network)
        }.getOrNull()
        val transport = caps?.let(NetworkModeProbe::transportOf) ?: ProbeTransport.OTHER
        return NetworkModeProbe.effectiveSni(applicationContext, tuning, transport)
    }

    private fun preferMasqueH2(tuning: VelaTuningSettings, snapshot: PhysicalNetworkSnapshot, sni: String) =
        tuning.masqueTransport == "auto" && masqueActiveTransport != "http2" &&
            isMasqueH3BlackholedForNetwork(snapshot.networkKey, sni = sni, endpoint = tuning.masqueEndpoint)

    private fun canReuseMasqueLocked(snapshot: PhysicalNetworkSnapshot?): Boolean {
        if (!masqueSessionActive) return false
        if (snapshot?.network == null) return true
        // A pending manual selection can supersede the restart requested by a handover.
        val tuning = VelaSettingsStore.load(applicationContext)
        val sni = selectedMasqueSni(tuning, snapshot)
        return sni == activeMasqueSni && !preferMasqueH2(tuning, snapshot, sni)
    }

    private fun stopMasqueLocked() {
        masqueSessionActive = false
        masqueHandoverStatus.clear()
        activeMasqueSni = ""
        activeMasqueEndpoint = ""
        activeMasqueTransportAuto = false
        masqueEvidence = null
        masqueTcpRecovery.clear()
        runCatching { masqueDnsBridge.stop { MasqueNativeEngine.nativeStopSession() } }
            .onFailure { VelaNative.appendHostLog("masque", "session stop failed") }
    }

    private suspend fun startMasqueLocked(
        identity: String,
        config: String,
        transport: String,
        tunFd: Int,
        bypassBridge: Boolean,
        preferred: Boolean,
        onTransportFailure: () -> Unit,
        canceled: () -> Boolean,
    ): MasqueStatusSnapshot? {
        var direct = bypassBridge
        while (!canceled()) {
            val fd = if (direct) tunFd else masqueDnsBridge.start(tunFd)
            var keep = false
            try {
                VelaNative.appendHostLog("masque", "tcp_dns tx=$transport bridge=${if (masqueDnsBridge.active) "rust" else "direct_tun"}")
                val startAt = SystemClock.elapsedRealtime()
                val rc = MasqueNativeEngine.nativeStartSession(identity, config, fd, this)
                val elapsed = SystemClock.elapsedRealtime() - startAt
                VelaNative.appendHostLog(
                    "masque",
                    "native_start tx=$transport preferred=$preferred rc=$rc elapsed_ms=$elapsed",
                )
                var status = VelaNative.parseMasqueStatusJson(MasqueNativeEngine.nativeGetStatusJson())
                if (rc == MasqueNativeEngine.START_OK) {
                    // This bounds status polling only. The native start above is synchronous.
                    val pollLimit = if (preferred) 10 else 22
                    for (_step in 0 until pollLimit) {
                        val phase = status?.phase
                        if (canceled() || phase == "connected" || phase == "error" ||
                            !status?.errorCode.isNullOrBlank() ||
                            (phase == "disconnected" && !status?.errorMessage.isNullOrBlank()) ||
                            masqueDnsBridge.failed()
                        ) break
                        delay(250L)
                        status = VelaNative.parseMasqueStatusJson(MasqueNativeEngine.nativeGetStatusJson())
                    }
                } else {
                    VelaNative.appendHostLog(
                        "masque",
                        "nativeStartSession failed tx=$transport rc=$rc err=${MasqueSni.safeErrorCode(status?.errorCode)}",
                    )
                }
                if (canceled()) return null
                if (masqueDnsBridge.active && (masqueDnsBridge.failed() ||
                        rc == MasqueNativeEngine.START_TUN_FAILURE || rc == MasqueNativeEngine.START_PLATFORM_FAILURE ||
                        status?.errorCode?.startsWith("TUN_") == true)
                ) {
                    VelaNative.appendHostLog("masque", "tcp_dns bridge unavailable, retrying same transport with direct TUN")
                    direct = true
                    continue
                }
                if (rc != MasqueNativeEngine.START_OK) {
                    if (rc == MasqueNativeEngine.START_TRANSPORT_FAILURE) onTransportFailure()
                    return null
                }
                keep = status?.phase == "connected"
                if (!keep && status != null && !status.errorCode.orEmpty().startsWith("TUN_")) {
                    onTransportFailure()
                }
                return status
            } finally {
                if (!keep) stopMasqueLocked()
            }
        }
        return null
    }

    /** Under tunnelMutex, before releasing the request to another engine. */
    private fun rejectModeStart(request: VpnRequest, awgReason: String? = null, beforeReplacement: Boolean = false): Boolean {
        val retained = beforeReplacement && VelaWarpController.state.value.runtimeMode == hybridEnrollment.runtime(activeRoutingMode) &&
            if (activeRoutingMode == TunnelRoutingMode.FULL_WARP_MASQUE) masqueSessionActive else activeTunEngineStarted
        val context = applicationContext
        var message = 0
        var owner = request
        transitions.reject(request, retained, stop = {
            message = if (awgReason != null) {
                warpStartFailureLabel(awgReason, VelaWarpController.state.value.lastError)
            } else R.string.vpn_mode_failed_stopped
            VelaWarpController.updateRuntimeTelemetry(runtimeMode = null, warpPhase = 0, awgConnected = false)
            setDesiredRunning(context, false)
            VelaKeepAliveReceiver.cancelVpnRevive(context)
            requestAsyncTeardown(stopServiceAfter = true)
            owner = transitions.current
        }, keep = {
            owner = transitions.current
            VelaWarpController.syncSavedModeOnly(context, activeRoutingMode)
            message = R.string.vpn_mode_failed_kept
        })
        if (message != 0) {
            VelaLifecycleLog.recovery("vpn", if (awgReason != null) "awg" else "mode", awgReason ?: "mode_start_failed")
            ioScope.launch(Dispatchers.Main) {
                if (transitions.current == owner) {
                    android.widget.Toast.makeText(context, message, android.widget.Toast.LENGTH_LONG).show()
                }
            }
        }
        return false
    }

    private suspend fun applyRoutingModeLocked(
        appCtx: Context,
        mode: TunnelRoutingMode,
        isMobile: Boolean,
        ipv6Only: Boolean,
        netGen: Long,
        netKey: String,
        screenOn: Boolean,
        powerSave: Boolean,
        forceH2Transport: Boolean,
        allowAwgFallback: Boolean = !forceH2Transport,
        request: VpnRequest,
        notifyMtprotoRouteTransition: Boolean = false,
        retryMasqueOnNetworkChange: Boolean = true,
        bypassMasqueBridge: Boolean = false,
        automaticMasqueRestart: Boolean = false,
    ): Boolean {
        fun canceled() = !_isRunning.value || transitions.current != request || activeServiceRef !== this
        if (canceled()) return false
        val savedPreset = VelaDpiProxyController.loadSavedPreset(appCtx)
        val tuning = VelaSettingsStore.load(appCtx)
        if (tuning.appListType == "whitelist") {
            val accepted = countInstalledVpnApps(tuning.excludedPackages)
            if (accepted == 0) {
                VelaNative.appendHostLog(
                    "app_filter",
                    "whitelist rejected stage=preflight requested=${tuning.excludedPackages.size} accepted=0",
                )
                return rejectModeStart(request, beforeReplacement = true)
            }
        }
        val manualCustomPre = VelaDpiProxyController.isManualCustomStrategyActive(tuning, isMobile)
        val apActivePre = !manualCustomPre && mode != TunnelRoutingMode.FULL_WARP_AWG && mode != TunnelRoutingMode.FULL_WARP_MASQUE && VelaAutopilotController.isEnabled(appCtx)
        val preset = VelaDpiProxyController.resolveEffectivePreset(savedPreset, tuning, autopilotEnabled = apActivePre, isMobile = isMobile)
        val effectiveIpv4Only = tuning.warpIpv4Only || tuning.ipStackMode == "ipv4_only"
        val effectiveEndpoint = when {
            tuning.warpEndpointPreset == "custom" && tuning.customWarpEndpoint.isNotBlank() ->
                tuning.customWarpEndpoint
            tuning.warpEndpointPreset != "auto" && tuning.warpEndpointPreset != "custom" ->
                tuning.warpEndpointPreset
            else -> ""
        }
        lastMobileFlag = isMobile
        lastNetworkKey = netKey
        lastPreset = preset

        var requestedMode = mode
        if (requestedMode == TunnelRoutingMode.FULL_WARP_MASQUE) {
            val startupSnapshot = networkTracker?.currentSnapshot
            fun startupNetworkInvalid(): Boolean =
                startupSnapshot?.network == null || startupSnapshot.generation != netGen ||
                    hasPhysicalNetworkChanged(startupSnapshot, networkTracker?.currentSnapshot)
            val masqueIdentity = if (startupNetworkInvalid()) null else VelaWarpController.ensureMasqueIdentityJson(appCtx)
            val masqueLibOk = masqueIdentity != null && MasqueNativeEngine.ensureLoaded()
            if (masqueIdentity != null && masqueLibOk) {
                val inspectedEnvelope = runCatching { MasqueNativeEngine.nativeInspectIdentity(masqueIdentity) }
                    .getOrNull()
                    ?.takeIf { it.isNotBlank() }
                val (mV4, mV6) = MasqueConfigBuilder.extractMasqueTunAddresses(inspectedEnvelope ?: masqueIdentity)
                val (epV4, epV6) = MasqueConfigBuilder.sanitizeMasqueEndpoints(tuning.masqueEndpoint)
                val (warpOverrideUrl, providerUrl) = MasqueConfigBuilder.resolveDnsUrls(tuning)
                val customDomainsList = tuning.customSplitDomains
                    .split(',')
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }

                val (masqueTunIpv4Only, ipPolicyStr) = MasqueConfigBuilder.resolveMasqueIpStack(
                    ipStackMode = tuning.ipStackMode,
                    warpIpv4Only = tuning.warpIpv4Only,
                    masqueV6 = mV6,
                )
                // Prefer HTTP/3 (QUIC) first in `"auto"` and `"http3"` to avoid TCP-over-TCP HoL stalls;
                // fall back to HTTP/2 after startup poll or the faster dead-H3 runtime watchdog.
                // A watchdog request belongs to the failing session, even if a save raced the retry.
                val selectedSni = selectedMasqueSni(tuning, startupSnapshot)
                val forceForName = activeMasqueEndpoint == tuning.masqueEndpoint &&
                    MasqueSni.forceH2(forceH2Transport, activeMasqueSni, selectedSni)
                val cachedH3Blackhole = tuning.masqueTransport == "auto" &&
                    isMasqueH3BlackholedForNetwork(netKey, sni = selectedSni, endpoint = tuning.masqueEndpoint)
                val transportsToTry = MasqueConfigBuilder.resolveMasqueTransports(
                    requestedTransport = tuning.masqueTransport,
                    forceH2Transport = forceForName || cachedH3Blackhole,
                )
                val initialTransport = transportsToTry.first()
                val initialPayload = MasqueConfigBuilder.buildStartPayload(
                    transport = initialTransport,
                    ipPolicy = ipPolicyStr,
                    allowLan = tuning.lanProxyEnabled,
                    customEndpointV4 = epV4,
                    customEndpointV6 = epV6,
                    sni = selectedSni.ifBlank { null },
                    warpOverrideUrl = warpOverrideUrl,
                    providerUrl = providerUrl,
                    aiDotSni = tuning.aiDotSni,
                    aiSplitEnabled = tuning.aiSplitEnabled,
                    gameDnsEnabled = tuning.gameDnsEnabled,
                    youtubeEuDoh = tuning.youtubeEuDoh,
                    customSmartDomains = customDomainsList,
                    mtu = TUN_MTU,
                )

                val currentPfd = ensureTunPfdForModeLocked(
                    useMasqueAddrs = true,
                    masqueV4 = mV4,
                    masqueV6 = mV6,
                    masqueDnsMode = initialPayload.dnsMode,
                    ipv4Only = masqueTunIpv4Only,
                    appListType = tuning.appListType,
                    bypassRuApps = tuning.bypassRuApps,
                    excluded = tuning.excludedPackages,
                ) ?: return rejectModeStart(request, beforeReplacement = true)

                hybridEnrollment.cancel()
                vpnSocks.stop()
                if (masqueSessionActive && MasqueNativeEngine.isLoaded) {
                    stopMasqueLocked()
                    VelaWarpController.updateRuntimeTelemetry(runtimeMode = null, warpPhase = 0, awgConnected = false)
                }
                VelaAutopilotController.cancelAndReset()

                val automatic = tuning.masqueEndpoint.isBlank() && epV4 == null && epV6 == null
                val hasV4 = startupSnapshot != null && !ipv6Only &&
                    (startupSnapshot.familyMask and MasqueServiceCallback.FAMILY_MASK_IPV4) != 0
                val selector = MasqueEndpointSelector.forSni(selectedSni)
                transportLoop@ for (attemptTx in transportsToTry) {
                    if (canceled()) return false
                    if (startupNetworkInvalid()) break
                    val attempts = masqueEndpointPlan(
                        netKey, attemptTx, automatic, hasV4, selector = selector,
                        allowColdProbe = screenOn && !powerSave && !forceForName,
                    ) { host ->
                        val network = startupSnapshot?.network
                        network != null && !canceled() && !startupNetworkInvalid() &&
                            NetworkModeProbe.reachableMasqueHost(host, attemptTx, network)
                    }
                    var mSnap: MasqueStatusSnapshot? = null
                    for (attempt in attempts) {
                        if (canceled()) return false
                        if (startupNetworkInvalid()) break@transportLoop
                        val host = attempt.host
                        if (host != null && selector.epoch != attempt.epoch) continue
                        val payload = attempt.payload(initialPayload, attemptTx)
                        val cfgJson = MasqueConfigBuilder.buildConfigJson(payload)
                        val wireSni = com.google.gson.JsonParser.parseString(cfgJson).asJsonObject.get("sni")?.asString
                        if (wireSni != selectedSni.ifBlank { null }) {
                            VelaNative.appendHostLog("masque", "start rejected: inconsistent SNI")
                            break@transportLoop
                        }
                        val source = if (automatic) attempt.source else "configured"
                        VelaNative.appendHostLog(
                            "masque",
                            "starting tx=$attemptTx endpoint_order=$source sni=${if (tuning.masqueSni.isEmpty()) "auto" else "manual"} learned=${wireSni != null && tuning.masqueSni.isEmpty()} dnsMode=${payload.dnsMode} dnsPreset=${payload.dnsPreset ?: "-"} ipPolicy=${payload.ipPolicy} rules=${payload.domainRules?.size ?: 0}",
                        )
                        var transportFailed = false
                        val started = startMasqueLocked(
                            masqueIdentity, cfgJson, attemptTx, currentPfd.fd, bypassMasqueBridge,
                            preferred = host != null,
                            onTransportFailure = { transportFailed = true },
                        ) { canceled() || startupNetworkInvalid() }
                        mSnap = started
                        if (canceled() || startupNetworkInvalid()) {
                            if (mSnap?.phase == "connected") stopMasqueLocked()
                            if (canceled()) return false
                            break@transportLoop
                        }
                        if (started?.phase == "connected") {
                            masqueEvidence = host?.let {
                                MasqueSessionEvidence(netKey, netGen, attemptTx, it, attempt.epoch, started, selector)
                            }
                            break
                        }
                        if (host != null) {
                            if (transportFailed) selector.recordFailure(netKey, attemptTx, host, attempt.epoch)
                            VelaNative.appendHostLog("masque", "endpoint_order=fallback tx=$attemptTx")
                        }
                    }

                    VelaNative.appendHostLog(
                        "masque",
                        "poll result tx=$attemptTx phase=${mSnap?.phase ?: "?"} activeTx=${mSnap?.transport ?: "?"} fam=${mSnap?.endpointFamily ?: "?"} dns=${mSnap?.activeDnsProvider ?: "?"} err=${MasqueSni.safeErrorCode(mSnap?.errorCode)}",
                    )
                    if (mSnap?.phase == "connected") {
                        deferredMasqueStart = null
                        val isH2 = attemptTx == "http2" || mSnap.transport == "http2"
                        masqueConnectedAtElapsedMs = SystemClock.elapsedRealtime()
                        masqueHandoverStatus.clear()
                        masqueNetworkGeneration = netGen
                        masqueForcedH2WatchdogTriggered = forceForName || isH2
                        masqueTrafficWindow = MasqueTrafficWindow(lastPollMs = masqueConnectedAtElapsedMs)
                        masqueStallStreak = 0
                        masqueActiveTransport = if (isH2) "http2" else "http3"
                        if (!automaticMasqueRestart) masqueRecoveryWindow.reset()
                        masqueRecoveryWindow.connected(masqueConnectedAtElapsedMs)
                        activeMasqueSni = selectedSni
                        activeMasqueEndpoint = tuning.masqueEndpoint
                        activeMasqueTransportAuto = tuning.masqueTransport == "auto"
                        masqueSessionActive = true
                        activeRoutingMode = TunnelRoutingMode.FULL_WARP_MASQUE
                        val isLatest = transitions.markApplied(request)
                        publishMasqueStatusLocked(mSnap, preset, isLatest, isH2)
                        VelaQuickTileService.requestSync(appCtx)
                        updateForegroundNotification()
                        if (notifyMtprotoRouteTransition) {
                            notifyStandaloneMtprotoHandover(isMobile, ipv6Only, screenOn, powerSave)
                        }
                        return true
                    }
                }
            }
            if (canceled()) return false
            if (startupNetworkInvalid()) {
                val latest = networkTracker?.currentSnapshot
                if (retryMasqueOnNetworkChange && latest?.network != null) {
                    val retryMode = VelaWarpController.resolveModeForNetwork(tuning, latest.isMobile, mode)
                    if (retryMode != mode) {
                        transitions.commitNetwork(request, latest, { networkTracker?.currentSnapshot }) {
                            VelaWarpController.syncSavedModeOnly(appCtx, retryMode)
                        }
                    }
                    VelaNative.appendHostLog("masque", "startup network changed; retry mode=${retryMode.key}")
                    return applyRoutingModeLocked(
                        appCtx = appCtx,
                        mode = retryMode,
                        isMobile = latest.isMobile,
                        ipv6Only = latest.ipv6Only,
                        netGen = latest.generation,
                        netKey = latest.networkKey,
                        screenOn = screenOn,
                        powerSave = powerSave,
                        forceH2Transport = false,
                        allowAwgFallback = allowAwgFallback,
                        request = request,
                        notifyMtprotoRouteTransition = notifyMtprotoRouteTransition,
                        retryMasqueOnNetworkChange = false,
                        bypassMasqueBridge = bypassMasqueBridge,
                    )
                }
                deferredMasqueStart = request.session to request.mode
                VelaNative.appendHostLog("masque", "startup network unavailable or changed again; deferring retry until handover")
            } else {
                deferredMasqueStart = null
                val fallback = if (allowAwgFallback) "Full WARP AWG" else "DPI"
                val reason = if (masqueIdentity != null && masqueLibOk) {
                    "all MASQUE attempts failed"
                } else {
                    "unavailable (identity=${masqueIdentity != null} lib=$masqueLibOk)"
                }
                VelaNative.appendHostLog("masque", "$reason; falling back to $fallback")
            }
            if (allowAwgFallback) {
                requestedMode = TunnelRoutingMode.FULL_WARP_AWG
            } else {
                requestedMode = TunnelRoutingMode.DPI_ONLY
            }
        }

        val diagnosticScope = ProtocolHistory.awgScope(tuning)
        val wantsAwg = usesAwgProfileInMode(requestedMode, tuning.targetWarpSplitEnabled, tuning.telegramWebViaAwg)
        val activeCustomAwg = if (wantsAwg && tuning.customAwgConfigEnabled) {
            VelaWarpController.loadCustomAwgProfile(appCtx)
        } else null
        val cachedAwg = if (wantsAwg && !tuning.customAwgConfigEnabled) {
            WarpCredentialStore.loadAwgIdentityJson(appCtx)
                ?.let { VelaNative.parseAwgEnrollmentJson(it) }
                ?.takeIf { it.privateKey.isNotBlank() }
        } else null
        val plan = AwgStartup.plan(
            requestedMode, tuning.targetWarpSplitEnabled, tuning.customAwgConfigEnabled,
            activeCustomAwg != null, cachedAwg != null, telegramWebViaAwg = tuning.telegramWebViaAwg,
        )
        if (plan == AwgStartup.MISSING_PROFILE) return rejectModeStart(request, "missing_profile")
        val awgIdentity = if (plan == AwgStartup.ENROLL_FULL) {
            VelaWarpController.updateRuntimeTelemetry(runtimeMode = null, warpPhase = 0, awgConnected = false)
            VelaNative.appendHostLog("awg", "full tunnel awaiting registration")
            val enrolled = VelaWarpController.ensureAwgIdentity(appCtx)
            if (canceled()) return false
            enrolled ?: return rejectModeStart(request, "registration_failed")
        } else cachedAwg

        // The Telegram web exception stays in DPI and shares the same TUN and AWG lifecycle.
        if (canceled()) return false
        if (tuning.appListType != "whitelist" && masqueSessionActive && MasqueNativeEngine.isLoaded) {
            stopMasqueLocked()
        }

        val (cachedMasqueV4, cachedMasqueV6) = WarpCredentialStore.loadMasqueIdentityJson(appCtx)
            ?.let { MasqueConfigBuilder.extractMasqueTunAddresses(it) }
            ?: ("172.16.0.2" to null)
        val (unifiedTunIpv4Only, _) = MasqueConfigBuilder.resolveMasqueIpStack(
            ipStackMode = tuning.ipStackMode,
            warpIpv4Only = tuning.warpIpv4Only,
            masqueV6 = cachedMasqueV6,
        )
        val currentPfd = ensureTunPfdForModeLocked(
            useMasqueAddrs = false,
            masqueV4 = cachedMasqueV4,
            masqueV6 = cachedMasqueV6,
            masqueDnsMode = "selective",
            ipv4Only = unifiedTunIpv4Only,
            appListType = tuning.appListType,
            bypassRuApps = tuning.bypassRuApps,
            excluded = tuning.excludedPackages,
        ) ?: return rejectModeStart(request, beforeReplacement = true)
        hybridEnrollment.cancel()
        activeRoutingMode = requestedMode

        // Never carry an automatic dual-stack decision into another mode or a pending enrolment.
        autoAwgV6Active = false
        val useInVpnMirrly = tuning.telegramSmartRouting && requestedMode != TunnelRoutingMode.FULL_WARP_AWG
        if (useInVpnMirrly) {
            val cacheDir = File(appCtx.cacheDir, "mirrly_cf").apply { mkdirs() }
            val mirrlyDohMode = VelaTelegramProxyController.resolveMirrlyDohMode(tuning)
            val mirrlyCfDomain = if (tuning.tgCfEnabled) tuning.tgCfDomain.trim() else "__off__"
            val mirrlyCfgRc = VelaNative.configureMirrlyTransport(
                cacheDir = cacheDir.absolutePath,
                dohMode = mirrlyDohMode,
                cfDomain = mirrlyCfDomain,
                disableSecureHttp80 = tuning.tgHttp80Enabled,
                tlsPadding = tuning.tgTlsSplit,
                tlsSplit = tuning.tgTlsSplit,
                isMobile = isMobile,
                ipv6Only = ipv6Only,
                screenOn = screenOn,
                powerSaveMode = powerSave,
                poolSize = tuning.tgPoolSize,
                bufferKb = tuning.tgBufferKb,
                networkGeneration = netGen,
            )
            val previousPort = vpnSocks.port
            vpnSocks.configure(mirrlyCfgRc, tuning.tgVerbose)
            if (mirrlyCfgRc == 0 && (previousPort == 0 || previousPort != vpnSocks.port)) {
                VelaTelegramProxyController.pushPassivePowerTelemetry(appCtx)
            }
        } else {
            vpnSocks.stop()
        }

        val manualCustom = VelaDpiProxyController.isManualCustomStrategyActive(tuning, isMobile)
        val apActive = !manualCustom && requestedMode != TunnelRoutingMode.FULL_WARP_AWG && VelaAutopilotController.isEnabled(appCtx)
        VelaDpiProxyController.syncDpiUserOverrides(tuning, autopilotEnabled = apActive, isMobile = isMobile)

        val effectiveMode = when (plan) {
            AwgStartup.DIRECT, AwgStartup.TELEGRAM_WEB -> TunnelRoutingMode.DPI_ONLY
            AwgStartup.WAIT_FOR_SPLIT -> {
                // Only a hybrid route may use direct DPI while the built-in profile is being registered.
                hybridEnrollment.worker = ioScope.launch {
                    val enrolled = VelaWarpController.ensureAwgIdentity(appCtx) ?: return@launch
                    if (_isRunning.value && activeRoutingMode == requestedMode) {
                        tunnelMutex.withLock {
                            if (_isRunning.value && activeTunEngineStarted && activeRoutingMode == requestedMode) {
                                val tNow = VelaSettingsStore.load(appCtx)
                                val owner = transitions.current
                                if (!hybridEnrollment.owns(currentCoroutineContext()[Job], request, owner) ||
                                    tNow.customAwgConfigEnabled || !tNow.targetWarpSplitEnabled
                                ) return@withLock
                                val currentScope = ProtocolHistory.awgScope(tNow)
                                val epNow = when {
                                    tNow.warpEndpointPreset == "custom" && tNow.customWarpEndpoint.isNotBlank() ->
                                        tNow.customWarpEndpoint
                                    tNow.warpEndpointPreset != "auto" && tNow.warpEndpointPreset != "custom" ->
                                        tNow.warpEndpointPreset
                                    else -> ""
                                }
                                val livePm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                                val applied = configureAwgStackLocked(
                                    tNow,
                                    VelaWarpController.buildTunWarpPayload(
                                        mode = TunnelRoutingMode.HYBRID_WARP_SPLIT,
                                        identity = enrolled,
                                        networkKey = lastNetworkKey,
                                        screenOn = livePm?.isInteractive ?: true,
                                        customSplitDomains = tNow.customSplitDomains,
                                        customBypassDomains = tNow.customBypassDomains,
                                        customEndpoint = epNow,
                                        awgJunkPreset = tNow.awgJunkPreset,
                                        awgI1Preset = tNow.awgI1Preset,
                                        disableI1Decoy = tNow.awgI1Preset == "off",
                                        ipv4Only = tNow.warpIpv4Only || tNow.ipStackMode == "ipv4_only",
                                        customFallbackCfEndpoints = tNow.customAwgFallbackCfEndpoints,
                                    ),
                                    currentScope,
                                    AwgStartup.SPLIT,
                                )
                                if (applied) {
                                    hybridEnrollment.worker = null
                                    publishTunStatusLocked(
                                        requestedMode, VelaNative.getTunTelemetry(),
                                        owner == transitions.current && owner.mode == transitions.applied,
                                    )
                                } else if (owner.mode == transitions.applied) {
                                    rejectModeStart(owner, "split_config_failed")
                                }
                            }
                        }
                    }
                }
                TunnelRoutingMode.DPI_ONLY
            }
            AwgStartup.FULL, AwgStartup.ENROLL_FULL, AwgStartup.SPLIT -> requestedMode
            AwgStartup.MISSING_PROFILE -> return rejectModeStart(request, "missing_profile")
        }
        val warpPayload = VelaWarpController.buildTunWarpPayload(
            mode = effectiveMode,
            telegramWebViaAwg = plan == AwgStartup.TELEGRAM_WEB,
            identity = awgIdentity,
            networkKey = netKey,
            screenOn = screenOn,
            customSplitDomains = tuning.customSplitDomains,
            customBypassDomains = tuning.customBypassDomains,
            customEndpoint = effectiveEndpoint,
            awgJunkPreset = tuning.awgJunkPreset,
            awgI1Preset = tuning.awgI1Preset,
            disableI1Decoy = tuning.awgI1Preset == "off",
            ipv4Only = effectiveIpv4Only,
            customProfile = activeCustomAwg,
            customFallbackCfEndpoints = tuning.customAwgFallbackCfEndpoints,
        ).copy(personalWarpHint = PersonalWarp.currentHint(appCtx, tuning, effectiveMode, netKey, ipv6Only))
        // The native controller keeps its selected mode across stop/start. Set the route
        // before its reader consumes the first packet, including on a reused TUN.
        if (!configureAwgStackLocked(tuning, warpPayload, diagnosticScope, plan)) {
            return rejectModeStart(request, "config_failed")
        }
        val (effectiveDohProvider, effectiveCustomDoh) = resolveTunDohPair(tuning, autoAwgV6Active)
        if (!activeTunEngineStarted || startedTunFd != currentPfd.fd) {
            val tunRc = VelaNative.startTunEngine(
                tunFd = currentPfd.fd,
                mtu = TUN_MTU,
                dpiPreset = preset,
                isMobile = isMobile,
                mirrlySocks5Port = vpnSocks.port,
                dropQuicOn443 = tuning.dropQuicOn443,
                aiSplitEnabled = tuning.aiSplitEnabled,
                aiDotSni = tuning.aiDotSni,
                youtubeEuDoh = tuning.youtubeEuDoh,
                dohProvider = effectiveDohProvider,
                customDohUrl = effectiveCustomDoh,
            )
            if (tunRc != 0) {
                VelaNative.appendHostLog("tun", "startTunEngine failed rc=$tunRc")
                return rejectModeStart(request)
            }
            activeTunEngineStarted = true
            startedTunFd = currentPfd.fd
        } else {
            VelaNative.reloadTunEngine(
                mtu = TUN_MTU,
                dpiPreset = preset,
                isMobile = isMobile,
                mirrlySocks5Port = vpnSocks.port,
                dropQuicOn443 = tuning.dropQuicOn443,
                aiSplitEnabled = tuning.aiSplitEnabled,
                aiDotSni = tuning.aiDotSni,
                youtubeEuDoh = tuning.youtubeEuDoh,
                dohProvider = effectiveDohProvider,
                customDohUrl = effectiveCustomDoh,
            )
        }

        if (requestedMode == TunnelRoutingMode.FULL_WARP_AWG || manualCustom) {
            VelaAutopilotController.cancelAndReset()
        } else {
            VelaAutopilotController.onEngineStartedOrHandover(
                appCtx = appCtx,
                isMobile = isMobile,
                netKey = netKey,
                preferredPreset = preset,
                useTunCounters = true,
            )
        }
        val snap = VelaNative.getTunTelemetry()
        val isLatest = transitions.markApplied(request)
        awgNetworkGeneration = netGen
        previousAwgHandshakes = null
        publishTunStatusLocked(activeRoutingMode, snap, isLatest)
        VelaQuickTileService.requestSync(appCtx)
        updateForegroundNotification()
        if (notifyMtprotoRouteTransition) {
            notifyStandaloneMtprotoHandover(isMobile, ipv6Only, screenOn, powerSave)
        }
        return true
    }

    // Called on the service IO scope, outside tunnelMutex. No network probes or mode changes here.
    private fun logProtocolHistory(snapshot: PhysicalNetworkSnapshot, event: String) {
        if (!_isRunning.value || snapshot.network == null || !isPhysicalSnapshotCurrent(snapshot)) return
        runCatching {
            val before = diagnosticSession()
            val epoch = ProtocolHistory.epoch
            val (network, link) = NetworkModeProbe.physical(applicationContext) ?: return
            if (network != snapshot.network || link.networkKey != snapshot.networkKey) return
            val provider = DiagnosticProvider.resolve(applicationContext, network, link)
            val tuning = VelaSettingsStore.state.value
            val effective = NetworkModeProbe.effectiveSni(applicationContext, tuning, link.transport)
            val history = ProtocolHistory.previous(applicationContext, provider, tuning.copy(masqueSni = effective))
            if (before == diagnosticSession() && before.running && epoch == ProtocolHistory.epoch &&
                tuning == VelaSettingsStore.state.value && isPhysicalSnapshotCurrent(snapshot) &&
                PhysicalNetworkTracker.currentGeneration() == link.generation
            ) {
                VelaNative.appendHostLog("net_test", "history event=$event link=${link.transport} $history")
                // Sample once after reconnection, without dialing Telegram or waking a sleeping phone.
                ioScope.launch {
                    val power = applicationContext.getSystemService(PowerManager::class.java)
                    fun current() = power?.isInteractive == true && before == diagnosticSession() &&
                        epoch == ProtocolHistory.epoch && tuning == VelaSettingsStore.state.value &&
                        isPhysicalSnapshotCurrent(snapshot) && PhysicalNetworkTracker.currentGeneration() == link.generation
                    delay(3_000)
                    if (!current()) return@launch
                    val first = TelegramDiagnostics.sample(before)
                    delay(1_500)
                    if (!current()) return@launch
                    val result = TelegramDiagnostics.compare(first, TelegramDiagnostics.sample(before), before, link, tuning)
                    if (current()) VelaNative.appendHostLog("telegram_test", "event=$event ${result.logSummary(link.transport)}")
                }
            }
        }
    }

    private fun startMonitorLoop(appCtx: Context) {
        monitorJob?.cancel()
        monitorJob = ioScope.launch {
            var lastPowerPushElapsedMs = 0L
            var notifTickCount = 0
            while (isActive && _isRunning.value) {
                val loopDelayMs = if (
                    activeRoutingMode == TunnelRoutingMode.FULL_WARP_AWG &&
                    _tunTelemetry.value?.awgConnected != true
                ) {
                    1_000L
                } else {
                    2_000L
                }
                delay(loopDelayMs)
                if (!_isRunning.value) break
                val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                val interactive = pm?.isInteractive ?: true
                if (interactive) {
                    // Poll telemetry strictly while Screen ON to avoid waking CPU during Doze (`MBC-007`)
                    pollTelemetryIfIdle()
                    notifTickCount++
                    if (notifTickCount >= 3) {
                        notifTickCount = 0
                        updateForegroundNotification()
                    }
                }
                lastPowerPushElapsedMs += loopDelayMs
                val powerIntervalMs = if (interactive) 30_000L else 60_000L
                if (lastPowerPushElapsedMs >= powerIntervalMs) {
                    lastPowerPushElapsedMs = 0L
                    VelaTelegramProxyController.pushPassivePowerTelemetry(appCtx)
                    if (interactive) checkVpnListeners(appCtx)
                }
            }
        }
    }

    private fun checkVpnListeners(appCtx: Context) {
        VelaTelegramProxyController.checkHeartbeatLiveness(appCtx, vpnMonitor = true)
        if (!tunnelMutex.tryLock()) return
        try {
            if (!_isRunning.value || activeServiceRef !== this || !activeTunEngineStarted) return
            val tuning = VelaSettingsStore.state.value
            if (!tuning.telegramSmartRouting || activeRoutingMode == TunnelRoutingMode.FULL_WARP_AWG) return
            vpnSocks.checkForChanges { port -> reloadActiveTunLocked(tuning, lastPreset, port) }
        } finally {
            tunnelMutex.unlock()
        }
    }

    private fun pollTelemetryIfIdle() {
        if (!tunnelMutex.tryLock()) return
        try {
            if (_isRunning.value) pollTelemetryLocked()
        } finally {
            tunnelMutex.unlock()
        }
    }

    private fun invalidateWarpStatusLocked() {
        if (!_isRunning.value || activeServiceRef !== this) return
        val mode = VelaWarpController.state.value.runtimeMode
        if (mode != TunnelRoutingMode.FULL_WARP_AWG && mode != TunnelRoutingMode.FULL_WARP_MASQUE) return
        _tunTelemetry.value = _tunTelemetry.value?.copy(awgConnected = false, awgSampleNetwork = "")
        VelaWarpController.updateRuntimeTelemetry(runtimeMode = mode, warpPhase = 0, awgConnected = false)
    }

    private fun readAwgStatusLocked(session: DiagnosticSession, snap: TunTelemetrySnapshot?): AwgStatus {
        val physical = networkTracker?.currentSnapshot
        val link = physical?.network?.let {
            // The tracker deliberately uses the Wi-Fi key for Ethernet as well.
            val type = if (physical.isMobile) ProbeTransport.MOBILE else ProbeTransport.WIFI
            ProbeLink(it.networkHandle, physical.generation, type)
        }
        return awgStatus(link, awgNetworkGeneration, session, snap, previousAwgHandshakes)
    }

    private fun publishTunStatusLocked(mode: TunnelRoutingMode, snap: TunTelemetrySnapshot?, latest: Boolean) {
        val status = if (mode == TunnelRoutingMode.FULL_WARP_AWG) {
            readAwgStatusLocked(diagnosticSession().copy(mode = mode), snap)
                .also { previousAwgHandshakes = it.pendingHandshakes }
        } else AwgStatus(snap?.awgConnected == true)
        _tunTelemetry.value = if (snap?.awgConnected == true && !status.connected) {
            snap.copy(awgConnected = false, awgSampleNetwork = "")
        } else snap
        VelaWarpController.updateRuntimeTelemetry(
            runtimeMode = hybridEnrollment.runtime(mode),
            warpPhase = snap?.warpPhase ?: 0,
            awgConnected = status.connected,
            awgTraffic = status.traffic,
            activeModeOverride = if (latest) mode else null,
        )
    }

    private fun publishMasqueStatusLocked(
        status: MasqueStatusSnapshot?, preset: DpiPreset, latest: Boolean, http2: Boolean,
    ) {
        val generation = networkTracker?.currentSnapshot?.takeIf { it.network != null }?.generation
        val visible = masqueHandoverStatus.visible(generation, masqueNetworkGeneration, status)
        VelaWarpController.updateRuntimeTelemetry(
            runtimeMode = TunnelRoutingMode.FULL_WARP_MASQUE,
            warpPhase = if (visible != null && http2) 2 else 0,
            awgConnected = visible?.phase == "connected",
            masqueStatus = visible,
            activeModeOverride = if (latest) TunnelRoutingMode.FULL_WARP_MASQUE else null,
        )
        _tunTelemetry.value = visible?.let { mapMasqueToTunTelemetry(it, preset) }
    }

    private fun pollTelemetryLocked() {
        val request = transitions.current
        val modeGeneration = request.mode
        val switchInFlight = shouldSuppressModeOverride(modeGeneration, transitions.applied)
        if (masqueSessionActive && MasqueNativeEngine.isLoaded) {
            val netSnap = networkTracker?.currentSnapshot
            val connectedAt = masqueConnectedAtElapsedMs
            val bridgeFailed = masqueDnsBridge.failed()
            val transportStatus = VelaNative.parseMasqueStatusJson(MasqueNativeEngine.nativeGetStatusJson())
            val mSnap = if (bridgeFailed && transportStatus?.phase == "connected") {
                transportStatus.copy(phase = "error", errorCode = "TUN_DNS_BRIDGE_STOPPED")
            } else transportStatus
            publishMasqueStatusLocked(mSnap, lastPreset, !switchInFlight, mSnap?.transport == "http2")
            if (switchInFlight || netSnap?.network == null ||
                !canRecoverMasqueOn(netSnap, modeGeneration, connectedAt)
            ) {
                masqueRecoveryWindow.interrupted()
                return
            }
            val nowMs = SystemClock.elapsedRealtime()
            val tcpAction = if (mSnap != null && connectedAt > 0L) {
                masqueTcpRecovery.observe(nowMs, mSnap, masqueDnsBridge, allowFallback = activeMasqueTransportAuto)
            } else {
                masqueTcpRecovery.clear()
                MasqueTcpRecovery.Action.NONE
            }
            if (mSnap?.phase == "connected") {
                if (masqueEvidence?.observe(netSnap.networkKey, netSnap.generation, mSnap) == true) {
                    VelaNative.appendHostLog("masque", "endpoint_data=confirmed tx=${mSnap.transport}")
                }
                masqueRecoveryWindow.connected(nowMs)
                masqueActiveTransport = mSnap.transport.ifBlank { masqueActiveTransport }
                if (mSnap.transport == "http3" && connectedAt > 0L) {
                    val elapsedMs = nowMs - connectedAt
                    val previousTxBytes = masqueTrafficWindow.txBytes
                    val previousRxBytes = masqueTrafficWindow.rxBytes
                    val countersReset = masqueTrafficWindow.record(
                        mSnap.txBytes, mSnap.rxBytes, nowMs, mSnap.reconnectCount,
                    )
                    if (countersReset) masqueStallStreak = 0
                    val startupBlackhole = !countersReset && shouldTriggerMasqueH2Watchdog(
                        elapsedConnectedMs = elapsedMs,
                        txBytes = masqueTrafficWindow.txBytes,
                        rxBytes = masqueTrafficWindow.rxBytes,
                    )
                    val midSessionStall = if (!countersReset && elapsedMs >= 10_000L && previousTxBytes > 0L) {
                        val (nextStreak, stalled) = evaluateMasqueH3MidSessionStall(
                            prevTxBytes = previousTxBytes,
                            prevRxBytes = previousRxBytes,
                            curTxBytes = masqueTrafficWindow.txBytes,
                            curRxBytes = masqueTrafficWindow.rxBytes,
                            currentStreak = masqueStallStreak,
                        )
                        masqueStallStreak = nextStreak
                        stalled
                    } else {
                        false
                    }
                    val repeatedTcpStall = tcpAction == MasqueTcpRecovery.Action.FALLBACK
                    if (!masqueForcedH2WatchdogTriggered && (startupBlackhole || midSessionStall || repeatedTcpStall)) {
                        masqueEvidence?.fail(netSnap.networkKey, netSnap.generation, mSnap)
                        val reason = when {
                            repeatedTcpStall -> "repeated TCP stall"
                            midSessionStall && !startupBlackhole -> "mid-session stall"
                            else -> "data blackhole"
                        }
                        val blackholeKey = netSnap.networkKey
                        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
                        ioScope.launch {
                            tunnelMutex.withLock {
                                if (canRecoverMasqueOn(netSnap, modeGeneration, connectedAt) &&
                                    !masqueForcedH2WatchdogTriggered
                                ) {
                                    masqueForcedH2WatchdogTriggered = true
                                    markMasqueH3Blackholed(blackholeKey, sni = activeMasqueSni, endpoint = activeMasqueEndpoint)
                                    VelaNative.appendHostLog(
                                        "masque",
                                        "H3 QUIC $reason detected (rx=${mSnap.rxBytes}B tx=${mSnap.txBytes}B dns=${mSnap.dnsLatencyMs}ms net=$blackholeKey) -> switching to HTTP/2 (cached 30m)",
                                    )
                                    applyRoutingModeLocked(
                                        request = request,
                                        appCtx = applicationContext,
                                        mode = TunnelRoutingMode.FULL_WARP_MASQUE,
                                        isMobile = netSnap.isMobile,
                                        ipv6Only = netSnap.ipv6Only,
                                        netGen = netSnap.generation,
                                        netKey = blackholeKey,
                                        screenOn = pm?.isInteractive ?: true,
                                        powerSave = pm?.isPowerSaveMode ?: false,
                                        forceH2Transport = true,
                                        allowAwgFallback = true,
                                    )
                                }
                            }
                        }
                    } else if (!masqueForcedH2WatchdogTriggered && tcpAction == MasqueTcpRecovery.Action.RECOVER) {
                        VelaNative.appendHostLog("masque", "H3 repeated unanswered TCP opens, requesting recovery")
                        runCatching { MasqueNativeEngine.nativeRequestRecovery() }
                    }
                } else {
                    masqueStallStreak = 0
                }
            } else {
                masqueStallStreak = 0
                if (!bridgeFailed && mSnap?.phase == "error") {
                    masqueEvidence?.fail(netSnap.networkKey, netSnap.generation, mSnap)
                }
                masqueEvidence = null
                masqueRecoveryWindow.interrupted()
                val recovery = masqueRecoveryWindow.snapshot()
                val lastRecoveryAt = recovery.lastMs
                val elapsedRecoveryMs = if (lastRecoveryAt > 0L) {
                    (nowMs - lastRecoveryAt).coerceAtLeast(0L)
                } else {
                    Long.MAX_VALUE
                }
                when (
                    if (bridgeFailed) MasqueErrorAction.RESTART_SESSION else evaluateMasqueRuntimeErrorAction(
                        phase = mSnap?.phase,
                        errorCode = mSnap?.errorCode,
                        snapshotTransport = mSnap?.transport,
                        activeTransport = masqueActiveTransport,
                        h2AlreadyTriggered = masqueForcedH2WatchdogTriggered,
                        recoveryAttempts = recovery.attempts,
                        elapsedSinceLastRecoveryMs = elapsedRecoveryMs,
                    )
                ) {
                    MasqueErrorAction.ESCALATE_H2 -> {
                        val blackholeKey = netSnap.networkKey
                        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
                        ioScope.launch {
                            tunnelMutex.withLock {
                                if (canRecoverMasqueOn(netSnap, modeGeneration, connectedAt) &&
                                    !masqueForcedH2WatchdogTriggered
                                ) {
                                    masqueForcedH2WatchdogTriggered = true
                                    masqueRecoveryWindow.reset()
                                    markMasqueH3Blackholed(blackholeKey, sni = activeMasqueSni, endpoint = activeMasqueEndpoint)
                                    VelaNative.appendHostLog(
                                        "masque",
                                        "H3 QUIC fatal error (${MasqueSni.safeErrorCode(mSnap?.errorCode).ifEmpty { "error" }}) (rx=${mSnap?.rxBytes ?: 0L}B tx=${mSnap?.txBytes ?: 0L}B net=$blackholeKey) -> switching to HTTP/2 (cached 30m)",
                                    )
                                    applyRoutingModeLocked(
                                        request = request,
                                        appCtx = applicationContext,
                                        mode = TunnelRoutingMode.FULL_WARP_MASQUE,
                                        isMobile = netSnap.isMobile,
                                        ipv6Only = netSnap.ipv6Only,
                                        netGen = netSnap.generation,
                                        netKey = blackholeKey,
                                        screenOn = pm?.isInteractive ?: true,
                                        powerSave = pm?.isPowerSaveMode ?: false,
                                        forceH2Transport = true,
                                        allowAwgFallback = true,
                                    )
                                }
                            }
                        }
                    }
                    MasqueErrorAction.RECOVER_IN_PLACE -> {
                        ioScope.launch {
                            tunnelMutex.withLock {
                                if (canRecoverMasqueOn(netSnap, modeGeneration, connectedAt) &&
                                    masqueRecoveryWindow.snapshot() === recovery
                                ) {
                                    masqueRecoveryWindow.record(SystemClock.elapsedRealtime())
                                    VelaNative.appendHostLog(
                                        "masque",
                                        "MASQUE ${mSnap?.transport ?: masqueActiveTransport} error (${MasqueSni.safeErrorCode(mSnap?.errorCode).ifEmpty { "error" }}) -> requesting native recovery",
                                    )
                                    runCatching { MasqueNativeEngine.nativeRequestRecovery() }
                                }
                            }
                        }
                    }
                    MasqueErrorAction.RESTART_SESSION -> {
                        val effectiveForceH2 = masqueForcedH2WatchdogTriggered ||
                            (mSnap?.transport ?: masqueActiveTransport) == "http2"
                        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
                        ioScope.launch {
                            tunnelMutex.withLock {
                                if (canRecoverMasqueOn(netSnap, modeGeneration, connectedAt) &&
                                    masqueRecoveryWindow.snapshot() === recovery
                                ) {
                                    masqueRecoveryWindow.record(SystemClock.elapsedRealtime())
                                    VelaNative.appendHostLog(
                                        "masque",
                                        if (bridgeFailed) "tcp_dns worker stopped, restarting MASQUE with direct TUN"
                                        else "MASQUE ${mSnap?.transport ?: masqueActiveTransport} stuck in error (${MasqueSni.safeErrorCode(mSnap?.errorCode).ifEmpty { "error" }}) -> restarting session (forceH2=$effectiveForceH2)",
                                    )
                                    applyRoutingModeLocked(
                                        request = request,
                                        appCtx = applicationContext,
                                        mode = TunnelRoutingMode.FULL_WARP_MASQUE,
                                        isMobile = netSnap.isMobile,
                                        ipv6Only = netSnap.ipv6Only,
                                        netGen = netSnap.generation,
                                        netKey = netSnap.networkKey,
                                        screenOn = pm?.isInteractive ?: true,
                                        powerSave = pm?.isPowerSaveMode ?: false,
                                        forceH2Transport = effectiveForceH2,
                                        allowAwgFallback = true,
                                        bypassMasqueBridge = bridgeFailed,
                                    automaticMasqueRestart = !bridgeFailed,
                                    )
                                }
                            }
                        }
                    }
                    MasqueErrorAction.NONE -> Unit
                }
            }
            return
        }

        if (!activeTunEngineStarted) {
            if (VelaWarpController.state.value.runtimeMode != null) {
                VelaWarpController.updateRuntimeTelemetry(runtimeMode = null, warpPhase = 0, awgConnected = false)
            }
            return
        }
        // The requested mode may be set before the replacement engine starts successfully.
        val runtimeMode = VelaWarpController.state.value.runtimeMode
            ?.takeUnless { it == TunnelRoutingMode.FULL_WARP_MASQUE } ?: return
        val snap = VelaNative.getTunTelemetry() ?: return
        val selected = if (hybridEnrollment.worker != null) activeRoutingMode else runtimeMode
        publishTunStatusLocked(selected, snap, !switchInFlight)
        if (activeRoutingMode != TunnelRoutingMode.FULL_WARP_AWG) {
            VelaAutopilotController.tickFromMonitor(useTunCounters = true)
        }
    }

    private fun canRecoverMasqueOn(snapshot: PhysicalNetworkSnapshot, modeGeneration: Long, connectedAt: Long): Boolean =
        _isRunning.value && masqueSessionActive &&
            activeRoutingMode == TunnelRoutingMode.FULL_WARP_MASQUE &&
            modeGeneration == transitions.current.mode &&
            connectedAt == masqueConnectedAtElapsedMs &&
            snapshot.generation == masqueNetworkGeneration &&
            isPhysicalSnapshotCurrent(snapshot)

    private fun requestAsyncTeardown(stopServiceAfter: Boolean) {
        val stop = synchronized(transitions) {
            _isRunning.value = false
            transitions.newSession()
        }
        tvWake.cancel()
        _physicalAvailable.value = null
        VelaQuickTileService.requestSync(applicationContext)
        hybridEnrollment.cancel()
        monitorJob?.cancel()
        monitorJob = null
        masqueConnectedAtElapsedMs = 0L
        masqueNetworkGeneration = 0L
        masqueForcedH2WatchdogTriggered = false
        masqueStallStreak = 0
        masqueActiveTransport = "http3"
        masqueRecoveryWindow.reset()

        ioScope.launch {
            var shouldStopSelf = false
            tunnelMutex.withLock {
                // Only tear down shared native engine/TUN descriptors if no newer start superseded this stop.
                if (!_isRunning.value && transitions.current == stop) {
                    awgNetworkGeneration = 0L
                    previousAwgHandshakes = null
                    masqueTrafficWindow = MasqueTrafficWindow()
                    val capturedTun = activeTunPfd
                    val capturedPrev = previousAttachedTunPfd
                    deferredMasqueStart = null
                    activeTunPfd = null
                    previousAttachedTunPfd = null
                    activeTunIsMasque = false
                    activeTunV4 = "172.16.0.2"
                    activeTunV6 = "fd00:7761:7270::2"
                    activeTunVirtualDns = true
                    activeIpv4Only = false
                    activeAppListType = VelaSettingsStore.DEFAULT_APP_LIST_TYPE
                    activeBypassRuApps = true
                    activeExcludedPackages = emptySet()

                    runCatching { VelaAutopilotController.cancelIfOwned(vpn = true) }
                    if (activeTunEngineStarted) {
                        runCatching { VelaNative.stopTunEngine() }
                        activeTunEngineStarted = false
                        startedTunFd = -1
                    }
                    vpnSocks.stop()
                    if (masqueSessionActive && MasqueNativeEngine.isLoaded) {
                        stopMasqueLocked()
                    }
                    _tunTelemetry.value = null
                    VelaWarpController.updateRuntimeTelemetry(runtimeMode = null, warpPhase = 0, awgConnected = false)
                    transitions.commit(stop, { !_isRunning.value && VelaNative.socketProtector === myProtector }) {
                        VelaNative.socketProtector = null
                    }
                    runCatching { capturedPrev?.close() }
                    runCatching { capturedTun?.close() }
                    if (_isRunning.value || transitions.current != stop) return@withLock
                    val (isMobileNow, ipv6OnlyNow) = PhysicalNetworkTracker.detectActivePhysicalLinkFlags(applicationContext)
                    val pmNow = getSystemService(Context.POWER_SERVICE) as? PowerManager
                    notifyStandaloneMtprotoHandover(
                        isMobile = isMobileNow,
                        ipv6Only = ipv6OnlyNow,
                        screenOn = pmNow?.isInteractive ?: true,
                        powerSave = pmNow?.isPowerSaveMode ?: false,
                    )
                    VelaDpiProxyController.resumeStandaloneAfterVpn(applicationContext)
                    shouldStopSelf = stopServiceAfter
                }
            }
            if (shouldStopSelf) {
                ioScope.launch(Dispatchers.Main) {
                    if (!_isRunning.value && transitions.current == stop) {
                        stopSelf()
                        VelaProxyForegroundService.sync(applicationContext)
                        VelaQuickTileService.requestSync(applicationContext)
                    }
                }
            }
        }
    }

    private fun registerPowerScreenReceiver() {
        if (powerReceiverRegistered) return
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_USER_PRESENT)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
            }
            addAction(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
            addAction(Intent.ACTION_TIME_CHANGED)
            addAction(Intent.ACTION_DATE_CHANGED)
            addAction(Intent.ACTION_TIMEZONE_CHANGED)
        }
        runCatching {
            ContextCompat.registerReceiver(
                this,
                powerScreenReceiver,
                filter,
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
            powerReceiverRegistered = true
        }
    }

    private fun unregisterPowerScreenReceiver() {
        if (!powerReceiverRegistered) return
        runCatching { unregisterReceiver(powerScreenReceiver) }
        powerReceiverRegistered = false
    }

    private fun promoteToForeground() {
        ensureNotificationChannel()
        val notification = buildOngoingNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && nm != null) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_notification_channel),
                NotificationManager.IMPORTANCE_LOW,
            )
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildOngoingNotification(): Notification {
        val pi = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stopPi = PendingIntent.getService(
            this,
            1,
            Intent(this, VelaVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val deletePi = VelaKeepAliveReceiver.buildReviveVpnPendingIntent(this)
        val notice = vpnNotice(_isRunning.value, VelaWarpController.state.value, physicalAvailable.value)
        val title = when {
            notice.mode == null -> getString(R.string.app_name)
            notice.pending != null -> getString(R.string.vpn_notification_title_mode, getString(notice.mode))
            else -> getString(R.string.notice_vpn_running, getString(notice.mode))
        }
        val snap = _tunTelemetry.value
        val tgState = VelaTelegramProxyController.state.value
        val contentText = if (notice.pending != null) {
            getString(notice.pending)
        } else if (snap != null) {
            val down = VelaDiagnosticsFormatter.formatBytes(snap.rxBytes + snap.awgRxBytes)
            val up = VelaDiagnosticsFormatter.formatBytes(snap.txBytes + snap.awgTxBytes)
            val base = getString(R.string.vpn_notification_status_traffic, down, up)
            if (tgState.running && tgState.listenPort > 0) "$base · TG :${tgState.listenPort}" else base
        } else {
            getString(R.string.notice_traffic_pending)
        }
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vela_notification)
            .setContentTitle(title)
            .setContentText(contentText)
            .setContentIntent(pi)
            .setDeleteIntent(deletePi)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setAutoCancel(false)
            .setShowWhen(false)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .addAction(0, getString(R.string.vpn_notification_stop), stopPi)
            .build()
    }

    private fun updateForegroundNotification() {
        if (!_isRunning.value) return
        ensureNotificationChannel()
        val nm = getSystemService(NotificationManager::class.java) ?: return
        runCatching { nm.notify(NOTIFICATION_ID, buildOngoingNotification()) }
    }

    private inner class VelaSocketProtectorImpl : VelaSocketProtector {
        override fun protectAndBind(fd: Int): Boolean =
            applyPhysicalSocketBind(fd, expectedGeneration = 0L, requireVpnProtection = true) ==
                PhysicalSocketBind.BOUND
    }

    private fun applyPhysicalSocketBind(
        fd: Int,
        expectedGeneration: Long,
        requireVpnProtection: Boolean,
    ): PhysicalSocketBind {
        if (fd < 0) return PhysicalSocketBind.REJECTED
        val snapshot = networkTracker?.currentSnapshot
        val net = snapshot?.network
        val result = bindPhysicalSocket(
            expectedGeneration = expectedGeneration,
            snapshotGeneration = snapshot?.generation?.takeIf { net != null },
            requireVpnProtection = requireVpnProtection,
            protectSocket = { runCatching { protect(fd) }.getOrDefault(false) },
            bindSocket = {
                net != null && runCatching {
                    ParcelFileDescriptor.fromFd(fd).use { dup ->
                        net.bindSocket(dup.fileDescriptor)
                    }
                    true
                }.getOrDefault(false)
            },
            isSnapshotCurrent = { snapshot != null && isPhysicalSnapshotCurrent(snapshot) },
        )
        if (result != PhysicalSocketBind.BOUND) {
            val now = SystemClock.elapsedRealtime()
            val last = lastSocketBindFailureMs.get()
            if (now - last >= 2_000L && lastSocketBindFailureMs.compareAndSet(last, now)) {
                VelaNative.appendHostLog("socket_bind", "result=${result.name} generation=${snapshot?.generation ?: 0L}")
            }
        }
        return result
    }

    // --- MasqueServiceCallback reverse-JNI implementation (`mirrly-binary-contract` §4.2) ---

    override fun protectAndBindSocket(
        fd: Int,
        expectedGeneration: Long,
        requireVpnProtection: Boolean,
    ): Int = when (applyPhysicalSocketBind(fd, expectedGeneration, requireVpnProtection)) {
        PhysicalSocketBind.BOUND -> MasqueServiceCallback.BIND_BOUND
        PhysicalSocketBind.NO_NETWORK,
        PhysicalSocketBind.STALE,
        PhysicalSocketBind.BIND_FAILED -> MasqueServiceCallback.BIND_STALE
        PhysicalSocketBind.REJECTED -> MasqueServiceCallback.BIND_REJECTED
    }

    override fun getUnderlyingFamilyMask(): Int =
        networkTracker?.currentSnapshot?.familyMask
            ?: (MasqueServiceCallback.FAMILY_MASK_IPV4 or MasqueServiceCallback.FAMILY_MASK_IPV6)

    override fun getUnderlyingNetworkGeneration(): Long =
        networkTracker?.currentSnapshot?.generation ?: 1L

    override fun resolveUnderlyingHost(host: String): Array<String> {
        val trimmed = host.trim()
        if (trimmed.isEmpty()) return emptyArray()
        val snapshot = networkTracker?.currentSnapshot ?: return emptyArray()
        val net = snapshot.network ?: return emptyArray()
        return runCatching {
            val addrs = net.getAllByName(trimmed)
            if (isPhysicalSnapshotCurrent(snapshot)) {
                addrs.mapNotNull { it.hostAddress }.distinct().toTypedArray()
            } else {
                emptyArray()
            }
        }.getOrDefault(emptyArray())
    }

    private fun isPhysicalSnapshotCurrent(snapshot: PhysicalNetworkSnapshot): Boolean {
        val latest = networkTracker?.currentSnapshot
        return !hasPhysicalNetworkChanged(snapshot, latest)
    }

    /** Called on the test dispatcher. Holds neither the VPN lifecycle lock nor a TUN fd. */
    private suspend fun probeWarpH2OnCurrentNetwork(link: ProbeLink, onVerified: (String) -> Unit): String {
        val snapshot = networkTracker?.currentSnapshot ?: return "probe_unavailable"
        val sharedGeneration = PhysicalNetworkTracker.currentGeneration()
        if (!link.matchesVpnNetwork(snapshot.network?.networkHandle, snapshot.networkKey, sharedGeneration)) {
            return "network_changed"
        }
        val identity = WarpCredentialStore.loadMasqueIdentityJson(this) ?: return "identity_missing"
        val fields = try {
            org.json.JSONObject(identity)
        } catch (_: org.json.JSONException) {
            return "invalid_identity"
        }
        val key = fields.optString("private_key").trim()
        val pin = fields.optString("endpoint_pub_key").trim()
        val address = fields.optString("ipv4").substringBefore('/').trim()
        if (key.isEmpty() || key.length > 1024 || pin.isEmpty() || pin.length > 4096) {
            return "invalid_identity"
        }
        val keyBytes = key.encodeToByteArray()
        val pinBytes = pin.encodeToByteArray()
        try {
            val attempts = app.velamirel.client.core.H2ProbeAttempts()
            val tuning = VelaSettingsStore.state.value
            val selectedSni = NetworkModeProbe.effectiveSni(applicationContext, tuning, link.transport)
            val hosts = if (tuning.masqueEndpoint.isBlank()) {
                MasqueEndpointSelector.forSni(selectedSni).h2ProbeOrder(snapshot.networkKey)
            } else listOf(tuning.masqueEndpoint)
            val started = android.os.SystemClock.elapsedRealtime()
            fun checkEndpoint(endpoint: String, retry: Boolean): Boolean {
                val result = if (isPhysicalSnapshotCurrent(snapshot) &&
                    sharedGeneration == PhysicalNetworkTracker.currentGeneration() &&
                    tuning.masqueEndpoint == VelaSettingsStore.state.value.masqueEndpoint &&
                    selectedSni == NetworkModeProbe.effectiveSni(applicationContext, VelaSettingsStore.state.value, link.transport)
                ) {
                    probeWarpH2Endpoint(snapshot, endpoint, keyBytes, pinBytes, address, selectedSni)
                } else "network_changed"
                val stop = attempts.observe(result)
                if (result.startsWith("connected ") && "dns=reply" in result.split(' ')) onVerified(endpoint)
                val slot = MasqueEndpointSelector.H2_HOSTS.indexOf(endpoint) + 1
                val limit = if (retry) hosts.size + 1 else hosts.size
                VelaNative.appendHostLog(
                    "warp_h2_auth",
                    "attempt=${attempts.count}/$limit stage=${attempts.stage} result=${result.substringBefore(' ')}" +
                        " slot=$slot retry=$retry elapsed_ms=${android.os.SystemClock.elapsedRealtime() - started}",
                )
                return stop
            }
            for (endpoint in hosts) {
                if (checkEndpoint(endpoint, retry = false)) return attempts.summary()
            }
            if (hosts.size == 2 && attempts.canRecheck(android.os.SystemClock.elapsedRealtime() - started)) {
                delay(1_000)
                checkEndpoint(hosts.first(), retry = true)
            }
            return attempts.summary()
        } finally {
            keyBytes.fill(0)
            pinBytes.fill(0)
        }
    }

    private fun probeWarpH2Endpoint(
        snapshot: PhysicalNetworkSnapshot,
        endpoint: String,
        keyBytes: ByteArray,
        pinBytes: ByteArray,
        address: String,
        sni: String,
    ): String {
        return try {
            java.net.Socket().use { socket ->
                // Materialize the socket descriptor while it is still unconnected.
                socket.tcpNoDelay = true
                ParcelFileDescriptor.fromSocket(socket).use { fd ->
                    if (applyPhysicalSocketBind(fd.fd, snapshot.generation, true) != PhysicalSocketBind.BOUND) {
                        return "socket_bind_failed"
                    }
                    socket.connect(java.net.InetSocketAddress(endpoint, 443), 3_000)
                    if (!isPhysicalSnapshotCurrent(snapshot)) return "network_changed"
                    val result = VelaNative.probeWarpH2(fd.fd, keyBytes, pinBytes, sni, address)
                    if (isPhysicalSnapshotCurrent(snapshot)) result else "network_changed"
                }
            }
        } catch (_: java.io.IOException) {
            "tcp_connect_failed"
        }
    }

    override fun onIdentityRefreshed(portableJsonBytes: ByteArray): Boolean {
        if (portableJsonBytes.isEmpty()) return false
        return runCatching {
            WarpCredentialStore.saveMasqueIdentityJson(this, String(portableJsonBytes, Charsets.UTF_8))
        }.getOrDefault(false)
    }

    companion object {
        const val ACTION_START = "app.velamirel.client.action.START_VPN"
        const val ACTION_STOP = "app.velamirel.client.action.STOP_VPN"
        internal const val EXTRA_KEEP_TELEGRAM = "app.velamirel.client.keep_telegram"
        private const val PREF_VPN_DESIRED_RUNNING = "vpn_desired_running_v1"
        private const val CHANNEL_ID = "vela_mirel_tunnel"

        fun setDesiredRunning(context: Context, desired: Boolean) {
            context.applicationContext
                .getSharedPreferences(VelaSettingsStore.PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putBoolean(PREF_VPN_DESIRED_RUNNING, desired)
                .apply()
        }

        fun wasDesiredRunning(context: Context): Boolean =
            context.applicationContext
                .getSharedPreferences(VelaSettingsStore.PREFS_NAME, Context.MODE_PRIVATE)
                .getBoolean(PREF_VPN_DESIRED_RUNNING, false)

        fun activeNotificationRefreshIfRunning(context: Context) {
            activeServiceRef?.updateForegroundNotification()
            VelaProxyForegroundService.sync(context.applicationContext)
        }
        private const val NOTIFICATION_ID = 1001
        private const val TUN_MTU = 1280

        private val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        private val tunnelMutex = Mutex()

        @Volatile
        private var activeServiceRef: VelaVpnService? = null

        @Volatile
        private var activeTunEngineStarted: Boolean = false
            set(value) {
                if (!value) autoAwgV6Active = false
                field = value
            }

        // Accessed under tunnelMutex. A handover retains the session, a new engine does not.
        private var autoAwgV6Active = false

        @Volatile
        private var startedTunFd: Int = -1

        @Volatile
        private var activeTunIsMasque: Boolean = false

        @Volatile
        private var activeTunV4: String = "172.16.0.2"

        @Volatile
        private var activeTunV6: String? = "fd00:7761:7270::2"

        @Volatile
        private var activeTunVirtualDns: Boolean = true

        @Volatile
        private var activeIpv4Only: Boolean = false

        @Volatile
        private var activeAppListType: String = VelaSettingsStore.DEFAULT_APP_LIST_TYPE

        @Volatile
        private var activeBypassRuApps: Boolean = true

        @Volatile
        private var activeExcludedPackages: Set<String> = emptySet()

        private val hybridEnrollment = HybridEnrollment()

        private val vpnSocks = VpnSocksListener()

        @Volatile
        private var lastMobileFlag: Boolean = false

        @Volatile
        private var lastNetworkKey: String = "default"

        @Volatile
        private var lastPreset: DpiPreset = DpiPreset.AUTO_BALANCED

        @Volatile
        private var activeRoutingMode: TunnelRoutingMode = TunnelRoutingMode.HYBRID_WARP_SPLIT

        private val transitions = VpnTransitions()

        @Volatile private var appliedAwgDiagnostic: AppliedAwgDiagnostic? = null

        internal fun diagnosticSession(): DiagnosticSession {
            val request = transitions.current
            return DiagnosticSession(
                _isRunning.value, request.session, request.mode, transitions.applied,
                VelaWarpController.state.value.runtimeMode, appliedAwgDiagnostic,
            )
        }

        internal fun telegramAwgSnapshot(session: DiagnosticSession): TunTelemetrySnapshot? {
            if (!session.usesAwg || session.mode != TunnelRoutingMode.FULL_WARP_AWG || !tunnelMutex.tryLock()) return null
            try {
                val svc = activeServiceRef ?: return null
                if (!activeTunEngineStarted || session != diagnosticSession()) return null
                val network = svc.networkTracker?.currentSnapshot ?: return null
                val snap = runCatching { VelaNative.getTunTelemetry() }.getOrNull() ?: return null
                return snap.takeIf {
                    svc.readAwgStatusLocked(session, snap).connected &&
                        session == diagnosticSession() && svc.isPhysicalSnapshotCurrent(network)
                }
            } finally {
                tunnelMutex.unlock()
            }
        }

        internal fun shouldSuppressModeOverride(requestedGen: Long, appliedGen: Long): Boolean =
            requestedGen != appliedGen

        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

        private val _physicalAvailable = MutableStateFlow<Boolean?>(null)
        internal val physicalAvailable: StateFlow<Boolean?> = _physicalAvailable.asStateFlow()

        private val _tunTelemetry = MutableStateFlow<TunTelemetrySnapshot?>(null)
        val tunTelemetry: StateFlow<TunTelemetrySnapshot?> = _tunTelemetry.asStateFlow()

        private val _strictPrivateDnsHost = MutableStateFlow<String?>(null)
        val strictPrivateDnsHost: StateFlow<String?> = _strictPrivateDnsHost.asStateFlow()

        /**
         * Returns the active Android Strict Private DNS hostname (`Private DNS` in hostname/DoT mode),
         * or `null` when system Private DNS is Off or Automatic (opportunistic).
         */
        fun detectStrictPrivateDnsHost(context: Context): String? {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return null
            val appCtx = context.applicationContext
            val cm = appCtx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val physNet = cm?.let { PhysicalNetworkTracker.findBestPhysicalNetwork(it) ?: it.activeNetwork }
            val lp = physNet?.let { cm.getLinkProperties(it) }
            val lpHost = lp?.privateDnsServerName?.trim().orEmpty()
            if (lp != null && lp.isPrivateDnsActive && lpHost.isNotEmpty()) {
                return lpHost
            }
            val mode = runCatching {
                Settings.Global.getString(appCtx.contentResolver, "private_dns_mode")
            }.getOrNull()
            if (mode == "hostname") {
                val spec = runCatching {
                    Settings.Global.getString(appCtx.contentResolver, "private_dns_specifier")
                }.getOrNull()?.trim().orEmpty()
                if (spec.isNotEmpty()) return spec
            }
            return null
        }

        fun refreshStrictPrivateDns(context: Context): String? {
            val host = detectStrictPrivateDnsHost(context)
            _strictPrivateDnsHost.value = host
            return host
        }

        /** Returns the most recently observed `(isMobile, networkKey)` for Autopilot scans. */
        fun currentNetworkContext(): Pair<Boolean, String> = lastMobileFlag to lastNetworkKey

        internal fun autopilotSnapshot(): PhysicalNetworkSnapshot? = activeServiceRef?.networkTracker?.currentSnapshot

        internal suspend fun probeWarpH2OnNetwork(link: ProbeLink, onVerified: (String) -> Unit): String =
            activeServiceRef?.probeWarpH2OnCurrentNetwork(link, onVerified) ?: "vpn_inactive"

        /** Protects a probe socket via the active `VpnService` so probes bypass the tunnel. */
        fun protectSocketIfRunning(socket: java.net.Socket): Boolean =
            activeServiceRef?.protect(socket) ?: true

        /** Protects a probe UDP socket via the active `VpnService` so probes bypass the tunnel. */
        fun protectDatagramIfRunning(socket: java.net.DatagramSocket): Boolean =
            activeServiceRef?.protect(socket) ?: true

        private const val MASQUE_H3_BLACKHOLE_TTL_MS = 30L * 60L * 1_000L
        private const val MAX_MASQUE_H3_BLACKHOLE_ENTRIES = 32
        private val masqueH3BlackholedNetworks = java.util.concurrent.ConcurrentHashMap<Triple<String, String, String>, Long>()

        internal fun hasPhysicalNetworkChanged(
            before: PhysicalNetworkSnapshot?,
            after: PhysicalNetworkSnapshot?,
        ): Boolean = before?.generation != after?.generation || before?.network != after?.network

        internal class MasqueTrafficWindow(
            private var lastTxBytes: Long? = 0L,
            private var lastRxBytes: Long? = 0L,
            private var lastPollMs: Long? = null,
        ) {
            var txBytes: Long = 0L
                private set
            var rxBytes: Long = 0L
                private set

            private var lastReconnectCount: Long? = null

            /** A gap or reconnect must not replay old traffic as a fresh burst. */
            fun record(
                currentTxBytes: Long,
                currentRxBytes: Long,
                nowMs: Long = 0L,
                reconnectCount: Long = 0L,
            ): Boolean {
                val stale = lastPollMs?.let { nowMs - it !in 0L..6_000L } == true ||
                    lastReconnectCount?.let { it != reconnectCount } == true
                lastPollMs = nowMs
                lastReconnectCount = reconnectCount
                val previousTx = lastTxBytes ?: currentTxBytes
                val previousRx = lastRxBytes ?: currentRxBytes
                lastTxBytes = currentTxBytes
                lastRxBytes = currentRxBytes
                if (stale) {
                    txBytes = 0L
                    rxBytes = 0L
                    return true
                }
                val txReset = currentTxBytes < previousTx
                val rxReset = currentRxBytes < previousRx
                val txDelta = if (txReset) currentTxBytes else currentTxBytes - previousTx
                val rxDelta = if (rxReset) currentRxBytes else currentRxBytes - previousRx
                val reset = txReset || rxReset
                txBytes = if (reset) txDelta else txBytes + txDelta
                rxBytes = if (reset) rxDelta else rxBytes + rxDelta
                return reset
            }
        }

        internal fun shouldTriggerMasqueH2Watchdog(
            elapsedConnectedMs: Long,
            txBytes: Long,
            rxBytes: Long,
        ): Boolean =
            elapsedConnectedMs in 6_000L..30_000L &&
                ((txBytes >= 4_096L && rxBytes <= 1_024L) ||
                    (elapsedConnectedMs >= 8_000L && txBytes >= 24_576L && rxBytes <= 12_288L))

        internal fun evaluateMasqueH3MidSessionStall(
            prevTxBytes: Long,
            prevRxBytes: Long,
            curTxBytes: Long,
            curRxBytes: Long,
            currentStreak: Int,
        ): Pair<Int, Boolean> {
            val dTx = (curTxBytes - prevTxBytes).coerceAtLeast(0L)
            val dRx = (curRxBytes - prevRxBytes).coerceAtLeast(0L)
            if (curTxBytes < prevTxBytes || curRxBytes < prevRxBytes || dRx > 0L || dTx == 0L) return 0 to false
            val nextStreak = if (dTx >= 4_096L && dRx == 0L) currentStreak + 1 else currentStreak
            val stalled = (nextStreak >= 3) || (dTx >= 24_576L && dRx == 0L && currentStreak >= 1)
            return nextStreak to stalled
        }

        internal enum class MasqueErrorAction {
            NONE,
            ESCALATE_H2,
            RECOVER_IN_PLACE,
            RESTART_SESSION,
        }

        internal fun evaluateMasqueRuntimeErrorAction(
            phase: String?,
            errorCode: String?,
            snapshotTransport: String?,
            activeTransport: String,
            h2AlreadyTriggered: Boolean,
            recoveryAttempts: Int,
            elapsedSinceLastRecoveryMs: Long,
        ): MasqueErrorAction {
            val isFatalError = phase == "error" || (phase == "disconnected" && !errorCode.isNullOrBlank())
            if (!isFatalError) return MasqueErrorAction.NONE
            val effectiveTx = snapshotTransport?.takeIf { it.isNotBlank() } ?: activeTransport
            if (effectiveTx == "http3" && !h2AlreadyTriggered) {
                return MasqueErrorAction.ESCALATE_H2
            }
            if (recoveryAttempts <= 0) return MasqueErrorAction.RECOVER_IN_PLACE
            val cooldownMs = if (recoveryAttempts <= 2) 8_000L else 20_000L
            if (elapsedSinceLastRecoveryMs < cooldownMs) return MasqueErrorAction.NONE
            return MasqueErrorAction.RESTART_SESSION
        }

        private fun notifyStandaloneMtprotoHandover(
            isMobile: Boolean,
            ipv6Only: Boolean,
            screenOn: Boolean,
            powerSave: Boolean,
        ) {
            if (!VelaTelegramProxyController.state.value.running) return
            // `VelaVpnService` excludes its own package (`addDisallowedApplication(packageName)`)
            // and protects all `libmirrlyengine.so` sockets, so turning `tun0` ON/OFF never changes
            // the physical route of `:1443`. Refresh screen/power state without issuing
            // `ResetNetworkSockets` so active Telegram sessions never drop on VPN toggle.
            VelaNative.notifyMirrlyLifecycle(
                action = VelaNative.LIFECYCLE_SCREEN_STATE,
                screenOn = screenOn,
                powerSaveMode = powerSave,
                isMobile = isMobile,
                ipv6Only = ipv6Only,
                networkGeneration = PhysicalNetworkTracker.currentGeneration(),
            )
        }

        internal fun markMasqueH3Blackholed(
            networkKey: String,
            nowMs: Long = SystemClock.elapsedRealtime(),
            sni: String = "",
            endpoint: String = "",
        ) {
            if (networkKey.isBlank()) return
            val clean = Triple(networkKey.trim(), sni.trim().lowercase(), endpoint.trim().lowercase())
            if (masqueH3BlackholedNetworks.size >= MAX_MASQUE_H3_BLACKHOLE_ENTRIES &&
                !masqueH3BlackholedNetworks.containsKey(clean)
            ) {
                masqueH3BlackholedNetworks.entries.removeIf { it.value <= nowMs }
                if (masqueH3BlackholedNetworks.size >= MAX_MASQUE_H3_BLACKHOLE_ENTRIES) {
                    val oldestKey = masqueH3BlackholedNetworks.entries.minByOrNull { it.value }?.key
                    if (oldestKey != null) masqueH3BlackholedNetworks.remove(oldestKey)
                }
            }
            masqueH3BlackholedNetworks[clean] = nowMs + MASQUE_H3_BLACKHOLE_TTL_MS
        }

        internal fun isMasqueH3BlackholedForNetwork(
            networkKey: String,
            nowMs: Long = SystemClock.elapsedRealtime(),
            sni: String = "",
            endpoint: String = "",
        ): Boolean {
            if (networkKey.isBlank()) return false
            val clean = Triple(networkKey.trim(), sni.trim().lowercase(), endpoint.trim().lowercase())
            val exp = masqueH3BlackholedNetworks[clean] ?: return false
            return if (exp > nowMs) {
                true
            } else {
                masqueH3BlackholedNetworks.remove(clean, exp)
                false
            }
        }

        /** Clears in-memory DNS, Host-DPI, AutoTTL, WARP split, AI proxy, MASQUE H3 cache, and Autopilot caches. */
        fun clearRuntimeNetworkCaches(context: Context) {
            val appCtx = context.applicationContext
            ProtocolHistory.clear(appCtx)
            masqueH3BlackholedNetworks.clear()
            MasqueEndpointSelector.clearAll()
            VelaAutopilotController.clearTripletCache(appCtx)
            ioScope.launch {
                val clearedSni = SniStore.clearResults(appCtx)
                val dnsCleared = VelaNative.clearDnsCache()
                VelaNative.clearAwgEndpointHistory()
                val svc = activeServiceRef
                if (_isRunning.value && svc != null) {
                    onLiveTuningChanged(appCtx)
                    if (svc.masqueSessionActive && MasqueNativeEngine.isLoaded) {
                        runCatching { MasqueNativeEngine.nativeRequestRecovery() }
                    }
                }
                VelaNative.appendHostLog("cache", "runtime caches reset sni=$clearedSni dns=$dnsCleared dpi=true warp=true autopilot=true")
            }
        }

        private fun configureAwgStackLocked(
            tuning: VelaTuningSettings,
            payload: TunWarpConfigPayload,
            scope: String?,
            plan: AwgStartup,
        ): Boolean {
            if (!plan.accepts(payload.mode, 0)) return false
            val rc = VelaNative.configureTunWarp(payload)
            if (plan == AwgStartup.TELEGRAM_WEB) {
                VelaNative.appendHostLog("awg", "telegram_web config_rc=$rc")
            }
            // A live mode change can reuse the AWG handle. Ignore evidence from its previous settings.
            appliedAwgDiagnostic = if (rc == 0 && scope != null && payload.mode in 1..2) {
                AppliedAwgDiagnostic(scope, SystemClock.uptimeMillis())
            } else null
            val enabled = activeRoutingMode == TunnelRoutingMode.FULL_WARP_AWG &&
                AwgIpPolicy.canEnable(tuning, payload, rc)
            if (activeRoutingMode == TunnelRoutingMode.FULL_WARP_AWG) {
                VelaNative.appendHostLog(
                    "awg",
                    "config_rc=$rc ip_mode=${tuning.ipStackMode} has_v6=${payload.addressV6.isNotBlank()} auto_dual=$enabled",
                )
            }
            autoAwgV6Active = enabled
            return plan.accepts(payload.mode, rc)
        }

        private fun verifiedSocksPortLocked(tuning: VelaTuningSettings): Int =
            if (tuning.telegramSmartRouting && activeRoutingMode != TunnelRoutingMode.FULL_WARP_AWG) {
                vpnSocks.verify()
            } else 0

        private fun reloadActiveTunLocked(
            tuning: VelaTuningSettings,
            preset: DpiPreset,
            socksPort: Int = verifiedSocksPortLocked(tuning),
        ) {
            val (dohProv, dohCustom) = resolveTunDohPair(tuning, autoAwgV6Active)
            VelaNative.reloadTunEngine(
                mtu = TUN_MTU,
                dpiPreset = preset,
                isMobile = lastMobileFlag,
                mirrlySocks5Port = socksPort,
                dropQuicOn443 = tuning.dropQuicOn443,
                aiSplitEnabled = tuning.aiSplitEnabled,
                aiDotSni = tuning.aiDotSni,
                youtubeEuDoh = tuning.youtubeEuDoh,
                dohProvider = dohProv,
                customDohUrl = dohCustom,
            )
        }

        /** Live 5-hop hot-reload when user cycles DPI preset while VPN tunnel is running (`WIR-003`). */
        fun onLiveDpiPresetChanged(context: Context, nextPreset: DpiPreset) {
            val appCtx = context.applicationContext
            ioScope.launch {
                tunnelMutex.withLock {
                    lastPreset = nextPreset
                    if (_isRunning.value && activeTunEngineStarted) {
                        val tuning = VelaSettingsStore.load(appCtx)
                        reloadActiveTunLocked(tuning, nextPreset)
                        // Full AWG publishes through the generation check on its next monitor tick.
                        if (activeRoutingMode != TunnelRoutingMode.FULL_WARP_AWG) {
                            _tunTelemetry.value = VelaNative.getTunTelemetry()
                        }
                    }
                }
            }
        }

        /** Live 5-hop hot-reload when tuning settings or JSON backup imports update DNS/QUIC/WARP split/endpoint. */
        fun onLiveTuningChanged(
            context: Context, awgProfileOnly: Boolean = false, masqueSniOnly: Boolean = false,
            masqueProfileOnly: Boolean = false,
        ) {
            val appCtx = context.applicationContext
            val session = transitions.current.session
            ioScope.launch {
                transitions.refresh(session) { request ->
                    tunnelMutex.withLock {
                        val svc = activeServiceRef ?: return@withLock true
                        if (!_isRunning.value) return@withLock true
                        if (request != transitions.current) return@withLock false
                        val snap = svc.networkTracker?.currentSnapshot
                        val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                        val liveTuning = VelaSettingsStore.load(appCtx)
                        val isMobileNow = snap?.isMobile ?: lastMobileFlag
                        val targetMode = if (masqueProfileOnly) {
                            if (activeRoutingMode != TunnelRoutingMode.FULL_WARP_MASQUE) return@withLock true
                            activeRoutingMode
                        } else if (masqueSniOnly) {
                            if (activeRoutingMode != TunnelRoutingMode.FULL_WARP_MASQUE ||
                                (svc.masqueSessionActive && svc.activeMasqueSni == svc.selectedMasqueSni(liveTuning, snap))
                            ) return@withLock true
                            activeRoutingMode
                        } else if (awgProfileOnly) {
                            if (!usesAwgProfileInMode(activeRoutingMode, liveTuning.targetWarpSplitEnabled, liveTuning.telegramWebViaAwg)) {
                                return@withLock true
                            }
                            // Keep the actual tunnel when this network's saved mode has fallen back to AWG.
                            VelaNative.appendHostLog("awg_profile", "live update mode=${activeRoutingMode.key}")
                            activeRoutingMode
                        } else {
                            VelaWarpController.resolveModeForNetwork(
                                tuning = liveTuning,
                                isMobile = isMobileNow,
                                fallback = activeRoutingMode,
                            )
                        }
                        val accepted = transitions.commitNetwork(request, snap, { svc.networkTracker?.currentSnapshot }) {
                            if (!awgProfileOnly && liveTuning.modeSplitByNetwork && targetMode != activeRoutingMode) {
                                VelaWarpController.syncSavedModeOnly(appCtx, targetMode)
                            }
                        }
                        if (!accepted) return@withLock false
                        if (activeTunEngineStarted) {
                            VelaNative.configureTunWarp(
                                TunWarpConfigPayload(
                                    bypassDomainsOnly = true,
                                    customBypassDomains = liveTuning.customBypassDomains,
                                )
                            )
                        }
                        val applied = svc.applyRoutingModeLocked(
                            request = request,
                            appCtx = appCtx,
                            mode = targetMode,
                            isMobile = isMobileNow,
                            ipv6Only = snap?.ipv6Only ?: false,
                            netGen = snap?.generation ?: 1L,
                            netKey = snap?.networkKey ?: lastNetworkKey,
                            screenOn = pm?.isInteractive ?: true,
                            powerSave = pm?.isPowerSaveMode ?: false,
                            forceH2Transport = false,
                        )
                        // A retained-engine refusal is final. A newer pending selection still needs this refresh.
                        applied || transitions.current.mode == transitions.applied
                    }
                }
            }
        }

        /** Live 5-hop mode switch (`DPI <-> Hybrid WARP Split <-> Full AWG <-> Full MASQUE`) without dropping `tun0`. */
        fun onLiveRoutingModeChanged(
            context: Context,
            nextMode: TunnelRoutingMode,
            forceRestart: Boolean = false,
            undoSelection: (() -> Unit)? = null,
            saveSelection: () -> Unit = {},
        ) {
            val appCtx = context.applicationContext
            val request = transitions.select({ _isRunning.value }, undoSelection, forceRestart, saveSelection) ?: return
            ioScope.launch {
                tunnelMutex.withLock {
                    val svc = activeServiceRef ?: return@withLock
                    if (request != transitions.current || !_isRunning.value) {
                        return@withLock
                    }
                    val snap = svc.networkTracker?.currentSnapshot
                    val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                    val alreadyInTargetMode = !transitions.restartRequired &&
                        activeRoutingMode == nextMode &&
                        hybridEnrollment.reusable(nextMode, VelaWarpController.state.value.runtimeMode) &&
                        if (nextMode == TunnelRoutingMode.FULL_WARP_MASQUE) {
                            svc.canReuseMasqueLocked(snap)
                        } else {
                            activeTunEngineStarted
                        }
                    if (alreadyInTargetMode) {
                        transitions.markApplied(request, engineApplied = false)
                        return@withLock
                    }
                    svc.applyRoutingModeLocked(
                        request = request,
                        appCtx = appCtx,
                        mode = nextMode,
                        isMobile = snap?.isMobile ?: lastMobileFlag,
                        ipv6Only = snap?.ipv6Only ?: false,
                        netGen = snap?.generation ?: 1L,
                        netKey = snap?.networkKey ?: lastNetworkKey,
                        screenOn = pm?.isInteractive ?: true,
                        powerSave = pm?.isPowerSaveMode ?: false,
                        forceH2Transport = false,
                    )
                }
            }
        }

        private fun effectiveDnsProvider(tuning: app.velamirel.client.settings.VelaTuningSettings): String =
            if (tuning.dnsProvider == "custom" && tuning.customDohUrl.isBlank()) "auto" else tuning.dnsProvider

        private fun resolveTunDohPair(tuning: VelaTuningSettings, autoAwgActive: Boolean): Pair<String, String> {
            val base = if (tuning.dohEnabled) effectiveDnsProvider(tuning) else "direct_udp"
            val flags = ArrayList<String>(8)
            if (AwgIpPolicy.dualStack(tuning, autoAwgActive)) flags.add("dual")
            flags.add(if (tuning.gameDnsEnabled) "game" else "no_game")
            val wdns = tuning.warpDnsPreset.trim().lowercase()
            if (MasqueConfigBuilder.resolveDnsUrls(tuning).warpOverrideUrl != null) flags.add("wdns=$wdns")
            val fb = tuning.dnsFallbackIp.trim()
            if (fb.isNotEmpty()) flags.add("fb=$fb")
            if (!tuning.autopilotWarpFallback) flags.add("no_ap_warp")
            if (!tuning.hostAutolearnEnabled) flags.add("no_host_cache")
            if (tuning.hybridYoutubeAlwaysWarp) flags.add("yt_warp")
            // A hybrid tunnel may temporarily run without WARP during enrollment.
            // Carry the selected mode separately, including on an in-place reload.
            flags.add("session=${activeRoutingMode.key}")
            val provider = "$base;${flags.joinToString(";")}"
            val custom = if (tuning.dohEnabled) tuning.customDohUrl else tuning.dnsFallbackIp
            return provider to custom
        }

        /**
         * Returns `true` only when `tun0` IPv4/IPv6 addresses actually change.
         * Unified `172.16.0.2` engine switches (`vela-tun <-> libmasquevpn.so`) keep `tun0` open
         * so active WebRTC/`tgcalls` UDP sockets survive all 6 transitions without teardown.
         */
        internal fun shouldTearDownTunBeforeRebuild(
            hasExisting: Boolean,
            prevIsMasque: Boolean,
            nextIsMasque: Boolean,
            prevV4: String,
            nextV4: String,
            prevV6: String?,
            nextV6: String?,
        ): Boolean {
            val _unusedPrev = prevIsMasque
            val _unusedNext = nextIsMasque
            return hasExisting && (prevV4 != nextV4 || prevV6 != nextV6)
        }

        private fun mapMasqueToTunTelemetry(
            mSnap: app.velamirel.client.core.MasqueStatusSnapshot?,
            preset: DpiPreset,
        ): TunTelemetrySnapshot {
            val connected = mSnap?.phase == "connected"
            val h2 = mSnap?.transport == "http2"
            return TunTelemetrySnapshot(
                running = true,
                preset = preset.key,
                dnsQueries = mSnap?.smartDnsQueries ?: 0L,
                dnsRttMs = mSnap?.dnsLatencyMs ?: 0L,
                rxBytes = 0L,
                txBytes = 0L,
                warpMode = if (h2) "masque_h2" else "masque_h3",
                warpPhase = if (h2) 2 else 0,
                awgConnected = connected,
                awgHandshakes = if (connected) 1L else 0L,
                awgRxBytes = mSnap?.rxBytes ?: 0L,
                awgTxBytes = mSnap?.txBytes ?: 0L,
                awgEscalatedH2 = h2,
            )
        }
    }
}
