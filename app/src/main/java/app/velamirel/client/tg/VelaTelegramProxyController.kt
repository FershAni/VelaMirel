package app.velamirel.client.tg

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import app.velamirel.client.core.MirrlyListenPorts
import app.velamirel.client.core.VelaNative
import app.velamirel.client.core.hasValidatedProxyNetwork
import app.velamirel.client.core.proxyScreenPolicy
import app.velamirel.client.core.staleProxyScreenOff
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.vpn.PhysicalNetworkTracker
import app.velamirel.client.vpn.VelaProxyForegroundService
import app.velamirel.client.vpn.ProxyStartGuard
import app.velamirel.client.vpn.VelaLifecycleLog
import app.velamirel.client.vpn.shouldStartTelegramWithVpn
import app.velamirel.client.vpn.VelaQuickTileService
import app.velamirel.client.vpn.VelaVpnService
import java.io.File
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

data class TelegramProxyState(
    val running: Boolean = false,
    val listenPort: Int = 0,
    val httpPort80: Boolean = true,
    val secret: String = "",
    val lastError: String? = null,
)

internal enum class TelegramListenerAction { SKIP, KEEP, RESTART }

/** Call inside the lifecycle lock for recovery. A delayed wake must never undo a user stop. */
internal fun TelegramProxyState.listenerAction(
    requested: Boolean,
    readPort: () -> Int,
    readStats: () -> String,
): TelegramListenerAction = when {
    !requested -> TelegramListenerAction.SKIP
    !running || listenPort !in 1..65535 || readPort() != listenPort -> TelegramListenerAction.RESTART
    readStats().isBlank() -> TelegramListenerAction.RESTART
    else -> TelegramListenerAction.KEEP
}

/** Recovery can find an old native listener even after the UI has cleared its port.
 * Keep the requested state and saved credentials intact for retry or key rollback. */
internal fun failedTelegramTransport(
    ports: MirrlyListenPorts,
    httpPort80: Boolean,
    stopMtproto: () -> Unit,
): TelegramProxyState {
    if (ports.mtprotoPort > 0) stopMtproto()
    return TelegramProxyState(httpPort80 = httpPort80, lastError = "engine_start")
}

internal fun telegramMtprotoCandidates(lastListenPort: Int): List<Int> =
    listOf(lastListenPort, VelaTelegramProxyController.DEFAULT_MTPROTO_PORT, 1082, 1444, 1445)
        .filter { it in 1..65535 }
        .distinct()

internal fun TelegramProxyState.proxyLinkForPort(port: Int = listenPort): String? {
    if (!running || listenPort !in 1..65535 || secret.isBlank()) return null
    if (port !in telegramMtprotoCandidates(listenPort)) return null
    return "tg://proxy?server=127.0.0.1&port=$port&secret=$secret"
}

/**
 * Non-blocking controller for `libmirrlyengine.so` via `VelaNative`.
 *
 * Defaults to `HTTP port 80` (`disableSecureHttp80 = true`) for zero-cutoff Telegram photo/video
 * transfers on Russian ISPs, with candidate loopback port fallback (`1443`, `1082`, `1444`, `1445`)
 * and zero loopback TCP probing (`MBC-007`, `MBC-008`).
 */
object VelaTelegramProxyController {
    internal const val DEFAULT_MTPROTO_PORT = 1443
    private const val START_ADDR_IN_USE = -3
    private const val PREF_TG_DESIRED_RUNNING = "tg_desired_running_v1"
    private const val PREF_TG_LAST_LISTEN_PORT = "tg_last_listen_port_v1"
    private val starts = ProxyStartGuard()
    private const val DEFAULT_DC_IPS =
        "1:149.154.175.50,2:149.154.167.51,3:149.154.175.100,4:149.154.167.91,5:91.108.56.130"

    fun setDesiredRunning(context: Context, desired: Boolean) {
        if (!desired) starts.stopped()
        context.applicationContext
            .getSharedPreferences(VelaSettingsStore.PREFS_NAME, Context.MODE_PRIVATE)
            .edit { putBoolean(PREF_TG_DESIRED_RUNNING, desired) }
    }

    fun wasDesiredRunning(context: Context): Boolean =
        context.applicationContext
            .getSharedPreferences(VelaSettingsStore.PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(PREF_TG_DESIRED_RUNNING, false)

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycleMutex = Mutex()

    fun bumpNetworkGeneration(): Long = PhysicalNetworkTracker.nextGeneration()

    fun currentNetworkGeneration(): Long = PhysicalNetworkTracker.currentGeneration()

    @Volatile
    private var boundHost: String = "127.0.0.1"

    @Volatile
    private var boundVerbose: Boolean = false

    @Volatile
    private var appCtxForReceiver: Context? = null

    @Volatile
    private var screenWakeReceiverRegistered: Boolean = false

    @Volatile
    private var standaloneNetworkTracker: PhysicalNetworkTracker? = null

    private val screenWakeReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent?) {
            val act = intent?.action ?: return
            val appCtx = context.applicationContext
            scope.launch {
                lifecycleMutex.withLock {
                    if (!wasDesiredRunning(appCtx)) return@withLock
                    val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                    val interactive = pm?.isInteractive ?: (act == Intent.ACTION_SCREEN_ON || act == Intent.ACTION_USER_PRESENT)
                    if (staleProxyScreenOff(act, interactive)) return@withLock
                    val policy = proxyScreenPolicy(
                        action = act,
                        interactive = interactive,
                        inDoze = pm?.isDeviceIdleMode == true,
                        powerSave = pm?.isPowerSaveMode == true,
                    )
                    val vpnRunning = VelaVpnService.isRunning.value
                    if (policy.shouldCheckListener(vpnRunning) && !isHealthyWithoutLoopbackTcp()) {
                        // A stop or sleep can arrive while reading the native port and stats.
                        if (!wasDesiredRunning(appCtx) || pm?.isInteractive == false || pm?.isDeviceIdleMode == true) {
                            return@withLock
                        }
                        val source = when {
                            vpnRunning -> "vpn_screen_wake"
                            policy.wake -> "screen_wake"
                            else -> "screen_or_power_change"
                        }
                        startLocked(appCtx, source, syncOnFailure = _state.value.running)
                        return@withLock
                    }
                    // The VPN owns power notifications. Standalone sleep only updates screen state.
                    if (vpnRunning || !_state.value.running) return@withLock
                    val snap = standaloneNetworkTracker?.currentSnapshot
                    val warmup = policy.wake && hasValidatedProxyNetwork(appCtx, snap)
                    VelaNative.notifyMirrlyLifecycle(
                        action = if (warmup) VelaNative.LIFECYCLE_SCREEN_WAKEUP else VelaNative.LIFECYCLE_SCREEN_STATE,
                        screenOn = policy.screenOn,
                        powerSaveMode = policy.powerSave,
                        isMobile = snap?.isMobile ?: false,
                        ipv6Only = snap?.ipv6Only ?: false,
                        networkGeneration = snap?.generation ?: PhysicalNetworkTracker.currentGeneration(),
                    )
                    if (policy.wake) pushPassivePowerTelemetry(appCtx)
                }
            }
        }
    }

    private val _state = MutableStateFlow(TelegramProxyState())
    val state: StateFlow<TelegramProxyState> = _state.asStateFlow()

    fun toggle(context: Context) {
        val appCtx = context.applicationContext
        scope.launch {
            lifecycleMutex.withLock {
                if (_state.value.running) {
                    stopLocked(appCtx)
                } else {
                    startLocked(appCtx, "user_toggle")
                }
            }
        }
    }

    /** A sticky restart and an alarm must restore the same independently requested listener. */
    internal fun onVpnStart(context: Context, source: String) {
        val appCtx = context.applicationContext
        val sync = VelaSettingsStore.load(appCtx).tgSyncWithVpn
        if (!shouldStartTelegramWithVpn(sync, wasDesiredRunning(appCtx))) return
        if (sync) {
            startIfNotRunning(appCtx, source)
        } else {
            // Recheck the request under the lifecycle lock in case the user stopped Telegram.
            scope.launch { ensureRunningBlocking(appCtx, source) }
        }
    }

    fun startIfNotRunning(context: Context, source: String = "start_request", fromBoot: Boolean = false): Job {
        val appCtx = context.applicationContext
        val snapshot = starts.snapshot()
        return scope.launch {
            lifecycleMutex.withLock {
                if (!isActive || snapshot != starts.snapshot()) return@withLock
                if (!isHealthyWithoutLoopbackTcp()) {
                    try {
                        startLocked(appCtx, source, syncOnFailure = !fromBoot, fromBoot = fromBoot)
                    } finally {
                        if (_state.value.running && (!isActive || snapshot != starts.snapshot())) {
                            stopLocked(appCtx, reason = "start_cancelled")
                        } else if (fromBoot && !_state.value.running) {
                            setDesiredRunning(appCtx, false)
                        }
                    }
                } else {
                    VelaLifecycleLog.recovery("telegram_proxy", source, "already_running")
                }
            }
        }
    }

    fun stopIfRunning(
        context: Context,
        skipServiceSync: Boolean = false,
        reason: String = "requested",
    ) {
        val appCtx = context.applicationContext
        setDesiredRunning(appCtx, false)
        scope.launch {
            lifecycleMutex.withLock {
                if (_state.value.running || standaloneNetworkTracker != null || screenWakeReceiverRegistered) {
                    stopLocked(appCtx, skipServiceSync = skipServiceSync, reason = reason)
                }
            }
        }
    }

    /** Suspends until standalone Telegram MTProto proxy is verified alive (or started). Safe for FGS/Alarm revival. */
    suspend fun ensureRunningBlocking(context: Context, source: String = "revive"): Boolean {
        val appCtx = context.applicationContext
        return lifecycleMutex.withLock {
            when (listenerAction(wasDesiredRunning(appCtx))) {
                TelegramListenerAction.SKIP -> false
                TelegramListenerAction.KEEP -> {
                    VelaLifecycleLog.recovery("telegram_proxy", source, "listener_already_healthy")
                    true
                }
                TelegramListenerAction.RESTART -> {
                    // ACTION_SYNC itself requests recovery for a stopped desired listener.
                    // Reposting the same stopped state on failure would immediately retry forever.
                    startLocked(appCtx, source, syncOnFailure = _state.value.running)
                    _state.value.running
                }
            }
        }
    }

    /**
     * Non-TCP heartbeat liveness check (`MBC-007`):
     * - If listener died while desired, revives it in-place under `lifecycleMutex`.
     * - If listener is healthy, refreshes passive power telemetry + screen/power-save state without restarting.
     */
    fun checkHeartbeatLiveness(context: Context, vpnMonitor: Boolean = false) {
        val appCtx = context.applicationContext
        scope.launch {
            lifecycleMutex.withLock {
                if (vpnMonitor != VelaVpnService.isRunning.value) return@withLock
                if (!wasDesiredRunning(appCtx)) return@withLock
                val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                val inDoze = Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && (pm?.isDeviceIdleMode == true)
                val screenOn = (pm?.isInteractive ?: true) && !inDoze
                if (!screenOn) return@withLock
                if (!_state.value.running || !isHealthyWithoutLoopbackTcp()) {
                    VelaNative.appendHostLog("tg_proxy", "heartbeat detected dead listener; reviving")
                    startLocked(appCtx, "listener_heartbeat", syncOnFailure = _state.value.running)
                    return@withLock
                }
                if (vpnMonitor) return@withLock // VPN already pushed power telemetry.
                val powerSave = pm?.isPowerSaveMode ?: false
                val (isMobile, ipv6Only) = detectPhysicalLinkFlags(appCtx)
                pushPassivePowerTelemetry(appCtx)
                VelaNative.notifyMirrlyLifecycle(
                    action = VelaNative.LIFECYCLE_SCREEN_STATE,
                    screenOn = screenOn,
                    powerSaveMode = powerSave,
                    isMobile = isMobile,
                    ipv6Only = ipv6Only,
                    networkGeneration = PhysicalNetworkTracker.currentGeneration(),
                )
            }
        }
    }

    /** Re-applies `tgCfDomain` / `tgHttp80Enabled` / `lanProxyEnabled` / `tgVerbose` live onto a running standalone `:1443` listener. */
    fun onLiveTuningChanged(context: Context) {
        val appCtx = context.applicationContext
        scope.launch {
            lifecycleMutex.withLock {
                val cur = _state.value
                if (!cur.running) return@withLock
                val tuning = VelaSettingsStore.load(appCtx)
                val targetHost = if (tuning.lanProxyEnabled) "0.0.0.0" else "127.0.0.1"
                if (targetHost != boundHost || tuning.tgVerbose != boundVerbose) {
                    stopLocked(appCtx, isRestart = true)
                    startLocked(appCtx, "live_settings")
                    return@withLock
                }
                val cacheDir = File(appCtx.cacheDir, "mirrly_cf").apply { mkdirs() }
                val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                val (isMobile, ipv6Only) = detectPhysicalLinkFlags(appCtx)
                val rc = VelaNative.configureMirrlyTransport(
                    cacheDir = cacheDir.absolutePath,
                    dohMode = resolveMirrlyDohMode(tuning),
                    cfDomain = if (tuning.tgCfEnabled) tuning.tgCfDomain.trim() else "__off__",
                    disableSecureHttp80 = tuning.tgHttp80Enabled,
                    tlsPadding = tuning.tgTlsSplit,
                    tlsSplit = tuning.tgTlsSplit,
                    isMobile = isMobile,
                    ipv6Only = ipv6Only,
                    screenOn = pm?.isInteractive ?: true,
                    powerSaveMode = pm?.isPowerSaveMode ?: false,
                    poolSize = tuning.tgPoolSize,
                    bufferKb = tuning.tgBufferKb,
                    networkGeneration = PhysicalNetworkTracker.currentGeneration(),
                )
                if (rc == 0) {
                    _state.value = cur.copy(httpPort80 = tuning.tgHttp80Enabled)
                }
            }
        }
    }

    /** Returns an offline-safe `tg://proxy` deep link for one-tap Telegram client registration. */
    fun buildTgProxyDeepLink(port: Int? = null): String? {
        val st = _state.value
        return st.proxyLinkForPort(port ?: st.listenPort)
    }

    /** Checks liveness strictly via `GetMtprotoListenPort()` + `GetStatsJson()` without opening TCP sockets (`MBC-007`). */
    fun isHealthyWithoutLoopbackTcp(): Boolean =
        listenerAction(requested = true) == TelegramListenerAction.KEEP

    private fun listenerAction(requested: Boolean): TelegramListenerAction =
        _state.value.listenerAction(
            requested,
            readPort = { VelaNative.getMirrlyListenPorts().mtprotoPort },
            readStats = { VelaNative.queryMirrlyJson(VelaNative.QUERY_STATS_JSON) },
        )

    fun pushPassivePowerTelemetry(context: Context) {
        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val bm = context.getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
        val battery = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val status = battery?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val isCharging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL
        val rawTempTenths = battery?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 300) ?: 300
        val thermal = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            pm?.currentThermalStatus ?: 0
        } else {
            0
        }
        val rawMicroAmps = bm?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CURRENT_NOW) ?: 0
        val screenOn = pm?.isInteractive ?: true
        val (effectiveTempTenths, effectiveMicroAmps) = sanitizeInteractivePowerTelemetry(
            screenOn = screenOn,
            thermalStatus = thermal,
            tempTenthsC = rawTempTenths,
            rawMicroAmps = rawMicroAmps,
        )
        VelaNative.pushMirrlyPowerTelemetry(
            thermalStatus = thermal,
            tempTenthsC = effectiveTempTenths,
            rawMicroAmps = effectiveMicroAmps,
            isCharging = isCharging,
        )
    }

    /**
     * Prevents interactive Screen-ON video playback (120Hz display + YouTube decode drawing
     * 1400..2000 mA at 39..41 C) from triggering `libmirrlyengine.so` SEVERE QoS Level 2
     * (`bg_budget=0`, `WarmupWsPool=no-op`, `parallel_dial=1`) and starving `:1443` while VPN runs.
     * Real OS severe thermal throttling (`thermalStatus >= 3`) and Screen-OFF pass through unmodified.
     */
    internal fun sanitizeInteractivePowerTelemetry(
        screenOn: Boolean,
        thermalStatus: Int,
        tempTenthsC: Int,
        rawMicroAmps: Int,
    ): Pair<Int, Int> {
        if (!screenOn || thermalStatus >= 3) {
            return tempTenthsC to rawMicroAmps
        }
        val cappedTemp = tempTenthsC.coerceAtMost(380)
        val cappedMicroAmps = if (rawMicroAmps == Int.MIN_VALUE) {
            0
        } else if (kotlin.math.abs(rawMicroAmps.toLong()) > 900_000L) {
            if (rawMicroAmps < 0) -900_000 else 900_000
        } else {
            rawMicroAmps
        }
        return cappedTemp to cappedMicroAmps
    }

    suspend fun rotateSecret(context: Context): RotationResult = kotlinx.coroutines.withContext(Dispatchers.IO) {
        val appCtx = context.applicationContext
        lifecycleMutex.withLock {
            // Once the key changes, finish the restart or rollback even if the screen closes.
            kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) {
                try {
                    val running = _state.value.running
                    val result = rotateProxyKey(
                        previous = VelaSettingsStore.getOrCreateTgSecret(appCtx),
                        next = VelaSettingsStore.generateTgDdSecret(),
                        running = running,
                        persist = { VelaSettingsStore.persistTgSecret(appCtx, it) },
                        restart = { expected ->
                            stopLocked(appCtx, isRestart = true)
                            startLocked(appCtx, "credentials_changed")
                            _state.value.let { it.running && it.secret == expected && it.listenPort in 1..65535 }
                        },
                    )
                    if (!running) _state.value = _state.value.copy(secret = "")
                    VelaNative.appendHostLog("tg_port", "key_rotation=$result running=${_state.value.running}")
                    result
                } catch (_: Exception) {
                    RotationResult.ERROR
                }
            }
        }
    }

    fun startIfAutostartEnabled(context: Context) {
        val appCtx = context.applicationContext
        if (!VelaSettingsStore.load(appCtx).tgAutostart) return
        startIfNotRunning(appCtx, "proxy_autostart")
    }

    private suspend fun startLocked(
        appCtx: Context,
        source: String,
        syncOnFailure: Boolean = true,
        fromBoot: Boolean = false,
    ) {
        // A dead or replaced listener must not keep advertising the previous port during recovery.
        if (_state.value.running) _state.value = TelegramProxyState(httpPort80 = _state.value.httpPort80)
        val cacheDir = File(appCtx.cacheDir, "mirrly_cf").apply { mkdirs() }
        val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val screenOn = pm?.isInteractive ?: true
        val powerSave = pm?.isPowerSaveMode ?: false
        val (isMobile, ipv6Only) = detectPhysicalLinkFlags(appCtx)

        val tuning = VelaSettingsStore.load(appCtx)
        val cfgRc = VelaNative.configureMirrlyTransport(
            cacheDir = cacheDir.absolutePath,
            dohMode = resolveMirrlyDohMode(tuning),
            cfDomain = if (tuning.tgCfEnabled) tuning.tgCfDomain.trim() else "__off__",
            disableSecureHttp80 = tuning.tgHttp80Enabled,
            tlsPadding = tuning.tgTlsSplit,
            tlsSplit = tuning.tgTlsSplit,
            isMobile = isMobile,
            ipv6Only = ipv6Only,
            screenOn = screenOn,
            powerSaveMode = powerSave,
            poolSize = tuning.tgPoolSize,
            bufferKb = tuning.tgBufferKb,
            networkGeneration = PhysicalNetworkTracker.currentGeneration(),
        )
        if (cfgRc != 0) {
            _state.value = failedTelegramTransport(VelaNative.getMirrlyListenPorts(), tuning.tgHttp80Enabled) {
                VelaNative.stopMirrlyMtproto()
            }
            VelaLifecycleLog.recovery("telegram_proxy", source, "transport_setup_failed")
            if (syncOnFailure) VelaProxyForegroundService.sync(appCtx)
            VelaQuickTileService.requestSync(appCtx)
            return
        }

        if (VelaNative.getMirrlyListenPorts().mtprotoPort > 0) {
            VelaNative.stopMirrlyMtproto()
            delay(120L)
        }

        val host = if (tuning.lanProxyEnabled) "0.0.0.0" else "127.0.0.1"
        val secret = VelaSettingsStore.getOrCreateTgSecret(appCtx)
        val prefs = appCtx.getSharedPreferences(VelaSettingsStore.PREFS_NAME, Context.MODE_PRIVATE)
        val lastListenPort = prefs.getInt(PREF_TG_LAST_LISTEN_PORT, DEFAULT_MTPROTO_PORT)
        var startError = "port_busy"
        for (candidatePort in telegramMtprotoCandidates(lastListenPort)) {
            val rc = VelaNative.startMirrlyMtproto(
                host = host,
                port = candidatePort,
                dcIps = DEFAULT_DC_IPS,
                secret = secret,
                verbose = tuning.tgVerbose,
            )
            if (rc == 0) {
                val actualPort = VelaNative.getMirrlyListenPorts().mtprotoPort
                if (actualPort !in 1..65535) {
                    VelaNative.appendHostLog("tg_port", "mtproto listener port unavailable requested=$candidatePort")
                    VelaNative.stopMirrlyMtproto()
                    startError = "engine_start"
                    break
                }
                VelaNative.appendHostLog("tg_port", "mtproto listening requested=$candidatePort actual=$actualPort")
                boundHost = host
                boundVerbose = tuning.tgVerbose
                prefs.edit {
                    putInt(PREF_TG_LAST_LISTEN_PORT, actualPort)
                    putBoolean(PREF_TG_DESIRED_RUNNING, true)
                }
                registerScreenWakeReceiver(appCtx)
                startStandaloneNetworkTracker(appCtx)
                pushPassivePowerTelemetry(appCtx)
                _state.value = TelegramProxyState(
                    running = true,
                    listenPort = actualPort,
                    httpPort80 = tuning.tgHttp80Enabled,
                    secret = secret,
                    lastError = null,
                )
                VelaLifecycleLog.recovery("telegram_proxy", source, "listener_started")
                if (!VelaProxyForegroundService.sync(appCtx) && fromBoot) {
                    stopLocked(appCtx, skipServiceSync = true, reason = "boot_service_rejected")
                    return
                }
                VelaQuickTileService.requestSync(appCtx)
                return
            }
            VelaNative.appendHostLog("tg_port", "mtproto start failed requested=$candidatePort rc=$rc")
            if (rc != START_ADDR_IN_USE) {
                startError = VelaNative.queryMirrlyJson(VelaNative.QUERY_LAST_START_ERROR).ifBlank { "engine_start" }
                break
            }
        }

        _state.value = TelegramProxyState(running = false, httpPort80 = tuning.tgHttp80Enabled, lastError = startError)
        VelaLifecycleLog.recovery("telegram_proxy", source, "listener_start_failed")
        if (syncOnFailure) VelaProxyForegroundService.sync(appCtx)
        VelaQuickTileService.requestSync(appCtx)
    }

    private fun stopLocked(
        appCtx: Context,
        isRestart: Boolean = false,
        skipServiceSync: Boolean = false,
        reason: String = "requested",
    ) {
        if (!isRestart) {
            setDesiredRunning(appCtx, false)
            unregisterScreenWakeReceiver()
            stopStandaloneNetworkTracker()
        }
        // Stop ONLY standalone MTProto listener (:1443); in-VPN ephemeral SOCKS5 is owned by VelaVpnService.
        VelaNative.stopMirrlyMtproto()
        _state.value = TelegramProxyState(running = false, listenPort = 0)
        VelaLifecycleLog.stop("telegram_proxy", if (isRestart) "reconfigure" else reason)
        if (!isRestart && !skipServiceSync) {
            VelaProxyForegroundService.sync(appCtx)
        }
        if (!isRestart) {
            VelaQuickTileService.requestSync(appCtx)
        }
    }

    private fun registerScreenWakeReceiver(appCtx: Context) {
        if (screenWakeReceiverRegistered) return
        appCtxForReceiver = appCtx
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_USER_PRESENT)
            addAction(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
            }
        }
        runCatching {
            ContextCompat.registerReceiver(
                appCtx,
                screenWakeReceiver,
                filter,
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
            screenWakeReceiverRegistered = true
        }
    }

    private fun unregisterScreenWakeReceiver() {
        if (!screenWakeReceiverRegistered) return
        runCatching { appCtxForReceiver?.unregisterReceiver(screenWakeReceiver) }
        screenWakeReceiverRegistered = false
    }

    private fun startStandaloneNetworkTracker(appCtx: Context) {
        if (standaloneNetworkTracker != null) return
        val tracker = PhysicalNetworkTracker(
            context = appCtx,
            onHandover = { snap ->
                scope.launch {
                    lifecycleMutex.withLock {
                        val latest = standaloneNetworkTracker?.currentSnapshot ?: return@withLock
                        if (latest.generation != snap.generation || latest.network != snap.network) return@withLock
                        if (!wasDesiredRunning(appCtx)) return@withLock
                        val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                        val inDoze = pm?.isDeviceIdleMode == true
                        val screenOn = (pm?.isInteractive ?: true) && !inDoze
                        if (screenOn && !isHealthyWithoutLoopbackTcp()) {
                            startLocked(appCtx, "network_handover")
                            return@withLock
                        }
                        if (VelaVpnService.isRunning.value || !_state.value.running) return@withLock
                        VelaNative.notifyMirrlyLifecycle(
                            action = VelaNative.LIFECYCLE_NETWORK_HANDOVER,
                            screenOn = screenOn,
                            powerSaveMode = pm?.isPowerSaveMode == true || inDoze,
                            isMobile = snap.isMobile,
                            ipv6Only = snap.ipv6Only,
                            networkGeneration = snap.generation,
                        )
                    }
                }
            },
            onOffline = {
                scope.launch {
                    lifecycleMutex.withLock {
                        val latest = standaloneNetworkTracker?.currentSnapshot ?: return@withLock
                        if (latest.network != null || VelaVpnService.isRunning.value || !_state.value.running) return@withLock
                        VelaNative.notifyMirrlyLifecycle(action = VelaNative.LIFECYCLE_NETWORK_OFFLINE)
                    }
                }
            },
        )
        tracker.start()
        standaloneNetworkTracker = tracker
    }

    private fun stopStandaloneNetworkTracker() {
        standaloneNetworkTracker?.stop()
        standaloneNetworkTracker = null
    }

    private fun detectPhysicalLinkFlags(context: Context): Pair<Boolean, Boolean> {
        if (!VelaVpnService.isRunning.value) {
            standaloneNetworkTracker?.currentSnapshot?.let { snap ->
                if (snap.network != null) {
                    return snap.isMobile to snap.ipv6Only
                }
            }
        }
        return PhysicalNetworkTracker.detectActivePhysicalLinkFlags(context)
    }

    internal fun resolveMirrlyDohMode(tuning: app.velamirel.client.settings.VelaTuningSettings): String =
        if (!tuning.dohEnabled) {
            "system_only"
        } else if (tuning.dnsProvider == "custom") {
            tuning.customDohUrl.ifBlank { "auto" }
        } else {
            when (tuning.dnsProvider.trim().lowercase()) {
                "off", "system", "system_only" -> "system_only"
                else -> tuning.dnsProvider
            }
        }
}
