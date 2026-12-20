package app.velamirel.client.tg

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import androidx.core.content.ContextCompat
import app.velamirel.client.core.VelaNative
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.vpn.PhysicalNetworkTracker
import app.velamirel.client.vpn.VelaProxyForegroundService
import app.velamirel.client.vpn.VelaQuickTileService
import app.velamirel.client.vpn.VelaVpnService
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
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

/**
 * Non-blocking controller for `libmirrlyengine.so` via `VelaNative`.
 *
 * Defaults to `HTTP port 80` (`disableSecureHttp80 = true`) for zero-cutoff Telegram photo/video
 * transfers on Russian ISPs, with candidate loopback port fallback (`1443`, `1082`, `1444`, `1445`)
 * and zero loopback TCP probing (`MBC-007`, `MBC-008`).
 */
object VelaTelegramProxyController {
    private val CANDIDATE_PORTS = intArrayOf(1443, 1082, 1444, 1445)
    private const val PREF_TG_DESIRED_RUNNING = "tg_desired_running_v1"
    private const val DEFAULT_DC_IPS =
        "1:149.154.175.50,2:149.154.167.51,3:149.154.175.100,4:149.154.167.91,5:91.108.56.130"

    fun setDesiredRunning(context: Context, desired: Boolean) {
        context.applicationContext
            .getSharedPreferences(VelaSettingsStore.PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(PREF_TG_DESIRED_RUNNING, desired)
            .apply()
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
            if (VelaVpnService.isRunning.value) return
            val appCtx = context.applicationContext
            if (!_state.value.running && !wasDesiredRunning(appCtx)) return
            val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
            val inDoze = Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && (pm?.isDeviceIdleMode == true)
            val wokeFromDoze = Build.VERSION.SDK_INT >= Build.VERSION_CODES.M &&
                act == PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED &&
                !inDoze
            val isWakeEvent = act == Intent.ACTION_SCREEN_ON ||
                act == Intent.ACTION_USER_PRESENT ||
                wokeFromDoze
            val isSleepOrSaveEvent = act == Intent.ACTION_SCREEN_OFF ||
                act == PowerManager.ACTION_POWER_SAVE_MODE_CHANGED ||
                (act == PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED && inDoze)
            if (!isWakeEvent && !isSleepOrSaveEvent) return

            val effectiveScreenOn = (pm?.isInteractive ?: !isSleepOrSaveEvent) && !inDoze
            val effectivePowerSave = (pm?.isPowerSaveMode ?: false) || inDoze
            scope.launch {
                val (isMobile, ipv6Only) = detectPhysicalLinkFlags(appCtx)
                val hasValidatedPhysicalNet = hasValidatedPhysicalLink(appCtx)
                if (!_state.value.running || !isHealthyWithoutLoopbackTcp()) {
                    if (wasDesiredRunning(appCtx)) {
                        ensureRunningBlocking(appCtx)
                    }
                    return@launch
                }
                val action = if (isWakeEvent && hasValidatedPhysicalNet) {
                    VelaNative.LIFECYCLE_SCREEN_WAKEUP
                } else {
                    VelaNative.LIFECYCLE_SCREEN_STATE
                }
                VelaNative.notifyMirrlyLifecycle(
                    action = action,
                    screenOn = if (isWakeEvent) true else effectiveScreenOn,
                    powerSaveMode = effectivePowerSave,
                    isMobile = isMobile,
                    ipv6Only = ipv6Only,
                    networkGeneration = PhysicalNetworkTracker.currentGeneration(),
                )
                if (isWakeEvent) {
                    pushPassivePowerTelemetry(appCtx)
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
                    startLocked(appCtx)
                }
            }
        }
    }

    fun startIfNotRunning(context: Context) {
        val appCtx = context.applicationContext
        scope.launch {
            lifecycleMutex.withLock {
                if (!_state.value.running) {
                    startLocked(appCtx)
                }
            }
        }
    }

    fun stopIfRunning(context: Context, skipServiceSync: Boolean = false) {
        val appCtx = context.applicationContext
        setDesiredRunning(appCtx, false)
        scope.launch {
            lifecycleMutex.withLock {
                if (_state.value.running) {
                    stopLocked(appCtx, skipServiceSync = skipServiceSync)
                }
            }
        }
    }

    /** Suspends until standalone Telegram MTProto proxy is verified alive (or started). Safe for FGS/Alarm revival. */
    suspend fun ensureRunningBlocking(context: Context): Boolean {
        val appCtx = context.applicationContext
        return lifecycleMutex.withLock {
            if (_state.value.running && isHealthyWithoutLoopbackTcp()) {
                return@withLock true
            }
            startLocked(appCtx)
            _state.value.running
        }
    }

    /**
     * Non-TCP heartbeat liveness check (`MBC-007`):
     * - If listener died while desired, revives it in-place under `lifecycleMutex`.
     * - If listener is healthy, refreshes passive power telemetry + screen/power-save state without restarting.
     */
    fun checkHeartbeatLiveness(context: Context) {
        val appCtx = context.applicationContext
        scope.launch {
            lifecycleMutex.withLock {
                if (!wasDesiredRunning(appCtx)) return@withLock
                if (!_state.value.running || !isHealthyWithoutLoopbackTcp()) {
                    VelaNative.appendHostLog("tg_proxy", "heartbeat detected dead listener; reviving")
                    startLocked(appCtx)
                    return@withLock
                }
                val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                val inDoze = Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && (pm?.isDeviceIdleMode == true)
                val screenOn = (pm?.isInteractive ?: true) && !inDoze
                val powerSave = (pm?.isPowerSaveMode ?: false) || inDoze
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
                    startLocked(appCtx)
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
    fun buildTgProxyDeepLink(): String? {
        val st = _state.value
        if (!st.running || st.listenPort <= 0 || st.secret.isBlank()) return null
        return "tg://proxy?server=127.0.0.1&port=${st.listenPort}&secret=${st.secret}"
    }

    /** Checks liveness strictly via `GetMtprotoListenPort()` + `GetStatsJson()` without opening TCP sockets (`MBC-007`). */
    fun isHealthyWithoutLoopbackTcp(): Boolean {
        val ports = VelaNative.getMirrlyListenPorts()
        if (ports.mtprotoPort <= 0) return false
        val statsJson = VelaNative.queryMirrlyJson(VelaNative.QUERY_STATS_JSON)
        return statsJson.isNotEmpty()
    }

    fun pushPassivePowerTelemetry(context: Context) {
        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val bm = context.getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
        val battery = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val status = battery?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val isCharging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL
        val tempTenths = battery?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 300) ?: 300
        val thermal = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            pm?.currentThermalStatus ?: 0
        } else {
            0
        }
        val rawMicroAmps = bm?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CURRENT_NOW) ?: 0
        VelaNative.pushMirrlyPowerTelemetry(
            thermalStatus = thermal,
            tempTenthsC = tempTenths,
            rawMicroAmps = rawMicroAmps,
            isCharging = isCharging,
        )
    }

    fun rotateSecret(context: Context) {
        val appCtx = context.applicationContext
        scope.launch {
            lifecycleMutex.withLock {
                val fresh = VelaSettingsStore.rotateTgSecret(appCtx)
                if (_state.value.running) {
                    stopLocked(appCtx, isRestart = true)
                    startLocked(appCtx)
                } else {
                    _state.value = _state.value.copy(secret = fresh)
                }
            }
        }
    }

    fun startIfAutostartEnabled(context: Context) {
        val appCtx = context.applicationContext
        if (!VelaSettingsStore.load(appCtx).tgAutostart) return
        scope.launch {
            lifecycleMutex.withLock {
                if (!_state.value.running) {
                    startLocked(appCtx)
                }
            }
        }
    }

    private suspend fun startLocked(appCtx: Context) {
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
            _state.value = TelegramProxyState(running = false, httpPort80 = tuning.tgHttp80Enabled, lastError = "engine_start")
            return
        }

        if (VelaNative.getMirrlyListenPorts().mtprotoPort > 0) {
            VelaNative.stopMirrlyMtproto()
            delay(120L)
        }

        val host = if (tuning.lanProxyEnabled) "0.0.0.0" else "127.0.0.1"
        val secret = VelaSettingsStore.getOrCreateTgSecret(appCtx)
        for (candidatePort in CANDIDATE_PORTS) {
            val rc = VelaNative.startMirrlyMtproto(
                host = host,
                port = candidatePort,
                dcIps = DEFAULT_DC_IPS,
                secret = secret,
                verbose = tuning.tgVerbose,
            )
            if (rc == 0) {
                val actualPort = VelaNative.getMirrlyListenPorts().mtprotoPort.takeIf { it > 0 } ?: candidatePort
                boundHost = host
                boundVerbose = tuning.tgVerbose
                setDesiredRunning(appCtx, true)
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
                VelaProxyForegroundService.sync(appCtx)
                VelaQuickTileService.requestSync(appCtx)
                return
            }
            if (rc != -3) {
                break // Not ADDR_IN_USE
            }
        }

        val err = VelaNative.queryMirrlyJson(VelaNative.QUERY_LAST_START_ERROR).ifBlank { "engine_start" }
        _state.value = TelegramProxyState(running = false, lastError = err)
        VelaProxyForegroundService.sync(appCtx)
        VelaQuickTileService.requestSync(appCtx)
    }

    private fun stopLocked(
        appCtx: Context,
        isRestart: Boolean = false,
        skipServiceSync: Boolean = false,
    ) {
        if (!isRestart) {
            setDesiredRunning(appCtx, false)
            unregisterScreenWakeReceiver()
            stopStandaloneNetworkTracker()
        }
        // Stop ONLY standalone MTProto listener (:1443); in-VPN ephemeral SOCKS5 is owned by VelaVpnService.
        VelaNative.stopMirrlyMtproto()
        _state.value = TelegramProxyState(running = false, listenPort = 0)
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
                if (!VelaVpnService.isRunning.value && _state.value.running) {
                    val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                    val screenOn = pm?.isInteractive ?: true
                    val powerSave = pm?.isPowerSaveMode ?: false
                    scope.launch {
                        VelaNative.notifyMirrlyLifecycle(
                            action = VelaNative.LIFECYCLE_NETWORK_HANDOVER,
                            screenOn = screenOn,
                            powerSaveMode = powerSave,
                            isMobile = snap.isMobile,
                            ipv6Only = snap.ipv6Only,
                            networkGeneration = snap.generation,
                        )
                    }
                }
            },
            onOffline = {
                if (!VelaVpnService.isRunning.value && _state.value.running) {
                    scope.launch {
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
        standaloneNetworkTracker?.currentSnapshot?.let { snap ->
            if (snap.network != null) {
                return snap.isMobile to snap.ipv6Only
            }
        }
        return PhysicalNetworkTracker.detectActivePhysicalLinkFlags(context)
    }

    private fun hasValidatedPhysicalLink(context: Context): Boolean {
        standaloneNetworkTracker?.currentSnapshot?.let { snap ->
            if (snap.network != null) return true
        }
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
            ?: return false
        return PhysicalNetworkTracker.findBestPhysicalNetwork(cm) != null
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
