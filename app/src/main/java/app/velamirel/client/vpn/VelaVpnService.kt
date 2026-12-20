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
import app.velamirel.client.autopilot.VelaAutopilotController
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.core.DpiPreset
import app.velamirel.client.core.MasqueConfigBuilder
import app.velamirel.client.core.MasqueStartConfigPayload
import app.velamirel.client.core.TunTelemetrySnapshot
import app.velamirel.client.core.TunWarpConfigPayload
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.core.VelaDiagnosticsFormatter
import app.velamirel.client.core.VelaNative
import app.velamirel.client.core.VelaSocketProtector
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.tg.VelaTelegramProxyController
import app.velamirel.client.ui.MainActivity
import app.velamirel.client.warp.VelaWarpController
import app.velamirel.client.warp.WarpCredentialStore
import com.mirrly.tgproxy.service.masque.MasqueNativeEngine
import com.mirrly.tgproxy.service.masque.MasqueServiceCallback
import java.io.File
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicLong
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
    private var networkTracker: PhysicalNetworkTracker? = null
    @Volatile
    private var masqueSessionActive: Boolean = false
    @Volatile
    private var masqueConnectedAtElapsedMs: Long = 0L
    @Volatile
    private var masqueForcedH2WatchdogTriggered: Boolean = false
    private var powerReceiverRegistered: Boolean = false
    private var monitorJob: Job? = null
    private val myProtector = VelaSocketProtectorImpl()

    private val powerScreenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            val act = intent?.action ?: return
            val snap = networkTracker?.currentSnapshot
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
            val screenOn = pm?.isInteractive ?: (act != Intent.ACTION_SCREEN_OFF)
            val powerSave = pm?.isPowerSaveMode ?: false
            val hasValidatedPhysicalNet = snap?.network != null

            if (act == Intent.ACTION_TIME_CHANGED ||
                act == Intent.ACTION_DATE_CHANGED ||
                act == Intent.ACTION_TIMEZONE_CHANGED
            ) {
                ioScope.launch {
                    VelaNative.configureTunWarp(
                        TunWarpConfigPayload(
                            clockChanged = true,
                            networkKey = snap?.networkKey ?: "default",
                            screenOn = screenOn,
                        )
                    )
                    if (masqueSessionActive && MasqueNativeEngine.isLoaded) {
                        MasqueNativeEngine.nativeRequestRecovery()
                    }
                }
                return
            }

            ioScope.launch {
                val wokeFromDoze = Build.VERSION.SDK_INT >= Build.VERSION_CODES.M &&
                    act == PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED &&
                    pm?.isDeviceIdleMode == false
                val isWakeEvent = act == Intent.ACTION_SCREEN_ON || act == Intent.ACTION_USER_PRESENT || wokeFromDoze
                val lifecycleAction = if (isWakeEvent && hasValidatedPhysicalNet) {
                    // Gate WarmupWsPool() strictly on validated physical connectivity (`MBC-007`)
                    VelaNative.LIFECYCLE_SCREEN_WAKEUP
                } else {
                    VelaNative.LIFECYCLE_SCREEN_STATE
                }
                VelaNative.notifyMirrlyLifecycle(
                    action = lifecycleAction,
                    screenOn = screenOn || isWakeEvent,
                    powerSaveMode = powerSave,
                    isMobile = snap?.isMobile ?: false,
                    ipv6Only = snap?.ipv6Only ?: false,
                    networkGeneration = snap?.generation ?: 1L,
                )
                VelaNative.configureTunWarp(
                    TunWarpConfigPayload(
                        screenStateOnly = true,
                        networkKey = snap?.networkKey ?: "default",
                        screenOn = screenOn || isWakeEvent,
                    )
                )
                if (isWakeEvent && masqueSessionActive && MasqueNativeEngine.isLoaded) {
                    MasqueNativeEngine.nativeRequestRecovery()
                }
                if ((screenOn || isWakeEvent) && _isRunning.value) {
                    pollTelemetryOnceLockedFree()
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        activeServiceRef = this
        VelaNative.initLogFile(this)
        VelaNative.ensureLoaded()
        VelaNative.socketProtector = myProtector
        refreshStrictPrivateDns(this)
        networkTracker = PhysicalNetworkTracker(
            context = this,
            onHandover = { snap ->
                refreshStrictPrivateDns(this)
                VelaDpiProxyController.onNetworkHandover(this, snap.isMobile)
                ioScope.launch {
                    tunnelMutex.withLock {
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
                            val desiredMode = VelaWarpController.resolveModeForNetwork(
                                tuning = tuning,
                                isMobile = snap.isMobile,
                                fallback = activeRoutingMode,
                            )
                            if (tuning.modeSplitByNetwork && desiredMode != activeRoutingMode) {
                                VelaNative.appendHostLog(
                                    "vpn",
                                    "auto-mode handover (${if (snap.isMobile) "mobile" else "wifi"}): ${activeRoutingMode.key} -> ${desiredMode.key}",
                                )
                                VelaWarpController.syncSavedModeOnly(applicationContext, desiredMode)
                                applyRoutingModeLocked(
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
                                return@withLock
                            }
                        }
                        if (_isRunning.value && activeTunEngineStarted) {
                            val savedPreset = VelaDpiProxyController.loadSavedPreset(applicationContext)
                            val tuning = VelaSettingsStore.load(applicationContext)
                            val manualCustom = VelaDpiProxyController.isManualCustomStrategyActive(tuning, snap.isMobile)
                            val apActive = !manualCustom &&
                                activeRoutingMode != TunnelRoutingMode.FULL_WARP_MASQUE &&
                                activeRoutingMode != TunnelRoutingMode.FULL_WARP_AWG &&
                                VelaAutopilotController.isEnabled(applicationContext)
                            VelaDpiProxyController.syncDpiUserOverrides(tuning, autopilotEnabled = apActive, isMobile = snap.isMobile)
                            val preset = VelaDpiProxyController.resolveEffectivePreset(savedPreset, tuning, autopilotEnabled = apActive, isMobile = snap.isMobile)
                            val (dohProv, dohCustom) = resolveTunDohPair(tuning)
                            VelaNative.reloadTunEngine(
                                mtu = TUN_MTU,
                                dpiPreset = preset,
                                isMobile = snap.isMobile,
                                mirrlySocks5Port = if (activeRoutingMode == TunnelRoutingMode.FULL_WARP_AWG) 0 else activeMirrlySocks5Port,
                                dropQuicOn443 = tuning.dropQuicOn443,
                                aiSplitEnabled = tuning.aiSplitEnabled,
                                aiDotSni = tuning.aiDotSni,
                                youtubeEuDoh = tuning.youtubeEuDoh,
                                dohProvider = dohProv,
                                customDohUrl = dohCustom,
                            )
                            VelaNative.configureTunWarp(
                                TunWarpConfigPayload(
                                    handoverOnly = true,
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
                            _tunTelemetry.value = VelaNative.getTunTelemetry()
                        }
                        if (masqueSessionActive && MasqueNativeEngine.isLoaded) {
                            MasqueNativeEngine.nativeNotifyNetworkChanged(snap.generation)
                            MasqueNativeEngine.nativeRequestRecovery()
                        }
                    }
                }
            },
            onOffline = {
                ioScope.launch {
                    VelaNative.notifyMirrlyLifecycle(action = VelaNative.LIFECYCLE_NETWORK_OFFLINE)
                }
            },
        ).also { it.start() }
        registerPowerScreenReceiver()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null) {
            if (wasDesiredRunning(applicationContext) && prepare(this) == null) {
                VelaNative.appendHostLog("vpn", "OS restarted sticky VPN service")
                promoteToForeground()
                if (VelaSettingsStore.load(applicationContext).tgSyncWithVpn ||
                    VelaTelegramProxyController.wasDesiredRunning(applicationContext)
                ) {
                    VelaTelegramProxyController.startIfNotRunning(applicationContext)
                }
                establishVelaTunnel()
                return START_STICKY
            }
            requestAsyncTeardown(stopServiceAfter = true)
            return START_NOT_STICKY
        }
        return when (intent.action) {
            ACTION_STOP -> {
                setDesiredRunning(applicationContext, false)
                VelaKeepAliveReceiver.cancelVpnRevive(applicationContext)
                if (VelaSettingsStore.load(applicationContext).tgSyncWithVpn) {
                    VelaTelegramProxyController.stopIfRunning(applicationContext)
                }
                requestAsyncTeardown(stopServiceAfter = true)
                START_NOT_STICKY
            }
            else -> {
                setDesiredRunning(applicationContext, true)
                promoteToForeground()
                if (VelaSettingsStore.load(applicationContext).tgSyncWithVpn) {
                    VelaTelegramProxyController.startIfNotRunning(applicationContext)
                }
                establishVelaTunnel()
                START_STICKY
            }
        }
    }

    override fun onRevoke() {
        setDesiredRunning(applicationContext, false)
        VelaKeepAliveReceiver.cancelVpnRevive(applicationContext)
        if (VelaSettingsStore.load(applicationContext).tgSyncWithVpn) {
            VelaTelegramProxyController.stopIfRunning(applicationContext)
        }
        requestAsyncTeardown(stopServiceAfter = true)
        super.onRevoke()
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        if (wasDesiredRunning(applicationContext) && prepare(this) == null) {
            VelaKeepAliveReceiver.scheduleVpnRevive(
                applicationContext,
                VelaKeepAliveReceiver.TASK_REMOVED_REVIVE_DELAY_MS,
            )
        }
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        if (activeServiceRef === this) {
            activeServiceRef = null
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

    private fun establishVelaTunnel() {
        if (_isRunning.value) return
        VelaNative.socketProtector = myProtector
        refreshStrictPrivateDns(applicationContext)
        val startToken = sessionToken.incrementAndGet()
        _isRunning.value = true
        VelaProxyForegroundService.sync(applicationContext)

        val appCtx = applicationContext
        ioScope.launch {
            val startedOk = tunnelMutex.withLock {
                if (!_isRunning.value || sessionToken.get() != startToken) {
                    return@withLock false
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
                    VelaWarpController.syncSavedModeOnly(appCtx, mode)
                }
                val startedOk = applyRoutingModeLocked(
                    appCtx = appCtx,
                    mode = mode,
                    isMobile = isMobile,
                    ipv6Only = snap?.ipv6Only ?: false,
                    netGen = snap?.generation ?: 1L,
                    netKey = snap?.networkKey ?: "default",
                    screenOn = screenOn,
                    powerSave = powerSave,
                    forceH2Transport = false,
                )
                appliedModeGen.set(modeSwitchGen.get())
                startedOk
            }

            if (startedOk) {
                VelaQuickTileService.requestSync(appCtx)
                startMonitorLoop(appCtx)
            } else {
                if (sessionToken.get() == startToken && _isRunning.value) {
                    setDesiredRunning(appCtx, false)
                    VelaKeepAliveReceiver.cancelVpnRevive(appCtx)
                    VelaNative.appendHostLog("vpn", "VPN startup failed; clearing desired flag to avoid restart loop")
                }
                requestAsyncTeardown(stopServiceAfter = true)
            }
        }
    }

    private fun buildTunPfd(
        useMasqueAddrs: Boolean,
        masqueV4: String?,
        masqueV6: String?,
        masqueDnsMode: String,
        ipv4Only: Boolean,
        appListType: String,
        bypassRuApps: Boolean,
        excluded: Set<String>,
    ): ParcelFileDescriptor? {
        val builder = Builder()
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
        val whitelistPkgs = if (appListType == "whitelist") {
            excluded.filter { it != packageName }
        } else {
            emptyList()
        }
        if (whitelistPkgs.isNotEmpty()) {
            var addedAny = false
            whitelistPkgs.forEach { pkg ->
                if (runCatching { builder.addAllowedApplication(pkg) }.isSuccess) {
                    addedAny = true
                }
            }
            if (!addedAny) {
                runCatching { builder.addDisallowedApplication(packageName) }
            }
        } else {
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
        return runCatching { builder.establish() }.getOrNull()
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
                    runCatching { MasqueNativeEngine.nativeStopSession() }
                    masqueSessionActive = false
                }
                VelaNative.appendHostLog(
                    "vpn",
                    "tun0 preserved across engine handover (masque=$activeTunIsMasque->$useMasqueAddrs v4=$targetV4 v6=$targetV6)",
                )
                activeTunIsMasque = useMasqueAddrs
            }
            return existing
        }

        // Stop engines owning dup(fd) cleanly BEFORE closing/replacing the Android TUN descriptor
        if (activeTunEngineStarted) {
            runCatching { VelaNative.stopTunEngine() }
            activeTunEngineStarted = false
            startedTunFd = -1
        }
        if (masqueSessionActive && MasqueNativeEngine.isLoaded) {
            runCatching { MasqueNativeEngine.nativeStopSession() }
            masqueSessionActive = false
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

        var fresh = buildTunPfd(
            useMasqueAddrs = useMasqueAddrs,
            masqueV4 = masqueV4,
            masqueV6 = masqueV6,
            masqueDnsMode = masqueDnsMode,
            ipv4Only = ipv4Only,
            appListType = appListType,
            bypassRuApps = bypassRuApps,
            excluded = excluded,
        )
        if (fresh == null && tearDownFirst) {
            delay(150L)
            fresh = buildTunPfd(
                useMasqueAddrs = useMasqueAddrs,
                masqueV4 = masqueV4,
                masqueV6 = masqueV6,
                masqueDnsMode = masqueDnsMode,
                ipv4Only = ipv4Only,
                appListType = appListType,
                bypassRuApps = bypassRuApps,
                excluded = excluded,
            )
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
        VelaNative.appendHostLog(
            "vpn",
            "tun0 established (masque=$useMasqueAddrs v4=$targetV4 v6=${targetV6 ?: "none"} vDns=$targetVirtualDns list=$appListType ru=$bypassRuApps excl=${excluded.size})",
        )
        return fresh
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
        expectedModeGen: Long? = null,
    ): Boolean {
        val savedPreset = VelaDpiProxyController.loadSavedPreset(appCtx)
        val tuning = VelaSettingsStore.load(appCtx)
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
            hybridEnrollJob?.cancel()
            hybridEnrollJob = null
            val masqueIdentity = VelaWarpController.ensureMasqueIdentityJson(appCtx)
            val masqueLibOk = MasqueNativeEngine.ensureLoaded()
            if (masqueIdentity != null && masqueLibOk) {
                val inspectedEnvelope = runCatching { MasqueNativeEngine.nativeInspectIdentity(masqueIdentity) }
                    .getOrNull()
                    ?.takeIf { it.isNotBlank() }
                val (mV4, mV6) = MasqueConfigBuilder.extractMasqueTunAddresses(inspectedEnvelope ?: masqueIdentity)
                val (epV4, epV6) = MasqueConfigBuilder.sanitizeMasqueEndpoints(effectiveEndpoint)
                val effectiveProvider = effectiveDnsProvider(tuning)
                val providerUrl = when {
                    !tuning.dohEnabled -> null
                    effectiveProvider == "custom" -> tuning.customDohUrl.takeIf { it.isNotBlank() }
                    effectiveProvider != "auto" -> MasqueConfigBuilder.resolveMasqueDnsUrl(effectiveProvider)
                    else -> MasqueConfigBuilder.resolveWarpDnsOverrideUrl(tuning.warpDnsPreset)
                }
                val warpOverrideUrl = if (effectiveProvider == "auto") {
                    MasqueConfigBuilder.resolveWarpDnsOverrideUrl(tuning.warpDnsPreset)
                } else {
                    null
                }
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
                // fall back to HTTP/2 after the 5.5 s startup poll or the 10 s dead-H3 runtime watchdog.
                val transportsToTry = MasqueConfigBuilder.resolveMasqueTransports(
                    requestedTransport = tuning.masqueTransport,
                    forceH2Transport = forceH2Transport,
                )
                val initialTransport = transportsToTry.first()
                val initialPayload = MasqueConfigBuilder.buildStartPayload(
                    transport = initialTransport,
                    ipPolicy = ipPolicyStr,
                    allowLan = tuning.lanProxyEnabled,
                    customEndpointV4 = epV4,
                    customEndpointV6 = epV6,
                    sni = tuning.masqueSni.ifBlank { null },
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
                ) ?: return false

                if (activeMirrlySocks5Port > 0) {
                    runCatching { VelaNative.stopMirrlySocks5() }
                    activeMirrlySocks5Port = 0
                }
                if (masqueSessionActive && MasqueNativeEngine.isLoaded) {
                    runCatching { MasqueNativeEngine.nativeStopSession() }
                    masqueSessionActive = false
                }
                VelaAutopilotController.cancelAndReset()

                for (attemptTx in transportsToTry) {
                    if (!_isRunning.value) return false
                    val payload = if (attemptTx == initialPayload.transport) {
                        initialPayload
                    } else {
                        initialPayload.copy(transport = attemptTx)
                    }
                    val cfgJson = MasqueConfigBuilder.buildConfigJson(payload)
                    VelaNative.appendHostLog(
                        "masque",
                        "starting tx=${payload.transport} dnsMode=${payload.dnsMode} dnsPreset=${payload.dnsPreset ?: "-"} ipPolicy=$ipPolicyStr v4=$mV4 v6=${mV6 ?: "none"} rules=${payload.domainRules?.size ?: 0}",
                    )
                    val rc = MasqueNativeEngine.nativeStartSession(masqueIdentity, cfgJson, currentPfd.fd, this)
                    if (rc != MasqueNativeEngine.START_OK) {
                        val errSnap = VelaNative.parseMasqueStatusJson(MasqueNativeEngine.nativeGetStatusJson())
                        VelaNative.appendHostLog(
                            "masque",
                            "nativeStartSession failed tx=$attemptTx rc=$rc err=${errSnap?.errorCode ?: ""}/${errSnap?.errorMessage ?: "start_err"}",
                        )
                        continue
                    }

                    var mSnap = VelaNative.parseMasqueStatusJson(MasqueNativeEngine.nativeGetStatusJson())
                    for (_step in 0 until 22) {
                        val ph = mSnap?.phase
                        if (!_isRunning.value ||
                            (expectedModeGen != null && expectedModeGen != modeSwitchGen.get()) ||
                            ph == "connected" ||
                            ph == "error" ||
                            !mSnap?.errorCode.isNullOrBlank()
                        ) {
                            break
                        }
                        if (ph == "disconnected" && !mSnap?.errorMessage.isNullOrBlank()) {
                            break
                        }
                        delay(250L)
                        mSnap = VelaNative.parseMasqueStatusJson(MasqueNativeEngine.nativeGetStatusJson())
                    }

                    if (expectedModeGen != null && expectedModeGen != modeSwitchGen.get()) {
                        runCatching { MasqueNativeEngine.nativeStopSession() }
                        masqueSessionActive = false
                        return false
                    }

                    VelaNative.appendHostLog(
                        "masque",
                        "poll result tx=$attemptTx phase=${mSnap?.phase ?: "?"} activeTx=${mSnap?.transport ?: "?"} fam=${mSnap?.endpointFamily ?: "?"} dns=${mSnap?.activeDnsProvider ?: "?"} err=${mSnap?.errorCode ?: ""}/${mSnap?.errorMessage ?: ""}",
                    )
                    if (mSnap?.phase == "connected") {
                        val isH2 = attemptTx == "http2" || mSnap.transport == "http2"
                        val isLatest = expectedModeGen == null || expectedModeGen == modeSwitchGen.get()
                        masqueSessionActive = true
                        masqueConnectedAtElapsedMs = SystemClock.elapsedRealtime()
                        masqueForcedH2WatchdogTriggered = forceH2Transport || isH2
                        activeRoutingMode = TunnelRoutingMode.FULL_WARP_MASQUE
                        if (expectedModeGen != null && isLatest) {
                            appliedModeGen.set(expectedModeGen)
                        }
                        VelaQuickTileService.requestSync(appCtx)
                        VelaWarpController.updateRuntimeTelemetry(
                            warpPhase = if (isH2) 2 else 0,
                            awgConnected = true,
                            masqueStatus = mSnap,
                            activeModeOverride = if (isLatest) TunnelRoutingMode.FULL_WARP_MASQUE else null,
                        )
                        _tunTelemetry.value = mapMasqueToTunTelemetry(mSnap, preset)
                        return true
                    }
                    runCatching { MasqueNativeEngine.nativeStopSession() }
                    masqueSessionActive = false
                }
                VelaNative.appendHostLog(
                    "masque",
                    if (allowAwgFallback) {
                        "all MASQUE attempts failed; falling back to Full WARP AWG"
                    } else {
                        "all MASQUE attempts failed after AWG escalation; falling back to DPI"
                    },
                )
            } else {
                VelaNative.appendHostLog(
                    "masque",
                    if (allowAwgFallback) {
                        "unavailable (identity=${masqueIdentity != null} lib=$masqueLibOk); falling back to Full WARP AWG"
                    } else {
                        "unavailable (identity=${masqueIdentity != null} lib=$masqueLibOk); falling back to DPI"
                    },
                )
            }
            if (allowAwgFallback) {
                requestedMode = TunnelRoutingMode.FULL_WARP_AWG
            } else {
                requestedMode = TunnelRoutingMode.DPI_ONLY
            }
        }

        // Modes 0..=2 (`DPI_ONLY`, `HYBRID_WARP_SPLIT`, `FULL_WARP_AWG`) run inside `vela-tun`
        activeRoutingMode = requestedMode
        hybridEnrollJob?.cancel()
        hybridEnrollJob = null
        if (masqueSessionActive && MasqueNativeEngine.isLoaded) {
            runCatching { MasqueNativeEngine.nativeStopSession() }
            masqueSessionActive = false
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
        ) ?: return false

        val (effectiveDohProvider, effectiveCustomDoh) = resolveTunDohPair(tuning)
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
            if (activeMirrlySocks5Port <= 0) {
                var socksPort = 0
                if (mirrlyCfgRc == 0) {
                    val existingPort = VelaNative.getMirrlyListenPorts().socks5Port
                    if (existingPort > 0) {
                        socksPort = existingPort
                    } else if (VelaNative.startMirrlySocks5("127.0.0.1", 0, tuning.tgVerbose) == 0) {
                        socksPort = VelaNative.getMirrlyListenPorts().socks5Port
                    }
                    VelaTelegramProxyController.pushPassivePowerTelemetry(appCtx)
                }
                activeMirrlySocks5Port = socksPort
            }
        } else if (activeMirrlySocks5Port > 0) {
            runCatching { VelaNative.stopMirrlySocks5() }
            activeMirrlySocks5Port = 0
        }

        val manualCustom = VelaDpiProxyController.isManualCustomStrategyActive(tuning, isMobile)
        val apActive = !manualCustom && requestedMode != TunnelRoutingMode.FULL_WARP_AWG && VelaAutopilotController.isEnabled(appCtx)
        VelaDpiProxyController.syncDpiUserOverrides(tuning, autopilotEnabled = apActive, isMobile = isMobile)

        if (!activeTunEngineStarted || startedTunFd != currentPfd.fd) {
            val tunRc = VelaNative.startTunEngine(
                tunFd = currentPfd.fd,
                mtu = TUN_MTU,
                dpiPreset = preset,
                isMobile = isMobile,
                mirrlySocks5Port = if (useInVpnMirrly) activeMirrlySocks5Port else 0,
                dropQuicOn443 = tuning.dropQuicOn443,
                aiSplitEnabled = tuning.aiSplitEnabled,
                aiDotSni = tuning.aiDotSni,
                youtubeEuDoh = tuning.youtubeEuDoh,
                dohProvider = effectiveDohProvider,
                customDohUrl = effectiveCustomDoh,
            )
            if (tunRc != 0) {
                VelaNative.appendHostLog("tun", "startTunEngine failed rc=$tunRc")
                return false
            }
            activeTunEngineStarted = true
            startedTunFd = currentPfd.fd
        } else {
            VelaNative.reloadTunEngine(
                mtu = TUN_MTU,
                dpiPreset = preset,
                isMobile = isMobile,
                mirrlySocks5Port = if (useInVpnMirrly) activeMirrlySocks5Port else 0,
                dropQuicOn443 = tuning.dropQuicOn443,
                aiSplitEnabled = tuning.aiSplitEnabled,
                aiDotSni = tuning.aiDotSni,
                youtubeEuDoh = tuning.youtubeEuDoh,
                dohProvider = effectiveDohProvider,
                customDohUrl = effectiveCustomDoh,
            )
        }

        val activeCustomAwg = if (tuning.customAwgConfigEnabled) {
            VelaWarpController.loadCustomAwgProfile(appCtx)
        } else {
            null
        }
        val cachedAwg = if (activeCustomAwg != null) {
            null
        } else {
            WarpCredentialStore.loadAwgIdentityJson(appCtx)
                ?.let { VelaNative.parseAwgEnrollmentJson(it) }
                ?.takeIf { it.privateKey.isNotBlank() }
        }

        val effectiveMode = when {
            requestedMode == TunnelRoutingMode.DPI_ONLY -> TunnelRoutingMode.DPI_ONLY
            requestedMode == TunnelRoutingMode.HYBRID_WARP_SPLIT && !tuning.targetWarpSplitEnabled ->
                TunnelRoutingMode.DPI_ONLY
            activeCustomAwg != null -> requestedMode
            cachedAwg != null -> requestedMode
            requestedMode == TunnelRoutingMode.FULL_WARP_AWG ||
                requestedMode == TunnelRoutingMode.HYBRID_WARP_SPLIT -> {
                // Start DPI immediately (0 ms delay) without holding tunnelMutex, and enroll AWG asynchronously!
                hybridEnrollJob = ioScope.launch {
                    val enrolled = VelaWarpController.ensureAwgIdentity(appCtx)
                    if (enrolled == null) {
                        if (requestedMode == TunnelRoutingMode.FULL_WARP_AWG) {
                            VelaNative.appendHostLog("awg", "enroll failed in Full AWG; remaining on DPI")
                        }
                        return@launch
                    }
                    if (_isRunning.value && activeRoutingMode == requestedMode) {
                        tunnelMutex.withLock {
                            if (_isRunning.value && activeTunEngineStarted && activeRoutingMode == requestedMode) {
                                val tNow = VelaSettingsStore.load(appCtx)
                                val customNow = if (tNow.customAwgConfigEnabled) {
                                    VelaWarpController.loadCustomAwgProfile(appCtx)
                                } else {
                                    null
                                }
                                val epNow = when {
                                    tNow.warpEndpointPreset == "custom" && tNow.customWarpEndpoint.isNotBlank() ->
                                        tNow.customWarpEndpoint
                                    tNow.warpEndpointPreset != "auto" && tNow.warpEndpointPreset != "custom" ->
                                        tNow.warpEndpointPreset
                                    else -> ""
                                }
                                val targetMode = when {
                                    requestedMode == TunnelRoutingMode.FULL_WARP_AWG -> TunnelRoutingMode.FULL_WARP_AWG
                                    tNow.targetWarpSplitEnabled -> TunnelRoutingMode.HYBRID_WARP_SPLIT
                                    else -> TunnelRoutingMode.DPI_ONLY
                                }
                                val livePm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                                VelaNative.configureTunWarp(
                                    VelaWarpController.buildTunWarpPayload(
                                        mode = targetMode,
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
                                        customProfile = customNow,
                                        customFallbackCfEndpoints = tNow.customAwgFallbackCfEndpoints,
                                    )
                                )
                            }
                        }
                    }
                }
                TunnelRoutingMode.DPI_ONLY
            }
            else -> TunnelRoutingMode.DPI_ONLY
        }
        val awgIdentity = if (activeCustomAwg == null && effectiveMode.requiresWarpCredentials()) {
            cachedAwg ?: VelaWarpController.ensureAwgIdentity(appCtx)
        } else {
            null
        }
        val warpPayload = VelaWarpController.buildTunWarpPayload(
            mode = effectiveMode,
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
        )
        VelaNative.configureTunWarp(warpPayload)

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
        VelaQuickTileService.requestSync(appCtx)

        val snap = VelaNative.getTunTelemetry()
        val isLatest = expectedModeGen == null || expectedModeGen == modeSwitchGen.get()
        if (expectedModeGen != null && isLatest) {
            appliedModeGen.set(expectedModeGen)
        }
        _tunTelemetry.value = snap
        VelaWarpController.updateRuntimeTelemetry(
            warpPhase = snap?.warpPhase ?: 0,
            awgConnected = snap?.awgConnected ?: false,
            masqueStatus = null,
            activeModeOverride = if (isLatest) activeRoutingMode else null,
        )
        updateForegroundNotification()
        return true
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
                    pollTelemetryOnceLockedFree()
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
                }
            }
        }
    }

    private fun pollTelemetryOnceLockedFree() {
        val switchInFlight = shouldSuppressModeOverride(modeSwitchGen.get(), appliedModeGen.get())
        if (masqueSessionActive && MasqueNativeEngine.isLoaded) {
            val mSnap = VelaNative.parseMasqueStatusJson(MasqueNativeEngine.nativeGetStatusJson())
            VelaWarpController.updateRuntimeTelemetry(
                warpPhase = if (mSnap?.transport == "http2") 2 else 0,
                awgConnected = mSnap?.phase == "connected",
                masqueStatus = mSnap,
                activeModeOverride = if (switchInFlight) null else TunnelRoutingMode.FULL_WARP_MASQUE,
            )
            _tunTelemetry.value = mapMasqueToTunTelemetry(mSnap, lastPreset)
            if (!masqueForcedH2WatchdogTriggered &&
                mSnap?.phase == "connected" &&
                mSnap.transport == "http3" &&
                masqueConnectedAtElapsedMs > 0L &&
                (SystemClock.elapsedRealtime() - masqueConnectedAtElapsedMs) >= 10_000L &&
                (mSnap.dnsLatencyMs >= 3_500L || (mSnap.txBytes >= 24_576L && mSnap.rxBytes <= 12_288L))
            ) {
                masqueForcedH2WatchdogTriggered = true
                val netSnap = networkTracker?.currentSnapshot
                val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
                ioScope.launch {
                    tunnelMutex.withLock {
                        if (_isRunning.value && activeRoutingMode == TunnelRoutingMode.FULL_WARP_MASQUE) {
                            VelaNative.appendHostLog(
                                "masque",
                                "H3 QUIC data blackhole detected (rx=${mSnap.rxBytes}B dns=${mSnap.dnsLatencyMs}ms) -> switching to HTTP/2",
                            )
                            applyRoutingModeLocked(
                                appCtx = applicationContext,
                                mode = TunnelRoutingMode.FULL_WARP_MASQUE,
                                isMobile = netSnap?.isMobile ?: lastMobileFlag,
                                ipv6Only = netSnap?.ipv6Only ?: false,
                                netGen = netSnap?.generation ?: 1L,
                                netKey = netSnap?.networkKey ?: lastNetworkKey,
                                screenOn = pm?.isInteractive ?: true,
                                powerSave = pm?.isPowerSaveMode ?: false,
                                forceH2Transport = true,
                                allowAwgFallback = true,
                            )
                        }
                    }
                }
            }
            return
        }

        val snap = VelaNative.getTunTelemetry() ?: return
        _tunTelemetry.value = snap
        if (activeRoutingMode != TunnelRoutingMode.FULL_WARP_AWG) {
            VelaAutopilotController.tickFromMonitor(useTunCounters = true)
        }
        VelaWarpController.updateRuntimeTelemetry(
            warpPhase = snap.warpPhase,
            awgConnected = snap.awgConnected,
            masqueStatus = null,
            activeModeOverride = if (switchInFlight) null else activeRoutingMode,
        )
    }

    private fun requestAsyncTeardown(stopServiceAfter: Boolean) {
        val stopToken = sessionToken.incrementAndGet()
        appliedModeGen.set(modeSwitchGen.get())
        _isRunning.value = false
        VelaQuickTileService.requestSync(applicationContext)
        hybridEnrollJob?.cancel()
        hybridEnrollJob = null
        monitorJob?.cancel()
        monitorJob = null
        masqueConnectedAtElapsedMs = 0L
        masqueForcedH2WatchdogTriggered = false

        ioScope.launch {
            var shouldStopSelf = false
            tunnelMutex.withLock {
                // Only tear down shared native engine/TUN descriptors if no newer start superseded this stop.
                if (!_isRunning.value && sessionToken.get() == stopToken) {
                    val capturedTun = activeTunPfd
                    val capturedPrev = previousAttachedTunPfd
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

                    runCatching { VelaAutopilotController.cancelAndReset() }
                    if (activeTunEngineStarted) {
                        runCatching { VelaNative.stopTunEngine() }
                        activeTunEngineStarted = false
                        startedTunFd = -1
                    }
                    if (activeMirrlySocks5Port > 0) {
                        runCatching { VelaNative.stopMirrlySocks5() }
                        activeMirrlySocks5Port = 0
                    }
                    if (masqueSessionActive && MasqueNativeEngine.isLoaded) {
                        runCatching { MasqueNativeEngine.nativeStopSession() }
                        masqueSessionActive = false
                    }
                    _tunTelemetry.value = null
                    VelaWarpController.updateRuntimeTelemetry(warpPhase = 0, awgConnected = false, masqueStatus = null)
                    if (VelaNative.socketProtector === myProtector) {
                        VelaNative.socketProtector = null
                    }
                    runCatching { capturedPrev?.close() }
                    runCatching { capturedTun?.close() }
                    shouldStopSelf = stopServiceAfter
                }
            }
            if (shouldStopSelf && !_isRunning.value && sessionToken.get() == stopToken) {
                stopSelf()
                VelaProxyForegroundService.sync(applicationContext)
                VelaQuickTileService.requestSync(applicationContext)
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
        val modeShort = when (activeRoutingMode) {
            TunnelRoutingMode.DPI_ONLY -> getString(R.string.mode_short_dpi)
            TunnelRoutingMode.HYBRID_WARP_SPLIT -> getString(R.string.mode_short_hybrid)
            TunnelRoutingMode.FULL_WARP_AWG -> getString(R.string.mode_short_awg)
            TunnelRoutingMode.FULL_WARP_MASQUE -> getString(R.string.mode_short_masque)
        }
        val title = getString(R.string.vpn_notification_title_mode, modeShort)
        val snap = _tunTelemetry.value
        val tgState = VelaTelegramProxyController.state.value
        val contentText = if (snap != null) {
            val down = VelaDiagnosticsFormatter.formatBytes(snap.rxBytes + snap.awgRxBytes)
            val up = VelaDiagnosticsFormatter.formatBytes(snap.txBytes + snap.awgTxBytes)
            val base = getString(R.string.vpn_notification_status_traffic, down, up)
            if (tgState.running && tgState.listenPort > 0) "$base · TG :${tgState.listenPort}" else base
        } else {
            getString(R.string.vpn_notification_active)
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
        override fun protectAndBind(fd: Int): Boolean {
            if (fd < 0) return false
            val protected = protect(fd)
            if (protected) {
                val physNet = networkTracker?.currentSnapshot?.network
                if (physNet != null) {
                    val boundOk = runCatching {
                        ParcelFileDescriptor.fromFd(fd).use { dup ->
                            physNet.bindSocket(dup.fileDescriptor)
                        }
                        true
                    }.getOrDefault(false)
                    if (!boundOk) {
                        VelaNative.appendHostLog("vpn", "protectAndBind: bindSocket failed for fd=$fd")
                    }
                }
            }
            return protected
        }
    }

    // --- MasqueServiceCallback reverse-JNI implementation (`mirrly-binary-contract` §4.2) ---

    override fun protectAndBindSocket(
        fd: Int,
        expectedGeneration: Long,
        requireVpnProtection: Boolean,
    ): Int {
        if (fd < 0) return MasqueServiceCallback.BIND_REJECTED
        val snap = networkTracker?.currentSnapshot
        if (expectedGeneration > 0L && snap != null && snap.generation != expectedGeneration) {
            VelaNative.appendHostLog("masque", "protectAndBindSocket STALE fd=$fd exp=$expectedGeneration cur=${snap.generation}")
            return MasqueServiceCallback.BIND_STALE
        }
        val protected = runCatching { protect(fd) }.getOrDefault(false)
        if (requireVpnProtection && !protected) {
            VelaNative.appendHostLog("masque", "protectAndBindSocket REJECTED VpnService.protect fd=$fd")
            return MasqueServiceCallback.BIND_REJECTED
        }
        val net = snap?.network
        if (net != null) {
            val boundOk = runCatching {
                ParcelFileDescriptor.fromFd(fd).use { dup ->
                    net.bindSocket(dup.fileDescriptor)
                }
                true
            }.getOrDefault(false)
            if (!boundOk) {
                VelaNative.appendHostLog("masque", "protectAndBindSocket STALE bindSocket failed fd=$fd")
                return MasqueServiceCallback.BIND_STALE
            }
        }
        return MasqueServiceCallback.BIND_BOUND
    }

    override fun getUnderlyingFamilyMask(): Int =
        networkTracker?.currentSnapshot?.familyMask
            ?: (MasqueServiceCallback.FAMILY_MASK_IPV4 or MasqueServiceCallback.FAMILY_MASK_IPV6)

    override fun getUnderlyingNetworkGeneration(): Long =
        networkTracker?.currentSnapshot?.generation ?: 1L

    override fun resolveUnderlyingHost(host: String): Array<String> {
        val trimmed = host.trim()
        if (trimmed.isEmpty()) return emptyArray()
        val net = networkTracker?.currentSnapshot?.network
        return runCatching {
            val addrs = if (net != null) net.getAllByName(trimmed) else InetAddress.getAllByName(trimmed)
            addrs.mapNotNull { it.hostAddress }.distinct().toTypedArray()
        }.getOrDefault(emptyArray())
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

        @Volatile
        private var hybridEnrollJob: Job? = null

        @Volatile
        private var activeMirrlySocks5Port: Int = 0

        @Volatile
        private var lastMobileFlag: Boolean = false

        @Volatile
        private var lastNetworkKey: String = "default"

        @Volatile
        private var lastPreset: DpiPreset = DpiPreset.AUTO_BALANCED

        @Volatile
        private var activeRoutingMode: TunnelRoutingMode = TunnelRoutingMode.HYBRID_WARP_SPLIT

        private val sessionToken = AtomicLong(0L)
        private val modeSwitchGen = AtomicLong(0L)
        private val appliedModeGen = AtomicLong(0L)

        internal fun shouldSuppressModeOverride(requestedGen: Long, appliedGen: Long): Boolean =
            requestedGen != appliedGen

        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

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

        /** Protects a probe socket via the active `VpnService` so probes bypass the tunnel. */
        fun protectSocketIfRunning(socket: java.net.Socket): Boolean =
            activeServiceRef?.protect(socket) ?: true

        /** Protects a probe UDP socket via the active `VpnService` so probes bypass the tunnel. */
        fun protectDatagramIfRunning(socket: java.net.DatagramSocket): Boolean =
            activeServiceRef?.protect(socket) ?: true

        /** Clears in-memory DNS, Host-DPI, AutoTTL, WARP split, AI proxy, and Autopilot caches. */
        fun clearRuntimeNetworkCaches(context: Context) {
            val appCtx = context.applicationContext
            VelaAutopilotController.clearTripletCache(appCtx)
            ioScope.launch {
                val svc = activeServiceRef
                if (_isRunning.value && svc != null) {
                    onLiveTuningChanged(appCtx)
                    if (svc.masqueSessionActive && MasqueNativeEngine.isLoaded) {
                        runCatching { MasqueNativeEngine.nativeRequestRecovery() }
                    }
                }
                VelaNative.appendHostLog("cache", "cleared runtime DNS/DPI/WARP/Autopilot caches")
            }
        }

        /** Live 5-hop hot-reload when user cycles DPI preset while VPN tunnel is running (`WIR-003`). */
        fun onLiveDpiPresetChanged(context: Context, nextPreset: DpiPreset) {
            val appCtx = context.applicationContext
            ioScope.launch {
                tunnelMutex.withLock {
                    lastPreset = nextPreset
                    if (_isRunning.value && activeTunEngineStarted) {
                        val tuning = VelaSettingsStore.load(appCtx)
                        val (dohProv, dohCustom) = resolveTunDohPair(tuning)
                        VelaNative.reloadTunEngine(
                            mtu = TUN_MTU,
                            dpiPreset = nextPreset,
                            isMobile = lastMobileFlag,
                            mirrlySocks5Port = activeMirrlySocks5Port,
                            dropQuicOn443 = tuning.dropQuicOn443,
                            aiSplitEnabled = tuning.aiSplitEnabled,
                            aiDotSni = tuning.aiDotSni,
                            youtubeEuDoh = tuning.youtubeEuDoh,
                            dohProvider = dohProv,
                            customDohUrl = dohCustom,
                        )
                        _tunTelemetry.value = VelaNative.getTunTelemetry()
                    }
                }
            }
        }

        /** Live 5-hop hot-reload when tuning settings or JSON backup imports update DNS/QUIC/WARP split/endpoint. */
        fun onLiveTuningChanged(context: Context) {
            val appCtx = context.applicationContext
            ioScope.launch {
                tunnelMutex.withLock {
                    val svc = activeServiceRef ?: return@withLock
                    if (_isRunning.value) {
                        val snap = svc.networkTracker?.currentSnapshot
                        val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                        val liveTuning = VelaSettingsStore.load(appCtx)
                        val isMobileNow = snap?.isMobile ?: lastMobileFlag
                        val targetMode = VelaWarpController.resolveModeForNetwork(
                            tuning = liveTuning,
                            isMobile = isMobileNow,
                            fallback = activeRoutingMode,
                        )
                        if (liveTuning.modeSplitByNetwork && targetMode != activeRoutingMode) {
                            VelaWarpController.syncSavedModeOnly(appCtx, targetMode)
                        }
                        if (activeTunEngineStarted) {
                            VelaNative.configureTunWarp(
                                TunWarpConfigPayload(
                                    bypassDomainsOnly = true,
                                    customBypassDomains = liveTuning.customBypassDomains,
                                )
                            )
                        }
                        svc.applyRoutingModeLocked(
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
                    }
                }
            }
        }

        /** Live 5-hop mode switch (`DPI <-> Hybrid WARP Split <-> Full AWG <-> Full MASQUE`) without dropping `tun0`. */
        fun onLiveRoutingModeChanged(
            context: Context,
            nextMode: TunnelRoutingMode,
            forceRestart: Boolean = false,
        ) {
            val appCtx = context.applicationContext
            val reqGen = modeSwitchGen.incrementAndGet()
            ioScope.launch {
                tunnelMutex.withLock {
                    val svc = activeServiceRef ?: return@withLock
                    if (reqGen != modeSwitchGen.get() || !_isRunning.value) {
                        return@withLock
                    }
                    val snap = svc.networkTracker?.currentSnapshot
                    val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                    val alreadyInTargetMode = !forceRestart &&
                        activeRoutingMode == nextMode &&
                        if (nextMode == TunnelRoutingMode.FULL_WARP_MASQUE) {
                            svc.masqueSessionActive
                        } else {
                            activeTunEngineStarted
                        }
                    if (alreadyInTargetMode) {
                        appliedModeGen.set(reqGen)
                        return@withLock
                    }
                    try {
                        svc.applyRoutingModeLocked(
                            appCtx = appCtx,
                            mode = nextMode,
                            isMobile = snap?.isMobile ?: lastMobileFlag,
                            ipv6Only = snap?.ipv6Only ?: false,
                            netGen = snap?.generation ?: 1L,
                            netKey = snap?.networkKey ?: lastNetworkKey,
                            screenOn = pm?.isInteractive ?: true,
                            powerSave = pm?.isPowerSaveMode ?: false,
                            forceH2Transport = false,
                            expectedModeGen = reqGen,
                        )
                    } finally {
                        if (reqGen == modeSwitchGen.get()) {
                            appliedModeGen.set(reqGen)
                        }
                    }
                }
            }
        }

        private fun effectiveDnsProvider(tuning: app.velamirel.client.settings.VelaTuningSettings): String =
            if (tuning.dnsProvider == "custom" && tuning.customDohUrl.isBlank()) "auto" else tuning.dnsProvider

        private fun resolveTunDohPair(tuning: app.velamirel.client.settings.VelaTuningSettings): Pair<String, String> {
            val base = if (tuning.dohEnabled) effectiveDnsProvider(tuning) else "direct_udp"
            val flags = ArrayList<String>(7)
            if (tuning.ipStackMode == "dual_stack") flags.add("dual")
            flags.add(if (tuning.gameDnsEnabled) "game" else "no_game")
            val wdns = tuning.warpDnsPreset.trim().lowercase()
            if (wdns.isNotEmpty() && wdns != "auto") flags.add("wdns=$wdns")
            val fb = tuning.dnsFallbackIp.trim()
            if (fb.isNotEmpty()) flags.add("fb=$fb")
            if (!tuning.autopilotWarpFallback) flags.add("no_ap_warp")
            if (!tuning.hostAutolearnEnabled) flags.add("no_host_cache")
            if (tuning.hybridYoutubeAlwaysWarp) flags.add("yt_warp")
            val provider = if (flags.isEmpty()) base else "$base;${flags.joinToString(";")}"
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
