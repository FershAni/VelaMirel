package app.velamirel.client.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import app.velamirel.client.R
import app.velamirel.client.core.VelaNative
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.tg.VelaTelegramProxyController
import app.velamirel.client.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Hardened foreground keep-alive service for standalone Proxy mode (SOCKS5 / Telegram MTProto)
 * whenever [VelaVpnService] is not running.
 *
 * Survives OEM process kills (`START_STICKY` + persisted desired flags), task-switcher swipes
 * (`onTaskRemoved`), notification deletion (`setDeleteIntent`), and Doze freezes
 * (150 s `AlarmManager.setAndAllowWhileIdle` heartbeat + Screen-ON 30 s non-TCP liveness check).
 */
class VelaProxyForegroundService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var monitorJob: Job? = null

    @Volatile
    private var stoppedExplicitly: Boolean = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        serviceCreated = true
        val appCtx = applicationContext
        serviceScope.launch {
            VelaNative.initLogFile(appCtx)
            VelaLifecycleLog.recordPreviousExit(appCtx)
            VelaNative.ensureLoaded()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val appCtx = applicationContext
        val action = intent?.action

        val curSocks = VelaDpiProxyController.state.value
        val curTg = VelaTelegramProxyController.state.value
        // Promote immediately to satisfy Android 8+ foreground service start contract before any early exit.
        promoteProxyForeground(
            socksRunning = curSocks.running,
            socksPort = curSocks.listenPort,
            tgRunning = curTg.running,
            tgPort = curTg.listenPort,
        )
        pendingForegroundStart = false

        if (action == ACTION_STOP_ALL) {
            stoppedExplicitly = true
            VelaBootReceiver.cancelProxyStartup()
            VelaDpiProxyController.setDesiredRunning(appCtx, false)
            VelaTelegramProxyController.setDesiredRunning(appCtx, false)
            VelaKeepAliveReceiver.cancelProxyHeartbeat(appCtx)
            VelaDpiProxyController.stopIfRunning(appCtx, skipServiceSync = true)
            VelaTelegramProxyController.stopIfRunning(appCtx, skipServiceSync = true)
            stopSelfCleanly()
            return START_NOT_STICKY
        }

        val vpnUp = VelaVpnService.isRunning.value
        val tgDesired = curTg.running || VelaTelegramProxyController.wasDesiredRunning(appCtx)
        val socksDesired = curSocks.running || VelaDpiProxyController.wasDesiredRunning(appCtx)
        if (vpnUp || (!tgDesired && !socksDesired)) {
            stoppedExplicitly = true
            VelaKeepAliveReceiver.cancelProxyHeartbeat(appCtx)
            stopSelfCleanly()
            return START_NOT_STICKY
        }

        stoppedExplicitly = false
        VelaKeepAliveReceiver.scheduleProxyHeartbeat(
            appCtx,
            VelaKeepAliveReceiver.DEFAULT_HEARTBEAT_INTERVAL_MS,
        )
        startMonitorIfNeeded(appCtx)

        // Revive dead listeners after OEM kill / heartbeat / swipe-restart under bounded 5 s WakeLock.
        if ((tgDesired && !curTg.running) || (socksDesired && !curSocks.running) || action == ACTION_HEARTBEAT || intent == null) {
            serviceScope.launch {
                val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                val wl = pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "VelaMirel:ProxyRevive")?.apply {
                    setReferenceCounted(false)
                }
                try {
                    wl?.acquire(REVIVE_WAKE_LOCK_MS)
                    if (socksDesired && !VelaDpiProxyController.state.value.running) {
                        VelaDpiProxyController.startIfNotRunning(appCtx, restoreOnly = true)
                    }
                    if (tgDesired) {
                        val tgNow = VelaTelegramProxyController.state.value
                        if (!tgNow.running) {
                            val source = if (intent == null) "os_restart" else "proxy_service_revive"
                            VelaTelegramProxyController.ensureRunningBlocking(appCtx, source)
                        } else {
                            VelaTelegramProxyController.checkHeartbeatLiveness(appCtx)
                        }
                    }
                    val updatedSocks = VelaDpiProxyController.state.value
                    val updatedTg = VelaTelegramProxyController.state.value
                    if (!stoppedExplicitly && !VelaVpnService.isRunning.value && (updatedSocks.running || updatedTg.running)) {
                        updateProxyNotification(
                            socksRunning = updatedSocks.running,
                            socksPort = updatedSocks.listenPort,
                            tgRunning = updatedTg.running,
                            tgPort = updatedTg.listenPort,
                        )
                    }
                } finally {
                    runCatching {
                        if (wl?.isHeld == true) {
                            wl.release()
                        }
                    }
                }
            }
        }
        return START_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        val appCtx = applicationContext
        val needRevive = !stoppedExplicitly &&
            !VelaVpnService.isRunning.value &&
            (VelaTelegramProxyController.wasDesiredRunning(appCtx) ||
                VelaDpiProxyController.wasDesiredRunning(appCtx))
        if (needRevive) {
            VelaKeepAliveReceiver.scheduleProxyHeartbeat(
                appCtx,
                VelaKeepAliveReceiver.TASK_REMOVED_REVIVE_DELAY_MS,
            )
        }
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        serviceCreated = false
        pendingForegroundStart = false
        monitorJob?.cancel()
        monitorJob = null
        val appCtx = applicationContext
        val needRevive = !stoppedExplicitly &&
            !VelaVpnService.isRunning.value &&
            (VelaTelegramProxyController.wasDesiredRunning(appCtx) ||
                VelaDpiProxyController.wasDesiredRunning(appCtx))
        if (needRevive) {
            VelaLifecycleLog.stop("proxy_service", "service_destroyed_while_desired")
            VelaKeepAliveReceiver.scheduleProxyHeartbeat(
                appCtx,
                VelaKeepAliveReceiver.TASK_REMOVED_REVIVE_DELAY_MS,
            )
        }
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startMonitorIfNeeded(appCtx: Context) {
        if (monitorJob?.isActive == true) return
        monitorJob = serviceScope.launch {
            while (isActive) {
                delay(SCREEN_ON_CHECK_INTERVAL_MS)
                if (VelaVpnService.isRunning.value) break
                val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                if (pm != null && !pm.isInteractive) continue
                if (VelaTelegramProxyController.wasDesiredRunning(appCtx)) {
                    VelaTelegramProxyController.checkHeartbeatLiveness(appCtx)
                }
            }
        }
    }

    private fun buildNotification(
        socksRunning: Boolean,
        socksPort: Int,
        tgRunning: Boolean,
        tgPort: Int,
    ): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && nm != null) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_notification_channel),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                setShowBadge(false)
            }
            nm.createNotificationChannel(channel)
        }

        val openPi = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stopPi = PendingIntent.getService(
            this,
            1,
            Intent(this, VelaProxyForegroundService::class.java).setAction(ACTION_STOP_ALL),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val deletePi = VelaKeepAliveReceiver.buildReviveProxyPendingIntent(this)

        // ACTION_STOP_ALL also cancels pending listener restores.
        val stopLabel = proxyStopLabel(
            socks = socksRunning || VelaDpiProxyController.wasDesiredRunning(applicationContext),
            telegram = tgRunning || VelaTelegramProxyController.wasDesiredRunning(applicationContext),
        )
        val parts = buildList {
            if (socksRunning && socksPort > 0) add("SOCKS5 :$socksPort")
            if (tgRunning && tgPort > 0) add("Telegram :$tgPort")
        }

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vela_notification)
            .setContentTitle(getString(if (parts.isEmpty()) R.string.app_name else R.string.proxy_notification_title))
            .setContentText(parts.joinToString(" · ").ifEmpty { getString(R.string.notice_proxy_starting) })
            .setContentIntent(openPi)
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
            .addAction(0, getString(stopLabel), stopPi)
            .build()
    }

    private fun promoteProxyForeground(
        socksRunning: Boolean,
        socksPort: Int,
        tgRunning: Boolean,
        tgPort: Int,
    ) {
        val notification = buildNotification(socksRunning, socksPort, tgRunning, tgPort)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateProxyNotification(
        socksRunning: Boolean,
        socksPort: Int,
        tgRunning: Boolean,
        tgPort: Int,
    ) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        runCatching { nm.notify(NOTIFICATION_ID, buildNotification(socksRunning, socksPort, tgRunning, tgPort)) }
    }

    private fun stopSelfCleanly() {
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
        }
        stopSelf()
    }

    companion object {
        const val ACTION_SYNC = "app.velamirel.client.action.SYNC_PROXY_FGS"
        const val ACTION_HEARTBEAT = "app.velamirel.client.action.HEARTBEAT_PROXY_FGS"
        const val ACTION_STOP_ALL = "app.velamirel.client.action.STOP_PROXY_FGS"
        private const val CHANNEL_ID = "vela_mirel_tunnel"
        private const val NOTIFICATION_ID = 1002
        private const val SCREEN_ON_CHECK_INTERVAL_MS = 30_000L
        private const val REVIVE_WAKE_LOCK_MS = 5_000L

        @Volatile
        private var serviceCreated: Boolean = false

        @Volatile
        private var pendingForegroundStart: Boolean = false

        fun sync(context: Context): Boolean {
            val appCtx = context.applicationContext
            val vpnUp = VelaVpnService.isRunning.value
            val needService = !vpnUp && (
                VelaDpiProxyController.state.value.running ||
                    VelaTelegramProxyController.state.value.running ||
                    VelaDpiProxyController.wasDesiredRunning(appCtx) ||
                    VelaTelegramProxyController.wasDesiredRunning(appCtx)
                )
            if (needService) {
                val intent = Intent(appCtx, VelaProxyForegroundService::class.java).setAction(ACTION_SYNC)
                pendingForegroundStart = true
                val accepted = runCatching { ContextCompat.startForegroundService(appCtx, intent) }.isSuccess
                if (!accepted) {
                    pendingForegroundStart = false
                    VelaLifecycleLog.recovery("proxy_service", "sync", "start_rejected")
                }
                return accepted || serviceCreated || VelaVpnService.isRunning.value
            } else {
                VelaKeepAliveReceiver.cancelProxyHeartbeat(appCtx)
                if (serviceCreated && !pendingForegroundStart) {
                    val stopIntent = Intent(appCtx, VelaProxyForegroundService::class.java)
                    runCatching { appCtx.stopService(stopIntent) }
                }
                return true
            }
        }
    }
}
