package app.velamirel.client.vpn

import android.app.AlarmManager
import android.app.ForegroundServiceStartNotAllowedException
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.os.SystemClock
import androidx.core.content.ContextCompat
import app.velamirel.client.core.VelaNative
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.tg.VelaTelegramProxyController
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Doze-safe alarm & swipe-dismissal revival receiver.
 *
 * Uses bounded (`<= 5 s`) `PARTIAL_WAKE_LOCK` strictly for dispatching revival commands and
 * never holds a permanent wake lock.
 */
class VelaKeepAliveReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        val appCtx = context.applicationContext
        val pendingResult = goAsync()
        val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val wakeLock = pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "VelaMirel:KeepAlive")?.apply {
            setReferenceCounted(false)
        }
        receiverScope.launch {
            try {
                VelaNative.initLogFile(appCtx)
                wakeLock?.acquire(WAKE_LOCK_TIMEOUT_MS)
                when (action) {
                    ACTION_REVIVE_PROXY -> handleReviveProxy(appCtx)
                    ACTION_REVIVE_VPN -> handleReviveVpn(appCtx)
                }
            } finally {
                runCatching {
                    if (wakeLock?.isHeld == true) {
                        wakeLock.release()
                    }
                }
                runCatching { pendingResult.finish() }
            }
        }
    }

    private suspend fun handleReviveProxy(appCtx: Context) {
        if (VelaVpnService.isRunning.value) {
            cancelProxyHeartbeat(appCtx)
            return
        }
        val tgDesired = VelaTelegramProxyController.wasDesiredRunning(appCtx)
        val socksDesired = VelaDpiProxyController.wasDesiredRunning(appCtx)
        if (!tgDesired && !socksDesired) {
            cancelProxyHeartbeat(appCtx)
            return
        }
        val svcIntent = Intent(appCtx, VelaProxyForegroundService::class.java)
            .setAction(VelaProxyForegroundService.ACTION_HEARTBEAT)
        val started = try {
            ContextCompat.startForegroundService(appCtx, svcIntent)
            true
        } catch (t: Throwable) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && t is ForegroundServiceStartNotAllowedException) {
                VelaNative.appendHostLog("keepalive", "proxy FGS start disallowed in background; falling back in-process")
            } else {
                VelaNative.appendHostLog("keepalive", "proxy FGS start failed: ${t.javaClass.simpleName}")
            }
            false
        }
        if (!started) {
            if (tgDesired) {
                VelaTelegramProxyController.ensureRunningBlocking(appCtx, source = "alarm_fallback")
            }
            if (socksDesired && !VelaDpiProxyController.state.value.running) {
                VelaDpiProxyController.startIfNotRunning(appCtx, restoreOnly = true)
            }
        }
        scheduleProxyHeartbeat(appCtx, DEFAULT_HEARTBEAT_INTERVAL_MS)
    }

    private fun handleReviveVpn(appCtx: Context) {
        val proxyMode = app.velamirel.client.settings.VelaSettingsStore.load(appCtx).vpnMode == "proxy"
        if (!shouldReviveVpn(proxyMode, VelaVpnService.wasDesiredRunning(appCtx)) { VpnService.prepare(appCtx) == null }) {
            VelaLifecycleLog.recovery("vpn", "alarm", "skipped_not_desired_or_not_authorized")
            cancelVpnRevive(appCtx)
            return
        }
        if (VelaVpnService.isRunning.value) {
            VelaVpnService.activeNotificationRefreshIfRunning(appCtx)
            return
        }
        val vpnIntent = Intent(appCtx, VelaVpnService::class.java)
            .setAction(VelaVpnService.ACTION_START)
            .putExtra(VelaLifecycleLog.EXTRA_START_SOURCE, "alarm")
        try {
            ContextCompat.startForegroundService(appCtx, vpnIntent)
        } catch (t: Throwable) {
            VelaLifecycleLog.recovery("vpn", "alarm", "start_rejected_${t.javaClass.simpleName}")
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && t is ForegroundServiceStartNotAllowedException) {
                VelaNative.appendHostLog("keepalive", "VPN FGS start disallowed in background")
            } else {
                VelaNative.appendHostLog("keepalive", "VPN FGS start failed: ${t.javaClass.simpleName}")
            }
        }
    }

    companion object {
        private val receiverScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        const val ACTION_REVIVE_PROXY = "app.velamirel.client.action.REVIVE_PROXY"
        const val ACTION_REVIVE_VPN = "app.velamirel.client.action.REVIVE_VPN"
        const val DEFAULT_HEARTBEAT_INTERVAL_MS = 150_000L
        const val TASK_REMOVED_REVIVE_DELAY_MS = 1_500L

        private const val REQ_CODE_PROXY_HEARTBEAT = 4101
        private const val REQ_CODE_VPN_REVIVE = 4102
        private const val WAKE_LOCK_TIMEOUT_MS = 5_000L

        fun buildReviveProxyPendingIntent(context: Context): PendingIntent =
            PendingIntent.getBroadcast(
                context.applicationContext,
                REQ_CODE_PROXY_HEARTBEAT,
                Intent(context.applicationContext, VelaKeepAliveReceiver::class.java)
                    .setAction(ACTION_REVIVE_PROXY),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )

        fun buildReviveVpnPendingIntent(context: Context): PendingIntent =
            PendingIntent.getBroadcast(
                context.applicationContext,
                REQ_CODE_VPN_REVIVE,
                Intent(context.applicationContext, VelaKeepAliveReceiver::class.java)
                    .setAction(ACTION_REVIVE_VPN),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )

        fun scheduleProxyHeartbeat(
            context: Context,
            delayMs: Long = DEFAULT_HEARTBEAT_INTERVAL_MS,
        ) {
            val appCtx = context.applicationContext
            val am = appCtx.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
            val pi = buildReviveProxyPendingIntent(appCtx)
            val triggerAt = SystemClock.elapsedRealtime() + delayMs.coerceAtLeast(1_000L)
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi)
                } else {
                    am.set(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi)
                }
            }
        }

        fun cancelProxyHeartbeat(context: Context) {
            val appCtx = context.applicationContext
            val am = appCtx.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
            val pi = PendingIntent.getBroadcast(
                appCtx,
                REQ_CODE_PROXY_HEARTBEAT,
                Intent(appCtx, VelaKeepAliveReceiver::class.java).setAction(ACTION_REVIVE_PROXY),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_NO_CREATE,
            ) ?: return
            runCatching { am.cancel(pi) }
            runCatching { pi.cancel() }
        }

        fun scheduleVpnRevive(
            context: Context,
            delayMs: Long = TASK_REMOVED_REVIVE_DELAY_MS,
        ) {
            val appCtx = context.applicationContext
            val am = appCtx.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
            val pi = buildReviveVpnPendingIntent(appCtx)
            val triggerAt = SystemClock.elapsedRealtime() + delayMs.coerceAtLeast(1_000L)
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi)
                } else {
                    am.set(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi)
                }
            }
        }

        fun cancelVpnRevive(context: Context) {
            val appCtx = context.applicationContext
            val am = appCtx.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
            val pi = PendingIntent.getBroadcast(
                appCtx,
                REQ_CODE_VPN_REVIVE,
                Intent(appCtx, VelaKeepAliveReceiver::class.java).setAction(ACTION_REVIVE_VPN),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_NO_CREATE,
            ) ?: return
            runCatching { am.cancel(pi) }
            runCatching { pi.cancel() }
        }
    }
}
