package app.velamirel.client.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import app.velamirel.client.core.VelaNative
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.tg.VelaTelegramProxyController
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

internal fun shouldStartVpnOnBroadcast(
    bootCompleted: Boolean,
    autostartOnBoot: Boolean,
    desired: Boolean,
): Boolean = desired || (bootCompleted && autostartOnBoot)

class VelaBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        val bootCompleted = action == Intent.ACTION_BOOT_COMPLETED
        if (!bootCompleted && action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val appCtx = context.applicationContext
        VelaNative.initLogFile(appCtx)
        val source = if (bootCompleted) "boot" else "package_updated"
        val tuning = VelaSettingsStore.load(appCtx)
        if (tuning.vpnMode == "proxy") {
            if (!VelaVpnService.isRunning.value && VelaVpnService.wasDesiredRunning(appCtx)) {
                VelaKeepAliveReceiver.cancelVpnRevive(appCtx)
                VelaVpnService.setDesiredRunning(appCtx, false)
            }
            val startup = tuning.bootProxyActions(
                vpnActive = VelaVpnService.isRunning.value,
                socksRequested = VelaDpiProxyController.wasDesiredRunning(appCtx),
                telegramRequested = VelaTelegramProxyController.wasDesiredRunning(appCtx),
            )
            startProxies(appCtx, source, startup.startSocks, startup.startTelegram)
            return
        }
        val vpnRequested = shouldStartVpnOnBroadcast(
            bootCompleted = bootCompleted,
            autostartOnBoot = tuning.autostartOnBoot,
            desired = VelaVpnService.wasDesiredRunning(appCtx),
        )
        if (vpnRequested) {
            if (VpnService.prepare(appCtx) == null) {
                val startIntent = Intent(appCtx, VelaVpnService::class.java)
                    .setAction(VelaVpnService.ACTION_START)
                    .putExtra(VelaLifecycleLog.EXTRA_START_SOURCE, source)
                runCatching { ContextCompat.startForegroundService(appCtx, startIntent) }
                    .onFailure {
                        VelaLifecycleLog.recovery("vpn", source, "start_rejected_${it.javaClass.simpleName}")
                    }
            } else {
                VelaLifecycleLog.recovery("vpn", source, "skipped_not_authorized")
            }
        }
        if (tuning.tgAutostart || VelaTelegramProxyController.wasDesiredRunning(appCtx)) {
            startProxies(appCtx, source, socks = false, telegram = true)
        }
    }

    private fun startProxies(appCtx: Context, source: String, socks: Boolean, telegram: Boolean) {
        if (!socks && !telegram) {
            VelaProxyForegroundService.sync(appCtx)
            return
        }
        // The first successful bind publishes the desired flag and requests foreground
        // ownership. Keep the broadcast alive until those IO jobs have actually run.
        val result = goAsync()
        CoroutineScope(Dispatchers.Main.immediate).launch {
            try {
                val jobs = listOfNotNull(
                    if (socks) VelaDpiProxyController.startIfNotRunning(appCtx, fromBoot = true) else null,
                    if (telegram) VelaTelegramProxyController.startIfNotRunning(appCtx, source, fromBoot = true) else null,
                )
                if (!bootJobs.await(jobs)) {
                    VelaLifecycleLog.recovery("proxy_service", source, "boot_start_timeout")
                }
            } finally {
                result.finish()
            }
        }
    }

    companion object {
        private val bootJobs = BootProxyJobs()
        internal fun cancelProxyStartup() = bootJobs.cancel()
    }
}
