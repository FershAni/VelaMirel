package app.velamirel.client.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.tg.VelaTelegramProxyController

class VelaBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED &&
            action != Intent.ACTION_MY_PACKAGE_REPLACED
        ) {
            return
        }
        val appCtx = context.applicationContext
        val tuning = VelaSettingsStore.load(appCtx)
        if (tuning.vpnMode == "proxy") {
            val shouldStartDpi = tuning.autostartOnBoot || VelaDpiProxyController.wasDesiredRunning(appCtx)
            if (shouldStartDpi) {
                VelaDpiProxyController.startIfNotRunning(appCtx)
            }
            if (tuning.tgAutostart || VelaTelegramProxyController.wasDesiredRunning(appCtx)) {
                VelaTelegramProxyController.startIfNotRunning(appCtx)
            }
            VelaProxyForegroundService.sync(appCtx)
            return
        }
        val shouldStartVpn = (tuning.autostartOnBoot || VelaVpnService.wasDesiredRunning(appCtx)) &&
            VpnService.prepare(appCtx) == null
        if (shouldStartVpn) {
            val startIntent = Intent(appCtx, VelaVpnService::class.java).apply {
                this.action = VelaVpnService.ACTION_START
            }
            runCatching { ContextCompat.startForegroundService(appCtx, startIntent) }
        }
        if (tuning.tgAutostart || VelaTelegramProxyController.wasDesiredRunning(appCtx)) {
            VelaTelegramProxyController.startIfNotRunning(appCtx)
            VelaProxyForegroundService.sync(appCtx)
        }
    }
}
