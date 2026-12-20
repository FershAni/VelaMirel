package app.velamirel.client.vpn

import android.app.PendingIntent
import android.app.StatusBarManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat
import app.velamirel.client.R
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.tg.VelaTelegramProxyController
import app.velamirel.client.ui.MainActivity
import app.velamirel.client.warp.VelaWarpController

@RequiresApi(Build.VERSION_CODES.N)
class VelaQuickTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        syncTileUi()
    }

    override fun onClick() {
        super.onClick()
        val appCtx = applicationContext
        val tuning = VelaSettingsStore.load(appCtx)

        if (tuning.vpnMode == "proxy") {
            val dpiActive = VelaDpiProxyController.state.value.running
            val tgActive = VelaTelegramProxyController.state.value.running
            val proxyActive = dpiActive || tgActive
            if (VelaVpnService.isRunning.value) {
                runCatching {
                    startService(Intent(this, VelaVpnService::class.java).setAction(VelaVpnService.ACTION_STOP))
                }
            }
            if (!dpiActive && tgActive) {
                VelaTelegramProxyController.stopIfRunning(appCtx)
            } else {
                VelaDpiProxyController.toggleStandalone(appCtx)
            }
            if (proxyActive) {
                updateTileState(active = false)
            }
            return
        }

        val running = VelaVpnService.isRunning.value
        if (running) {
            val stopIntent = Intent(this, VelaVpnService::class.java).apply {
                action = VelaVpnService.ACTION_STOP
            }
            runCatching { startService(stopIntent) }
            updateTileState(active = false)
            return
        }

        if (VpnService.prepare(this) == null) {
            val startIntent = Intent(this, VelaVpnService::class.java).apply {
                action = VelaVpnService.ACTION_START
            }
            val started = runCatching {
                ContextCompat.startForegroundService(this, startIntent)
                true
            }.getOrDefault(false)
            updateTileState(active = started)
        } else {
            val activityIntent = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = PendingIntent.getActivity(
                    this,
                    0,
                    activityIntent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
                runCatching { startActivityAndCollapse(pi) }
            } else {
                @Suppress("DEPRECATION")
                runCatching { startActivityAndCollapse(activityIntent) }
            }
        }
    }

    private fun syncTileUi() {
        val tuning = VelaSettingsStore.load(applicationContext)
        val active = if (tuning.vpnMode == "proxy") {
            VelaDpiProxyController.state.value.running || VelaTelegramProxyController.state.value.running
        } else {
            VelaVpnService.isRunning.value
        }
        updateTileState(active = active)
    }

    private fun updateTileState(active: Boolean) {
        val tile = qsTile ?: return
        val tuning = VelaSettingsStore.load(applicationContext)
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = getString(R.string.tile_vela_label)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val mode = VelaWarpController.loadSavedState(applicationContext)
            tile.subtitle = when {
                !active -> getString(R.string.state_off)
                tuning.vpnMode == "proxy" -> getString(R.string.vpn_mode_proxy)
                mode == TunnelRoutingMode.DPI_ONLY -> getString(R.string.mode_short_dpi)
                mode == TunnelRoutingMode.FULL_WARP_AWG -> getString(R.string.mode_short_awg)
                mode == TunnelRoutingMode.FULL_WARP_MASQUE -> getString(R.string.mode_short_masque)
                else -> getString(R.string.mode_short_hybrid)
            }
        }
        runCatching { tile.updateTile() }
    }

    companion object {
        fun requestSync(context: Context) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                runCatching {
                    requestListeningState(
                        context.applicationContext,
                        ComponentName(context.applicationContext, VelaQuickTileService::class.java),
                    )
                }
            }
        }

        fun requestAddTilePrompt(context: Context): Boolean {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                return false
            }
            val appCtx = context.applicationContext
            val sbm = appCtx.getSystemService(StatusBarManager::class.java) ?: return false
            return runCatching {
                sbm.requestAddTileService(
                    ComponentName(appCtx, VelaQuickTileService::class.java),
                    appCtx.getString(R.string.tile_vela_label),
                    Icon.createWithResource(appCtx, R.drawable.ic_vela_notification),
                    ContextCompat.getMainExecutor(appCtx),
                ) { _ -> }
                true
            }.getOrDefault(false)
        }
    }
}
