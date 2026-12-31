package app.velamirel.client.vpn

import android.annotation.SuppressLint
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
import app.velamirel.client.core.PrimaryControl
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.ui.MainActivity
import app.velamirel.client.ui.XrayStatus
import app.velamirel.client.warp.VelaWarpController
import app.velamirel.xraylab.LiveState
import app.velamirel.xraylab.XrayEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

/** isRunning is set before TUN initialization, so the VPN can be stopped while it is starting. */
internal data class QuickTileStatus(
    val control: PrimaryControl,
    val runtimeMode: TunnelRoutingMode?,
    val hybridActive: Boolean = false,
    val xrayHealth: LiveState = LiveState.IDLE,
) {
    private val xrayStatus = XrayStatus.resolve(control, xrayHealth)
    val starting: Boolean get() = control == PrimaryControl.XRAY_STARTING ||
        (control == PrimaryControl.VPN_ON && runtimeMode == null)
    val active: Boolean get() = if (control.xray) xrayStatus == XrayStatus.VERIFIED else control.active && !starting
    // The switch reflects the session that a tap stops. Its subtitle describes reachability.
    val switchOn: Boolean get() = control.active && control != PrimaryControl.XRAY_STOPPING
    val showStopAction: Boolean get() = control == PrimaryControl.XRAY_ON || control == PrimaryControl.XRAY_STARTING
    val xrayLabel: Int? get() = when (xrayStatus) {
        XrayStatus.VERIFIED -> if (hybridActive) R.string.home_xray_hybrid else R.string.home_xray_mode
        else -> xrayStatus?.label
    }
}

@RequiresApi(Build.VERSION_CODES.N)
class VelaQuickTileService : TileService() {
    private var listening: Job? = null
    private var showingXray = false

    override fun onStartListening() {
        super.onStartListening()
        VelaSettingsStore.load(applicationContext)
        listening?.cancel()
        listening = CoroutineScope(Dispatchers.Main.immediate).launch {
            val xray = combine(XrayEngine.state, XrayEngine.hybridActive, XrayEngine.health) { state, hybrid, health ->
                Triple(state, hybrid, health)
            }
            combine(
                VelaSettingsStore.state.map { it.vpnMode }.distinctUntilChanged(),
                VelaVpnService.isRunning,
                VelaDpiProxyController.state.map { it.running }.distinctUntilChanged(),
                VelaWarpController.state.map { it.runtimeMode }.distinctUntilChanged(),
                xray,
            ) { mode, vpn, socks, runtime, (state, hybrid, health) ->
                QuickTileStatus(PrimaryControl.resolve(mode, vpn, socks, state), runtime, hybrid, health)
            }.distinctUntilChanged().collect { updateTileState(it) }
        }
    }

    override fun onStopListening() {
        listening?.cancel()
        listening = null
        super.onStopListening()
    }

    override fun onDestroy() {
        listening?.cancel()
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        val appCtx = applicationContext
        val tuning = VelaSettingsStore.load(appCtx)

        val control = PrimaryControl.resolve(
            tuning.vpnMode, VelaVpnService.isRunning.value, VelaDpiProxyController.state.value.running, XrayEngine.state.value,
        )
        // A stop tap must never start another service if Xray finished just before the click.
        if (showingXray || control.xray) {
            XrayEngine.stop()
            return
        }
        if (control.socks) {
            VelaDpiProxyController.toggleStandalone(appCtx)
            return
        }

        if (control.active) {
            val stopIntent = Intent(this, VelaVpnService::class.java).apply {
                action = VelaVpnService.ACTION_STOP
            }
            runCatching { startService(stopIntent) }
                .onFailure { VelaLifecycleLog.recovery("vpn", "tile", "stop_rejected_${it.javaClass.simpleName}") }
            return
        }

        TileLaunch.request(
            needsPermission = { VpnService.prepare(this) != null },
            start = {
                val startIntent = Intent(this, VelaVpnService::class.java).apply {
                    action = VelaVpnService.ACTION_START
                    putExtra(VelaLifecycleLog.EXTRA_START_SOURCE, "tile")
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(startIntent) != null
                else startService(startIntent) != null
            },
            logFailure = { VelaLifecycleLog.recovery("vpn", "tile", it) },
        )?.let(::openMain)
    }

    private fun openMain(reason: String) {
        val activityIntent = Intent(this, MainActivity::class.java).apply {
            action = reason
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = PendingIntent.getActivity(
                    this,
                    0,
                    activityIntent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
                startActivityAndCollapse(pi)
            } else {
                openSettingsFromLegacyTile(activityIntent)
            }
        }.onFailure {
            VelaLifecycleLog.recovery("vpn", "tile", "open_failed_${it.javaClass.simpleName}")
            val hint = if (reason == TileLaunch.NEED_PERMISSION) R.string.tile_permission_hint else R.string.tile_start_failed
            android.widget.Toast.makeText(applicationContext, hint, android.widget.Toast.LENGTH_LONG).show()
        }
    }

    // The PendingIntent overload is available only on Android 14 and later.
    @SuppressLint("StartActivityAndCollapseDeprecated")
    @Suppress("DEPRECATION")
    private fun openSettingsFromLegacyTile(intent: Intent) {
        startActivityAndCollapse(intent)
    }

    private fun updateTileState(status: QuickTileStatus) {
        val tile = qsTile ?: return
        showingXray = status.control.xray
        tile.state = if (status.switchOn) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        val xrayLabel = status.xrayLabel?.let { getString(it) }
        tile.label = when {
            xrayLabel == null -> getString(R.string.tile_vela_label)
            !status.showStopAction -> xrayLabel
            Build.VERSION.SDK_INT < Build.VERSION_CODES.Q -> getString(R.string.tile_legacy_xray_stop, xrayLabel)
            else -> getString(R.string.tile_stop_xray)
        }
        tile.contentDescription = when {
            xrayLabel == null -> null
            !status.showStopAction -> xrayLabel
            else -> getString(R.string.home_xray_tile_stop, xrayLabel)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val mode = status.runtimeMode
            tile.subtitle = when {
                xrayLabel != null -> xrayLabel.takeIf { status.showStopAction }
                status.starting -> getString(R.string.status_vpn_starting)
                !status.active -> getString(R.string.state_off)
                status.control.socks -> getString(R.string.vpn_mode_proxy)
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
