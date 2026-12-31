package app.velamirel.client.core

import app.velamirel.xraylab.LabState

/** The home button and Quick Settings tile must describe the same running service. */
internal enum class PrimaryControl(val active: Boolean, val socks: Boolean, val xray: Boolean = false) {
    VPN_OFF(false, false), VPN_ON(true, false),
    SOCKS_OFF(false, true), SOCKS_ON(true, true),
    XRAY_STARTING(true, false, true), XRAY_ON(true, false, true), XRAY_STOPPING(true, false, true);

    companion object {
        fun resolve(
            mode: String,
            vpnActive: Boolean,
            socksActive: Boolean,
            labState: LabState = LabState.IDLE,
        ): PrimaryControl = labState.xrayControl ?: when {
            vpnActive -> VPN_ON
            mode != "proxy" -> VPN_OFF
            socksActive -> SOCKS_ON
            else -> SOCKS_OFF
        }
    }
}

// SessionGate releases the VPN slot only at IDLE or ERROR. RUNNING says nothing about reachability.
internal val LabState.xrayControl: PrimaryControl?
    get() = when (this) {
        LabState.STARTING -> PrimaryControl.XRAY_STARTING
        LabState.RUNNING -> PrimaryControl.XRAY_ON
        LabState.STOPPING -> PrimaryControl.XRAY_STOPPING
        LabState.IDLE, LabState.ERROR -> null
    }

internal data class StartupActions(val startVpn: Boolean, val startSocks: Boolean, val startTelegram: Boolean)

internal data class RollbackServices(val stopVpn: Boolean, val stopTelegram: Boolean)

internal fun rollbackServices(snapshot: AutoSetupBackupSnapshot, vpnActiveOrStarting: Boolean) = RollbackServices(
    stopVpn = vpnActiveOrStarting && !snapshot.previousVpnRunning && !snapshot.previousVpnRequested,
    stopTelegram = snapshot.startedTgProxy && !snapshot.previousTgRunning,
)

internal fun startupActions(
    proxyMode: Boolean,
    autoConnect: Boolean,
    vpnActive: Boolean,
    restoreSocks: Boolean,
    restoreTelegram: Boolean,
    syncTelegram: Boolean,
): StartupActions {
    val startSocks = !vpnActive && (restoreSocks || (proxyMode && autoConnect))
    return StartupActions(
        startVpn = !vpnActive && !proxyMode && autoConnect,
        startSocks = startSocks,
        startTelegram = restoreTelegram || (startSocks && proxyMode && syncTelegram),
    )
}
