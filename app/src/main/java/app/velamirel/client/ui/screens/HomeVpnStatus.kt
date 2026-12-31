package app.velamirel.client.ui.screens

import androidx.annotation.StringRes
import app.velamirel.client.R
import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.core.AwgTrafficState
import app.velamirel.client.core.PrimaryControl
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.warp.WarpUiState

internal enum class HomeVpnStatus(
    @param:StringRes val label: Int,
    val pending: Boolean = false,
    val warning: Boolean = false,
) {
    NO_NETWORK(R.string.home_no_network, warning = true),
    NO_INTERNET(R.string.home_no_internet, warning = true),
    STARTING(R.string.status_vpn_starting, pending = true),
    ACTIVE(R.string.status_pill_connected),
    AWG_CONNECTING(R.string.status_awg_connecting, pending = true),
    AWG_CONNECTED(R.string.status_awg_connected),
    AWG_NO_REPLY(R.string.home_awg_limited, warning = true),
    MASQUE_CONNECTING(R.string.status_masque_connecting, pending = true),
    MASQUE_RECONNECTING(R.string.status_masque_reconnecting, pending = true),
    MASQUE_UNAVAILABLE(R.string.status_masque_unavailable, warning = true),
    MASQUE_CONNECTED(R.string.status_masque_connected),
    MASQUE_HTTP3(R.string.status_masque_http3),
    MASQUE_HTTP2(R.string.status_masque_http2);

    val showTraffic: Boolean get() = !pending && !warning

    @StringRes
    fun detailMessage(networkRestored: Boolean): Int? = when {
        this == NO_NETWORK || this == NO_INTERNET -> R.string.home_vpn_still_on
        this == AWG_NO_REPLY -> R.string.home_awg_stalled
        pending || warning -> null
        networkRestored -> R.string.home_network_back
        else -> R.string.home_not_checked
    }
}

// A cached offline diagnosis is a fallback only while the physical tracker is unavailable.
internal fun homeLinkLost(physicalAvailable: Boolean?, autopilot: AutopilotUiState?): Boolean =
    physicalAvailable == false ||
        (physicalAvailable == null && autopilot?.enabled == true && autopilot.snapshot.state == "offline")

@StringRes
internal fun homeControlTitle(control: PrimaryControl, status: HomeVpnStatus?, hybrid: Boolean): Int = when (control) {
    PrimaryControl.VPN_OFF -> R.string.status_pill_idle
    PrimaryControl.VPN_ON -> status?.label ?: R.string.status_vpn_starting
    PrimaryControl.SOCKS_OFF -> R.string.status_socks_off
    PrimaryControl.SOCKS_ON -> R.string.home_socks_running
    PrimaryControl.XRAY_STARTING, PrimaryControl.XRAY_ON, PrimaryControl.XRAY_STOPPING ->
        if (hybrid) R.string.home_xray_hybrid else R.string.home_xray_mode
}

internal fun resolveHomeVpnStatus(
    warpState: WarpUiState,
    physicalAvailable: Boolean? = null,
    autopilot: AutopilotUiState? = null,
): HomeVpnStatus {
    if (homeLinkLost(physicalAvailable, autopilot)) {
        return if (physicalAvailable == false) HomeVpnStatus.NO_NETWORK else HomeVpnStatus.NO_INTERNET
    }
    val sameMode = warpState.runtimeMode == warpState.mode
    return when (warpState.mode) {
        TunnelRoutingMode.FULL_WARP_AWG -> when {
            !sameMode -> HomeVpnStatus.AWG_CONNECTING
            warpState.awgUnanswered ->
                HomeVpnStatus.AWG_NO_REPLY
            warpState.awgConnected -> HomeVpnStatus.AWG_CONNECTED
            else -> HomeVpnStatus.AWG_CONNECTING
        }
        TunnelRoutingMode.FULL_WARP_MASQUE -> {
            val masque = warpState.masqueStatus?.takeIf { sameMode }
            when (masque?.phase) {
                "connected" -> when (masque.transport) {
                    "http3" -> HomeVpnStatus.MASQUE_HTTP3
                    "http2" -> HomeVpnStatus.MASQUE_HTTP2
                    else -> HomeVpnStatus.MASQUE_CONNECTED
                }
                "reconnecting" -> HomeVpnStatus.MASQUE_RECONNECTING
                "disconnected", "error" -> HomeVpnStatus.MASQUE_UNAVAILABLE
                else -> HomeVpnStatus.MASQUE_CONNECTING
            }
        }
        TunnelRoutingMode.DPI_ONLY, TunnelRoutingMode.HYBRID_WARP_SPLIT ->
            if (sameMode) HomeVpnStatus.ACTIVE else HomeVpnStatus.STARTING
    }
}

/** This is evidence from the current tunnel. Neither a handshake nor a byte counter proves internet access. */
@StringRes
internal fun HomeVpnStatus.connectionDetail(warp: WarpUiState, restored: Boolean): Int? = when {
    this == HomeVpnStatus.AWG_CONNECTED -> when (warp.awgTraffic) {
        AwgTrafficState.DATA_AFTER_STALL -> R.string.home_awg_recovered
        AwgTrafficState.TCP_DATA -> R.string.home_awg_received
        else -> if (restored) R.string.home_network_back else R.string.home_awg_waiting
    }
    this == HomeVpnStatus.MASQUE_UNAVAILABLE && warp.masqueStatus?.errorCode == "TUN_DNS_BRIDGE_STOPPED" ->
        R.string.home_masque_dns
    else -> detailMessage(restored)
}
