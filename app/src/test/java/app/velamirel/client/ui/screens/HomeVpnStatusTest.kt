package app.velamirel.client.ui.screens

import app.velamirel.client.R
import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.core.AutopilotStatusSnapshot
import app.velamirel.client.core.AwgTrafficState
import app.velamirel.client.core.MasqueStatusSnapshot
import app.velamirel.client.core.PrimaryControl
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.warp.WarpUiState
import org.junit.Assert.assertEquals
import org.junit.Test

class HomeVpnStatusTest {
    @Test
    fun previousMasqueTelemetryDoesNotMarkNewAwgModeConnected() {
        val switching = WarpUiState(
            mode = TunnelRoutingMode.FULL_WARP_AWG,
            runtimeMode = TunnelRoutingMode.FULL_WARP_MASQUE,
            awgConnected = true,
        )
        assertEquals(HomeVpnStatus.AWG_CONNECTING, resolveHomeVpnStatus(switching))
        assertEquals(
            HomeVpnStatus.AWG_CONNECTED,
            resolveHomeVpnStatus(switching.copy(runtimeMode = TunnelRoutingMode.FULL_WARP_AWG)),
        )
    }

    @Test
    fun masqueStatusTracksTransportAndConnectionPhase() {
        val connected = WarpUiState(
            mode = TunnelRoutingMode.FULL_WARP_MASQUE,
            runtimeMode = TunnelRoutingMode.FULL_WARP_MASQUE,
            masqueStatus = MasqueStatusSnapshot(phase = "connected", transport = "http3"),
        )
        assertEquals(HomeVpnStatus.MASQUE_HTTP3, resolveHomeVpnStatus(connected))
        assertEquals(
            HomeVpnStatus.MASQUE_HTTP2,
            resolveHomeVpnStatus(
                connected.copy(masqueStatus = MasqueStatusSnapshot(phase = "connected", transport = "http2")),
            ),
        )
        assertEquals(
            HomeVpnStatus.MASQUE_RECONNECTING,
            resolveHomeVpnStatus(connected.copy(masqueStatus = MasqueStatusSnapshot(phase = "reconnecting"))),
        )
        assertEquals(
            HomeVpnStatus.MASQUE_UNAVAILABLE,
            resolveHomeVpnStatus(connected.copy(masqueStatus = MasqueStatusSnapshot(phase = "error"))),
        )
    }

    @Test
    fun hybridCanBeActiveWhileItsAwgPathIsNotConnected() {
        val state = WarpUiState(mode = TunnelRoutingMode.HYBRID_WARP_SPLIT)
        assertEquals(HomeVpnStatus.STARTING, resolveHomeVpnStatus(state))
        assertEquals(
            HomeVpnStatus.ACTIVE,
            resolveHomeVpnStatus(state.copy(runtimeMode = TunnelRoutingMode.HYBRID_WARP_SPLIT)),
        )
    }

    @Test
    fun losingThePhysicalNetworkOverridesAllTransportStatesEvenWithoutAutopilot() {
        val disabled = AutopilotUiState(enabled = false)
        TunnelRoutingMode.entries.forEach { mode ->
            val vpn = WarpUiState(mode = mode, runtimeMode = mode, awgConnected = true,
                masqueStatus = MasqueStatusSnapshot(phase = "connected", transport = "http2"))
            val lost = resolveHomeVpnStatus(vpn, physicalAvailable = false, autopilot = disabled)
            assertEquals(HomeVpnStatus.NO_NETWORK, lost)
            assertEquals(true, lost.warning)
            assertEquals(false, lost.showTraffic)
        }
    }

    @Test
    fun physicalReturnSupersedesCachedOfflineButNeverConfirmsInternetAccess() {
        val vpn = WarpUiState(runtimeMode = TunnelRoutingMode.HYBRID_WARP_SPLIT)
        val stale = AutopilotUiState(snapshot = AutopilotStatusSnapshot(state = "offline"))
        assertEquals(HomeVpnStatus.NO_INTERNET, resolveHomeVpnStatus(vpn, null, stale))
        assertEquals(HomeVpnStatus.ACTIVE, resolveHomeVpnStatus(vpn, null, stale.copy(enabled = false)))
        val returned = resolveHomeVpnStatus(vpn, true, stale)
        assertEquals(HomeVpnStatus.ACTIVE, returned)
        assertEquals(R.string.status_pill_connected, returned.label)
        assertEquals(R.string.home_network_back, returned.detailMessage(networkRestored = true))
        assertEquals(R.string.home_not_checked, returned.detailMessage(networkRestored = false))
    }

    @Test
    fun duringModeChangeOldCountersAndNewTransportSuccessAreHidden() {
        val switching = WarpUiState(mode = TunnelRoutingMode.HYBRID_WARP_SPLIT,
            runtimeMode = TunnelRoutingMode.DPI_ONLY)
        assertEquals(false, resolveHomeVpnStatus(switching).showTraffic)
        assertEquals(null, HomeVpnStatus.MASQUE_UNAVAILABLE.detailMessage(networkRestored = true))
        assertEquals(R.string.home_vpn_still_on, HomeVpnStatus.NO_NETWORK.detailMessage(networkRestored = true))
    }

    @Test
    fun standaloneSocksDoesNotReplaceTheVpnButtonAndHasItsOwnStatus() {
        assertEquals(R.string.status_pill_idle, homeControlTitle(PrimaryControl.VPN_OFF, null, false))
        assertEquals(R.string.home_socks_running, homeControlTitle(PrimaryControl.SOCKS_ON, null, false))
        assertEquals(R.string.status_socks_off, homeControlTitle(PrimaryControl.SOCKS_OFF, null, false))
        assertEquals(R.string.home_no_network, homeControlTitle(PrimaryControl.VPN_ON, HomeVpnStatus.NO_NETWORK, false))
        assertEquals(R.string.home_xray_hybrid, homeControlTitle(PrimaryControl.XRAY_ON, null, true))
    }

    @Test fun anAwgHandshakeCannotHideUnansweredTcp() {
        val state = WarpUiState(mode = TunnelRoutingMode.FULL_WARP_AWG, runtimeMode = TunnelRoutingMode.FULL_WARP_AWG,
            awgConnected = true, awgTraffic = AwgTrafficState.STALLED)
        assertEquals(true, resolveHomeVpnStatus(state, true).warning)
        assertEquals(true, resolveHomeVpnStatus(state.copy(awgTraffic = AwgTrafficState.NO_RX), true).warning)
        assertEquals(HomeVpnStatus.NO_NETWORK, resolveHomeVpnStatus(state, false))
        assertEquals(HomeVpnStatus.AWG_CONNECTING, resolveHomeVpnStatus(state.copy(runtimeMode = null), true))
        assertEquals(false, resolveHomeVpnStatus(state.copy(awgTraffic = AwgTrafficState.DATA_AFTER_STALL), true).warning)
    }

    @Test fun detailsSeparateRecentTrafficAndDnsFailureFromConnectionStatus() {
        val awg = WarpUiState(mode = TunnelRoutingMode.FULL_WARP_AWG,
            runtimeMode = TunnelRoutingMode.FULL_WARP_AWG, awgConnected = true)
        fun detail(state: WarpUiState) = resolveHomeVpnStatus(state, true).connectionDetail(state, false)
        assertEquals(R.string.home_awg_waiting, detail(awg))
        assertEquals(R.string.home_awg_received, detail(awg.copy(awgTraffic = AwgTrafficState.TCP_DATA)))
        assertEquals(R.string.home_awg_stalled, detail(awg.copy(awgTraffic = AwgTrafficState.STALLED)))
        assertEquals(R.string.home_awg_recovered, detail(awg.copy(awgTraffic = AwgTrafficState.DATA_AFTER_STALL)))
        val masque = WarpUiState(mode = TunnelRoutingMode.FULL_WARP_MASQUE,
            runtimeMode = TunnelRoutingMode.FULL_WARP_MASQUE,
            masqueStatus = MasqueStatusSnapshot(phase = "error", errorCode = "TUN_DNS_BRIDGE_STOPPED"))
        assertEquals(R.string.home_masque_dns, detail(masque))
    }
}
