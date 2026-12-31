package app.velamirel.client.vpn

import app.velamirel.client.R
import app.velamirel.client.core.MasqueStatusSnapshot
import app.velamirel.client.core.PrimaryControl
import app.velamirel.client.core.AwgTrafficState
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.warp.WarpUiState
import app.velamirel.xraylab.LiveState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ServiceNoticeTest {
    @Test fun tileOpensGuidanceOnceInsteadOfStartingWithoutConsentOrRetryingARejection() {
        var starts = 0
        val failures = mutableListOf<String>()
        val start = { starts++; true }
        val log = { reason: String -> failures += reason }
        assertEquals(TileLaunch.NEED_PERMISSION, TileLaunch.request({ true }, start, log))
        assertEquals(TileLaunch.START_FAILED, TileLaunch.request({ throw SecurityException() }, start, log))
        assertEquals(0, starts)
        assertNull(TileLaunch.request({ false }, start, log))
        assertEquals(1, starts)
        assertEquals(TileLaunch.START_FAILED, TileLaunch.request({ false }, { starts++; error("denied") }, log))
        assertEquals(2, starts)
        assertEquals(TileLaunch.START_FAILED, TileLaunch.request({ false }, { false }, log))
        assertEquals(listOf("prepare_failed_SecurityException", "start_rejected_IllegalStateException",
            "start_rejected_missing_service"), failures)
    }

    @Test fun startupDoesNotReusePreviousOrSelectedMode() {
        val previous = WarpUiState(mode = TunnelRoutingMode.FULL_WARP_AWG, runtimeMode = TunnelRoutingMode.DPI_ONLY)
        val starting = VpnNotice(pending = R.string.status_vpn_starting)
        assertEquals(starting, vpnNotice(false, previous))
        assertEquals(starting, vpnNotice(true, previous.copy(runtimeMode = null)))
        assertEquals(VpnNotice(R.string.mode_short_dpi), vpnNotice(true, previous))
        assertEquals(
            VpnNotice(R.string.mode_short_hybrid),
            vpnNotice(true, previous.copy(runtimeMode = TunnelRoutingMode.HYBRID_WARP_SPLIT)),
        )
    }

    @Test fun awgAndMasqueReportTheirTransportPhaseBeforeAnyCounters() {
        val awg = WarpUiState(runtimeMode = TunnelRoutingMode.FULL_WARP_AWG)
        assertEquals(R.string.status_awg_connecting, vpnNotice(true, awg).pending)
        assertEquals(VpnNotice(R.string.mode_short_awg), vpnNotice(true, awg.copy(awgConnected = true)))
        val masque = WarpUiState(runtimeMode = TunnelRoutingMode.FULL_WARP_MASQUE, awgConnected = true)
        assertEquals(R.string.status_masque_connecting, vpnNotice(true, masque).pending)
        fun phase(value: String) = vpnNotice(true, masque.copy(masqueStatus = MasqueStatusSnapshot(phase = value)))
        assertEquals(R.string.status_masque_reconnecting, phase("reconnecting").pending)
        assertEquals(R.string.status_masque_unavailable, phase("error").pending)
        assertEquals(R.string.status_masque_unavailable, phase("disconnected").pending)
        assertEquals(VpnNotice(R.string.mode_short_masque), phase("connected"))
    }

    @Test fun lostPhysicalNetworkDoesNotImplyVpnStoppedOrConnected() {
        val running = WarpUiState(runtimeMode = TunnelRoutingMode.FULL_WARP_AWG, awgConnected = true)
        assertEquals(R.string.notice_offline, vpnNotice(true, running, false).pending)
        assertEquals(R.string.notice_offline_waiting, vpnNotice(true, WarpUiState(), false).pending)
        assertNull(vpnNotice(true, running, true).pending)
        assertEquals(R.string.status_awg_connecting, vpnNotice(true, running.copy(awgConnected = false), true).pending)
        assertEquals(R.string.status_vpn_starting, vpnNotice(false, running, false).pending)
    }

    @Test fun xraySessionSwitchAndCheckResultAreIndependent() {
        for (health in LiveState.entries) {
            val running = QuickTileStatus(PrimaryControl.XRAY_ON, runtimeMode = null, xrayHealth = health)
            assertTrue(running.switchOn)
            assertTrue(running.showStopAction)
            assertTrue(running.copy(control = PrimaryControl.XRAY_STARTING).switchOn)
            assertTrue(running.copy(control = PrimaryControl.VPN_ON, runtimeMode = null).switchOn)
            assertEquals(health == LiveState.VERIFIED, running.active)
            val stopping = running.copy(control = PrimaryControl.XRAY_STOPPING)
            assertFalse(stopping.switchOn)
            assertFalse(stopping.showStopAction)
            assertFalse(running.copy(control = PrimaryControl.VPN_OFF).switchOn)
        }
    }

    @Test fun stoppingTheProxyServiceNamesAllAffectedListeners() {
        assertEquals(R.string.notice_stop_both, proxyStopLabel(socks = true, telegram = true))
        assertEquals(R.string.notice_stop_socks, proxyStopLabel(socks = true, telegram = false))
        assertEquals(R.string.notice_stop_telegram, proxyStopLabel(socks = false, telegram = true))
        assertEquals(R.string.notice_stop_proxies, proxyStopLabel(socks = false, telegram = false))
    }

    @Test fun stalledAwgTakesPrecedenceOverHandshakeButNotOverOffline() {
        val state = WarpUiState(runtimeMode = TunnelRoutingMode.FULL_WARP_AWG,
            awgConnected = true, awgTraffic = AwgTrafficState.STALLED)
        assertEquals(R.string.home_awg_limited, vpnNotice(true, state, true).pending)
        assertEquals(R.string.notice_offline, vpnNotice(true, state, false).pending)
        assertEquals(null, vpnNotice(true, state.copy(awgTraffic = AwgTrafficState.TCP_DATA), true).pending)
    }
}
