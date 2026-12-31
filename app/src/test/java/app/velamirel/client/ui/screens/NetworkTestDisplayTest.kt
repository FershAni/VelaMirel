package app.velamirel.client.ui.screens

import android.view.KeyEvent
import app.velamirel.client.R
import app.velamirel.client.core.AwgTrafficState
import app.velamirel.client.core.NetworkTestReport
import app.velamirel.client.core.ProbeChannelStatus
import app.velamirel.client.core.ProbeLink
import app.velamirel.client.core.ProbeTransport
import app.velamirel.client.core.ProbeUnavailable
import app.velamirel.client.core.ProtocolAdvice
import app.velamirel.client.core.ProtocolDiagnostics
import app.velamirel.client.core.ProtocolTrend
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkTestDisplayTest {
    @Test
    fun remoteArrowsScrollWithOverlapAndPageKeysUseActualReportHeight() {
        assertEquals(120, reportScrollDelta(KeyEvent.KEYCODE_DPAD_DOWN, 241))
        assertEquals(-120, reportScrollDelta(KeyEvent.KEYCODE_DPAD_UP, 241))
        assertEquals(241, reportScrollDelta(KeyEvent.KEYCODE_PAGE_DOWN, 241))
        assertEquals(-241, reportScrollDelta(KeyEvent.KEYCODE_PAGE_UP, 241))
        assertEquals(1, reportScrollDelta(KeyEvent.KEYCODE_DPAD_DOWN, 1))
        assertNull(reportScrollDelta(KeyEvent.KEYCODE_DPAD_UP, 0))
    }

    @Test
    fun reportPagingNeverConsumesRemoteActionsOrFooterNavigation() {
        for (code in listOf(
            KeyEvent.KEYCODE_DPAD_LEFT, KeyEvent.KEYCODE_DPAD_RIGHT,
            KeyEvent.KEYCODE_DPAD_CENTER, KeyEvent.KEYCODE_ENTER, KeyEvent.KEYCODE_BACK,
        )) assertNull(reportScrollDelta(code, 240))
    }

    private val wifi = ProbeLink(42L, 3L, ProbeTransport.WIFI)
    private val missed = ProbeChannelStatus(false, 0)
    private val result = NetworkTestReport(wifi, missed, missed, missed, missed, null, "all_blocked")
    private val dnsReply = ProbeChannelStatus(true, 46, "warp_dns_reply")
    private val handshake = ProbeChannelStatus(true, 20, handshakeOnly = true)
    private val diagnostics = ProtocolDiagnostics(
        providerLabel = "",
        persistent = false,
        customAwg = true,
        dpi = ProtocolTrend(1, 2),
        awg = ProtocolTrend(2, 2),
        quic = ProtocolTrend(0, 2),
        http2 = ProtocolTrend(2, 2),
        h2Dns = true,
        awgTraffic = AwgTrafficState.STALLED,
        issueCount = 1,
        awgTrouble = ProtocolTrend(0, 2),
        advice = ProtocolAdvice.TRY_H2,
    )

    @Test fun theFirstFrameMustUseTheLatestLinkAndGeneration() {
        assertSame(result, result.checkedForDisplay(wifi))
        for (next in listOf(wifi.copy(generation = 4), wifi.copy(handle = 88, transport = ProbeTransport.MOBILE))) {
            assertTrue(assertThrows(ProbeUnavailable::class.java) { result.checkedForDisplay(next) }.changed)
        }
    }

    @Test fun lostConnectivityAfterAReportIsShownAsOffline() {
        assertFalse(assertThrows(ProbeUnavailable::class.java) { result.checkedForDisplay(null) }.changed)
    }

    @Test fun aSuccessfulHandshakeDoesNotProveTcpDataOrDisproveAStall() {
        val stalled = result.copy(awg = handshake, http2 = dnsReply, diagnostics = diagnostics)
        assertEquals(R.string.net_advice_try_h2, stalled.adviceForDisplay())
        assertEquals(R.string.net_awg_stalled, AwgTrafficState.STALLED.snapshotLabel())
        for (state in listOf(
            AwgTrafficState.TCP_DATA, AwgTrafficState.DATA_AFTER_STALL,
            AwgTrafficState.NO_DATA, AwgTrafficState.NOT_ACTIVE,
        )) {
            assertNull(stalled.copy(diagnostics = diagnostics.copy(awgTraffic = state)).adviceForDisplay())
        }
        assertEquals(6, AwgTrafficState.values().map { it.snapshotLabel() }.distinct().size)
    }

    @Test fun noRxDoesNotClaimATcpFailureAndCanSuggestH2OnlyAfterDnsReply() {
        val noRx = result.copy(awg = handshake, diagnostics = diagnostics.copy(awgTraffic = AwgTrafficState.NO_RX))
        assertEquals(R.string.net_awg_no_rx, AwgTrafficState.NO_RX.snapshotLabel())
        assertNull(noRx.adviceForDisplay())
        assertEquals(R.string.net_advice_try_h2, noRx.copy(http2 = dnsReply).adviceForDisplay())
    }

    @Test fun aFailedProbeDoesNotOverrideLiveTcpData() {
        assertEquals(R.string.net_advice_live_awg, networkVerdict("live_awg"))
        for (state in listOf(AwgTrafficState.TCP_DATA, AwgTrafficState.DATA_AFTER_STALL)) {
            for (advice in listOf(ProtocolAdvice.REPEAT, ProtocolAdvice.TRY_H2)) {
                val live = result.copy(http2 = dnsReply, diagnostics = diagnostics.copy(awgTraffic = state, advice = advice))
                assertEquals(R.string.net_advice_live_awg, live.adviceForDisplay())
            }
        }
    }

    @Test fun h2AdviceRequiresDnsEvidenceInTheCurrentTestAndMatchingHistory() {
        assertNull(result.adviceForDisplay())
        val report = result.copy(http2 = dnsReply, diagnostics = diagnostics.copy(awgTraffic = AwgTrafficState.NOT_ACTIVE))
        assertEquals(R.string.net_advice_try_h2, report.adviceForDisplay())
        for (status in listOf(missed, ProbeChannelStatus(true, 20, "H2"), ProbeChannelStatus(true, 0, "warp_connected"))) {
            assertNull(report.copy(http2 = status).adviceForDisplay())
        }
        assertNull(report.copy(diagnostics = diagnostics.copy(h2Dns = false)).adviceForDisplay())
        val steady = diagnostics.copy(advice = ProtocolAdvice.H2_STEADY)
        assertEquals(R.string.net_advice_h2_steady, report.copy(diagnostics = steady).adviceForDisplay())
        assertNull(report.copy(diagnostics = steady.copy(http2 = ProtocolTrend(1, 2))).adviceForDisplay())
    }

    @Test fun aReportWithHistoryIsStillInvalidAfterHandover() {
        val report = result.copy(diagnostics = diagnostics)
        val changed = wifi.copy(generation = wifi.generation + 1)
        assertTrue(assertThrows(ProbeUnavailable::class.java) { report.checkedForDisplay(changed) }.changed)
    }
}
