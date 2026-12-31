package app.velamirel.client.vpn

import app.velamirel.client.core.AwgTrafficState
import app.velamirel.client.core.DiagnosticSession
import app.velamirel.client.core.MasqueStatusSnapshot
import app.velamirel.client.core.ProbeLink
import app.velamirel.client.core.ProbeTransport
import app.velamirel.client.core.TunTelemetrySnapshot
import app.velamirel.client.core.TunnelRoutingMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class WarpHandoverStatusTest {
    private val session = DiagnosticSession(true, 1, 2, 2, TunnelRoutingMode.FULL_WARP_AWG)
    private val wifi = ProbeLink(4, 10, ProbeTransport.WIFI)
    private val lte = ProbeLink(7, 11, ProbeTransport.MOBILE)
    private val live = TunTelemetrySnapshot(
        running = true, warpMode = "full_tunnel", awgConnected = true, awgHandshakes = 3,
        awgSampleNetwork = "wifi_4", awgTcpDataPackets = 2, awgTcpDataAgeMs = 100,
    )

    @Test fun previousNetworkCannotPublishAHandshakeOrTraffic() {
        assertEquals(AwgTrafficState.TCP_DATA, awgStatus(wifi, 10, session, live).traffic)
        assertFalse(awgStatus(null, 10, session, live).connected)
        assertFalse(awgStatus(lte, 10, session, live).connected)
        assertFalse(awgStatus(lte, 11, session, live).connected)
        assertEquals(AwgTrafficState.NO_DATA, awgStatus(lte, 11, session, live).traffic)
        val next = live.copy(awgSampleNetwork = "cell_7", awgHandshakes = 4)
        assertEquals(AwgTrafficState.TCP_DATA, awgStatus(lte, 11, session, next, 3).traffic)
    }

    @Test fun repeatedHandleStillRequiresNewHandshakeAndMissingSampleIsNotEvidenceOfTraffic() {
        val next = wifi.copy(generation = 12)
        assertFalse(awgStatus(next, 12, session, live, 3).connected)
        assertTrue(awgStatus(next, 12, session, live.copy(awgHandshakes = 4), 3).connected)
        val empty = live.copy(awgSampleNetwork = "")
        assertFalse(awgStatus(next, 12, session, empty, 3).connected)
        val handshake = awgStatus(next, 12, session, empty.copy(awgHandshakes = 4), 3)
        assertTrue(handshake.connected)
        assertEquals(AwgTrafficState.NO_DATA, handshake.traffic)
        assertTrue(awgStatus(wifi, 10, session, empty).connected)
    }

    @Test fun restartedOrInactiveSessionDoesNotReuseTcpData() {
        assertFalse(awgStatus(wifi, 10, session.copy(running = false), live).connected)
        assertFalse(awgStatus(wifi, 10, session.copy(modeGeneration = 3), live).connected)
        assertFalse(awgStatus(wifi, 10, session, live.copy(warpMode = "selective_split")).connected)
        val stale = live.copy(awgTcpDataAgeMs = 30_001)
        assertEquals(AwgTrafficState.NO_DATA, awgStatus(wifi, 10, session, stale).traffic)
        val stalled = live.copy(awgIssue = "tcp_unanswered", awgIssueAgeMs = 30, awgIssueCount = 1)
        assertEquals(AwgTrafficState.STALLED, awgStatus(wifi, 10, session, stalled).traffic)
        val recovered = stalled.copy(awgTcpDataAgeMs = 10)
        assertEquals(AwgTrafficState.DATA_AFTER_STALL, awgStatus(wifi, 10, session, recovered).traffic)
    }

    @Test fun awgCounterRestartRequiresAFreshPositiveHandshakeButNotTheOldTotal() {
        val reset = live.copy(awgSampleNetwork = "cell_7", awgHandshakes = 0, awgConnected = false)
        val waiting = awgStatus(lte, 11, session, reset, 1)
        assertFalse(waiting.connected)
        val first = reset.copy(awgHandshakes = 1, awgConnected = true)
        assertTrue(awgStatus(lte, 11, session, first, waiting.pendingHandshakes).connected)
        assertTrue(awgStatus(lte, 11, session, first, 9).connected)
        assertFalse(awgStatus(lte, 11, session, first.copy(awgSampleNetwork = "wifi_4"), 9).connected)
    }

    @Test fun masqueStatusIsOnlyVisibleOnTheAppliedNetworkForBothTransports() {
        val gate = MasqueHandoverStatus()
        for (transport in listOf("http2", "http3")) {
            val connected = MasqueStatusSnapshot(phase = "connected", transport = transport)
            assertNull(gate.visible(null, 10, connected))
            assertNull(gate.visible(11, 10, connected))
            assertSame(connected, gate.visible(11, 11, connected))
            val error = connected.copy(phase = "error")
            assertSame(error, gate.visible(11, 11, error))
        }
    }

    private val connected = MasqueStatusSnapshot(
        phase = "connected", transport = "http3", txBytes = 100, rxBytes = 80, reconnectCount = 2,
    )

    @Test fun masqueNotificationCannotPublishOldStatusOrOutgoingTrafficAlone() {
        val gate = MasqueHandoverStatus()
        gate.begin(connected)
        assertNull(gate.visible(11, 11, null))
        assertNull(gate.visible(11, 11, connected))
        val sent = connected.copy(txBytes = 200)
        repeat(30) { assertNull(gate.visible(11, 11, sent)) }
        val reply = sent.copy(rxBytes = 100)
        assertNull(gate.visible(12, 11, reply))
        assertNull(gate.visible(11, 11, sent))
        assertSame(reply, gate.visible(11, 11, reply))
        assertSame(reply, gate.visible(11, 11, reply))
    }

    @Test fun masqueNewPhaseOrReconnectAllowsAnIdleConnection() {
        val gate = MasqueHandoverStatus()
        gate.begin(connected)
        val reconnecting = connected.copy(phase = "reconnecting")
        assertNull(gate.visible(null, 11, reconnecting))
        assertNull(gate.visible(11, 11, connected))
        assertSame(reconnecting, gate.visible(11, 11, reconnecting))
        assertSame(connected, gate.visible(11, 11, connected))
        gate.begin(connected)
        val next = connected.copy(reconnectCount = 3, txBytes = 0, rxBytes = 0)
        assertSame(next, gate.visible(12, 12, next))
    }

    @Test fun masqueRebasesMissingAndResetCountersAndClearsOnSessionReplacement() {
        val gate = MasqueHandoverStatus()
        gate.begin(null)
        assertNull(gate.visible(11, 11, connected))
        val reset = connected.copy(txBytes = 0, rxBytes = 0, reconnectCount = 0)
        assertNull(gate.visible(11, 11, reset))
        assertNull(gate.visible(11, 11, reset.copy(rxBytes = 1)))
        val received = reset.copy(txBytes = 1, rxBytes = 1)
        assertSame(received, gate.visible(11, 11, received))
        gate.begin(received)
        assertNull(gate.visible(12, 12, received))
        gate.clear()
        assertSame(received, gate.visible(12, 12, received))
    }
}
