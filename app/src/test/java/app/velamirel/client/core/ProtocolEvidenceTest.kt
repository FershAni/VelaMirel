package app.velamirel.client.core

import app.velamirel.client.warp.WarpUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtocolEvidenceTest {
    private val tls = ProbeChannelStatus(true, 48, "H2")

    @Test fun oneBoundedRecheckRetainsEveryRejectedKey() {
        for (last in listOf("server_pin_mismatch", "tcp_connect_failed", "connected dns=reply dns_ms=42")) {
            val attempts = H2ProbeAttempts()
            attempts.observe("server_pin_mismatch")
            assertFalse(attempts.canRecheck(30))
            attempts.observe("server_pin_mismatch")
            assertFalse(attempts.canRecheck(2_501))
            assertTrue(attempts.canRecheck(2_500))
            attempts.observe(last)
            assertFalse(attempts.canRecheck(1_000))
            val status = NetworkModeProbe.http2Status(tls, attempts.summary())
            assertEquals(3, status.h2Attempts)
            assertEquals(if (last == "server_pin_mismatch") 3 else 2, status.rejectedPins)
            assertEquals(if (last.startsWith("connected")) "warp_dns_reply" else "warp_pin_mismatch", status.detail)
        }
    }

    @Test fun recheckNeverMasksNetworkChangeOrRetriesMixedFailures() {
        val attempts = H2ProbeAttempts()
        attempts.observe("server_pin_mismatch")
        attempts.observe("tcp_connect_failed")
        assertFalse(attempts.canRecheck(100))
        val moved = H2ProbeAttempts()
        repeat(2) { moved.observe("server_pin_mismatch") }
        moved.observe("network_changed")
        org.junit.Assert.assertThrows(ProbeUnavailable::class.java) {
            NetworkModeProbe.http2Status(tls, moved.summary())
        }
    }

    @Test fun telegramDirectChecksOverlapAndOneSuccessIsEnough() = kotlinx.coroutines.runBlocking {
        val barrier = java.util.concurrent.CyclicBarrier(2)
        val results = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            VelaAutoSetupEngine.telegramDirectResults { _, _ ->
                if (barrier.await(3, java.util.concurrent.TimeUnit.SECONDS) == 0) {
                    ProbeChannelStatus(false, 0, "timeout")
                } else ProbeChannelStatus(true, 23, "tg_tcp")
            }
        }
        assertEquals(2, results.size)
        assertEquals(ProbeChannelStatus(true, 23, "tg_tcp"), VelaAutoSetupEngine.telegramDirectStatus(results))
    }

    @Test fun telegramTimeoutRequiresBothAndNeverHidesBindFailure() {
        val timeout = ProbeChannelStatus(false, 0, "timeout")
        fun status(other: ProbeChannelStatus) =
            VelaAutoSetupEngine.telegramDirectStatus(listOf(other, timeout)).detail
        assertEquals("tg_direct_timeout", status(timeout))
        assertEquals("probe_error", status(timeout.copy(detail = "probe_error")))
        assertEquals("tg_direct_unreachable", status(timeout.copy(detail = "unreachable")))
    }

    @Test
    fun failedPinIsRetainedAcrossTimeout() {
        val attempts = H2ProbeAttempts()
        assertFalse(attempts.observe("server_pin_mismatch"))
        assertEquals("server_key", attempts.stage)
        attempts.observe("tcp_connect_failed")
        val status = NetworkModeProbe.http2Status(tls, attempts.summary())
        assertFalse(status.ok)
        assertEquals("warp_pin_mismatch", status.detail)
        assertEquals(2, status.h2Attempts)
        assertEquals(1, status.rejectedPins)
    }

    @Test
    fun failedPinCannotBeMaskedByASecondSocketErrorOrAQuicResponse() {
        for (error in listOf("socket_bind_failed", "invalid_sni", "invalid_identity")) {
            val attempts = H2ProbeAttempts()
            attempts.observe("server_pin_mismatch")
            assertTrue(attempts.observe(error))
            val status = NetworkModeProbe.http2Status(tls, attempts.summary())
            assertEquals("warp_pin_mismatch", status.detail)
            assertEquals(null, NetworkModeProbe.masqueTransport(ProbeChannelStatus(true, 23), status))
        }
    }

    @Test
    fun verifiedAlternateEndpointMaySucceedWithoutHidingOtherRejection() {
        val attempts = H2ProbeAttempts()
        attempts.observe("server_pin_mismatch")
        assertTrue(attempts.observe("connected dns=reply dns_ms=31"))
        val status = NetworkModeProbe.http2Status(tls, attempts.summary())
        assertTrue(status.ok)
        assertEquals("warp_dns_reply", status.detail)
        assertEquals(31, status.rttMs)
        assertEquals(2, status.h2Attempts)
        assertEquals(1, status.rejectedPins)
    }

    @Test
    fun reportDropsPathsAndQueriesFromProviderUrls() {
        assertEquals("https://dns.example", VelaDiagnosticsFormatter.safeProviderLabel("https://dns.example/a/b?q=123"))
        assertEquals("auto", VelaDiagnosticsFormatter.safeProviderLabel("auto"))
    }

    @Test
    fun tunPacketsAndTransportBytesAreNotConflated() {
        val sample = TunTelemetrySnapshot(
            running = true, warpMode = "full_tunnel", tunRxPkts = 8, tunTxPkts = 11, awgTxBytes = 349, awgRxBytes = 997,
        )
        val warp = WarpUiState(mode = TunnelRoutingMode.FULL_WARP_AWG)
        val text = VelaDiagnosticsFormatter.trafficCounters(DiagnosticTelemetry(true, warp, sample))
        assertTrue(text.contains("rx=8 | tx=11"))
        assertTrue(text.contains("Байты DPI    : ↑0 B / ↓0 B"))
        assertTrue(text.contains("Байты AWG    : ↑349 B / ↓997 B"))
        for (tag in listOf("masque_h2", "masque_h3", "selective_split", "disabled")) {
            val old = DiagnosticTelemetry(true, warp, sample.copy(warpMode = tag))
            assertEquals("", VelaDiagnosticsFormatter.trafficCounters(old))
        }
    }
}
