package app.velamirel.client.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AwgProbeStatusTest {
    @Test
    fun successfulProbeReportsHandshakeScopeAndRtt() {
        val status = awgProbeStatus(VelaNative.AwgHandshakeProbeResult(ok = true, rttMs = 42))
        assertTrue(status.ok)
        assertTrue(status.handshakeOnly)
        assertEquals(42, status.rttMs)
    }

    @Test
    fun failedHandshakeKeepsErrorForDisplay() {
        val status = awgProbeStatus(VelaNative.AwgHandshakeProbeResult(error = "timeout"))
        assertFalse(status.ok)
        assertTrue(status.handshakeOnly)
        assertEquals("timeout", status.detail)
    }
}
