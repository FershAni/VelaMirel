package app.velamirel.xraylab

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProbePresentationTest {
    @Test fun serverTrafficCannotConfirmHttps() {
        val result = ProbeResult(ProbeStage.TUNNEL, sent = 99, received = 100)
        assertFalse(result.confirmed)
        assertEquals(R.string.xr_probe_tunnel, result.stage.messageRes)
        assertFalse(result.copy(stage = ProbeStage.SUCCESS).confirmed)
        assertTrue(result.copy(stage = ProbeStage.SUCCESS, httpStatus = 204).confirmed)
        assertEquals(ProbeStage.entries.size, ProbeStage.entries.map { it.messageRes }.distinct().size)
    }

    @Test fun absentTimingsAreHiddenButZeroAndMissingReplyAreVisible() {
        val result = ProbeResult(ProbeStage.NO_REPLY, tcpMs = 0, elapsedMs = 100, sent = 50, attempts = 2, ipVersion = 6)
        val values = mutableListOf<Pair<Int, Int>>()
        result.summary { id, value -> values.add(id to value); value.toString() }
        assertEquals(listOf(
            R.string.xr_probe_tcp to 0, R.string.xr_probe_total to 100,
            R.string.xr_probe_sent to 50, R.string.xr_probe_received to 0,
            R.string.xr_probe_ip to 6, R.string.xr_probe_attempts to 2,
        ), values)
        assertTrue(ProbeResult(ProbeStage.NO_NETWORK).summary { _, _ -> error("no measurements") }.isEmpty())
    }

    @Test fun socketAndHandshakeFailuresHaveDistinctMessagesAndNeverConfirmHttps() {
        val expected = mapOf(
            ProbeStage.EARLY_EOF to R.string.xr_probe_early_eof,
            ProbeStage.NO_SEND to R.string.xr_probe_no_send,
            ProbeStage.TLS_TIMEOUT to R.string.xr_probe_tls_timeout,
            ProbeStage.NO_REPLY_TIMEOUT to R.string.xr_probe_no_reply_timeout,
            ProbeStage.WRITE_CLOSED to R.string.xr_probe_write_closed,
        )
        expected.forEach { (stage, message) ->
            assertEquals(message, stage.messageRes)
            assertFalse(ProbeResult(stage, httpStatus = 204).confirmed)
        }
        val noSend = ProbeResult(ProbeStage.NO_SEND, tcpMs = 15)
        val values = noSend.summary { id, value -> "$id=$value" }
        assertTrue(values.contains("${R.string.xr_probe_sent}=0 · ${R.string.xr_probe_received}=0"))
    }
}
