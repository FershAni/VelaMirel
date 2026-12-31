package app.velamirel.xraylab

import org.junit.Assert.*
import org.junit.Test

class ProbeResultTest {
    @Test fun resultRequiresSuccessfulStatusAndCompleteProbe() {
        val fields = intArrayOf(91, 1560, 620, 204, 2)
        val ok = ProbeResult.decode(243, fields, 6)
        assertEquals(ProbeStage.SUCCESS, ok.stage)
        assertEquals(2, ok.attempts)
        assertEquals(620, ok.received)
        assertEquals(6, ok.ipVersion)
        assertEquals(ProbeStage.HTTP, ProbeResult.decode(-14, fields, 4).stage)
        fields[3] = 302
        assertEquals(ProbeStage.HTTP, ProbeResult.decode(-14, fields, 4).stage)
        assertEquals(ProbeStage.NATIVE, ProbeResult.decode(1, fields, 4).stage)
    }

    @Test fun negativeReturnValuesAreNotLatency() {
        val failures = listOf(ProbeStage.NATIVE, ProbeStage.CONFIG, ProbeStage.BIND, ProbeStage.TCP_TIMEOUT,
            ProbeStage.REFUSED, ProbeStage.UNREACHABLE, ProbeStage.TCP_OTHER, ProbeStage.NO_REPLY,
            ProbeStage.RESET, ProbeStage.TUNNEL, ProbeStage.TLS_CERT, ProbeStage.TLS,
            ProbeStage.HTTPS_TIMEOUT, ProbeStage.HTTP, ProbeStage.REALITY, ProbeStage.PROFILE_TLS,
            ProbeStage.EARLY_EOF, ProbeStage.NO_SEND, ProbeStage.TLS_TIMEOUT, ProbeStage.NO_REPLY_TIMEOUT,
            ProbeStage.WRITE_CLOSED)
        failures.forEachIndexed { i, stage ->
            val rc = -1 - i
            assertEquals(stage, ProbeResult.decode(rc, intArrayOf(-1, 0, 0, 0, 1), 4).stage)
            assertEquals(ProbeStage.NATIVE, ProbeResult.decode(rc, IntArray(0), 4).stage)
        }
        assertEquals(ProbeStage.NATIVE, ProbeResult.decode(-100, IntArray(5), 4).stage)
        assertEquals(ProbeStage.NATIVE, ProbeResult.decode(100, IntArray(0), 4).stage)
    }

    @Test fun telemetryHasOnlyBoundedFieldsAndNoProfile() {
        val sample = ProbeResult.decode(-8, intArrayOf(75, 1200, 0, 0, 1), 4).copy(dnsMs = 16, elapsedMs = 9220)
        assertEquals("check stage=NO_REPLY ip=4 dns_ms=16 tcp_ms=75 total_ms=9220 attempts=1 tx=1200 rx=0 http=0",
            sample.diagnostic())
        val timeout = ProbeResult.decode(-20, intArrayOf(91, 987, 0, 0, 2), 6).copy(elapsedMs = 9000)
        assertEquals("check stage=NO_REPLY_TIMEOUT ip=6 dns_ms=-1 tcp_ms=91 total_ms=9000 attempts=2 tx=987 rx=0 http=0",
            timeout.diagnostic())
    }
}
