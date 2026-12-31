package app.velamirel.client.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DpiHealthTest {
    private val link = ProbeLink(314159265L, 482219L, ProbeTransport.WIFI)
    private val session = DiagnosticSession(true, 891234L, 250917L, 250917L, TunnelRoutingMode.DPI_ONLY)
    private val report = HealthReport(
        link, session,
        listOf(
            HealthRow(HealthTarget.GSTATIC, null, 81, true),
            HealthRow(HealthTarget.CLOUDFLARE, HealthStage.DNS, 230, false),
            HealthRow(HealthTarget.DEFO, HealthStage.HTTP, 312, true),
        ),
        EchResult.REJECTED,
    )

    @Test fun invalidatedByNetworkSessionOrModeChange() {
        assertTrue(report.isFresh(link, session))
        assertFalse(report.isFresh(null, session))
        assertFalse(report.isFresh(link.copy(handle = 15), session))
        assertFalse(report.isFresh(link.copy(transport = ProbeTransport.MOBILE), session))
        assertFalse(report.isFresh(link.copy(generation = link.generation + 2), session))
        assertFalse(report.isFresh(link, session.copy(session = session.session + 1)))
        for (other in listOf(
            session.copy(running = false), session.copy(mode = null),
            session.copy(mode = TunnelRoutingMode.HYBRID_WARP_SPLIT),
            session.copy(modeGeneration = session.modeGeneration + 1),
        )) {
            assertFalse(report.isFresh(link, other))
            assertFalse(report.copy(session = other).isFresh(link, other))
        }
    }

    @Test fun exportOnlyContainsPublicEnumsAndTimings() {
        assertEquals(
            "Vela Mirel / DPI / physical HTTPS / WIFI\n" +
                "GSTATIC OK 81ms TLS13=true\nCLOUDFLARE DNS 230ms TLS13=false\n" +
                "DEFO HTTP 312ms TLS13=true\nDEFO ECH=REJECTED",
            report.safeText(),
        )
        assertEquals(report.safeText(), report.copy(
            link = link.copy(handle = 42, generation = 7654), session = session.copy(session = 0),
        ).safeText())
    }

    @Test fun safeExportNeverAddsRawTunFields() {
        val raw = TunTelemetrySnapshot(running = true, dpiFlows = 7, dpiZeroEof = 1,
            dnsQueries = 3, preset = "fixture", awgSampleNetwork = "private_identifier")
        val expected = report.safeText().replace("WIFI\n", "WIFI\nDPI session flows=7 closedWithoutReply=1 dnsQueries=3\n")
        assertEquals(expected, report.safeText(raw))
        assertEquals(report.safeText(), report.safeText(raw.copy(running = false)))
    }

    @Test fun requireExactExpectedStatusAndStopBeforeHeaders() {
        val reply = "HTTP/1.1 204 No Content\r\nHeader: redacted\r\n".byteInputStream()
        assertTrue(DpiHealth.matchesStatus(reply, HealthTarget.GSTATIC.status))
        assertEquals('H'.code, reply.read())
        assertTrue(DpiHealth.matchesStatus("HTTP/1.0 200 OK\r\n".byteInputStream(), HealthTarget.DEFO.status))
        for (status in listOf(
            "HTTP/1.1 200 OK\r\n", "HTTP/1.1 302 Found\r\n", "HTTP/1.1 2040 OK\r\n",
            "HTTP/1.1 204 OK", "HTTP/1.1 204 OK\n", "HTTP/1.1 204 " + "x".repeat(512) + "\r\n",
        )) assertFalse(DpiHealth.matchesStatus(status.byteInputStream(), 204))
    }

    @Test fun unknownOrMissingNativeResultNeverMeansAccepted() {
        assertEquals(EchResult.ACCEPTED, DpiHealth.echResult(1))
        assertEquals(EchResult.REJECTED, DpiHealth.echResult(2))
        assertEquals(EchResult.TLS_ERROR, DpiHealth.echResult(3))
        assertEquals(EchResult.TIMEOUT, DpiHealth.echResult(5))
        for (code in listOf(0, -1, 4, 6, Int.MAX_VALUE)) assertEquals(EchResult.UNAVAILABLE, DpiHealth.echResult(code))
    }
}
