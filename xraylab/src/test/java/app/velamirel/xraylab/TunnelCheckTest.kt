package app.velamirel.xraylab

import java.io.ByteArrayInputStream
import java.io.InputStream
import java.net.InetAddress
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class TunnelCheckTest {
    @Test fun requires204AndCompleteIndependentTransfer() {
        val ok = TransferSample(204, 0)
        val data = TransferSample(200, CHECK_BYTES)
        assertEquals(LiveState.VERIFIED, tunnelVerdict(ok, data, true))
        for (invalid in listOf(
            TransferSample(200, CHECK_BYTES - 1), TransferSample(200, CHECK_BYTES + 1),
            TransferSample(302, CHECK_BYTES), TransferSample(204, 0), TransferSample(0, 0)
        )) assertEquals(LiveState.LIMITED, tunnelVerdict(ok, invalid, true))
        assertEquals(LiveState.LIMITED, tunnelVerdict(data, data, true))
        assertEquals(LiveState.LIMITED, tunnelVerdict(TransferSample(204, 1), data, true))
        assertNull(tunnelVerdict(ok, data, false))
    }

    @Test fun readsOnlyOneExtraByteAndDetectsShortOrEmptyBodies() {
        for (n in listOf(0, 1, 16384, CHECK_BYTES, 2 * CHECK_BYTES)) {
            val stream = ByteArrayInputStream(ByteArray(n))
            assertEquals(minOf(n, CHECK_BYTES + 1), countTransfer(stream, CHECK_BYTES))
            assertEquals(maxOf(0, n - CHECK_BYTES - 1), stream.available())
        }
        assertEquals(1, countTransfer(ByteArrayInputStream(ByteArray(99)), 0))
    }

    @Test fun noProgressCannotSpinOrCountAsValid() {
        val broken = object : InputStream() {
            override fun read(): Int = error("expected bulk reads")
            override fun read(bytes: ByteArray, off: Int, len: Int) = 0
        }
        assertThrows(java.io.IOException::class.java) { countTransfer(broken, CHECK_BYTES) }
    }

    @Test fun fastPassBoundsOnlyDnsAndDoesNotWeakenProof() = runBlocking {
        val stalled = probeEndpointWithinBudget(3_000, { true },
            resolve = { awaitCancellation() }, acceptsAddress = { true }, dnsBudgetMs = 50L) {
            error("A stalled lookup never reaches HTTPS")
        }
        assertEquals(ProofTimeoutPhase.DNS, stalled.timeoutPhase)
        assertEquals(CheckFailure.TIMEOUT, stalled.failure)
        val body = probeEndpointWithinBudget(3_000, { true },
            resolve = { listOf(InetAddress.getLoopbackAddress()) }, acceptsAddress = { true }, dnsBudgetMs = 50L) {
            kotlinx.coroutines.delay(120)
            TransferSample(200, CHECK_BYTES)
        }
        assertEquals(200, body.status)
        val result = compareConnectivity(null, EndpointResults(stalled, body), 1, CheckPath(1, emptySet()), true, 0, 0)
        assertTrue(result.dnsTimedOut)
        assertFalse(result.verified)
    }

    @Test fun distinguishesStalledLookupFromStalledHttpsWithoutChangingVPNVerdict() = runBlocking {
        val syntheticAddress = InetAddress.getLoopbackAddress()
        val dnsStall = probeEndpointWithinBudget(300, { true },
            resolve = { awaitCancellation() }, acceptsAddress = { true }) {
            error("HTTPS cannot start before lookup")
        }
        val httpsStall = probeEndpointWithinBudget(300, { true },
            resolve = { listOf(syntheticAddress) }, acceptsAddress = { true }) {
            assertEquals(listOf(syntheticAddress), it)
            awaitCancellation()
        }
        assertEquals(CheckFailure.TIMEOUT, dnsStall.failure)
        assertEquals(CheckFailure.TIMEOUT, httpsStall.failure)
        val evidence = compareConnectivity(null, EndpointResults(dnsStall, httpsStall),
            1, CheckPath(1, emptySet()), true, 0, 0)
        assertTrue(evidence.routeVerified)
        assertFalse(evidence.dnsVerified)
        assertFalse(evidence.verified)
        val log = evidence.diagnostic()
        assertTrue(log, "timeout_phase_control=DNS" in log)
        assertTrue(log, "timeout_phase_body=HTTPS" in log)
        assertFalse(log, requireNotNull(syntheticAddress.hostAddress) in log)
    }

    @Test fun stageMetadataDoesNotTurnClientTimeoutIntoProofOrAdmitStaleRoute() = runBlocking {
        val syntheticAddress = InetAddress.getLoopbackAddress()
        var current = true
        val stale = probeEndpointWithinBudget(300, { current },
            resolve = { current = false; listOf(syntheticAddress) }, acceptsAddress = { true }) {
            error("Stale route must not reach HTTPS")
        }
        assertEquals(TransferSample(0, 0, CheckFailure.ROUTE), stale)

        val clientTimeout = probeEndpointWithinBudget(300, { true },
            resolve = { listOf(syntheticAddress) }, acceptsAddress = { true }) {
            throw java.net.SocketTimeoutException()
        }
        assertEquals(ProofTimeoutPhase.HTTPS, clientTimeout.timeoutPhase)
        assertFalse(clientTimeout.dnsResolved)
        assertTrue(clientTimeout.unavailable)
        val samples = EndpointResults(ProofTarget.CONTROL.expected, clientTimeout)
        val partial = compareConnectivity(null, samples, 1, CheckPath(1, emptySet()), true, 0, 0)
        assertTrue("route=true dns=true" in partial.diagnostic())
        assertTrue("timeout_phase_body=HTTPS" in partial.diagnostic())
        assertFalse(partial.verified)
        val expired = compareConnectivity(null, samples, 1, CheckPath(1, emptySet()), false, 0, 0)
        assertTrue("route=false dns=false" in expired.diagnostic())
    }

    @Test fun oldResultsCannotSurviveRevisionOrNetworkSwitch() {
        val now = CheckTicket(10, 7, 42L)
        assertTrue(now.stillValid(now, false))
        assertFalse(now.stillValid(now.copy(revision = 8), false))
        assertFalse(now.stillValid(now.copy(network = 43), false))
        assertFalse(now.stillValid(now.copy(epoch = 11), false))
        assertFalse(now.stillValid(now, true))
    }
}
