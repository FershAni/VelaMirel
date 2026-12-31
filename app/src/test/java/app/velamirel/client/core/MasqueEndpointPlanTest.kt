package app.velamirel.client.core

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MasqueEndpointPlanTest {
    private val selector = MasqueEndpointSelector { 1000L }
    private val nativeOnly = listOf(MasqueEndpointAttempt())
    private val base = MasqueStartConfigPayload(
        transport = "http3",
        dnsMode = "custom",
        customDnsEndpoint = "https://dns.example/query",
        customSmartDomains = listOf("example.org"),
    )

    @Test fun noProbesForManualIpv6UnidentifiedOrPowerSaving() = runBlocking {
        var probes = 0
        suspend fun plan(
            network: String = "wifi_1", auto: Boolean = true, v4: Boolean = true, cold: Boolean = true,
        ) = masqueEndpointPlan(network, "http3", auto, v4, cold, selector) { probes++; true }
        val manual = base.copy(customEndpointV4 = "192.0.2.1:443")
        assertEquals(manual, plan(auto = false).single().payload(manual, "http3"))
        assertEquals(nativeOnly, plan(v4 = false))
        assertEquals(nativeOnly, plan(network = "wifi_0"))
        assertEquals(nativeOnly, plan(cold = false))
        assertEquals(0, probes)
    }

    @Test fun h2WithoutVerifiedDnsSkipsProbesAndStartsNativeOnly() = runBlocking {
        suspend fun plan() = masqueEndpointPlan("wifi_1", "http2", true, true, true, selector) {
            throw AssertionError("H2 should never open a cold TCP socket")
        }
        assertEquals(nativeOnly, plan())
        val host = MasqueEndpointSelector.H2_HOSTS.first()
        selector.recordTraffic("wifi_1", "http2", host, selector.epoch)
        assertEquals(nativeOnly, plan())
        val staleEpoch = selector.epoch
        selector.clear()
        selector.recordProbe("wifi_1", "http2", host, 100, true, staleEpoch)
        assertEquals(nativeOnly, plan())
    }

    @Test fun verifiedH2ChangesOnlyDiagnosticsAndNeverAddsASecondNativeStart() = runBlocking {
        val hosts = MasqueEndpointSelector.H2_HOSTS
        selector.recordH2Result("wifi_1", hosts.last(), 72, selector.epoch)
        assertEquals(hosts.reversed(), selector.h2ProbeOrder("wifi_1"))
        assertEquals(hosts, selector.h2ProbeOrder("cell_1"))
        for (cold in listOf(false, true)) {
            val attempts = masqueEndpointPlan("wifi_1", "http2", true, true, cold, selector) {
                throw AssertionError("H2 startup must not probe")
            }
            assertEquals(nativeOnly, attempts)
            assertEquals(base.copy(transport = "http2"), attempts.single().payload(base, "http2"))
        }
        selector.clear()
        assertEquals(hosts, selector.h2ProbeOrder("wifi_1"))
    }

    @Test fun manualH2KeepsItsConfiguredAddressOnFallbackFromH3() = runBlocking {
        val manual = base.copy(customEndpointV4 = "192.0.2.1")
        val attempts = masqueEndpointPlan("wifi_1", "http2", false, true, true, selector) { false }
        assertEquals(manual.copy(transport = "http2"), attempts.single().payload(manual, "http2"))
    }

    @Test fun firstAnswerCancelsLoserWithoutTeachingUnverifiedTraffic() = runBlocking {
        val host = selector.coldCandidates("cell_2", "http3").last()
        val started = CompletableDeferred<Unit>()
        val stopped = CompletableDeferred<Unit>()
        val attempts = masqueEndpointPlan("cell_2", "http3", true, true, true, selector) {
            if (it == host) {
                started.await()
                true
            } else {
                started.complete(Unit)
                try { awaitCancellation() } finally { stopped.complete(Unit) }
            }
        }
        assertTrue(stopped.isCompleted)
        assertEquals(listOf(host, null), attempts.map { it.host })
        assertEquals("quic", attempts.first().source)
        assertEquals(listOf<String?>(null), selector.plan("cell_2", "http3", true, true))
    }

    @Test fun resetDuringProbesDiscardsWinner() = runBlocking {
        val attempts = masqueEndpointPlan("wifi_1", "http3", true, true, true, selector) {
            selector.clear()
            true
        }
        assertEquals(nativeOnly, attempts)
    }

    @Test fun probeFailuresLeaveNativeFallback() = runBlocking {
        val attempts = masqueEndpointPlan("wifi_1", "http3", true, true, true, selector) {
            if (it == MasqueEndpointSelector.H3_HOSTS.first()) throw java.io.IOException()
            false
        }
        assertEquals(nativeOnly, attempts)
    }

    @Test fun sharedDeadlineDoesNotWaitForStalledProbes() = runBlocking {
        val attempts = withTimeout(1_500L) {
            masqueEndpointPlan("wifi_1", "http3", true, true, true, selector) { delay(2_000); true }
        }
        assertEquals(nativeOnly, attempts)
    }
}
