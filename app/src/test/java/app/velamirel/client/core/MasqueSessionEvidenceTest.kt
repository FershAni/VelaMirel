package app.velamirel.client.core

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MasqueSessionEvidenceTest {
    private var now = 0L
    private val selector = MasqueEndpointSelector { now }
    private val net = "wifi_21"
    private val generation = 9L
    private val host = MasqueEndpointSelector.H3_HOSTS.last()
    private val start = MasqueStatusSnapshot(
        phase = "connected", transport = "http3", endpointFamily = "ipv4",
        txBytes = 2_000, rxBytes = 4_000, reconnectCount = 2,
    )
    private val both = start.copy(txBytes = 2_500, rxBytes = 4_500)

    private fun session(initial: MasqueStatusSnapshot = start, transport: String = "http3") =
        MasqueSessionEvidence(net, generation, transport, host, selector.epoch, initial, selector)

    private fun plan(transport: String = "http3") =
        selector.plan(net, transport, autoEndpoint = true, ipv4Available = true)

    @Test
    fun countersMustBothAdvanceSinceConnectAndOnlyRecordOnce() {
        val tracker = session()
        assertFalse(tracker.observe(net, generation, start))
        assertFalse(tracker.observe(net, generation, start.copy(txBytes = 2_500)))
        assertEquals(listOf<String?>(null), plan())
        assertTrue(tracker.observe(net, generation, both))
        assertEquals(listOf(host, null), plan())
        now = 60_000
        assertFalse(tracker.observe(net, generation, both.copy(txBytes = 3_000, rxBytes = 5_000)))
        now = 30 * 60_000L
        assertEquals(listOf<String?>(null), plan())
    }

    @Test
    fun freshH3TrafficKeepsTheWarmAttemptWithoutRepeatingTheConfirmation() = runBlocking {
        suspend fun attempts() = masqueEndpointPlan(
            net, "http3", autoEndpoint = true, ipv4Available = true, allowColdProbe = false, selector = selector,
        ) { error("Cold probes disabled") }
        val tracker = session()
        assertTrue(tracker.observe(net, generation, both))
        now = 29 * 60_000L
        val active = both.copy(txBytes = 3_000, rxBytes = 5_000)
        assertFalse(tracker.observe(net, generation, active))
        now = 31 * 60_000L
        assertEquals(listOf(MasqueEndpointAttempt(host, "history", selector.epoch), MasqueEndpointAttempt()), attempts())
        assertFalse(tracker.observe(net, generation, active))
        now = 59 * 60_000L
        assertEquals(listOf(MasqueEndpointAttempt()), attempts())
    }

    @Test
    fun separateOneWaySamplesCannotRenewH3Traffic() {
        val tracker = session()
        assertTrue(tracker.observe(net, generation, both))
        now = 28 * 60_000L
        val sent = both.copy(txBytes = 3_000)
        assertFalse(tracker.observe(net, generation, sent))
        now = 29 * 60_000L
        assertFalse(tracker.observe(net, generation, sent.copy(rxBytes = 5_000)))
        now = 31 * 60_000L
        assertEquals(listOf<String?>(null), plan())
    }

    @Test
    fun reconnectOrGenerationChangeCannotRenewAnEarlierConfirmation() {
        val active = both.copy(txBytes = 3_000, rxBytes = 5_000)
        for ((gen, sample) in listOf(generation + 1 to active, generation to active.copy(reconnectCount = 3))) {
            val tracker = session()
            assertTrue(tracker.observe(net, generation, both))
            now += 29 * 60_000L
            assertFalse(tracker.observe(net, gen, sample))
            assertFalse(tracker.observe(net, generation, active.copy(txBytes = 4_000, rxBytes = 6_000)))
            now += 2 * 60_000L
            assertEquals(listOf<String?>(null), plan())
        }
    }

    @Test
    fun rxBeforeTxOnHttp2IsObservedButDoesNotQualifyAnUnverifiedHost() {
        val initial = start.copy(transport = "http2", endpointFamily = "IPv4")
        val tracker = session(initial, "http2")
        assertFalse(tracker.observe(net, generation, initial.copy(rxBytes = 5_000)))
        assertTrue(tracker.observe(net, generation, initial.copy(txBytes = 2_001, rxBytes = 5_000)))
        assertEquals(listOf<String?>(null), plan("http2"))
        assertEquals(listOf<String?>(null), plan())
    }

    @Test
    fun reconnectResetFamilyAndTransportChangesPermanentlyEndAttribution() {
        for (invalid in listOf(
            both.copy(phase = "reconnecting"),
            both.copy(transport = "http2"),
            both.copy(endpointFamily = "ipv6"),
            both.copy(endpointFamily = ""),
            both.copy(reconnectCount = 3),
            both.copy(reconnectCount = 0),
            both.copy(rxBytes = 1),
            both.copy(txBytes = 2_400), // Above baseline but below the last sample.
        )) {
            val tracker = session()
            assertFalse(tracker.observe(net, generation, start.copy(txBytes = 2_500)))
            assertFalse(tracker.observe(net, generation, invalid))
            assertFalse(tracker.observe(net, generation, both))
            tracker.fail(net, generation, both)
            assertEquals(MasqueEndpointSelector.H3_HOSTS, selector.coldCandidates(net, "http3"))
        }
    }

    @Test
    fun invalidInitialSessionCannotBeReclassifiedByLaterTraffic() {
        val unknown = MasqueSessionEvidence("wifi_0", generation, "http3", host, selector.epoch, start, selector)
        assertFalse(unknown.observe("wifi_0", generation, both))
        for (invalid in listOf(
            start.copy(transport = "http2"),
            start.copy(phase = "connecting_h3"),
            start.copy(endpointFamily = "ipv6"),
            start.copy(txBytes = -1),
        )) {
            val tracker = session(invalid)
            assertFalse(tracker.observe(net, generation, both))
            tracker.fail(net, generation, both)
            assertEquals(MasqueEndpointSelector.H3_HOSTS, selector.coldCandidates(net, "http3"))
        }
    }

    @Test
    fun staleNetworkOrEpochCannotChangeTheNextSession() {
        val stale = session()
        selector.clear()
        val moved = session()
        val rebound = session()
        assertFalse(moved.observe("cell_31", generation, both))
        assertFalse(rebound.observe(net, generation + 1, both))
        for (tracker in listOf(stale, moved, rebound)) {
            assertFalse(tracker.observe(net, generation, both))
            tracker.fail(net, generation, both)
        }
        session().fail("cell_31", generation, both)
        session().fail(net, generation + 1, both)
        assertEquals(MasqueEndpointSelector.H3_HOSTS, selector.coldCandidates(net, "http3"))
        assertEquals(MasqueEndpointSelector.H3_HOSTS, selector.coldCandidates("cell_31", "http3"))
    }

    @Test
    fun errorAfterSilentReconnectOrLocalTunFailureCannotDemoteOriginalHost() {
        val error = both.copy(phase = "error")
        for (invalid in listOf(
            error.copy(reconnectCount = 3), error.copy(endpointFamily = "ipv6"),
            error.copy(transport = "http2"), error.copy(rxBytes = 0),
            error.copy(errorCode = "TUN_DNS_BRIDGE_STOPPED"),
        )) {
            val tracker = session()
            assertTrue(tracker.observe(net, generation, both))
            tracker.fail(net, generation, invalid)
            assertEquals(listOf(host, null), plan())
        }
        session().fail(net, generation, error)
        assertEquals(listOf<String?>(null), plan())
    }

    @Test
    fun confirmedFailureCanDemoteOnceEvenAfterTrafficAndCannotExtendCooldown() {
        val tracker = session()
        assertTrue(tracker.observe(net, generation, both))
        tracker.fail(net, generation, both)
        assertEquals(listOf<String?>(null), plan())
        assertFalse(tracker.observe(net, generation, both.copy(rxBytes = 5_000)))
        now = 60_000L
        tracker.fail(net, generation, both)
        now = 120_000L
        assertEquals(MasqueEndpointSelector.H3_HOSTS, selector.coldCandidates(net, "http3"))
    }
}
