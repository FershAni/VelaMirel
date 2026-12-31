package app.velamirel.client.core

import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Test

class MasqueEndpointSelectorTest {
    private var now = 0L
    private val selector = MasqueEndpointSelector { now }
    private val wifi = "wifi_123"
    private val cell = "cell_456"
    private val h3 = "http3"
    private val h2 = "http2"
    private val first = MasqueEndpointSelector.H3_HOSTS.first()
    private val second = MasqueEndpointSelector.H3_HOSTS.last()
    private val nativeOnly = listOf<String?>(null)

    private fun plan(key: String = wifi, transport: String = h3) =
        selector.plan(key, transport, autoEndpoint = true, ipv4Available = true)

    private fun probe(host: String, ms: Int, ok: Boolean = true) =
        selector.recordProbe(wifi, h3, host, ms, ok, selector.epoch)

    @Test
    fun manualSniHasIndependentPlansAndRefreshDoesNotRenewAutomaticHistory() {
        val histories = MasqueEndpointSelector.Histories(selector)
        val auto = histories.forSni("")
        val manual = histories.forSni("edge.example")
        assertSame(histories.shared, histories.forSni("  "))
        assertSame(manual, histories.forSni(" EDGE.Example "))
        auto.recordTraffic(wifi, h3, first, auto.epoch)
        manual.recordTraffic(wifi, h3, second, manual.epoch)
        manual.recordFailure(wifi, h3, first, manual.epoch)
        assertEquals(listOf(first, null), auto.plan(wifi, h3, true, true))
        assertEquals(listOf(second, null), manual.plan(wifi, h3, true, true))
        val lastH2 = MasqueEndpointSelector.H2_HOSTS.last()
        manual.recordH2Result(wifi, lastH2, 20, manual.epoch)
        assertEquals(lastH2, manual.h2ProbeOrder(wifi).first())
        assertEquals(MasqueEndpointSelector.H2_HOSTS, auto.h2ProbeOrder(wifi))
        now = 15 * 60_000L
        manual.refreshH3Traffic(wifi, second, manual.epoch)
        now = 30 * 60_000L
        assertEquals(nativeOnly, auto.plan(wifi, h3, true, true))
        assertEquals(listOf(second, null), manual.plan(wifi, h3, true, true))
    }

    @Test
    fun replacingManualSniRetiresPreviousEpochAndResetClearsBothHistories() {
        val histories = MasqueEndpointSelector.Histories(selector)
        val auto = histories.shared
        val autoEpoch = auto.epoch
        auto.recordTraffic(wifi, h3, first, autoEpoch)
        val old = histories.forSni("first.example")
        val oldEpoch = old.epoch
        old.recordTraffic(wifi, h3, first, oldEpoch)
        val current = histories.forSni("second.example")
        assertNotSame(old, current)
        assertEquals(oldEpoch + 1, old.epoch)
        old.recordTraffic(wifi, h3, first, oldEpoch)
        assertEquals(nativeOnly, old.plan(wifi, h3, true, true))
        assertEquals(nativeOnly, current.plan(wifi, h3, true, true))
        assertEquals(listOf(first, null), auto.plan(wifi, h3, true, true))
        val currentEpoch = current.epoch
        current.recordTraffic(wifi, h3, second, currentEpoch)
        histories.clearAll()
        assertEquals(autoEpoch + 1, auto.epoch)
        assertEquals(currentEpoch + 1, current.epoch)
        current.recordProbe(wifi, h3, second, 20, true, currentEpoch)
        assertEquals(nativeOnly, current.plan(wifi, h3, true, true))
        assertEquals(nativeOnly, histories.forSni("").plan(wifi, h3, true, true))
        assertNotSame(current, histories.forSni("second.example"))
    }

    @Test
    fun coldStartManualAndIpv6OnlyKeepOriginalConfiguration() {
        assertEquals(nativeOnly, plan())
        probe(second, 40)
        assertEquals(nativeOnly, selector.plan(wifi, h3, autoEndpoint = false, ipv4Available = true))
        assertEquals(nativeOnly, selector.plan(wifi, h3, autoEndpoint = true, ipv4Available = false))
        assertEquals(nativeOnly, plan(wifi, "auto"))
        for (invalid in listOf("", "default", "wifi_0", "cell_0", "unknown", "wifi_ab")) {
            selector.recordTraffic(invalid, h3, first, selector.epoch)
            assertEquals(nativeOnly, plan(invalid))
        }
    }

    @Test
    fun newestH2TestReplacesOldAddressAndFailureWithdrawsHintOnlyForThatLink() {
        val firstH2 = MasqueEndpointSelector.H2_HOSTS.first()
        val lastH2 = MasqueEndpointSelector.H2_HOSTS.last()
        selector.recordH2Result(wifi, firstH2, 10, selector.epoch)
        selector.recordH2Result(cell, firstH2, 10, selector.epoch)
        selector.recordTraffic(wifi, h2, firstH2, selector.epoch)
        selector.recordH2Result(wifi, lastH2, 60, selector.epoch)
        selector.recordH2Result(wifi, null, 0, selector.epoch - 1)
        assertEquals(listOf(lastH2, null), selector.plan(wifi, h2, true, true))
        selector.recordH2Result(wifi, null, 0, selector.epoch)
        assertEquals(nativeOnly, selector.plan(wifi, h2, true, true))
        assertEquals(listOf(firstH2, null), selector.plan(cell, h2, true, true))
    }

    @Test
    fun evidenceIsScopedToKnownEndpointTransportAndPhysicalNetwork() {
        selector.recordProbe(wifi, h3, "192.0.2.1", 1, true, selector.epoch)
        selector.recordProbe(wifi, h3, "$first:8443", 1, true, selector.epoch)
        selector.recordTraffic(wifi, h2, first, selector.epoch)
        assertEquals(nativeOnly, plan())
        assertEquals(nativeOnly, plan(wifi, h2))
        probe(second, 50)
        assertEquals(listOf(second, null), plan())
        assertEquals(nativeOnly, plan(wifi, h2))
        assertEquals(nativeOnly, plan(cell))
        assertEquals(nativeOnly, plan("wifi_1234"))
        val h2First = MasqueEndpointSelector.H2_HOSTS.first()
        selector.recordProbe(wifi, h2, h2First, 120, true, selector.epoch)
        selector.recordProbe(cell, h3, first, 20, true, selector.epoch)
        assertEquals(listOf(h2First, null), plan(wifi, h2))
        assertEquals(listOf(first, null), plan(cell))
        assertEquals(listOf(second, null), plan())
    }

    @Test
    fun h3RefreshOnlyExtendsCurrentUnexpiredTrafficFromFifteenMinutesOnward() {
        val minute = 60_000L
        selector.refreshH3Traffic(wifi, first, selector.epoch)
        assertEquals(nativeOnly, plan())

        selector.recordTraffic(wifi, h3, first, selector.epoch)
        selector.recordTraffic(cell, h3, first, selector.epoch)
        now = 15 * minute
        selector.refreshH3Traffic(wifi, first, selector.epoch)
        selector.refreshH3Traffic(cell, first, selector.epoch - 1)
        now = 30 * minute
        assertEquals(listOf(first, null), plan())
        assertEquals(nativeOnly, plan(cell))
        now = 45 * minute
        selector.refreshH3Traffic(wifi, first, selector.epoch)
        assertEquals(nativeOnly, plan())

        selector.recordTraffic(wifi, h3, first, selector.epoch)
        now += 15 * minute - 1
        selector.refreshH3Traffic(wifi, first, selector.epoch)
        now += 15 * minute + 1
        assertEquals(nativeOnly, plan())

        selector.recordTraffic(wifi, h3, first, selector.epoch)
        now += 15 * minute
        selector.recordFailure(wifi, h3, first, selector.epoch)
        selector.refreshH3Traffic(wifi, first, selector.epoch)
        now += 2 * minute
        assertEquals(nativeOnly, plan())
    }

    @Test
    fun ranksSmoothedDelayBelowActualTrafficAndKeepsOneNativeFallback() {
        probe(second, 75)
        probe(first, 200)
        assertEquals(listOf(second, null), plan())
        probe(first, 10)
        assertEquals(listOf(second, null), plan())
        selector.recordTraffic(wifi, h3, first, selector.epoch)
        assertEquals(listOf(first, null), plan())
        probe(first, 0, ok = false)
        assertEquals(listOf(first, null), plan())
        selector.recordFailure(wifi, h3, first, selector.epoch)
        assertEquals(listOf(second, null), plan())
        probe(first, 15)
        now = 119_999
        assertEquals(listOf(second, null), plan())
        now++
        assertEquals(listOf(first, null), plan())
    }

    @Test
    fun timeAloneDoesNotResurrectFailedEndpoint() {
        probe(first, 60)
        selector.recordTraffic(wifi, h3, first, selector.epoch)
        selector.recordFailure(wifi, h3, first, selector.epoch)
        now = 120_001
        assertEquals(nativeOnly, plan())
        probe(first, 22)
        assertEquals(listOf(first, null), plan())
        probe(first, 0, ok = false)
        assertEquals(nativeOnly, plan())
    }

    @Test
    fun transportEvidenceExpiresSeparatelyFromProbeEvidence() {
        probe(first, 50)
        selector.recordTraffic(cell, h3, second, selector.epoch)
        now = 5 * 60_000L
        assertEquals(nativeOnly, plan())
        assertEquals(listOf(second, null), plan(cell))
        now = 30 * 60_000L
        assertEquals(nativeOnly, plan(cell))
    }

    @Test
    fun h2TrafficCannotReplaceOrExtendVerifiedDns() {
        val host = MasqueEndpointSelector.H2_HOSTS.first()
        selector.recordTraffic(wifi, h2, host, selector.epoch)
        assertEquals(nativeOnly, plan(wifi, h2))
        selector.recordProbe(wifi, h2, host, 42, true, selector.epoch)
        now = 5 * 60_000L - 1
        selector.recordTraffic(wifi, h2, host, selector.epoch)
        assertEquals(listOf(host, null), plan(wifi, h2))
        now++
        assertEquals(nativeOnly, plan(wifi, h2))
        assertEquals(emptyList<String>(), selector.coldCandidates(wifi, h2))
        selector.recordProbe(wifi, h2, host, 42, true, selector.epoch)
        selector.recordProbe(wifi, h2, host, 0, false, selector.epoch)
        assertEquals(nativeOnly, plan(wifi, h2))
    }

    @Test
    fun clearingRejectsLateProbeTrafficAndFailureFromOldGeneration() {
        val oldEpoch = selector.epoch
        probe(first, 60)
        selector.clear()
        selector.recordProbe(wifi, h3, first, 1, true, oldEpoch)
        selector.recordTraffic(wifi, h3, second, oldEpoch)
        assertEquals(nativeOnly, plan())
        probe(first, 80)
        selector.recordFailure(wifi, h3, first, oldEpoch)
        assertEquals(listOf(first, null), plan())
    }

    @Test
    fun observationCountIsBoundedAcrossNetworkChanges() {
        for (id in 1..65) {
            selector.recordProbe("wifi_$id", h3, first, 10, true, selector.epoch)
        }
        assertEquals(nativeOnly, plan("wifi_1"))
        assertEquals(listOf(first, null), plan("wifi_65"))
    }

    @Test
    fun coldCandidatesRespectBothCooldownsAndNeverDisplaceWarmResult() {
        assertEquals(emptyList<String>(), selector.coldCandidates("default", h3))
        assertEquals(emptyList<String>(), selector.coldCandidates(wifi, "unknown"))
        assertEquals(MasqueEndpointSelector.H3_HOSTS, selector.coldCandidates(wifi, h3))
        probe(first, 0, ok = false)
        assertEquals(listOf(second), selector.coldCandidates(wifi, h3))
        selector.recordFailure(wifi, h3, second, selector.epoch)
        now = 29_999L
        assertEquals(emptyList<String>(), selector.coldCandidates(wifi, h3))
        assertEquals(MasqueEndpointSelector.H3_HOSTS, selector.coldCandidates(cell, h3))
        assertEquals(emptyList<String>(), selector.coldCandidates(wifi, h2))
        now++
        assertEquals(listOf(first), selector.coldCandidates(wifi, h3))
        now = 120_000L
        assertEquals(MasqueEndpointSelector.H3_HOSTS, selector.coldCandidates(wifi, h3))
        probe(first, 50)
        assertEquals(emptyList<String>(), selector.coldCandidates(wifi, h3))
        now += 5 * 60_000L
        assertEquals(MasqueEndpointSelector.H3_HOSTS, selector.coldCandidates(wifi, h3))
    }

    @Test
    fun addressOverrideLeavesTransportDnsAndFallbackIntact() {
        val base = MasqueStartConfigPayload(
            transport = h3,
            dnsMode = "smart_ai",
            customSmartDomains = listOf("example.org"),
            ipPolicy = "auto",
        )
        probe(first, 37)
        val configs = plan().map { host ->
            val payload = if (host == null) base else base.copy(customEndpointV4 = host)
            JsonParser.parseString(MasqueConfigBuilder.buildConfigJson(payload)).asJsonObject
        }
        assertEquals(first, configs.first().remove("customEndpointV4").asString)
        assertFalse(configs.last().has("customEndpointV4"))
        assertEquals(configs.last(), configs.first())
    }
}
