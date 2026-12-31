package app.velamirel.xraylab

import org.junit.Assert.*
import org.junit.Test

class NetworkHistoryTest {
    private var now = 1_000L
    private val history = NetworkHistory { now }
    private val wifi = CheckPath(4, linkedSetOf("wifi", "v4", "v6"))
    private val cell = CheckPath(5, setOf("cell", "v4"))
    private val a = Vless.parse(
        "vless://00000000-0000-4000-8000-000000000001@a.example:443?security=tls",
    ).single()
    private val b = a.copy(host = "b.example")
    private val c = a.copy(host = "c.example")
    private val groups = listOf(listOf(a, b), listOf(c))

    @Test fun historyIsScopedToTheRouteAndTheCompleteProfile() {
        history.record(wifi, b, true, 2, 75)
        val same = CheckPath(4, linkedSetOf("v6", "v4", "wifi"))
        assertEquals(listOf(b), history.order(same, groups, emptyList()))
        assertTrue(history.order(wifi.copy(handle = 9), groups, emptyList()).isEmpty())
        assertTrue(history.order(wifi.copy(signature = setOf("wifi", "v4")), groups, emptyList()).isEmpty())
        assertTrue(history.order(cell, groups, emptyList()).isEmpty())
        val changed = b.copy(id = "00000000-0000-4000-8000-000000000002")
        assertTrue(history.order(wifi, listOf(listOf(changed)), listOf(b)).isEmpty())
        assertEquals(listOf(a), history.order(cell, groups, listOf(a, a, changed)))
    }

    @Test fun aRestoringProfileIsTriedEarlyButRemainsUnconfirmed() {
        history.record(wifi, c, true, 2, 650)
        history.record(wifi, a, true, 0, 5)
        val order = history.order(wifi, groups, listOf(b))
        assertEquals(listOf(c, a, b), order)
        val search = CandidateSearch(groups, order, 1, restricted = true)
        assertEquals(c, search.next())
        assertNull(search.best())
    }

    @Test fun onlyFreshMatchingPartialEvidencePromotesMoreRestoredTargets() {
        history.record(wifi, c, true, 2, 15_000)
        now += 20 * 60_000
        history.record(wifi, a, true, 1, 25)
        val partial = EndpointResults(ProofTarget.CONTROL.expected, TransferSample(0, 0, CheckFailure.TIMEOUT))
        val full = EndpointResults(ProofTarget.CONTROL.expected, ProofTarget.DOWNLOAD.expected)
        val link = BaselineLink(wifi, ipv4Available = true)
        val generation = 9L
        fun queue(baseline: NetworkBaseline?, path: CheckPath = wifi): CandidateSearch {
            val ordered = history.orderForBaseline(path, groups, listOf(b), baseline, generation, now)
            return CandidateSearch(groups, ordered, generation, restricted = false)
        }

        val fresh = NetworkBaseline(generation, link, now, partial, partial)
        assertEquals(c, queue(fresh).next())
        assertNull(queue(fresh).best())
        assertEquals(a, queue(null).next())
        assertEquals(a, queue(NetworkBaseline(generation - 1L, link, now, partial, partial)).next())
        assertEquals(a, queue(NetworkBaseline(generation, link, now - 120_000L, partial, partial)).next())
        assertEquals(a, queue(NetworkBaseline(generation, link, now, partial)).next())
        assertEquals(a, queue(NetworkBaseline(generation, link, now, full, full)).next())
        assertEquals(b, queue(fresh, cell).next())
        assertEquals(a, queue(NetworkBaseline(generation, link.copy(path = cell), now, partial, partial)).next())

        now += 10 * 60_000L
        val afterExpiry = NetworkBaseline(generation, link, now, partial, partial)
        assertEquals(a, queue(afterExpiry).next())
    }

    @Test fun sameRestorationTierUsesExistingScoreAndCatalogOrderOnExactTies() {
        history.record(wifi, b, true, 1, 200)
        history.record(wifi, a, true, 1, 200)
        history.record(wifi, c, true, 1, 20)
        val partial = EndpointResults(ProofTarget.CONTROL.expected, TransferSample(0, 0, CheckFailure.TIMEOUT))
        val baseline = NetworkBaseline(9, BaselineLink(wifi, ipv4Available = true), now, partial, partial)
        assertEquals(listOf(c, a, b), history.orderForBaseline(wifi, groups, emptyList(), baseline, 9, now))
        assertEquals(listOf(c, a), history.orderForBaseline(wifi, listOf(listOf(a), listOf(c)), listOf(b), baseline, 9, now))
    }

    @Test fun failedCachedCandidateYieldsToNewOnesAndBackoffGrowsUntilRecovery() {
        history.record(wifi, a, false, 2, 1)
        fun preferred() = history.order(wifi, groups, listOf(a))
        assertEquals(listOf(b), preferred())
        val search = CandidateSearch(groups, preferred(), 1, restricted = true)
        assertEquals(listOf(b, c, a), List(3) { search.next() })
        assertEquals(listOf(a), history.order(cell, groups, listOf(a)))
        now += 16_000
        assertEquals(listOf(a), preferred())
        history.record(wifi, a, false, 0, 5)
        now += 16_000
        assertEquals(listOf(b), preferred())
        history.record(wifi, a, true, 1, 200)
        assertEquals(listOf(a), preferred())
        history.record(wifi, a, false, 0, 40)
        now += 16_000
        assertEquals(listOf(a), preferred())
    }

    @Test fun cooldownInAnEntireSourceLetsAnUntestedSourceGoFirst() {
        val singlePerSource = listOf(listOf(a), listOf(c))
        history.record(wifi, a, false, 0, 5)
        fun queue() = CandidateSearch(
            singlePerSource, history.order(wifi, singlePerSource, listOf(a)), 1, restricted = false,
        )
        val search = queue()
        assertEquals(c, search.next())
        assertEquals(a, search.next())

        now += 16_000L
        assertEquals(a, queue().next())
    }

    @Test fun medianResistsAnOutlierAndAverageBreaksEqualMedianTies() {
        for (elapsed in listOf(10L, 10L, 1_400L)) history.record(wifi, b, true, 0, elapsed)
        repeat(3) { history.record(wifi, a, true, 0, 300) }
        for (elapsed in listOf(10L, 10L, 500L)) history.record(wifi, c, true, 0, elapsed)
        assertEquals(listOf(c, b, a), history.order(wifi, groups, emptyList()))
    }

    @Test fun staleMeasurementsAreEvictedByBothTheRingAndTheClock() {
        repeat(12) { history.record(wifi, a, true, 2, 1) }
        repeat(8) {
            history.record(wifi, a, true, 0, 500)
            history.record(wifi, b, true, 0, 200)
        }
        assertEquals(listOf(b, a), history.order(wifi, groups, emptyList()))
        now += 29 * 60_000L
        history.record(wifi, c, true, 0, 700)
        assertEquals(c, history.order(wifi, groups, emptyList()).first())
        now += 2 * 60_000L
        assertEquals(listOf(c), history.order(wifi, groups, emptyList()))
        now = 0L
        assertTrue(history.order(wifi, groups, emptyList()).isEmpty())
    }

    @Test fun pruningRetainsSharedProfilesAndForgetsRemovedSourcesOnAllNetworks() {
        history.record(wifi, c, true, 1, 80)
        history.record(cell, c, true, 2, 60)
        history.record(wifi, b, true, 1, 30)
        history.prune(listOf(listOf(c), listOf(a, c)))
        assertEquals(listOf(c), history.order(wifi, groups, emptyList()))
        assertEquals(listOf(c), history.order(cell, groups, emptyList()))
        history.prune(emptyList())
        assertTrue(history.order(wifi, groups, emptyList()).isEmpty())
        assertTrue(history.order(cell, groups, emptyList()).isEmpty())
    }

    @Test fun historyHasAGlobalBoundAndKeepsRecentlyRecheckedProfiles() {
        val many = List(257) { a.copy(host = "n$it.example") }
        many.take(256).forEach { history.record(wifi, it, true, 1, 80) }
        history.record(wifi, many.first(), true, 1, 30)
        history.record(cell, many.last(), true, 1, 80)
        val wifiHints = history.order(wifi, listOf(many), emptyList())
        assertEquals(255, wifiHints.size)
        assertTrue(many.first() in wifiHints)
        assertFalse(many[1] in wifiHints)
        assertEquals(listOf(many.last()), history.order(cell, listOf(many), emptyList()))
    }
}
