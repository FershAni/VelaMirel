package app.velamirel.xraylab

import org.junit.Assert.*
import org.junit.Test

/** JVM component integration. Synthetic route observations, no Android, native engine or sockets. */
class AutoPilotIntegrationTest {
    private val path = CheckPath(4, setOf("test-v4"))
    private val timeout = TransferSample(0, 0, CheckFailure.TIMEOUT)
    private val empty = EndpointResults(timeout, timeout)
    private val partial = EndpointResults(TransferSample(204, 0), timeout)
    private val complete = EndpointResults(TransferSample(204, 0), TransferSample(200, 32_768))
    private val baseline = NetworkBaseline(7, BaselineLink(path, ipv4Available = true), 100, partial, partial)
    private val history = NetworkHistory { 1_000L }

    private fun catalog(): ActiveCatalogSnapshot {
        val entries = List(5) { source ->
            val text = (0 until 200).joinToString("\n") { i ->
                val host = "n${source * 200 + i}.example"
                "vless://00000000-0000-4000-8000-000000000001@$host:443?security=tls"
            }
            val profiles = readSubscriptionReport(text.byteInputStream(), -1).profiles
            assertEquals(200, profiles.size)
            SubscriptionState(
                source = "https://feed.example/$source", profiles = profiles, timestamp = 10,
                success = if (source == 4) ConfirmedProfile(profiles[197], 20) else null,
                id = "test-$source",
            )
        }
        return SubscriptionOverview(SubscriptionCatalog(entries), 100).snapshot(42)
    }

    private fun newSearch(snapshot: ActiveCatalogSnapshot): CandidateSearch {
        assertEquals(NetworkEnvironmentState.PARTIALLY_AVAILABLE, baseline.classification)
        val hints = history.order(path, snapshot.groups, snapshot.verified.map { it.profile })
        return CandidateSearch(
            snapshot.groups, hints, baseline.networkGeneration,
            restricted = ProofTarget.entries.any(baseline::unavailable), maxAttempts = 1_000,
            monotonicMs = { 1_000L },
        )
    }

    private fun compare(samples: EndpointResults, elapsed: Long, now: Long = 1_000) =
        compareConnectivity(baseline, samples, 7, path, true, now, elapsed)

    @Test fun fiveParsedSourcesRequireDataAndReconfirmTheReplacementAfterTwoLosses() {
        val snapshot = catalog()
        val profiles = snapshot.groups.flatten()
        val indices = profiles.withIndex().associate { it.value to it.index }
        val first = profiles[998]
        val alternative = profiles[997]
        history.record(path, profiles[999], true, 0, 300)
        history.record(path, alternative, true, 1, 150)
        repeat(3) { history.record(path, first, true, 1, 60) }
        val search = newSearch(snapshot)
        assertEquals(1_000, search.total)
        assertNull(search.best())
        val healthy = mutableMapOf<Profile, TunnelHealth>()
        var unreachable = 0
        var openedOnly = 0
        var incomplete = 0
        val start = System.nanoTime()
        while (true) {
            val profile = search.next() ?: break
            if (search.attempted == 1) assertEquals(first, profile)
            val index = indices.getValue(profile)
            if (index < 950) {
                unreachable++
                assertTrue(search.record(profile, 7, false))
                continue
            }
            val evidence = when (index) {
                in 950..989 -> compare(empty, 1)
                in 990..996 -> compare(partial, 5)
                997 -> compare(complete, 150)
                998 -> compare(complete, 60)
                else -> compare(complete, 300)
            }
            val monitor = TunnelHealth(7)
            val decision = monitor.accept(evidence)
            if (index < 997) {
                assertEquals(HealthDecision.REJECT, decision)
                assertEquals(0, evidence.restoredCount)
                if (evidence.tunnelAvailableCount == 0) openedOnly++ else incomplete++
            } else {
                assertEquals(HealthDecision.VERIFIED, decision)
                assertEquals(ConnectivityStatus.ACCESS_RESTORED, evidence.connectionStatus)
                assertEquals(1, evidence.restoredCount)
                healthy[profile] = monitor
            }
            assertTrue(search.record(
                profile, 7, decision == HealthDecision.VERIFIED, latencyMs = evidence.elapsedMillis,
                connectMs = evidence.elapsedMillis * 2, restoredCount = evidence.restoredCount,
            ))
        }
        assertEquals(listOf(950, 40, 7, 3), listOf(unreachable, openedOnly, incomplete, healthy.size))
        assertEquals(1_000, search.attempted)
        assertEquals(first, search.best())
        val selected = System.nanoTime()
        val monitor = healthy.getValue(first)
        assertEquals(HealthDecision.RETRY, monitor.accept(compare(empty, 5, 2_000)))
        assertEquals(HealthDecision.REOPEN, monitor.accept(compare(empty, 5, 3_000)))
        search.reopen(first)
        assertEquals(HealthDecision.REJECT, TunnelHealth(7).accept(compare(empty, 5, 4_000)))
        assertTrue(search.record(first, 7, false))
        history.record(path, first, false, 0, 5)
        assertEquals(alternative, search.best())
        assertEquals(alternative, newSearch(snapshot).next())
        val confirmation = compare(complete, 140, 5_000)
        assertEquals(HealthDecision.VERIFIED, TunnelHealth(7).accept(confirmation))
        assertTrue(search.record(
            alternative, 7, confirmation.verified, latencyMs = confirmation.elapsedMillis,
            restoredCount = confirmation.restoredCount,
        ))
        assertEquals(alternative, search.best())
        println("AutoPilotIntegration simulated 950/40/7/3 attempts=${search.attempted} " +
            "selectNs=${selected - start} recheckNs=${System.nanoTime() - selected}")
    }

    @Test fun failedActiveSourceCannotBeReplacedByStaleOrPartialEvidenceFromAnotherSource() {
        val template = requireNotNull(Vless.parseStoredLine(
            "vless://00000000-0000-4000-8000-000000000001@template.example:443?security=tls",
        ))
        val primary = template.copy(host = "primary.example")
        val backup = template.copy(host = "backup.example")
        val groups = listOf(listOf(primary), listOf(backup))
        var now = 1_000L
        val history = NetworkHistory { now }
        fun search(generation: Long) = CandidateSearch(
            groups, history.order(path, groups, listOf(primary)), generation,
            restricted = false, monotonicMs = { now },
        )
        fun evidence(generation: Long, samples: EndpointResults) =
            compareConnectivity(null, samples, generation, path, true, now, 1)
        val initial = search(7)
        assertEquals(primary, initial.next())
        val health = TunnelHealth(7)
        assertEquals(HealthDecision.VERIFIED, health.accept(evidence(7, complete)))
        assertTrue(initial.record(primary, 7, success = true))
        assertEquals(primary, initial.best())

        now += 1_000
        assertEquals(HealthDecision.RETRY, health.accept(evidence(7, empty)))
        now += 1_000
        assertEquals(HealthDecision.REOPEN, health.accept(evidence(7, empty)))
        initial.reopen(primary)
        val reopened = TunnelHealth(7).accept(evidence(7, empty))
        assertEquals(HealthDecision.REJECT, reopened)
        assertTrue(initial.record(primary, 7, success = false))
        history.record(path, primary, false, 0, 1)
        initial.cancel()

        val recovery = search(8)
        assertEquals(backup, recovery.next())
        val replacement = TunnelHealth(8)
        val partialCurrent = evidence(8, partial)
        assertEquals(HealthDecision.REJECT, TunnelHealth(8).accept(partialCurrent))
        assertFalse(partialCurrent.verified)
        val staleComplete = evidence(7, complete)
        assertEquals(HealthDecision.STALE, replacement.accept(staleComplete))
        assertFalse(recovery.record(backup, 7, success = staleComplete.verified))
        assertNull(recovery.best())
        val freshComplete = evidence(8, complete)
        assertEquals(HealthDecision.VERIFIED, replacement.accept(freshComplete))
        assertTrue(recovery.record(backup, 8, success = freshComplete.verified))
        assertEquals(backup, recovery.best())
    }

    @Test fun aThousandFailuresCannotPromoteCachedSuccessOrPartialTransfer() {
        val snapshot = catalog()
        history.record(path, snapshot.verified.single().profile, true, 1, 15)
        val search = newSearch(snapshot)
        val start = System.nanoTime()
        repeat(1_000) { i ->
            val profile = checkNotNull(search.next())
            val evidence = compare(if (i % 2 == 0) empty else partial, 1)
            assertEquals(HealthDecision.REJECT, TunnelHealth(7).accept(evidence))
            assertTrue(search.record(profile, 7, evidence.verified, restoredCount = evidence.restoredCount))
            assertNull(search.best())
        }
        assertNull(search.next())
        assertEquals(1_000, search.attempted)
        assertEquals(0, search.remaining)
        println("AutoPilotIntegration simulated 0/1000 attempts=${search.attempted} ns=${System.nanoTime() - start}")
    }
}
