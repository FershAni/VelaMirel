package app.velamirel.xraylab

import org.junit.Assert.*
import org.junit.Test

class CandidateSearchTest {
    private val sample = Vless.parse(
        "vless://00000000-0000-4000-8000-000000000001@one.example:443?security=tls",
    ).single()

    private fun catalog(size: Int) = List(size) { sample.copy(host = "n$it.example") }

    @Test fun everySourceGetsATurnEvenWithOverlappingProfilesAndAShortBudget() {
        val (a, b, c, d, e) = catalog(5)
        val sources = listOf(listOf(a, b, c), emptyList(), listOf(a, d), listOf(d, e))
        val search = CandidateSearch(sources, generation = 7, restricted = false, maxAttempts = 3)
        assertEquals(5, search.total)
        assertEquals(listOf(a, d, e), List(3) { search.next() })
        assertNull(search.next())
        assertEquals(3, search.attempted)
        assertEquals(2, search.remaining)
        assertNull(search.best())
    }

    @Test fun cachedProfileIsAHintOnlyAndCannotResurrectRemovedOrChangedCredentials() {
        val (fresh, known, removed) = catalog(3)
        val changed = known.copy(id = "00000000-0000-4000-8000-000000000002")
        val search = CandidateSearch(
            listOf(listOf(fresh), listOf(changed, known)),
            preferred = listOf(removed, known), generation = 1, restricted = false,
        )
        assertEquals(known, search.next())
        assertNull(search.best())
        assertFalse(search.record(removed, 1, true))
        assertFalse(search.record(fresh, 1, true))
        assertTrue(search.record(known, 1, false))
        assertEquals(fresh, search.next())
        assertEquals(changed, search.next())
        assertNull(search.next())
        assertNull(search.best())
    }

    @Test fun oldGenerationFailedTransferAndLateCallbacksCannotProduceAWinner() {
        val (a, b, c) = catalog(3)
        val search = CandidateSearch(listOf(listOf(a, b, c)), generation = 8, restricted = true)
        assertEquals(a, search.next())
        assertFalse(search.record(a, 7, true, restored = true))
        assertNull(search.best())
        assertTrue(search.record(a, 8, true, transferOk = false))
        assertFalse(search.record(a, 8, true))
        assertNull(search.best())
        assertEquals(b, search.next())
        assertTrue(search.record(b, 8, true))
        assertEquals(b, search.best())
        search.cancel()
        assertNull(search.next())
        assertFalse(search.record(b, 8, true, restored = true))
        assertNull(search.best())
    }

    @Test fun restorationOutranksLatencyOnlyWhenTheBaselineIsRestricted() {
        val (fast, partial, restored) = catalog(3)
        for (restricted in listOf(false, true)) {
            val search = CandidateSearch(
                listOf(listOf(fast, partial, restored)), generation = 11, restricted = restricted,
            )
            repeat(3) { assertNotNull(search.next()) }
            search.record(restored, 11, true, restoredCount = 2, latencyMs = 150, connectMs = 600)
            search.record(fast, 11, true, latencyMs = 10, connectMs = 20)
            search.record(partial, 11, true, restored = true, latencyMs = 40, connectMs = 80)
            assertEquals(if (restricted) restored else fast, search.best())
            search.record(restored, 11, false)
            assertEquals(if (restricted) partial else fast, search.best())
            search.record(partial, 11, false)
            assertEquals(fast, search.best())
            search.record(fast, 11, false)
            assertNull(search.best())
        }
    }

    @Test fun noAttemptsOrNoProfilesNeverIssuesAProbe() {
        val profiles = catalog(2)
        val disabled = CandidateSearch(listOf(profiles), generation = 1, restricted = true, maxAttempts = 0)
        assertNull(disabled.next())
        assertEquals(2, disabled.remaining)
        assertEquals(0, disabled.attempted)
        assertNull(CandidateSearch(emptyList(), generation = 1, restricted = false).next())
    }

    @Test fun rankingCanPreferSetupSpeedWithoutMakingAnUnverifiedProfileEligible() {
        val (slow, quick, failed) = catalog(3)
        val search = CandidateSearch(
            listOf(listOf(slow, quick, failed)), generation = 1, restricted = false,
            weights = CandidateWeights(setup = 100),
        )
        repeat(3) { search.next() }
        search.record(slow, 1, true, latencyMs = 5, connectMs = 800)
        search.record(quick, 1, true, latencyMs = 350, connectMs = 50)
        search.record(failed, 1, false, latencyMs = 1, connectMs = 1)
        assertEquals(quick, search.best())
    }

    @Test fun allHalfOrThreeOfAHundredCandidatesCanBeConfirmed() {
        val profiles = catalog(100)
        val sources = profiles.chunked(25)
        for (limit in listOf(100, 50, 3)) {
            val search = CandidateSearch(sources, generation = 3, restricted = false, maxAttempts = 100)
            val working = profiles.takeLast(limit).toSet()
            val issued = mutableSetOf<Profile>()
            while (true) {
                val next = search.next() ?: break
                assertTrue(issued.add(next))
                assertTrue(search.record(next, 3, success = next in working))
            }
            assertEquals(100, issued.size)
            val eligible = mutableSetOf<Profile>()
            while (true) {
                val winner = search.best() ?: break
                assertTrue(eligible.add(winner))
                assertTrue(search.record(winner, 3, false))
            }
            assertEquals(working, eligible)
        }
    }

    @Test fun oldEvidenceExpiresEvenWithoutAnExplicitSwitch() {
        var now = 0L
        val (a, b) = catalog(2)
        val search = CandidateSearch(
            listOf(listOf(a, b)), generation = 1, restricted = false, monotonicMs = { now },
        )
        search.next()
        search.next()
        assertTrue(search.record(a, 1, true))
        now += 60L * 60L * 1_000L
        assertNull(search.best())
        assertFalse(search.record(b, 1, true))
    }

    @Test fun onlyLastCandidateWorksOrAllThousandFail() {
        val profiles = catalog(1_000)
        for (available in listOf(true, false)) {
            val search = CandidateSearch(
                profiles.chunked(200), generation = 2, restricted = true, maxAttempts = 1_000,
            )
            val start = System.nanoTime()
            repeat(1_000) {
                val profile = checkNotNull(search.next())
                val ok = available && profile == profiles.last()
                assertTrue(search.record(profile, 2, ok, restored = ok))
                if (it < 999) assertNull(search.best())
            }
            val duration = System.nanoTime() - start
            assertEquals(if (available) profiles.last() else null, search.best())
            assertEquals(1_000, search.attempted)
            assertEquals(0, search.remaining)
            assertNull(search.next())
            println("CandidateSearchBenchmark simulated count=1000 verified=${if (available) 1 else 0} ns=$duration")
        }
    }

    @Test fun fiveSourceRestrictedSimulationAndLossOfTheBestVerifiedCandidate() {
        val profiles = catalog(1_000)
        val search = CandidateSearch(
            profiles.chunked(200), preferred = listOf(profiles[998], profiles[997]),
            generation = 3, restricted = true, maxAttempts = 1_000,
        )
        val start = System.nanoTime()
        // 950 unreachable, 40 empty tunnels, 7 partial, 3 fully restored.
        val byProfile = profiles.withIndex().associate { it.value to it.index }
        repeat(1_000) {
            val profile = checkNotNull(search.next())
            val i = byProfile.getValue(profile)
            when (i) {
                in 0..949 -> search.record(profile, 3, false)
                in 950..989 -> search.record(profile, 3, true, transferOk = false)
                in 990..996 -> search.record(profile, 3, true, latencyMs = 2, restoredCount = 1)
                997 -> search.record(profile, 3, true, latencyMs = 150, connectMs = 300, restoredCount = 2)
                998 -> repeat(3) {
                    search.record(profile, 3, true, latencyMs = 60, connectMs = 120, restoredCount = 2)
                }
                999 -> search.record(profile, 3, true, latencyMs = 380, connectMs = 790, restoredCount = 2)
            }
        }
        assertEquals(profiles[998], search.best())
        val first = System.nanoTime()
        assertTrue(search.record(profiles[998], 3, false))
        assertFalse(search.record(profiles[998], 3, true, restoredCount = 2))
        assertEquals(profiles[997], search.best())
        assertTrue(search.record(profiles[997], 3, true, latencyMs = 140, restoredCount = 2))
        assertEquals(profiles[997], search.best())
        println(
            "CandidateSearchBenchmark simulated count=1000 unreachable=950 empty=40 partial=7 full=3 " +
                "selectNs=${first - start} failoverNs=${System.nanoTime() - first}",
        )
    }

    @Test fun boundedTenThousandCandidateBenchmark() {
        val sources = catalog(10_000).chunked(2_000)
        val first = LongArray(100)
        val exhausted = LongArray(first.size)
        repeat(first.size) { i ->
            val start = System.nanoTime()
            val search = CandidateSearch(sources, generation = 1, restricted = false, maxAttempts = 10_000)
            val initial = checkNotNull(search.next())
            first[i] = System.nanoTime() - start
            search.record(initial, 1, false)
            while (true) {
                val next = search.next() ?: break
                search.record(next, 1, false)
            }
            exhausted[i] = System.nanoTime() - start
            assertEquals(10_000, search.attempted)
            assertEquals(0, search.remaining)
            assertNull(search.best())
        }
        fun report(name: String, ns: LongArray) {
            ns.sort()
            println("CandidateSearchBenchmark simulated count=10000 ${name}Ns " +
                "P50=${ns[49]} P90=${ns[89]} P95=${ns[94]} P99=${ns[98]}")
        }
        report("first", first)
        report("exhausted", exhausted)
    }
}
