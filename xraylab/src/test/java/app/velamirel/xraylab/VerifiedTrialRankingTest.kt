package app.velamirel.xraylab

import org.junit.Assert.*
import org.junit.Test

class VerifiedTrialRankingTest {
    private val first = requireNotNull(Vless.parseStoredLine(
        "vless://00000000-0000-4000-8000-000000000001@first.example:443?security=tls",
    ))
    private val second = first.copy(host = "second.example")
    private val path = CheckPath(4, setOf("fixture-v4"))
    private val failed = TransferSample(0, 0, CheckFailure.TIMEOUT)
    private val partial = EndpointResults(TransferSample(204, 0), failed)
    private val full = EndpointResults(TransferSample(204, 0), TransferSample(200, 32_768))
    private val before = NetworkBaseline(7, BaselineLink(path, ipv4Available = true), 1, partial, partial)

    private fun observed(after: EndpointResults, generation: Long, elapsed: Long) =
        compareConnectivity(before, after, generation, path, true, 1_000L, elapsed)

    @Test fun twoComparableVerifiedTrialsRankWithoutCommittingALiveSession() {
        val search = CandidateSearch(listOf(listOf(first), listOf(second)), generation = 7,
            restricted = true, monotonicMs = { 1_000L })
        assertEquals(first, search.next())
        assertNull(search.best())
        assertTrue(search.recordVerifiedTrial(first, observed(full, 7, 1_000), 2_000, path))
        assertEquals(first, search.best())
        assertEquals(second, search.next())
        assertTrue(search.recordVerifiedTrial(second, observed(full, 7, 50), 100, path))
        assertEquals(second, search.best())
    }

    @Test fun slowerFullTransferBeatsFastPartialAndCancellationDiscardsTheWinner() {
        val search = CandidateSearch(listOf(listOf(first), listOf(second)), generation = 7,
            restricted = true, monotonicMs = { 1_000L })
        assertEquals(first, search.next())
        assertFalse(search.recordVerifiedTrial(first, observed(partial, 7, 5), 10, path))
        assertNull(search.best())

        assertEquals(second, search.next())
        val staleRoute = compareConnectivity(before, full, 7, path, false, 1_000L, 250)
        assertFalse(search.recordVerifiedTrial(second, staleRoute, 500, path))
        assertNull(search.best())
        val complete = observed(full, 7, 250)
        assertTrue(search.recordVerifiedTrial(second, complete, 500, path))
        assertEquals(second, search.best())

        search.cancel()
        assertNull(search.best())
        assertFalse(search.recordVerifiedTrial(second, complete, 500, path))
        assertNull(search.best())
    }

    @Test fun initialRankingRejectsAnotherVerifiedPathBeforeTheGenerationCallback() {
        val search = CandidateSearch(listOf(listOf(first)), generation = 7, restricted = true,
            monotonicMs = { 1_000L })
        assertEquals(first, search.next())

        // Android can report new link properties for the same Network before the selection callback.
        val changedPath = CheckPath(path.handle, setOf("fixture-v4-updated"))
        val verifiedOnDifferentPath = compareConnectivity(before, full, 7, changedPath, true, 1_000L, 10)
        assertTrue(verifiedOnDifferentPath.verified)
        assertFalse(search.recordVerifiedTrial(first, verifiedOnDifferentPath, 30, path))
        assertNull(search.best())

        val missingPath = compareConnectivity(before, full, 7, null, true, 1_000L, 10)
        assertFalse(search.recordVerifiedTrial(first, missingPath, 30, path))
        assertNull(search.best())
        assertTrue(search.recordVerifiedTrial(first, observed(full, 7, 10), 30, path))
        assertEquals(first, search.best())
    }

    @Test fun unverifiedOrPreviousGenerationTrialCannotBecomeWinner() {
        val search = CandidateSearch(listOf(listOf(first)), generation = 7, restricted = true,
            monotonicMs = { 1_000L })
        assertEquals(first, search.next())
        assertFalse(search.recordVerifiedTrial(first, observed(partial, 7, 10), 100, path))
        val stale = observed(full, 6, 10)
        assertTrue(stale.verified)
        assertFalse(search.recordVerifiedTrial(first, stale, 100, path))
        assertNull(search.best())
        assertTrue(search.recordVerifiedTrial(first, observed(full, 7, 10), 100, path))
        assertEquals(first, search.best())
    }
}

