package app.velamirel.xraylab

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test

class CatalogDiagnosticRunnerTest {
    @Test fun boundedBatchOwnsOneLeaseAndReportsOnlyConfirmedExchanges() = runBlocking {
        val gate = SessionGate()
        val progress = mutableListOf<Int>()
        var result: CatalogDiagnosticSummary? = null
        assertEquals(ProfileDiagnosticOutcome.COMPLETED, runCatalogDiagnostics(
            gate, (1..30).toList(), { true }, { candidate ->
                assertFalse(gate.claimPrimary())
                assertNull(gate.reserveConsent())
                candidate % 3 == 0
            }, { progress.add(it.attempted) }, { result = it },
        ))
        assertEquals((1..16).toList(), progress)
        assertEquals(CatalogDiagnosticSummary(16, 16, 5, available = 30), result)
        assertTrue(gate.claimPrimary())
    }

    @Test fun changedSnapshotDiscardsLateResultAndDoesNotAdvance() = runBlocking {
        val gate = SessionGate()
        var revision = 6
        var attempted = 0
        assertEquals(ProfileDiagnosticOutcome.STALE, runCatalogDiagnostics(
            gate, listOf(1, 2), { revision == 6 }, {
                revision++
                attempted++
                true
            }, { fail("Published stale progress") }, { fail("Published stale summary") },
        ))
        assertEquals(1, attempted)
        assertTrue(gate.claimPrimary())
    }

    @Test fun cancellationDuringBlockingCheckRetainsLeaseAndDiscardsResult() = runBlocking {
        val gate = SessionGate()
        val entered = CompletableDeferred<Unit>()
        val release = CountDownLatch(1)
        var calls = 0
        val run = async {
            runCatalogDiagnostics(gate, listOf(1, 2), { true }, {
                calls++
                withContext(Dispatchers.IO) {
                    entered.complete(Unit)
                    check(release.await(5, TimeUnit.SECONDS))
                    true
                }
            }, { fail("Published cancelled progress") }, { fail("Published cancelled summary") })
        }
        try {
            withTimeout(5_000) { entered.await() }
            run.cancel()
            assertFalse(gate.claimPrimary())
            assertNull(gate.reserveConsent())
        } finally {
            release.countDown()
        }
        withTimeout(5_000) { run.join() }
        assertEquals(1, calls)
        assertTrue(gate.claimPrimary())
    }
}
