package app.velamirel.xraylab

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test

class CatalogDiagnosticBudgetTest {
    @Test fun probeAdmittedBeforeDeadlineMayReturnAtOrAfterItWithoutStartingNext() = runBlocking {
        for (elapsed in listOf(60_000L, 65_000L)) {
            val gate = SessionGate()
            var now = 15L
            val visited = mutableListOf<Int>()
            var summary: CatalogDiagnosticSummary? = null
            assertEquals(ProfileDiagnosticOutcome.COMPLETED, runCatalogDiagnostics(
                gate, (1..23).toList(), { true }, {
                    visited.add(it)
                    assertFalse(gate.claimPrimary())
                    now += elapsed
                    true
                }, {}, { summary = it }, clockMs = { now },
            ))
            assertEquals(listOf(1), visited)
            assertEquals(CatalogDiagnosticSummary(16, 1, 1, available = 23, budgetReached = true), summary)
            assertTrue(gate.claimPrimary())
        }
    }

    @Test fun finishingLastProfileAtBoundaryIsNotPartialAndStaleResultsAreDiscarded() = runBlocking {
        val gate = SessionGate()
        var now = 0L
        var valid = true
        var summary: CatalogDiagnosticSummary? = null
        assertEquals(ProfileDiagnosticOutcome.COMPLETED, runCatalogDiagnostics(
            gate, listOf(1), { valid }, { now = 60_000L; true }, {}, { summary = it }, clockMs = { now },
        ))
        assertEquals(CatalogDiagnosticSummary(1, 1, 1), summary)
        assertEquals(ProfileDiagnosticOutcome.STALE, runCatalogDiagnostics(
            gate, listOf(1, 2), { valid }, {
                now += 60_000L
                valid = false
                true
            }, { fail("Published stale progress") }, { fail("Published stale summary") }, clockMs = { now },
        ))
    }

    @Test fun cancellationWinsOverBudgetAndDoesNotReleaseEarly() = runBlocking {
        val gate = SessionGate()
        var now = 0L
        val entered = CompletableDeferred<Unit>()
        val drain = CompletableDeferred<Unit>()
        val run = async {
            runCatalogDiagnostics(gate, listOf(1, 2), { true }, {
                withContext(NonCancellable) {
                    entered.complete(Unit)
                    withTimeout(5_000) { drain.await() }
                }
                true
            }, { fail("Published cancelled progress") }, { fail("Published cancelled summary") }, clockMs = { now })
        }
        try {
            withTimeout(5_000) { entered.await() }
            now = 60_000L
            run.cancel()
            assertFalse(gate.claimPrimary())
        } finally {
            drain.complete(Unit)
        }
        withTimeout(5_000) { run.join() }
        assertTrue(gate.claimPrimary())
    }
}
