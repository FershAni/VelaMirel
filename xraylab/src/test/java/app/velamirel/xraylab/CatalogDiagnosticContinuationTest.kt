package app.velamirel.xraylab

import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class CatalogDiagnosticContinuationTest {
    @Test fun explicitNextBatchContinuesInOriginalOrderAndNeverRepeats() = runBlocking {
        val gate = SessionGate()
        val inputs = (1..23).toMutableList()
        var cursor = CatalogDiagnosticCursor.capture(inputs)
        inputs.reverse()
        val attempts = mutableListOf<Int>()
        fun successful(value: Int): Boolean {
            attempts.add(value)
            return true
        }
        assertEquals(ProfileDiagnosticOutcome.COMPLETED, runCatalogDiagnostics(
            gate, cursor.remaining, { true }, ::successful, {}, { cursor = cursor.advance(it) },
        ))
        assertEquals(16, cursor.checked)
        assertEquals(23, cursor.total)
        assertEquals((1..16).toList(), attempts) // No automatic second batch.
        assertEquals(ProfileDiagnosticOutcome.COMPLETED, runCatalogDiagnostics(
            gate, cursor.remaining, { true }, ::successful, {}, { cursor = cursor.advance(it) },
        ))
        assertEquals((1..23).toList(), attempts)
        assertTrue(cursor.remaining.isEmpty())
    }

    @Test fun softLimitAdvancesByCompletedCountNotSampleSize() = runBlocking {
        val gate = SessionGate()
        var cursor = CatalogDiagnosticCursor.capture((1..25).toList())
        var now = 0L
        assertEquals(ProfileDiagnosticOutcome.COMPLETED, runCatalogDiagnostics(
            gate, cursor.remaining, { true }, {
                now += 60_000
                true
            }, {}, { cursor = cursor.advance(it) }, clockMs = { now },
        ))
        assertEquals(1, cursor.checked)
        assertEquals(2, cursor.remaining.first())
        assertEquals(24, cursor.remaining.size)
    }

    @Test fun staleSnapshotCannotProduceAnAdvance() = runBlocking {
        val gate = SessionGate()
        val cursor = CatalogDiagnosticCursor.capture(listOf(1, 2, 3))
        var live = true
        assertEquals(ProfileDiagnosticOutcome.STALE, runCatalogDiagnostics(
            gate, cursor.remaining, { live }, { live = false; true },
            { fail("Unexpected progress") }, { fail("Stale run must not advance") },
        ))
        assertEquals(0, cursor.checked)
        assertEquals(listOf(1, 2, 3), cursor.remaining)
    }
}
