package app.velamirel.xraylab

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class DiagnosticsRunTest {
    @Test fun boundedCountersDoNotTreatProfileExchangeAsConnected() = runBlocking {
        val tested = mutableListOf<Int>()
        val run = DiagnosticsRunFixture()
        val result = run.run((0 until 40).asSequence(), { true }) {
            tested.add(it)
            it % 2 == 0
        }
        assertEquals((0 until 16).toList(), tested)
        assertEquals(DiagnosticsRunFixture.Summary(16, 8, 8), result)
    }

    @Test fun explicitCancelDiscardsLateResultAndDoesNotReleaseInFlightProbe() = runBlocking {
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Boolean>()
        val run = DiagnosticsRunFixture()
        val pending = async {
            run.run(sequenceOf(1, 2), { true }) {
                entered.complete(Unit)
                release.await()
            }
        }
        entered.await()
        assertTrue(run.cancel())
        assertTrue(run.stopping)
        assertNull(run.run(sequenceOf(3), { true }) { error("Reentered while stopping") })
        release.complete(true)
        assertNull(pending.await())
        assertFalse(run.stopping)
        assertEquals(DiagnosticsRunFixture.Summary(1, 0, 1),
            run.run(sequenceOf(3), { true }) { false })
    }

    @Test fun failedAdmissionAndStaleSnapshotNeverPublishResults() = runBlocking {
        var current = false
        val run = DiagnosticsRunFixture()
        assertNull(run.run(sequenceOf(1), { current }) { error("Invalid admission") })
        current = true
        var attempted = 0
        assertNull(run.run(sequenceOf(1, 2), { current }) {
            attempted++
            current = false
            true
        })
        assertEquals(1, attempted)
    }
}
