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

class ProfileDiagnosticTest {
    @Test fun leaseFencesCompetingStartsUntilConfirmationCompletes() = runBlocking {
        val gate = SessionGate()
        val publishing = CompletableDeferred<Unit>()
        val done = CompletableDeferred<Unit>()
        var confirms = 0
        val run = async {
            runProfileDiagnostic(gate, { true }, { 7 }) {
                assertEquals(7, it)
                publishing.complete(Unit)
                withTimeout(5_000) { done.await() }
                confirms++
            }
        }
        try {
            withTimeout(5_000) { publishing.await() }
            assertNull(gate.reserveConsent())
            assertFalse(gate.claimPrimary())
            assertEquals(ProfileDiagnosticOutcome.BUSY,
                runProfileDiagnostic(gate, { true }, { error("Concurrent probe started") }) {})
        } finally {
            done.complete(Unit)
        }
        assertEquals(ProfileDiagnosticOutcome.COMPLETED, run.await())
        assertEquals(1, confirms)
        assertTrue(gate.claimPrimary())
    }

    @Test fun staleTicketCannotPublishAndPendingVpnConsentDeclinesCheck() = runBlocking {
        val gate = SessionGate()
        var revision = 1
        val reviewed = revision
        assertEquals(ProfileDiagnosticOutcome.STALE,
            runProfileDiagnostic(gate, { revision == reviewed }, { ++revision }) { fail("Published stale result") })
        val reservation = requireNotNull(gate.reserveConsent())
        try {
            assertEquals(ProfileDiagnosticOutcome.BUSY,
                runProfileDiagnostic(gate, { true }, { error("Probe entered while consent pending") }) {})
        } finally {
            gate.releaseConsent(reservation)
        }
        assertEquals(ProfileDiagnosticOutcome.STALE,
            runProfileDiagnostic(gate, { false }, { error("Stale admission") }) {})
        assertTrue(gate.claimPrimary())
    }

    @Test fun cancellationDiscardsLateResultButDoesNotReleaseInFlightWorker() = runBlocking {
        val gate = SessionGate()
        val entered = CompletableDeferred<Unit>()
        val release = CountDownLatch(1)
        var published = false
        val run = async {
            runProfileDiagnostic(gate, { true }, {
                withContext(Dispatchers.IO) {
                    entered.complete(Unit)
                    check(release.await(5, TimeUnit.SECONDS))
                    7
                }
            }) { published = true }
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
        assertFalse(published)
        assertTrue(gate.claimPrimary())
    }
}
