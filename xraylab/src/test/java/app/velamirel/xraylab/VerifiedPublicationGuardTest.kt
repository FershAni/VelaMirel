package app.velamirel.xraylab

import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test

class VerifiedPublicationGuardTest {
    private val path = CheckPath(4, setOf("fixture-a"))
    private val changedPath = CheckPath(4, setOf("fixture-b"))
    private val full = EndpointResults(TransferSample(204, 0), TransferSample(200, 32_768))

    private fun proof(generation: Long = 7L, proofPath: CheckPath? = path) =
        compareConnectivity(null, full, generation, proofPath, true, 1_000L, 10)

    @Test fun sameHandleChangedPathCannotConfirmOrPublishBeforeCallback() {
        var latest: CheckPath? = changedPath
        val check = VerifiedPublicationGuard(7, path, { true }, { latest }, { true })
        assertEquals(VerifiedPublicationDecision.PATH_BLOCKED, check.evaluate(proof()))
        latest = path
        assertEquals(VerifiedPublicationDecision.ACCEPT, check.evaluate(proof()))
        latest = null
        assertEquals(VerifiedPublicationDecision.PATH_BLOCKED, check.evaluate(proof()))
        latest = path
        assertEquals(VerifiedPublicationDecision.STALE, check.evaluate(proof(generation = 6)))
        assertEquals(VerifiedPublicationDecision.PATH_BLOCKED, check.evaluate(proof(proofPath = changedPath)))
    }

    @Test fun routeOrCatalogRevisionChangesDuringConfirmationPreventLiveResult() {
        var owner = true
        var latest = path
        val check = VerifiedPublicationGuard(7, path, { owner }, { latest }, { true })
        assertEquals(VerifiedPublicationDecision.ACCEPT, check.evaluate(proof()))
        // Simulates the interval in which the caller persists its confirmation.
        latest = changedPath
        assertEquals(VerifiedPublicationDecision.PATH_BLOCKED, check.evaluate(proof()))
        latest = path
        owner = false
        assertEquals(VerifiedPublicationDecision.STALE, check.evaluate(proof()))
    }

    @Test fun ownerIsRecheckedAfterReadingPathAndNewRecheckDoesNotClaimSuccess() {
        var current = true
        val callbackChangesDuringRead = VerifiedPublicationGuard(7, path, { current }, {
            current = false
            path
        }, { true })
        assertEquals(VerifiedPublicationDecision.STALE, callbackChangesDuringRead.evaluate(proof()))
        val manual = VerifiedPublicationGuard(7, path, { true }, { path }, { false })
        assertEquals(VerifiedPublicationDecision.RECHECK, manual.evaluate(proof()))
    }

    @Test fun missingReadWithoutCallbackWaitsAndExplicitRetryRechecksTheRecoveredPath() = runBlocking {
        var pathNow: CheckPath? = null
        val rechecks = MutableStateFlow(0L)
        val check = VerifiedPublicationGuard(7, path, { true }, { pathNow }, { true })
        assertEquals(VerifiedPublicationDecision.PATH_BLOCKED, check.evaluate(proof()))
        var limited = false
        val retry = async(start = CoroutineStart.UNDISPATCHED) {
            awaitHeldRouteRetry({ true }, 0L, rechecks) { limited = true }
        }
        assertTrue(limited)
        assertFalse(retry.isCompleted)
        val p = Vless.parse("vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls").single()
        val groups = listOf(listOf(p), listOf(p))
        val firstProgress = blockedPathProgress(groups, 1, holdingRoute = true)
        assertEquals(AutoStage.EXHAUSTED, firstProgress.stage)
        assertTrue(firstProgress.holdingRoute)
        rechecks.value = 1L
        assertTrue(withTimeout(1_000L) { retry.await() })
        assertEquals(VerifiedPublicationDecision.PATH_BLOCKED, check.evaluate(proof()))
        val repeatedProgress = blockedPathProgress(groups, 0, holdingRoute = true)
        assertEquals(AutoStage.EXHAUSTED, repeatedProgress.stage)
        assertEquals(1, repeatedProgress.total)
        assertTrue(repeatedProgress.holdingRoute)
        val secondRetry = async(start = CoroutineStart.UNDISPATCHED) {
            awaitHeldRouteRetry({ true }, 1L, rechecks) {}
        }
        assertFalse(secondRetry.isCompleted)
        rechecks.value = 2L
        assertTrue(withTimeout(1_000L) { secondRetry.await() })
        pathNow = path
        assertEquals(VerifiedPublicationDecision.ACCEPT, check.evaluate(proof()))
    }

    @Test fun staleOwnerNeverEntersOrResumesHeldRetry() = runBlocking {
        var owner = true
        val rechecks = MutableStateFlow(0L)
        val wait = async(start = CoroutineStart.UNDISPATCHED) {
            awaitHeldRouteRetry({ owner }, 0L, rechecks) {}
        }
        assertFalse(wait.isCompleted)
        owner = false
        assertFalse(awaitHeldRouteRetry({ owner }, 0L, rechecks) { fail("stale activation") })
        rechecks.value = 1L
        assertFalse(withTimeout(1_000L) { wait.await() })
        val guard = VerifiedPublicationGuard(7, path, { owner }, { error("stale path read") }, { true })
        assertEquals(VerifiedPublicationDecision.STALE, guard.evaluate(proof()))
    }

    @Test fun missingEvidenceIsRejectionNotStaleOrPathLoss() {
        val noProof = compareConnectivity(null, EndpointResults(TransferSample(0, 0), TransferSample(0, 0)),
            7, path, true, 1_000L, 10)
        val guard = VerifiedPublicationGuard(7, path, { true }, { error("no path read for failed proof") }, { true })
        assertEquals(VerifiedPublicationDecision.REJECT, guard.evaluate(noProof))
    }
}
