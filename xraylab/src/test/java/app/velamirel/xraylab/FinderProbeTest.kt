package app.velamirel.xraylab

import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test

class FinderProbeTest {
    private val gate = SessionGate()
    private val candidates = (1..18).map {
        Profile("server.example", 443 + it, "tls", "sample", "server.example", null, "", null, "")
    }
    private val passed = ProbeResult(ProbeStage.SUCCESS, httpStatus = 204, elapsedMs = 37)

    @Test fun onlyIdlePersonalResultsAllowSelectionEvenOffline() {
        val offline = FinderState(profiles = listOf(FinderHit(candidates.first(), 1)))
        assertTrue(offline.canSelect)
        assertFalse(offline.canCheck)
        val wifi = offline.copy(network = TunnelNetworks.Transport.WIFI)
        assertTrue(wifi.canSelect)
        assertFalse(wifi.copy(blocked = true).canSelect)
        assertFalse(wifi.copy(work = FinderWork.CHECK).canSelect)
        assertFalse(wifi.copy(tab = FinderTab.GITHUB).canSelect)
    }

    private suspend fun expectAbort(reason: FinderError, run: suspend () -> Unit) {
        try {
            run()
            fail("Published an invalid report")
        } catch (e: FinderException) {
            assertEquals(reason, e.reason)
        }
    }

    @Test fun directSuccessDoesNotConfirmAnyProfileAndOnlySuccessful204Passes() = runBlocking {
        val answers = listOf(
            passed.copy(httpStatus = 200), passed.copy(stage = ProbeStage.HTTP),
            passed.copy(stage = ProbeStage.HTTPS_TIMEOUT, httpStatus = 0), passed,
        )
        val report = checkFinderProfiles(gate, candidates.take(answers.size), { true },
            direct = { FinderDirect.PASSED },
            probe = { answers[candidates.indexOf(it)] },
            progress = {},
        )
        assertEquals(FinderDirect.PASSED, report.direct)
        assertEquals(listOf(false, false, false, true), report.results.values.map { it.passed })
        assertEquals(FinderCheck(true, 37), report.results[candidates[3]])
    }

    @Test fun controlFailureAndOneBadProfileDoNotHideLaterSuccess() = runBlocking {
        val report = checkFinderProfiles(gate, candidates.take(2), { true },
            direct = { throw IOException() },
            probe = { if (it == candidates.first()) throw IOException() else passed },
            progress = {},
        )
        assertEquals(FinderDirect.FAILED, report.direct)
        assertEquals(listOf(FinderCheck(false, 0), FinderCheck(true, 37)), report.results.values.toList())
    }

    @Test fun oneLeaseAndOneControlCoverFirstSixteenDistinctProfilesInInputOrder() = runBlocking {
        var controls = 0
        val attempts = mutableListOf<Profile>()
        val progress = mutableListOf<Int>()
        val input = candidates.reversed().flatMap { listOf(it, it.copy()) }
        val report = checkFinderProfiles(gate, input, { true },
            direct = {
                assertFalse(gate.claimPrimary())
                controls++
                FinderDirect.PASSED
            },
            probe = {
                assertEquals(1, controls)
                assertNull(gate.reserveConsent())
                attempts.add(it)
                passed
            },
            progress = { progress.add(it) },
        )
        assertEquals(candidates.reversed().take(16), attempts)
        assertEquals(attempts, report.results.keys.toList())
        assertEquals((1..16).toList(), progress)
        assertTrue(gate.claimPrimary())
    }

    @Test fun staleControlOrLateProfileCannotPublishResultsFromTheOldNetwork() = runBlocking {
        for (changeDuringControl in listOf(true, false)) {
            var current = true
            val progress = mutableListOf<Int>()
            expectAbort(FinderError.CHANGED) {
                checkFinderProfiles(gate, candidates, { current },
                    direct = {
                        current = !changeDuringControl
                        FinderDirect.PASSED
                    },
                    probe = {
                        assertTrue(current)
                        if (it == candidates[1]) current = false
                        passed
                    },
                    progress = { progress.add(it) },
                )
            }
            assertEquals(if (changeDuringControl) emptyList() else listOf(1), progress)
            assertTrue(gate.claimPrimary())
            gate.releasePrimary()
        }
    }

    @Test fun missingNetworkOrBusyEngineAbortsInsteadOfScoringAProfileFailure() = runBlocking {
        expectAbort(FinderError.NO_PROFILES) {
            checkFinderProfiles(gate, emptyList(), { true }, { throw AssertionError("Control for empty list") },
                { throw AssertionError("Empty profile list") }, {})
        }
        for (stage in listOf(ProbeStage.NO_NETWORK, ProbeStage.NETWORK_CHANGED, ProbeStage.BUSY)) {
            expectAbort(if (stage == ProbeStage.BUSY) FinderError.BUSY else FinderError.CHANGED) {
                checkFinderProfiles(gate, candidates, { true }, { FinderDirect.PASSED },
                    { ProbeResult(stage) }, { fail("Unexpected progress") })
            }
        }
        assertTrue(gate.claimPrimary())
        expectAbort(FinderError.BUSY) {
            checkFinderProfiles(gate, candidates, { true }, { throw AssertionError("Direct while busy") },
                { throw AssertionError("Probe while busy") }, {})
        }
    }

    @Test fun cancellingAnAdmittedProbeRetainsTheLeaseUntilItsWorkerReturns() = runBlocking {
        val release = CompletableDeferred<Unit>()
        val job = launch(start = CoroutineStart.UNDISPATCHED) {
            checkFinderProfiles(gate, candidates, { true }, { FinderDirect.PASSED }, {
                withContext(NonCancellable) { release.await() }
                passed
            }, { fail("Cancelled progress") })
            fail("Cancelled report")
        }
        try {
            job.cancel()
            assertFalse(gate.claimPrimary())
            assertNull(gate.reserveConsent())
        } finally {
            release.complete(Unit)
        }
        withTimeout(5_000) { job.join() }
        assertTrue(job.isCancelled)
        assertTrue(gate.claimPrimary())
    }

    @Test fun cancellationOfDirectControlIsNotReportedAsNetworkFailure() = runBlocking {
        try {
            checkFinderProfiles(gate, candidates, { true }, { throw CancellationException() },
                { throw AssertionError("Probe after cancellation") }, {})
            fail("Direct cancellation swallowed")
        } catch (_: CancellationException) {
            assertTrue(gate.claimPrimary())
        }
    }
}
