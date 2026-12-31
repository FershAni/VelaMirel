package app.velamirel.xraylab

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class AutomaticSessionTest {
    private val profiles = (1..5).map {
        Vless.parse("vless://00000000-0000-4000-8000-000000000001@edge$it.example:443?security=tls").single()
    }
    private val path = CheckPath(1, setOf("wifi"))
    private fun report(success: Int, generation: Long = 1L, route: Boolean = true): ConnectivityComparison {
        val missing = TransferSample(0, 0, CheckFailure.TIMEOUT)
        return compareConnectivity(null, EndpointResults(
            if (success >= 1) ProofTarget.CONTROL.expected else missing,
            if (success == 2) ProofTarget.DOWNLOAD.expected else missing,
        ), generation, path, route, 5L, 3L)
    }

    @Test fun gatePreventsPrimaryRaceAndStaleAutoApproval() {
        val gate = SessionGate()
        val id = gate.beginAuto(20, false)
        assertFalse(gate.claimPrimary())
        assertNull(gate.takeRequest(id - 1) {})
        val plan = gate.takeRequest(id) {}!!
        assertNull(plan.profile)
        assertFalse(plan.extended)
        assertEquals(20L, gate.sourceRevision)
        assertTrue(gate.requestStop())
        assertFalse(gate.running(id))
        gate.finish(id, true)
        assertEquals(LabState.IDLE, gate.state.value)
        assertTrue(gate.claimPrimary())
        assertThrows(IllegalStateException::class.java) { gate.beginAuto(20, true) }
    }

    @Test fun lateVerificationCannotChangeStoppedOrNewSession() {
        val gate = SessionGate()
        val old = gate.beginAuto(3, false)
        gate.takeRequest(old) {}
        gate.requestStop()
        assertFalse(gate.publish(old, AutoProgress(AutoStage.CONNECTED, profile = profiles.first())))
        gate.finish(old, true)
        gate.beginAuto(4, true)
        assertFalse(gate.publish(old, AutoProgress(AutoStage.ERROR)))
        assertEquals(AutoStage.ANALYZING, gate.auto.value.stage)
    }

    @Test fun partialStaleAndDirectRepliesNeverVerify() {
        val health = TunnelHealth(1)
        assertEquals(HealthDecision.REJECT, health.accept(report(1)))
        assertEquals(HealthDecision.STALE, health.accept(report(2, 2)))
        assertEquals(HealthDecision.REJECT, health.accept(report(2, route = false)))
        assertEquals(HealthDecision.VERIFIED, health.accept(report(2)))
        assertEquals(HealthDecision.DEGRADED, health.accept(report(1)))
        assertEquals(HealthDecision.DEGRADED, health.accept(report(1)))
        assertEquals(HealthDecision.RETRY, health.accept(report(0)))
        assertEquals(HealthDecision.REOPEN, health.accept(report(0)))
    }

    @Test fun oneBadSampleDoesNotForceHandover() {
        val health = TunnelHealth(1)
        health.accept(report(2))
        assertEquals(HealthDecision.RETRY, health.accept(report(0)))
        assertEquals(HealthDecision.VERIFIED, health.accept(report(2)))
        assertEquals(HealthDecision.RETRY, health.accept(report(0)))
    }

    @Test fun onlyConfirmedProfileMaySurviveUnrelatedCatalogRevision() {
        fun catalog(rev: Long, items: List<Profile>) =
            ActiveCatalogSnapshot(rev, listOf(items), emptyList(), 500L)
        val lease = ActiveLease(catalog(1, profiles))
        assertFalse(lease.retain(catalog(2, profiles)))
        lease.pin(profiles.first())
        assertTrue(lease.retain(catalog(2, profiles.take(1))))
        assertFalse(lease.valid(1, 200))
        assertTrue(lease.valid(2, 499))
        assertFalse(lease.valid(2, 500))
        assertFalse(lease.retain(catalog(3, profiles.drop(1))))
        lease.release()
        assertFalse(lease.retain(catalog(4, profiles)))
    }

    @Test fun replacementMustReverifyAfterLongUptime() {
        var now = 0L
        val queue = CandidateSearch(listOf(profiles), generation = 1, restricted = false, monotonicMs = { now })
        val first = queue.next()!!
        assertTrue(queue.record(first, 1, true))
        now = 900_000L
        queue.reopen(first)
        assertNull(queue.best())
        assertTrue(queue.record(first, 1, true))
        assertEquals(first, queue.best())
    }

    @Test fun retryDoesNotRepeatFirstBatchOnSameNetworkButResetsOnChange() {
        var time = 0L
        val resume = SearchContinuation { time }
        resume.save(4, path, setOf(0, 3))
        assertEquals(setOf(0, 3), resume.resumeIndices(4, path, true))
        assertEquals(null, resume.resumeIndices(4, path, false))
        assertEquals(null, resume.resumeIndices(4, CheckPath(2, setOf("LTE")), true))
        assertEquals(null, resume.resumeIndices(5, path, true))
        time = 600001
        assertEquals(null, resume.resumeIndices(4, path, true))
        assertFalse(AutoProgress(AutoStage.VERIFYING, profile = profiles.first()).toString().contains("edge"))
    }

    @Test fun expiryWithoutCatalogWriteMustNotSkipTheNextSourceOnResume() {
        val resume = SearchContinuation { 100L }
        resume.save(4, path, setOf(0, 1), nextExpiry = 900L)
        assertEquals(setOf(0, 1), resume.resumeIndices(4, path, true, nextExpiry = 900L))
        assertEquals(null, resume.resumeIndices(4, path, true, nextExpiry = null))
        assertEquals(null, resume.resumeIndices(4, path, true, nextExpiry = 950L))
    }

    @Test fun exhaustedRecoveryWaitsForRecheckWithoutClaimingConnectivityAndRemainsStoppable() {
        val gate = SessionGate()
        val id = gate.beginAuto(11, false)
        gate.takeRequest(id) {}
        assertTrue(gate.running(id))
        assertTrue(gate.publish(id, AutoProgress(AutoStage.CONNECTED, profile = profiles.first())))
        val held = AutoProgress(AutoStage.EXHAUSTED, 3, 5, holdingRoute = true)
        assertTrue(gate.publish(id, held))
        assertNull(gate.currentProfile.value)
        assertTrue(gate.state.value.canRecheck(LiveState.LIMITED))
        assertEquals(AutoStage.EXHAUSTED, held.stage.visibleStage(gate.state.value, LiveState.LIMITED))
        assertFalse(gate.claimPrimary())
        assertTrue(gate.requestStop())
        gate.finish(id, true)
        assertEquals(LabState.IDLE, gate.state.value)
        assertTrue(gate.claimPrimary())
    }

    @Test fun failedAndCancelledAttemptsAlwaysCloseBeforeReplacement() = runBlocking {
        var opened = 0
        var closed = 0
        for (i in 0..2) {
            try {
                withOwnedTunnel({ ++opened }, { closed++ }) {
                    assertEquals(opened - 1, closed)
                    if (i == 0) throw IllegalStateException()
                    if (i == 1) throw CancellationException()
                }
                assertEquals(2, i)
            } catch (_: CancellationException) {
                assertEquals(1, i)
            } catch (_: IllegalStateException) {
                assertEquals(0, i)
            }
        }
        assertEquals(3, closed)
    }
}
