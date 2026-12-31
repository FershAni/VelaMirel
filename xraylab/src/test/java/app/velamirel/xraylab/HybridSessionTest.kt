package app.velamirel.xraylab

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test

class HybridSessionTest {
    private val rule = HybridRules(enabled = true, sites = setOf("video.example"))
    @Test fun removingLastRouteRequiresExplicitResetWithoutEnablingAnEmptyHybrid() {
        assertTrue(clearHybridSelection(rule, true, " ", ""))
        assertFalse(clearHybridSelection(rule, false, "", ""))
        assertFalse(clearHybridSelection(rule, true, "", "keep.example"))
        assertFalse(clearHybridSelection(HybridRules(), true, "", ""))
    }
    private val profile = Vless.parse("vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls").single()

    @Test fun siteNamesAreCanonicalAndBounded() {
        assertEquals("a.example", normalizeHybridSite(" *.A.Example. "))
        assertEquals("xn--e1afmkfd.xn--p1ai", normalizeHybridSite("пример.рф"))
        for (invalid in listOf("127.0.0.1", "localhost", "https://a.org/secret", "a..b.org", "*.com",
            "x.org:8443", "u@x.org", "a.*.org", "a".repeat(64) + ".org")) {
            assertNull(invalid, normalizeHybridSite(invalid))
        }
        assertNull(HybridRules(enabled = true).snapshot())
        assertNull(rule.copy(apps = setOf("invalid name")).snapshot())
        assertNull(rule.copy(sites = (0..64).map { "s$it.test" }.toSet()).snapshot())
        assertEquals(64, rule.copy(sites = (1..64).map { "s$it.test" }.toSet()).snapshot()!!.sites.size)
    }

    @Test fun mandatoryXrayCanNarrowButNeverSilentlyReplaceAnEntireSiteRule() {
        assertNull(rule.copy(forceXray = setOf("Video.Example.")).snapshot())
        assertNull(rule.copy(sites = setOf("m.video.example"), forceXray = rule.sites).snapshot())
        assertNotNull(rule.copy(forceXray = setOf("account.video.example")).snapshot())
        assertNull(rule.copy(sites = setOf("httpbin.org")).snapshot())
        assertEquals(setOf("connectivitycheck.gstatic.com"), rule.copy(sites = setOf("gstatic.com")).pinnedSites())
        assertTrue(rule.copy(sites = setOf("nothttpbin.org")).pinnedSites().isEmpty())
    }

    @Test fun changingProofHostKeepsUnrelatedSavedRulesAndDoesNotMutateSource() {
        val saved = HybridRules(true, setOf("chosen.app"),
            setOf("*.HttpBin.org", "child.httpbin.org", "video.example", "nothttpbin.org"),
            setOf("private.example"))
        assertNull(saved.snapshot())
        assertEquals(saved.copy(sites = setOf("video.example", "nothttpbin.org")), saved.restoreSnapshot())
        assertEquals(4, saved.sites.size)
        val onlyProof = saved.copy(apps = emptySet(), sites = setOf("httpbin.org"))
        assertEquals(HybridRules(forceXray = saved.forceXray), onlyProof.restoreSnapshot())
        assertNull(saved.copy(apps = setOf("invalid name")).restoreSnapshot())
        assertNull(saved.copy(sites = setOf("video.example", "private.example")).restoreSnapshot())
    }

    @Test fun unknownAndSharedUidsDoNotImplicitlyOptIntoDpi() {
        val apps = setOf("chosen.app")
        assertEquals(1, appRouteDecision(10, 10, apps, apps))
        assertEquals(0, appRouteDecision(-1, 10, apps, apps))
        assertEquals(0, appRouteDecision(12, 10, emptySet(), apps))
        assertEquals(0, appRouteDecision(12, 10, apps + "other.app", apps))
        assertEquals(2, appRouteDecision(12, 10, apps, apps))
    }

    @Test fun automaticAndManualTakeIndependentImmutableSnapshots() {
        for (auto in listOf(true, false)) {
            val mutable = mutableSetOf("video.example")
            val gate = SessionGate()
            val rules = rule.copy(sites = mutable)
            val id = if (auto) gate.beginAuto(2L, false, rules) else gate.begin(profile, 2L, rules)
            assertTrue(gate.hybridActive.value)
            mutable.clear()
            assertEquals(rule, gate.takeRequest(id) {}!!.routing)
            assertFalse(gate.claimPrimary())
            assertTrue(gate.requestStop())
            assertTrue(gate.hybridActive.value)
            assertFalse(gate.hold(id, HybridFault.LOST))
            gate.finish(id, true)
            assertFalse(gate.hybridActive.value)
            assertTrue(gate.claimPrimary())
        }
    }

    @Test fun heldRouteRejectsStaleEventsAndClearsOnStop() {
        val gate = SessionGate()
        val cancelled = gate.beginAuto(7L, false, rule)
        gate.requestStop()
        assertFalse(gate.hybridActive.value)
        val token = gate.begin(profile, 9L, rule)
        gate.takeRequest(token) {}
        assertFalse(gate.hold(cancelled, HybridFault.BUSY))
        assertTrue(gate.hold(token, HybridFault.BUSY))
        assertEquals(HybridFault.BUSY, gate.hybridFault.value)
        assertEquals(LabState.RUNNING, gate.state.value)
        assertFalse(gate.claimPrimary())
        gate.requestStop()
        gate.finish(token, false)
        val next = gate.beginAuto(9L, false)
        assertFalse(gate.takeRequest(next) {}!!.routing.enabled)
        assertFalse(gate.hold(next, HybridFault.BUSY))
        assertNull(gate.hybridFault.value)
    }

    @Test fun failureOrWorkerCancellationDoesNotDropHybridTunUntilParentStops() = runBlocking {
        for (reason in listOf("expired", "listener", "pump", "open", "linkage")) {
            val held = CompletableDeferred<HybridFault>()
            val parent = launch {
                keepHybridTun(true, { held.complete(it) }) {
                    when (reason) {
                        "expired" -> cancel()
                        "listener" -> throw HybridUnavailable()
                        "pump" -> return@keepHybridTun
                        "open" -> error("failed open")
                        else -> throw UnsatisfiedLinkError()
                    }
                }
            }
            assertEquals(if (reason == "listener") HybridFault.BUSY else HybridFault.LOST,
                withTimeout(1_500) { held.await() })
            assertTrue(parent.isActive)
            parent.cancelAndJoin()
            assertTrue(parent.isCompleted)
        }
    }

    @Test fun explicitStopAndStandaloneFailureNeverEnterHold() = runBlocking {
        var held = false
        val job = launch(start = CoroutineStart.UNDISPATCHED) {
            keepHybridTun(true, { held = true }) { awaitCancellation() }
        }
        job.cancelAndJoin()
        assertFalse(held)
        val failure = runCatching { keepHybridTun(false, { held = true }) { error("open") } }
        assertTrue(failure.isFailure)
        assertFalse(held)
    }

    @Test fun leaseEndsAfterNativeCloseIncludingCancellationAndOpenFailure() = runBlocking {
        for (succeed in listOf(true, false)) {
            val trace = mutableListOf<String>()
            val lease = object : HybridDpiLease {
                override val socketPath = "private"
                override suspend fun release() { trace += "released" }
            }
            val job = launch(start = CoroutineStart.UNDISPATCHED) {
                try {
                    withDpiLease(true, { lease }) {
                        withOwnedTunnel({ trace += "open"; if (succeed) 1 else -1 }, { trace += "close" }) {
                            awaitCancellation()
                        }
                    }
                } catch (cancelled: kotlinx.coroutines.CancellationException) {
                    throw cancelled
                } catch (_: IllegalStateException) {
                    assertFalse(succeed)
                }
            }
            job.cancelAndJoin()
            assertEquals(if (succeed) listOf("open","close","released") else listOf("open","released"), trace)
        }
    }

    @Test fun unavailableDpiCannotStartPlainXrayAndDefaultNeverAcquires() = runBlocking {
        var opened = false
        val result = runCatching { withDpiLease(true, { null }) { opened = true } }
        assertTrue(result.exceptionOrNull() is HybridUnavailable)
        assertFalse(opened)
        withDpiLease(false, { error("unexpected DPI") }) { assertNull(it) }
    }

    @Test fun earlySocksSuccessIsNotEvidenceAndNewGenerationHasFreshCounters() {
        val reports = mutableListOf<String>()
        val first = HybridTraffic { reports.add(it) }
        first.event(2)
        first.event(6)
        first.event(3)
        assertEquals(0, first[4])
        first.event(2)
        first.event(4)
        assertEquals(1, first[4])
        assertEquals(1, reports.count { it.contains("route=dpi selected") })
        val next = HybridTraffic {}
        first.event(4)
        assertEquals(0, next[4])
        assertEquals(0, next[2])
    }
}
