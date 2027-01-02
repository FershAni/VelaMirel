package app.velamirel.client.vpn

import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.warp.VelaWarpController
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnTransitions248Test {
    @Test
    fun forcedReloadSurvivesARepeatedChoiceAndRefusalUntilTheEngineAcceptsIt() {
        val transitions = VpnTransitions()
        transitions.newSession()
        val imported = checkNotNull(transitions.select({ true }, forceRestart = true) {})
        val repeated = checkNotNull(transitions.select({ true }) {})
        assertFalse(transitions.markApplied(imported))
        assertTrue(transitions.restartRequired)
        transitions.reject(repeated, true, stop = { error("Still running") }, keep = {})
        assertTrue(transitions.restartRequired)
        transitions.markApplied(transitions.newMode())
        assertFalse(transitions.restartRequired)
        transitions.select({ true }, forceRestart = true) {}
        transitions.newSession()
        assertFalse(transitions.restartRequired)
    }

    @Test
    fun delayedRegistrationStillOwnsTheRetainedHybridAfterRepeatAndRejection() = runBlocking {
        val transitions = VpnTransitions()
        val start = transitions.newSession()
        val hybrid = TunnelRoutingMode.HYBRID_WARP_SPLIT
        val enrollment = HybridEnrollment()
        val registration = CompletableDeferred<Unit>()
        var installed = false
        val worker = launch(start = CoroutineStart.UNDISPATCHED) {
            registration.await()
            installed = enrollment.owns(coroutineContext[Job], start, transitions.current)
            if (installed) enrollment.worker = null
        }
        enrollment.worker = worker
        assertEquals(TunnelRoutingMode.DPI_ONLY, enrollment.runtime(hybrid))
        assertTrue(enrollment.reusable(hybrid, TunnelRoutingMode.DPI_ONLY))
        transitions.markApplied(transitions.newMode())
        transitions.reject(transitions.newMode(), true, stop = { error("Lost running hybrid") }, keep = {})
        registration.complete(Unit)
        worker.join()
        assertTrue(installed)
        assertEquals(hybrid, enrollment.runtime(hybrid))
    }

    @Test
    fun registrationCannotCrossEngineOrSessionReplacement() {
        val transitions = VpnTransitions()
        val first = transitions.newSession()
        val enrollment = HybridEnrollment()
        val worker = Job()
        enrollment.worker = worker
        assertFalse(enrollment.owns(worker, first, transitions.newSession()))
        enrollment.cancel()
        assertTrue(worker.isCancelled)
        assertFalse(enrollment.owns(worker, first, first))
    }

    @Test
    fun rejectedMasqueKeepsHybridThatFinishedInstallingAfterTheMasqueSelection() {
        val transitions = VpnTransitions()
        val dpi = transitions.newSession()
        val initial = VelaTuningSettings(
            engineOperatingMode = "dpi_only", modeSplitByNetwork = true,
            wifiRoutingMode = TunnelRoutingMode.DPI_ONLY.key,
            mobileRoutingMode = TunnelRoutingMode.FULL_WARP_AWG.key,
        )
        val hybrid = VelaWarpController.syncTuningForManualModeSelection(
            initial, TunnelRoutingMode.HYBRID_WARP_SPLIT, isMobile = false,
        )
        val masque = VelaWarpController.syncTuningForManualModeSelection(
            hybrid, TunnelRoutingMode.FULL_WARP_MASQUE, isMobile = false,
        )
        var saved = initial
        val installing = checkNotNull(transitions.select({ true }, undo = {
            saved = VelaWarpController.restoreManualModeSelection(initial, hybrid, saved)
        }) { saved = hybrid })
        val latest = checkNotNull(transitions.select({ true }, forceRestart = true, undo = {
            saved = VelaWarpController.restoreManualModeSelection(hybrid, masque, saved)
        }) { saved = masque })
        assertFalse(transitions.markApplied(installing))
        assertEquals(dpi.mode, transitions.applied)
        assertEquals(masque, saved)
        assertTrue(transitions.restartRequired)
        transitions.reject(latest, true, stop = { error("Hybrid is installed") }, keep = {})
        assertEquals(hybrid, saved)
        assertTrue(transitions.restartRequired)
    }

    @Test
    fun rejectedRapidSelectionsRestoreOnlyTheFieldsTheyChanged() {
        val transitions = VpnTransitions()
        transitions.newSession()
        val initial = VelaTuningSettings(
            engineOperatingMode = "dpi_only", modeSplitByNetwork = true,
            wifiRoutingMode = TunnelRoutingMode.DPI_ONLY.key,
            mobileRoutingMode = TunnelRoutingMode.FULL_WARP_MASQUE.key,
        )
        var settings = initial
        fun select(mode: TunnelRoutingMode): VpnRequest {
            val before = settings
            val selected = VelaWarpController.syncTuningForManualModeSelection(before, mode, isMobile = false)
            return checkNotNull(transitions.select({ true }, undo = {
                settings = VelaWarpController.restoreManualModeSelection(before, selected, settings)
            }) { settings = selected })
        }
        val first = select(TunnelRoutingMode.FULL_WARP_AWG)
        val second = select(TunnelRoutingMode.HYBRID_WARP_SPLIT)
        settings = settings.copy(mobileRoutingMode = TunnelRoutingMode.FULL_WARP_AWG.key, dohEnabled = !initial.dohEnabled)
        transitions.reject(first, true, stop = { error("Stale stop") }, keep = { error("Stale rollback") })
        transitions.reject(second, true, stop = { error("Still running") }, keep = {})
        assertEquals(initial.copy(mobileRoutingMode = TunnelRoutingMode.FULL_WARP_AWG.key, dohEnabled = !initial.dohEnabled), settings)
        val applied = select(TunnelRoutingMode.FULL_WARP_MASQUE)
        transitions.markApplied(applied)
        transitions.reject(applied, true, stop = { error("Still running") }, keep = {})
        assertEquals(TunnelRoutingMode.FULL_WARP_MASQUE.key, settings.wifiRoutingMode)
    }

    @Test
    fun queuedRefreshSurvivesNoOpOrRejectedSelectionAndReadsTheLatestNetwork() = runBlocking {
        for (retained in listOf(false, true)) {
            val transitions = VpnTransitions()
            val session = transitions.newSession().session
            val mutex = Mutex(locked = true)
            var network = PhysicalNetworkSnapshot(null, 9L, false, false, 1)
            val calls = mutableListOf<Long>()
            val refresh = launch(start = CoroutineStart.UNDISPATCHED) {
                transitions.refresh(session) { request ->
                    mutex.withLock {
                        if (request != transitions.current) return@withLock false
                        val read = network
                        if (read.generation == 9L) network = read.copy(generation = 10L)
                        transitions.commitNetwork(request, read, { network }) { calls.add(read.generation) }
                    }
                }
            }
            val selection = transitions.newMode()
            mutex.unlock()
            if (retained) transitions.reject(selection, true, stop = { error("Still running") }, keep = {})
            else transitions.markApplied(selection)
            withTimeout(3_000) { refresh.join() }
            assertEquals(listOf(10L), calls)
        }
    }

    @Test
    fun stoppedSessionReleasesRefreshWaitingForAnInterruptedModeSwitch() = runBlocking {
        val transitions = VpnTransitions()
        val session = transitions.newSession().session
        transitions.newMode()
        val refresh = launch(start = CoroutineStart.UNDISPATCHED) {
            transitions.refresh(session) { error("Cannot update a stopped session") }
        }
        assertTrue(refresh.isActive)
        transitions.newSession()
        withTimeout(3_000) { refresh.join() }
    }

    @Test
    fun manualSaveAlreadyOwnsTheRequestWhenOldFailureOrNetworkCommitArrives() {
        val transitions = VpnTransitions()
        val old = transitions.newSession()
        val wifi = PhysicalNetworkSnapshot(null, 3L, false, false, 1)
        var saved = "old"
        val selected = transitions.select({ true }) {
            saved = "new"
            for (retained in listOf(false, true)) {
                transitions.reject(old, retained, stop = { error("Old stop") }, keep = { saved = "rollback" })
            }
            assertFalse(transitions.commitNetwork(old, wifi, { wifi }) { saved = "old network" })
        }
        assertEquals("new", saved)
        assertEquals(transitions.current, selected)
        assertNotEquals(old.mode, transitions.current.mode)
    }

    @Test
    fun manualSaveWhileStoppedPersistsWithoutQueuingALiveRequest() {
        val transitions = VpnTransitions()
        val before = transitions.current
        var saved = false
        assertNull(transitions.select({ false }) { saved = true })
        assertTrue(saved)
        assertEquals(before, transitions.current)
    }

    @Test
    fun repeatedSelectionAndPreflightRejectionDoNotConsumePhysicalHandover() {
        val transitions = VpnTransitions()
        val start = transitions.newSession()
        val mobile = PhysicalNetworkSnapshot(null, 11L, true, false, 1, "mobile")
        val repeat = checkNotNull(transitions.select({ true }) {})
        assertTrue(transitions.currentHandover(start.session, mobile, mobile))
        assertFalse(transitions.commitNetwork(start, mobile, { mobile }) { error("Stale auto mode") })
        assertTrue(transitions.markApplied(repeat))
        assertTrue(transitions.currentHandover(start.session, mobile, mobile))
        val rejected = checkNotNull(transitions.select({ true }) {})
        transitions.reject(rejected, retained = true, stop = { error("Should be retained") }, keep = {})
        assertTrue(transitions.currentHandover(start.session, mobile, mobile))
        assertFalse(transitions.currentHandover(start.session, mobile, mobile.copy(generation = 12L)))
        assertFalse(transitions.currentHandover(start.session, mobile, null))
        transitions.newSession()
        assertFalse(transitions.currentHandover(start.session, mobile, mobile))
    }

    @Test
    fun failedReplacementDoesNotPublishRequestedMode() {
        val transitions = VpnTransitions()
        val masque = transitions.newSession()
        assertTrue(transitions.markApplied(masque))
        val awg = transitions.newMode()
        var stops = 0
        transitions.reject(awg, retained = false, stop = {
            stops++
            transitions.newSession()
        }, keep = { error("MASQUE was already stopped") })

        assertEquals(1, stops)
        assertEquals(masque.mode, transitions.applied)
        assertFalse(transitions.markApplied(awg))
    }

    @Test
    fun preflightFailureKeepsThePreviousEngineWithoutLeavingASwitchPending() {
        val transitions = VpnTransitions()
        transitions.newSession()
        val failed = transitions.newMode()
        var restored = false
        transitions.reject(failed, retained = true, stop = { error("Still running") }, keep = { restored = true })

        assertTrue(restored)
        assertEquals(failed.session, transitions.current.session)
        assertNotEquals(failed.mode, transitions.applied)
        assertEquals(transitions.current.mode, transitions.applied)
        assertFalse(transitions.markApplied(failed))
    }

    @Test
    fun staleStartupAndLiveFailureCannotCancelTheNewSelection() {
        val transitions = VpnTransitions()
        val startup = transitions.newSession()
        val firstSwitch = transitions.newMode()
        val latest = transitions.newMode()
        for (old in listOf(startup, firstSwitch)) {
            transitions.reject(old, retained = false, stop = { error("Stale teardown") }, keep = { error("Stale save") })
            assertFalse(transitions.markApplied(old))
        }
        assertTrue(transitions.markApplied(latest))
        assertEquals(latest.mode, transitions.applied)
    }

    @Test
    fun delayedTeardownCannotClearReusedProtectorFromTheSameService() {
        val transitions = VpnTransitions()
        val protector = Any()
        var installed: Any? = protector
        transitions.newSession()
        val stopping = transitions.newSession()
        // Native cleanup already started. The same service accepts another START before cleanup ends.
        val restarted = transitions.newSession()
        assertFalse(transitions.commit(stopping, { installed === protector }) { installed = null })
        assertSame(protector, installed)
        assertTrue(transitions.markApplied(restarted))
        val finalStop = transitions.newSession()
        assertTrue(transitions.commit(finalStop, { installed === protector }) { installed = null })
        assertTrue(installed == null)
    }

    @Test
    fun networkMustStillBeCurrentWhenSavingTheResolvedMode() {
        val transitions = VpnTransitions()
        val request = transitions.newSession()
        val wifi = PhysicalNetworkSnapshot(null, 10L, false, false, 1, "wifi")
        val mobile = wifi.copy(isMobile = true, networkKey = "mobile", generation = 11L)
        val returned = wifi.copy(generation = 12L)
        var saves = 0
        for (latest in listOf(mobile, returned, null)) {
            assertFalse(transitions.commitNetwork(request, wifi, { latest }) { saves++ })
        }
        assertTrue(transitions.commitNetwork(request, returned, { returned.copy() }) { saves++ })
        transitions.newMode()
        assertFalse(transitions.commitNetwork(request, returned, { returned }) { saves++ })
        assertEquals(1, saves)
    }
}
