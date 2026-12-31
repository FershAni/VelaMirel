package app.velamirel.client.vpn

import app.velamirel.client.vpn.TvWakeRecovery.Action
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Test

class TvWakeRecoveryTest {
    @Test fun delayedValidationWarmsStableLinkOnlyOnce() {
        val window = TvWakeRecovery.WakeWindow()
        assertEquals(Action.SCREEN_ONLY, window.next(changed = false, validated = false))
        assertEquals(Action.WAKE, window.next(changed = false, validated = true))
        assertEquals(Action.NONE, window.next(changed = false, validated = true))
    }

    @Test fun recoveredEthernetBelongsToNormalHandover() {
        val window = TvWakeRecovery.WakeWindow()
        assertEquals(Action.SCREEN_ONLY, window.next(changed = true, validated = false))
        assertEquals(Action.NONE, window.next(changed = true, validated = true))
        assertEquals(Action.NONE, window.next(changed = false, validated = true))
    }

    @Test fun coincidentWakeEventsUseOneBoundedSequence() = runBlocking {
        val recovery = TvWakeRecovery()
        val actions = mutableListOf<Action>()
        val pauses = mutableListOf<Long>()
        repeat(3) {
            recovery.start(this, { true }, { pauses += it }) { window ->
                actions += window.next(changed = false, validated = true)
            }
        }
        yield()
        assertEquals(listOf(2_000L, 6_000L), pauses)
        assertEquals(listOf(Action.WAKE, Action.NONE, Action.NONE), actions)
    }

    @Test fun backgroundOrSessionChangeDropsDelayedWork() = runBlocking {
        val recovery = TvWakeRecovery()
        var current = true
        var scans = 0
        recovery.start(this, { current }, { current = false }) { scans++ }
        yield()
        assertEquals(1, scans)
    }

    @Test fun screenOffCancelsPendingChecksAndAllowsFreshWake() = runBlocking {
        val recovery = TvWakeRecovery()
        val gate = CompletableDeferred<Unit>()
        var old = 0
        var fresh = 0
        recovery.start(this, { true }, { gate.await() }) { old++ }
        yield()
        recovery.cancel()
        recovery.start(this, { true }, {}) { fresh++ }
        gate.complete(Unit)
        yield()
        assertEquals(1, old)
        assertEquals(3, fresh)
    }
}
