package app.velamirel.client.autopilot

import app.velamirel.client.core.AutopilotStatusSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AutopilotSessionTest {
    private val previous = AutopilotStatusSnapshot(
        state = "active", diagnosis = "dpi_bypass_active", activeLabel = "previous",
        activePresetCode = 2, scoreBps = 1234L, handshakeMs = 87, probeRxBytes = 654L,
        fromCache = true, mutationsCount = 3, elapsedMs = 900L, cachedTriplets = 2,
        networkKey = "wifi_1", ispAsn = "wifi", synthesizedArgs = "old",
        tspuProfile = "previous", videoTcpSeen = true,
    )

    @Test
    fun cancelOnlyKeepsTheNumberOfSavedStrategies() {
        val active = AutopilotUiState(bannerDismissed = true, snapshot = previous)
        val stopped = active.endSession()
        assertEquals(AutopilotStatusSnapshot(cachedTriplets = 2), stopped.snapshot)
        assertFalse(stopped.bannerDismissed)
        assertEquals(AutopilotStatusSnapshot(), stopped.endSession(clearCache = true).snapshot)
    }

    @Test
    fun lateMonitorCannotRestoreDisabledSessionOrRecommendWarp() {
        val disabled = AutopilotUiState(enabled = false, snapshot = previous).endSession()
        assertEquals(disabled, disabled.withMonitorResult(disabled.sessionId, previous))
        val recommendation = previous.copy(state = "warp_recommended", recommendWarp = true)
        assertEquals(disabled, disabled.withMonitorResult(disabled.sessionId, recommendation))
    }

    @Test
    fun offThenOnRejectsBothPendingStartAndLateTickFromPreviousSession() {
        val running = AutopilotUiState(snapshot = previous)
        val disabled = running.endSession().copy(enabled = false)
        val rearmed = disabled.copy(enabled = true)
        assertFalse(rearmed.canStart(running.sessionId))
        assertEquals(rearmed, rearmed.withMonitorResult(running.sessionId, previous))
        assertTrue(rearmed.canStart(rearmed.sessionId))
        val current = rearmed.endSession()
        val next = previous.copy(networkKey = "cell_2", handshakeMs = 35)
        assertEquals(next, current.withMonitorResult(current.sessionId, next).snapshot)
    }

    @Test
    fun strategyDetailsRequireCurrentAutomaticSession() {
        assertTrue(previous.hasCurrentStrategy(null))
        assertTrue(previous.copy(state = "probing").hasCurrentStrategy(null))
        assertFalse(previous.copy(activeLabel = " ").hasCurrentStrategy(null))
        assertFalse(previous.copy(state = "probing", activeLabel = "").hasCurrentStrategy(null))
        assertFalse(previous.copy(state = "probing", fromCache = false).hasCurrentStrategy(null))
        for (blocked in RescanBlockReason.entries) {
            assertFalse(previous.hasCurrentStrategy(blocked))
        }
        for (state in listOf("idle", "offline", "inconclusive", "warp_recommended")) {
            assertFalse(previous.copy(state = state).hasCurrentStrategy(null))
        }
    }
}
