package app.velamirel.xraylab

import org.junit.Assert.*
import org.junit.Test

class HeldRecoveryRetryTest {
    private val exhausted = AutoProgress(AutoStage.EXHAUSTED, attempt = 2, total = 2, holdingRoute = true)

    @Test fun continueBecomesActionableOnLimitedUpdateAfterExhaustedIsPublished() {
        val state = LabState.RUNNING
        val liveUpdates = listOf(LiveState.RECONNECTING, LiveState.LIMITED)
        val actions = liveUpdates.map { live ->
            val prompt = state.recoveryPrompt(live, exhausted, null)?.retry
            prompt?.takeIf { state.canRecheck(live, exhausted) }
        }
        assertEquals(listOf(null, R.string.xa_continue), actions)
    }

    @Test fun continueIsNotActionableUntilSessionOwnsRunningRoute() {
        for (state in LabState.entries - LabState.RUNNING) {
            assertNull(state.recoveryPrompt(LiveState.LIMITED, exhausted, null))
            assertFalse(state.canRecheck(LiveState.LIMITED, exhausted))
        }
    }
}
