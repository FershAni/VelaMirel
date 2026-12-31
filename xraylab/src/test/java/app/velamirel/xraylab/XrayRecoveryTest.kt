package app.velamirel.xraylab

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class XrayRecoveryTest {
    private val held = AutoProgress(AutoStage.EXHAUSTED, attempt = 2, total = 2, holdingRoute = true)

    @Test fun heldRouteOffersSearchOnlyWhileProfilesRemain() {
        assertEquals(
            RecoveryPrompt(R.string.xa_held, R.string.xa_continue),
            LabState.RUNNING.recoveryPrompt(LiveState.LIMITED, held, null),
        )
        assertEquals(
            RecoveryPrompt(R.string.xa_no_source),
            LabState.RUNNING.recoveryPrompt(LiveState.LIMITED, held.copy(attempt = 0, total = 0), null),
        )
    }

    @Test fun staleProgressCannotShowHeldRouteOrGiveRetryAfterStop() {
        for (state in LabState.entries - LabState.RUNNING) {
            assertNull(state.recoveryPrompt(LiveState.LIMITED, held, null))
        }
        for (live in LiveState.entries - LiveState.LIMITED) {
            assertNull(LabState.RUNNING.recoveryPrompt(live, held, null))
        }
        assertEquals(
            RecoveryPrompt(R.string.xr_vpn_limited, R.string.xr_vpn_recheck),
            LabState.RUNNING.recoveryPrompt(LiveState.LIMITED, held.copy(holdingRoute = false), null),
        )
    }

    @Test fun failedCheckIsNotProofOfBlockingAndHybridFaultNeedsRestart() {
        val manual = AutoProgress(AutoStage.IDLE)
        assertEquals(
            RecoveryPrompt(R.string.xr_vpn_limited, R.string.xr_vpn_recheck),
            LabState.RUNNING.recoveryPrompt(LiveState.LIMITED, manual, null),
        )
        for (fault in HybridFault.entries) {
            assertEquals(
                RecoveryPrompt(R.string.hybrid_paused),
                LabState.RUNNING.recoveryPrompt(LiveState.LIMITED, held, fault),
            )
        }
    }

    @Test fun cancelledLauncherIsDistinctFromDenialAndLaunchFailure() {
        assertEquals(ConsentResult.ABANDONED, ConsentResult.returned(visible = false, allowed = true))
        assertEquals(ConsentResult.ABANDONED, ConsentResult.returned(visible = false, allowed = false))
        assertEquals(ConsentResult.DENIED, ConsentResult.returned(visible = true, allowed = false))
        assertEquals(ConsentResult.GRANTED, ConsentResult.returned(visible = true, allowed = true))
        assertEquals(R.string.xr_permission_denied, ConsentResult.DENIED.message)
        assertEquals(R.string.xr_permission_failed, ConsentResult.FAILED.message)
        assertEquals(0, ConsentResult.ABANDONED.message)
        assertEquals(0, ConsentResult.GRANTED.message)
    }
}
