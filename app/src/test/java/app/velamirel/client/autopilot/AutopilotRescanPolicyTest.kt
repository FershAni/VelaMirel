package app.velamirel.client.autopilot

import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.settings.VelaTuningSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class AutopilotRescanPolicyTest {
    @Test
    fun manualStrategyBlocksRescanEvenWhenAutopilotIsEnabled() {
        assertEquals(
            RescanBlockReason.MANUAL_STRATEGY,
            rescanBlockReason(true, true, TunnelRoutingMode.DPI_ONLY, true, true),
        )
        assertEquals(
            RescanBlockReason.MANUAL_STRATEGY,
            rescanBlockReason(true, true, TunnelRoutingMode.DPI_ONLY, true, false),
        )
        assertEquals(
            RescanBlockReason.AUTOPILOT_DISABLED,
            rescanBlockReason(true, true, TunnelRoutingMode.HYBRID_WARP_SPLIT, false, false),
        )
        assertNull(rescanBlockReason(true, true, TunnelRoutingMode.HYBRID_WARP_SPLIT, false, true))
    }

    @Test
    fun fullWarpBlocksVpnRescanButDoesNotBlockStandaloneDpi() {
        for (mode in listOf(TunnelRoutingMode.FULL_WARP_AWG, TunnelRoutingMode.FULL_WARP_MASQUE)) {
            assertEquals(RescanBlockReason.FULL_WARP, rescanBlockReason(true, true, mode, true, true))
            assertEquals(RescanBlockReason.ENGINE_INACTIVE, rescanBlockReason(false, false, mode, true, true))
            assertNull(rescanBlockReason(false, true, mode, false, true))
        }
    }

    @Test
    fun switchingToAutomaticPreservesStoredStrategiesAndOtherNetwork() {
        val tuning = VelaTuningSettings(
            dpiSplitByNetwork = true,
            dpiManualStrategyActive = true,
            dpiCustomArgs = "wifi args",
            dpiMobileManualStrategyActive = true,
            dpiMobileCustomArgs = "cellular args",
        )
        assertEquals(
            tuning.copy(dpiManualStrategyActive = false),
            tuning.releaseManualStrategy(isMobile = false),
        )
        assertEquals(
            tuning.copy(dpiMobileManualStrategyActive = false),
            tuning.releaseManualStrategy(isMobile = true),
        )
        val shared = tuning.copy(dpiSplitByNetwork = false)
        assertEquals(
            shared.copy(dpiManualStrategyActive = false),
            shared.releaseManualStrategy(isMobile = true),
        )
    }
}
