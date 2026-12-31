package app.velamirel.client.ui.screens

import app.velamirel.client.core.PrimaryControl
import app.velamirel.client.core.TunnelRoutingMode
import org.junit.Assert.assertEquals
import org.junit.Test

class HybridTargetTest {
    private val hybrid = TunnelRoutingMode.HYBRID_WARP_SPLIT

    @Test fun anActiveXrayAlwaysWinsOverStoredMode() {
        for (control in PrimaryControl.entries.filter { it.xray }) {
            for (mode in TunnelRoutingMode.entries) {
                assertEquals(HybridTarget.MIXED, visibleHybridTarget(control, mode, true, HybridTarget.WARP))
                assertEquals(HybridTarget.XRAY, visibleHybridTarget(control, mode, false, HybridTarget.MIXED))
            }
        }
    }

    @Test fun aDraftCannotTakeOverAnotherRunningService() {
        for (control in listOf(PrimaryControl.VPN_ON, PrimaryControl.SOCKS_ON, PrimaryControl.SOCKS_OFF)) {
            assertEquals(HybridTarget.WARP, visibleHybridTarget(control, hybrid, false, HybridTarget.MIXED))
        }
    }

    @Test fun onlyAnIdleHybridMayUseTheSecondRow() {
        for (mode in TunnelRoutingMode.entries) {
            for (choice in HybridTarget.entries) {
                assertEquals(if (mode == hybrid) choice else HybridTarget.WARP,
                    visibleHybridTarget(PrimaryControl.VPN_OFF, mode, false, choice))
            }
        }
    }
}
