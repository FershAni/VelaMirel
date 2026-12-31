package app.velamirel.client.ui

import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.vpn.usesAwgProfileInMode
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LiveCustomAwgChangeTest {
    private val builtin = VelaTuningSettings(targetWarpSplitEnabled = true)
    private val custom = builtin.copy(customAwgConfigEnabled = true)

    @Test
    fun enablingAndDisablingCustomProfileAreBothDetected() {
        assertTrue(hasCustomAwgProfileChange(builtin, custom))
        assertTrue(hasCustomAwgProfileChange(custom, builtin))
        assertFalse(hasCustomAwgProfileChange(custom, custom))
    }

    @Test
    fun fallbackChangeIsDetectedOnlyForEnabledCustomProfile() {
        val noFallback = custom.copy(customAwgFallbackCfEndpoints = !custom.customAwgFallbackCfEndpoints)
        val resavedBuiltin = noFallback.copy(customAwgConfigEnabled = false)
        assertTrue(hasCustomAwgProfileChange(custom, noFallback))
        assertFalse(hasCustomAwgProfileChange(builtin, resavedBuiltin))
    }

    @Test
    fun runtimeModeControlsWhetherToRefreshAwg() {
        assertTrue(usesAwgProfileInMode(TunnelRoutingMode.FULL_WARP_AWG, targetWarpSplitEnabled = false))
        assertTrue(usesAwgProfileInMode(TunnelRoutingMode.HYBRID_WARP_SPLIT, targetWarpSplitEnabled = true))
        assertFalse(usesAwgProfileInMode(TunnelRoutingMode.HYBRID_WARP_SPLIT, targetWarpSplitEnabled = false))
        assertFalse(usesAwgProfileInMode(TunnelRoutingMode.FULL_WARP_MASQUE, targetWarpSplitEnabled = true))
        assertFalse(usesAwgProfileInMode(TunnelRoutingMode.DPI_ONLY, targetWarpSplitEnabled = true))
    }
}
