package app.velamirel.client.core

import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.warp.VelaWarpController.syncTuningForManualModeSelection
import org.junit.Assert.assertEquals
import org.junit.Test

class ManualModeOrderTest {
    @Test fun alternatingWarpSelectionsPreserveBothSlotsAcrossSplitToggle() {
        val awg = TunnelRoutingMode.FULL_WARP_AWG
        val masque = TunnelRoutingMode.FULL_WARP_MASQUE
        val initial = VelaTuningSettings(
            engineOperatingMode = "dpi_only",
            modeSplitByNetwork = true,
            wifiRoutingMode = TunnelRoutingMode.DPI_ONLY.key,
            mobileRoutingMode = TunnelRoutingMode.HYBRID_WARP_SPLIT.key,
            masqueTransport = "http2",
            dpiSplitByNetwork = true,
            dpiMobileManualStrategyActive = true,
            autopilotWarpFallback = false,
        )
        val wifi = syncTuningForManualModeSelection(initial, awg, isMobile = false)
        assertEquals(initial.copy(engineOperatingMode = "warp_only", wifiRoutingMode = awg.key), wifi)

        // Both transports use warp_only. The slot must still change on each selection.
        val lte = syncTuningForManualModeSelection(wifi, masque, isMobile = true)
        assertEquals(wifi.copy(mobileRoutingMode = masque.key), lte)
        val back = syncTuningForManualModeSelection(lte, masque, isMobile = false)
        assertEquals(lte.copy(wifiRoutingMode = masque.key), back)
        val restored = syncTuningForManualModeSelection(back, awg, isMobile = false)
        assertEquals(lte, restored)

        val shared = restored.copy(modeSplitByNetwork = false)
        val dpi = syncTuningForManualModeSelection(shared, TunnelRoutingMode.DPI_ONLY, isMobile = true)
        assertEquals(shared.copy(engineOperatingMode = "dpi_only"), dpi)
        val global = syncTuningForManualModeSelection(dpi, masque, isMobile = false)
        assertEquals(lte, global.copy(modeSplitByNetwork = true))
    }
}
