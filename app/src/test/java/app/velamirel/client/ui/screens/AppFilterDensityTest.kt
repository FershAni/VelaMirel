package app.velamirel.client.ui.screens

import org.junit.Assert.assertEquals
import org.junit.Test

class AppFilterDensityTest {
    @Test
    fun usesDeviceBaselineAndPreservesFontScale() {
        val filterDensity = appFilterDensity(stableDpi = 440, fontScale = 1.4f)

        assertEquals(2.75f, filterDensity.density, 0.001f)
        assertEquals(1.4f, filterDensity.fontScale, 0.001f)
    }
}
