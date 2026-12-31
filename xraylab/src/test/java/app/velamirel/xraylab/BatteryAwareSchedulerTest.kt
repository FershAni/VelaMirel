package app.velamirel.xraylab

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class BatteryAwareSchedulerTest {
    private val foreground = BatteryAwareScheduler(
        foreground = true, interactive = true, charging = false, powerSave = false, idle = false,
        thermalStatus = 0, temperatureTenthsC = 300, metered = false, roaming = false,
    )

    @Test fun backgroundChecksBackOffAndResumeOnReturn() {
        val background = foreground.copy(foreground = false)
        val asleep = background.copy(interactive = false)
        assertEquals(90_000L, foreground.intervalMs())
        assertEquals(180_000L, background.intervalMs())
        assertEquals(300_000L, asleep.intervalMs())
        assertEquals(240_000L, asleep.copy(charging = true).intervalMs())
        assertEquals(90_000L, asleep.copy(foreground = true, interactive = true).intervalMs())
    }

    @Test fun chargingDoesNotOverrideRoamingMeteringOrPowerSave() {
        val pluggedIn = foreground.copy(charging = true)
        assertEquals(240_000L, pluggedIn.copy(metered = true).intervalMs())
        assertEquals(360_000L, pluggedIn.copy(powerSave = true, metered = true).intervalMs())
        assertEquals(480_000L, pluggedIn.copy(roaming = true, powerSave = true).intervalMs())
        assertEquals(600_000L, pluggedIn.copy(idle = true, roaming = true).intervalMs())
    }

    @Test fun thermalStatusAndBatteryTenthsAreIndependent() {
        assertEquals(90_000L, foreground.copy(temperatureTenthsC = 399).intervalMs())
        assertEquals(300_000L, foreground.copy(temperatureTenthsC = 400).intervalMs())
        assertEquals(300_000L, foreground.copy(temperatureTenthsC = 449).intervalMs())
        assertEquals(600_000L, foreground.copy(temperatureTenthsC = 450).intervalMs())
        assertEquals(300_000L, foreground.copy(thermalStatus = 2).intervalMs())
        assertEquals(600_000L, foreground.copy(thermalStatus = 3, charging = true).intervalMs())
    }

    @Test fun combinedRestrictionsNeverDisableMonitoringOrCauseBusyPolling() {
        for (mask in 0 until 128) {
            val state = foreground.copy(
                foreground = mask and 1 != 0, interactive = mask and 2 != 0,
                charging = mask and 4 != 0, powerSave = mask and 8 != 0,
                idle = mask and 16 != 0, metered = mask and 32 != 0, roaming = mask and 64 != 0,
            )
            assertTrue(state.intervalMs() in 90_000L..600_000L)
            assertTrue(state.copy(interactive = false).intervalMs() >= state.intervalMs())
            assertEquals(600_000L, state.copy(thermalStatus = 4).intervalMs())
        }
    }
}
