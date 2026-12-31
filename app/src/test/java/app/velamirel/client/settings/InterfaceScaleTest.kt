package app.velamirel.client.settings

import app.velamirel.xraylab.InterfaceScale
import org.junit.Assert.assertEquals
import org.junit.Test

class InterfaceScaleTest {
    @Test fun autoProtectsAccessibleTextAndTv() {
        assertEquals(InterfaceScale.AUTO, InterfaceScale.fromKey("unknown"))
        assertEquals(0.94f, InterfaceScale.AUTO.factor(320, false, 1f, 1f))
        assertEquals(1f, InterfaceScale.AUTO.factor(320, false, 1f, 2f))
        assertEquals(1f, InterfaceScale.AUTO.factor(320, true, 1f, 1f))
        assertEquals(1f, InterfaceScale.AUTO.factor(390, false, 1.2f, 1f))
    }

    @Test fun manualModesRespectAvailableWidth() {
        assertEquals(1f, InterfaceScale.LARGE.factor(320, false, 1f, 1f))
        assertEquals(1.12f, InterfaceScale.LARGE.factor(411, false, 1f, 1f))
        assertEquals(1f, InterfaceScale.SYSTEM.factor(411, false, 1.2f, 1f))
        assertEquals(1.12f, InterfaceScale.STANDARD.factor(411, false, 1.2f, 1f))
        assertEquals(0.92f, InterfaceScale.COMPACT.factor(411, false, 1f, 1f))
    }
}
