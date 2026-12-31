package app.velamirel.client.vpn

import app.velamirel.client.core.TunnelRoutingMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AwgStartupTest {
    @Test
    fun webExceptionIsExplicitAndRequiresTheSelectedAccountWithoutEnrolment() {
        val dpi = TunnelRoutingMode.DPI_ONLY
        assertEquals(AwgStartup.DIRECT, AwgStartup.plan(dpi, true, false, false, true))
        assertEquals(AwgStartup.DIRECT, AwgStartup.plan(dpi, true, true, false, true, true))
        assertEquals(AwgStartup.DIRECT, AwgStartup.plan(dpi, true, false, false, false, true))
        assertEquals(AwgStartup.TELEGRAM_WEB, AwgStartup.plan(dpi, false, true, true, false, true))
        assertEquals(AwgStartup.TELEGRAM_WEB, AwgStartup.plan(dpi, false, false, false, true, true))
        assertFalse(AwgStartup.TELEGRAM_WEB.accepts(1, 0))
        assertFalse(AwgStartup.TELEGRAM_WEB.accepts(2, 0))
        assertTrue(AwgStartup.TELEGRAM_WEB.accepts(3, 0))
        val id = app.velamirel.client.core.AwgEnrollmentResult(privateKey = "fixture")
        fun payload(mode: TunnelRoutingMode, enabled: Boolean) =
            app.velamirel.client.warp.VelaWarpController.buildTunWarpPayload(
                mode, id, "wifi_1", true, telegramWebViaAwg = enabled,
            ).mode
        assertEquals(0, payload(dpi, false))
        assertEquals(3, payload(dpi, true))
        assertEquals(1, payload(TunnelRoutingMode.HYBRID_WARP_SPLIT, true))
        assertEquals(2, payload(TunnelRoutingMode.FULL_WARP_AWG, true))
        assertEquals(0, payload(TunnelRoutingMode.FULL_WARP_MASQUE, true))
    }

    @Test
    fun fullAwgCannotPublishDpiOrFailedConfiguration() {
        for (enrolled in listOf(false, true)) {
            val plan = AwgStartup.plan(TunnelRoutingMode.FULL_WARP_AWG, false, false, false, enrolled)
            assertEquals(if (enrolled) AwgStartup.FULL else AwgStartup.ENROLL_FULL, plan)
            assertFalse(plan.accepts(0, 0))
            assertFalse(plan.accepts(1, 0))
            assertFalse(plan.accepts(2, -1))
            assertTrue(plan.accepts(2, 0))
        }
    }

    @Test
    fun unavailableCustomProfileNeverUsesCachedAccount() {
        for (mode in listOf(TunnelRoutingMode.FULL_WARP_AWG, TunnelRoutingMode.HYBRID_WARP_SPLIT)) {
            for (saved in listOf(false, true)) {
                val plan = AwgStartup.plan(mode, true, true, false, saved)
                assertEquals(AwgStartup.MISSING_PROFILE, plan)
                assertFalse((0..2).any { plan.accepts(it, 0) })
            }
        }
        assertEquals(AwgStartup.FULL, AwgStartup.plan(TunnelRoutingMode.FULL_WARP_AWG, false, true, true, false))
    }

    @Test
    fun onlyHybridCanUseDpiWhileRegistering() {
        val mode = TunnelRoutingMode.HYBRID_WARP_SPLIT
        assertEquals(AwgStartup.WAIT_FOR_SPLIT, AwgStartup.plan(mode, true, false, false, false))
        assertEquals(AwgStartup.SPLIT, AwgStartup.plan(mode, true, false, false, true))
        assertEquals(AwgStartup.DIRECT, AwgStartup.plan(mode, false, true, false, false))
        assertEquals(AwgStartup.DIRECT, AwgStartup.plan(TunnelRoutingMode.DPI_ONLY, true, true, false, false))
    }

    @Test
    fun validatedDefaultWinsAndVpnTransportBreaksTies() {
        val lan = PhysicalChoice(21, PhysicalTransport.LAN, true, false, false)
        val wifi = PhysicalChoice(5, PhysicalTransport.WIFI, true, false, false)
        val cell = PhysicalChoice(4, PhysicalTransport.CELL, true, false, false)
        for (options in listOf(listOf(lan, wifi, cell), listOf(cell, wifi, lan))) {
            assertEquals(lan, options.min())
            val hinted = wifi.copy(soleVpnTransport = true)
            assertEquals(hinted, (options + hinted).min())
            assertEquals(wifi.copy(isDefault = true), (options + wifi.copy(isDefault = true)).min())
            assertEquals(lan, (options + cell.copy(isDefault = true, validated = false)).min())
        }
        assertEquals(wifi, minOf(wifi, wifi.copy(handle = 25)))
    }
}
