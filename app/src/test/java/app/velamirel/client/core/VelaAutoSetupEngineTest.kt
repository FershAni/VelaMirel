package app.velamirel.client.core

import app.velamirel.client.settings.VelaTuningSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VelaAutoSetupEngineTest {

    private val ok = ProbeChannelStatus(ok = true, rttMs = 120)
    private val fail = ProbeChannelStatus(ok = false, rttMs = 0, detail = "timeout")

    @Test
    fun automaticChoiceDoesNotEraseAnExplicitTransportOrASeparateServer() {
        val dpi = TunnelRoutingMode.DPI_ONLY
        val h2 = VelaTuningSettings(masqueTransport = "http2", masqueEndpoint = "192.0.2.1")
        fun onlyQuic(current: VelaTuningSettings) = VelaAutoSetupEngine.computePlan(
            false, fail, fail, fail, ok, fail, fail, true, current,
        )
        assertNull(onlyQuic(h2).recommendedMode)
        val h3 = h2.copy(masqueTransport = "http3")
        val plan = onlyQuic(h3)
        assertEquals(TunnelRoutingMode.FULL_WARP_MASQUE, plan.recommendedMode)
        val applied = VelaAutoSetupEngine.buildAppliedTuning(h3, dpi, plan)
        assertEquals("http3", applied.masqueTransport)
        assertEquals(h3.masqueEndpoint, applied.masqueEndpoint)
    }

    @Test
    fun computePlanCoversAllRoutingScenarios() {
        val base = VelaTuningSettings(appListType = "whitelist", excludedPackages = setOf("a", "b"))

        val hybrid = VelaAutoSetupEngine.computePlan(
            isMobile = false, youtubeDpi = ok, discordDpi = fail, awg = ok, masqueH3 = ok, masqueH2 = ok,
            telegramDc = ok, runetOk = true, tuning = base, strictPrivateDnsHost = "dns.example.com", batteryRestricted = true,
        )
        assertEquals(TunnelRoutingMode.HYBRID_WARP_SPLIT, hybrid.recommendedMode)
        assertEquals("hybrid_all", hybrid.reasonKey)
        assertTrue(hybrid.enableAutopilot)
        assertTrue(hybrid.recommendStandaloneTgProxy)
        assertEquals("dns.example.com", hybrid.strictPrivateDnsHost)
        assertTrue(hybrid.batteryRestricted)
        assertEquals(2, hybrid.whitelistTrapCount)

        val awg = VelaAutoSetupEngine.computePlan(
            isMobile = false, youtubeDpi = fail, discordDpi = fail, awg = ok, masqueH3 = ok, masqueH2 = ok,
            telegramDc = fail, runetOk = true, tuning = VelaTuningSettings(),
        )
        assertEquals(TunnelRoutingMode.FULL_WARP_AWG, awg.recommendedMode)
        assertEquals("awg_all", awg.reasonKey)
        assertFalse(awg.enableAutopilot)

        val dpiAll = VelaAutoSetupEngine.computePlan(
            isMobile = false, youtubeDpi = ok, discordDpi = ok, awg = fail, masqueH3 = fail, masqueH2 = fail,
            telegramDc = ok, runetOk = true, tuning = VelaTuningSettings(),
        )
        assertEquals(TunnelRoutingMode.DPI_ONLY, dpiAll.recommendedMode)
        assertEquals("dpi_yt_discord", dpiAll.reasonKey)
        assertTrue(dpiAll.enableAutopilot)

        val masqueH2 = VelaAutoSetupEngine.computePlan(
            isMobile = true, youtubeDpi = fail, discordDpi = fail, awg = fail, masqueH3 = fail, masqueH2 = ok,
            telegramDc = fail, runetOk = true, tuning = VelaTuningSettings(),
        )
        assertEquals(TunnelRoutingMode.FULL_WARP_MASQUE, masqueH2.recommendedMode)
        assertEquals("http2", masqueH2.recommendedMasqueTransport)
        assertEquals("masque_h2_all", masqueH2.reasonKey)

        val masqueH3 = VelaAutoSetupEngine.computePlan(
            isMobile = true, youtubeDpi = fail, discordDpi = fail, awg = fail, masqueH3 = ok, masqueH2 = ok,
            telegramDc = ok, runetOk = true, tuning = VelaTuningSettings(),
        )
        assertEquals(TunnelRoutingMode.FULL_WARP_MASQUE, masqueH3.recommendedMode)
        assertEquals("auto", masqueH3.recommendedMasqueTransport)
        assertEquals("masque_h3_all", masqueH3.reasonKey)

        val dpiOnly = VelaAutoSetupEngine.computePlan(
            isMobile = true, youtubeDpi = ok, discordDpi = fail, awg = fail, masqueH3 = fail, masqueH2 = fail,
            telegramDc = fail, runetOk = true, tuning = VelaTuningSettings(),
        )
        assertEquals(TunnelRoutingMode.DPI_ONLY, dpiOnly.recommendedMode)
        assertEquals("dpi_yt_tg", dpiOnly.reasonKey)

        val whitelist = VelaAutoSetupEngine.computePlan(
            isMobile = true, youtubeDpi = fail, discordDpi = fail, awg = fail, masqueH3 = fail, masqueH2 = fail,
            telegramDc = fail, runetOk = true, tuning = VelaTuningSettings(),
        )
        assertNull(whitelist.recommendedMode)
        assertEquals("regional_whitelist", whitelist.reasonKey)
        assertFalse(whitelist.recommendStandaloneTgProxy)

        val blocked = VelaAutoSetupEngine.computePlan(
            isMobile = true, youtubeDpi = fail, discordDpi = fail, awg = fail, masqueH3 = fail, masqueH2 = fail,
            telegramDc = fail, runetOk = false, tuning = VelaTuningSettings(),
        )
        assertNull(blocked.recommendedMode)
        assertEquals("all_blocked", blocked.reasonKey)
    }

    @Test
    fun buildAppliedTuningPreservesOppositeSlotAndUserProfiles() {
        val current = VelaTuningSettings(
            vpnMode = "proxy",
            modeSplitByNetwork = false,
            wifiRoutingMode = "full_warp_awg",
            mobileRoutingMode = "dpi_only",
            dpiSplitByNetwork = true,
            dpiManualStrategyActive = true,
            dpiMobileManualStrategyActive = true,
            customSplitDomains = "4pda.to",
            customAwgConfigEnabled = true,
            tgHttp80Enabled = true,
            tgCfEnabled = false,
            tgTlsSplit = false,
            masqueTransport = "http3",
        )

        val mobileH2Plan = VelaAutoSetupEngine.computePlan(
            isMobile = true, youtubeDpi = fail, discordDpi = fail, awg = fail, masqueH3 = fail, masqueH2 = ok,
            telegramDc = fail, runetOk = true, tuning = current,
        )
        val appliedMobile = VelaAutoSetupEngine.buildAppliedTuning(
            current = current,
            currentMode = TunnelRoutingMode.FULL_WARP_AWG,
            plan = mobileH2Plan,
        )
        assertEquals("vpn", appliedMobile.vpnMode)
        assertTrue(appliedMobile.modeSplitByNetwork)
        assertEquals("full_warp_awg", appliedMobile.wifiRoutingMode)
        assertEquals("full_warp_masque", appliedMobile.mobileRoutingMode)
        assertEquals("http2", appliedMobile.masqueTransport)
        assertTrue(appliedMobile.tgHttp80Enabled)
        assertFalse(appliedMobile.tgCfEnabled)
        assertFalse(appliedMobile.tgTlsSplit)
        assertEquals("4pda.to", appliedMobile.customSplitDomains)
        assertTrue(appliedMobile.customAwgConfigEnabled)

        val mobileDpiPlan = VelaAutoSetupEngine.computePlan(
            isMobile = true, youtubeDpi = ok, discordDpi = ok, awg = fail, masqueH3 = fail, masqueH2 = fail,
            telegramDc = ok, runetOk = true, tuning = current,
        )
        val appliedDpi = VelaAutoSetupEngine.buildAppliedTuning(
            current = current,
            currentMode = TunnelRoutingMode.FULL_WARP_AWG,
            plan = mobileDpiPlan,
        )
        assertFalse(appliedDpi.dpiMobileManualStrategyActive)
        assertTrue(appliedDpi.dpiManualStrategyActive)
        assertEquals("dpi_only", appliedDpi.mobileRoutingMode)
        assertEquals("full_warp_awg", appliedDpi.wifiRoutingMode)
    }
}
