package app.velamirel.client.settings

import app.velamirel.client.core.DpiPreset
import app.velamirel.client.core.TunnelRoutingMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BackupDataIntegrityTest {
    private fun parse(fields: String) = VelaBackupManager.parseBackupJson(
        """{"app":"velamirel","schemaVersion":1,"settings":$fields}""",
    )

    @Test
    fun damagedPartialBackupCannotChangeModeOrEraseAddresses() {
        val damaged = mapOf(
            "engineOperatingMode" to "unknown",
            "customWarpEndpoint" to "edge.example:99999",
            "customDohUrl" to "broken url",
            "masqueSni" to "invalid",
            "tgCfDomain" to "invalid",
        )
        for ((key, raw) in damaged) {
            val parsed = parse("""{"largeFont":true,"$key":"$raw"}""")
            assertFalse(key, parsed.ok)
            assertEquals(key, parsed.invalidField)
            assertEquals(0, parsed.importedKeys)
        }
    }

    @Test
    fun explicitClearIsDistinctFromMissingOrNullAddresses() {
        val current = VelaTuningSettings(
            customDohUrl = "https://dns.example/dns-query",
            masqueSni = "edge.example",
            customWarpEndpoint = "edge.example:443",
            tgCfDomain = "proxy.example",
        )
        val partial = parse("""{"customDohUrl":null,"tgCfDomain":"","masqueSni":""}""")
        val restored = VelaBackupManager.planRestore(partial, current, isMobile = true)
        assertEquals(current.copy(tgCfDomain = "", masqueSni = ""), restored.tuning)
    }

    @Test
    fun invalidStrategyMetadataCannotReplaceSavedNamesOrIds() {
        for (field in listOf("id", "name")) {
            for (bad in listOf("{}", "[]", "false", "42")) {
                val parsed = parse("""{"savedDpiStrategies":[{"args":"-d1","$field":$bad}]}""")
                assertFalse(field, parsed.ok)
                assertEquals("savedDpiStrategies", parsed.invalidField)
            }
        }
        assertTrue(parse("""{"savedDpiStrategies":[{"args":"-d1"}]}""").ok)
    }

    @Test
    fun exportedFalseFlagsAndNetworkSlotsReplaceOldValuesOnMobile() {
        val source = VelaTuningSettings(
            engineOperatingMode = "dpi_only",
            modeSplitByNetwork = true,
            wifiRoutingMode = "full_warp_masque",
            mobileRoutingMode = "dpi_only",
            customSplitDomains = "video.example",
            customBypassDomains = "local.example",
            excludedPackages = setOf("org.example.app"),
            customDohUrl = "https://dns.example/dns-query",
            masqueSni = "edge.example",
            customWarpEndpoint = "edge.example:443",
            tgCfDomain = "proxy.example",
            autoCheckUpdates = false,
            showWhatsNewOnUpdate = false,
            tgHttp80Enabled = false,
        )
        val old = VelaTuningSettings(showSocks5OnHome = true, autoConnect = true, autostartOnBoot = true)
        val json = VelaBackupManager.encodeBackupJson(
            source, TunnelRoutingMode.FULL_WARP_MASQUE, DpiPreset.AUTO_BALANCED, autopilotEnabled = false,
        )
        val parsed = VelaBackupManager.parseBackupJson(json)
        assertTrue(parsed.ok)
        val restored = VelaBackupManager.planRestore(parsed, old, isMobile = true)
        assertEquals(TunnelRoutingMode.DPI_ONLY, restored.targetMode)
        assertEquals(source, restored.tuning)
    }
}
