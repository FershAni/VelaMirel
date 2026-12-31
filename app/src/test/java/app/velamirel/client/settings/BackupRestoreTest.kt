package app.velamirel.client.settings

import app.velamirel.client.core.DpiPreset
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.dpi.SavedDpiStrategy
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.VelaAccentPreset
import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BackupRestoreTest {
    private val source = VelaTuningSettings(
        surfaceTheme = SurfaceTheme.AMOLED,
        accentPreset = VelaAccentPreset.WARP_AMBER,
        largeFont = true,
        showSocks5OnHome = true,
        engineOperatingMode = "warp_only",
        modeSplitByNetwork = true,
        wifiRoutingMode = "dpi_only",
        mobileRoutingMode = "full_warp_awg",
        dpiSplitByNetwork = true,
        dpiCustomArgs = "-d1",
        dpiMobileCustomArgs = "--mss 216",
        dpiMobileManualStrategyActive = true,
        dpiMobileActiveStrategyName = "LTE",
        savedDpiStrategies = listOf(SavedDpiStrategy("test", "LTE", "--mss 216")),
        excludedPackages = setOf("org.example.one", "org.example.two"),
        customSplitDomains = "media.example,example.org",
        customBypassDomains = "local.example",
        tgHttp80Enabled = false,
        showWhatsNewOnUpdate = false,
    )

    private fun parse(fields: String) = VelaBackupManager.parseBackupJson(
        """{"app":"velamirel","schemaVersion":1,"settings":$fields}""",
    )

    @Test
    fun exportedMobileStateRestoresOnWifiWithoutOverwritingEitherSlot() {
        val json = VelaBackupManager.encodeBackupJson(
            source, TunnelRoutingMode.FULL_WARP_AWG, DpiPreset.MOBILE_LTE, autopilotEnabled = false,
        )
        val parsed = VelaBackupManager.parseBackupJson(json)
        assertTrue(parsed.ok)
        assertEquals(JsonParser.parseString(json).asJsonObject.getAsJsonObject("settings").size(), parsed.importedKeys)
        assertEquals(DpiPreset.MOBILE_LTE, parsed.dpiPreset)
        assertEquals(false, parsed.autopilotEnabled)
        val wifi = VelaBackupManager.planRestore(parsed, VelaTuningSettings(), isMobile = false)
        assertEquals(TunnelRoutingMode.DPI_ONLY, wifi.targetMode)
        assertTrue(wifi.resolveNetworkAtApply)
        assertEquals(source.copy(engineOperatingMode = "dpi_only"), wifi.tuning)
        val mobile = VelaBackupManager.planRestore(parsed, wifi.tuning, isMobile = true)
        assertEquals(TunnelRoutingMode.FULL_WARP_AWG, mobile.targetMode)
        assertEquals(source, mobile.tuning)
    }

    @Test
    fun disabledSplitAndEmptySlotsPreserveTheImportedFallback() {
        val global = parse("""{"modeSplitByNetwork":false,"routingMode":"full_warp_masque"}""")
        val unsplit = VelaBackupManager.planRestore(global, source, isMobile = false)
        assertEquals(TunnelRoutingMode.FULL_WARP_MASQUE, unsplit.targetMode)
        assertFalse(unsplit.resolveNetworkAtApply)
        assertFalse(unsplit.tuning.modeSplitByNetwork)
        assertEquals("dpi_only", unsplit.tuning.wifiRoutingMode)
        val reset = parse("""{"routingMode":"hybrid_split","mobileRoutingMode":""}""")
        val fallback = VelaBackupManager.planRestore(reset, source, isMobile = true)
        assertEquals(TunnelRoutingMode.HYBRID_WARP_SPLIT, fallback.targetMode)
        assertFalse(fallback.resolveNetworkAtApply)
        assertEquals("", fallback.tuning.mobileRoutingMode)
    }

    @Test
    fun omittedOrNullFieldsPreserveRulesAndExplicitEmptyListsClearThem() {
        val partial = parse("""{"largeFont":false,"excludedApps":null,"customBypassDomains":null}""")
        val kept = VelaBackupManager.planRestore(partial, source, isMobile = false)
        assertNull(kept.targetMode)
        assertEquals(source.copy(largeFont = false), kept.tuning)
        val empty = parse("""{"excludedApps":[],"customBypassDomains":"","savedDpiStrategies":[]}""")
        val restored = VelaBackupManager.planRestore(empty, source, isMobile = false)
        assertEquals(source.copy(
            excludedPackages = emptySet(), customBypassDomains = "", savedDpiStrategies = emptyList(),
        ), restored.tuning)
    }

    @Test
    fun corruptFieldsCannotSilentlyClearRulesOrChangeRoutes() {
        val cases = listOf(
            "excludedApps" to "[{}]",
            "excludedApps" to """["org.example.one","invalid/pkg"]""",
            "savedDpiStrategies" to "[{}]",
            "savedDpiStrategies" to """[{"args":" "}]""",
            "customBypassDomains" to "{}",
            "customSplitDomains" to "\"not a domain\"",
            "wifiRoutingMode" to "\"unknown_mode\"",
            "appListType" to "\"wrong\"",
            "lanProxyEnabled" to "\"maybe\"",
            "proxyPort" to "3.5",
        )
        for ((key, raw) in cases) {
            val parsed = parse("""{"largeFont":true,"$key":$raw}""")
            assertFalse(key, parsed.ok)
            assertEquals(key, parsed.invalidField)
            assertEquals(0, parsed.importedKeys)
        }
    }

    @Test
    fun nativeFiltersUseTheSameUrlAndCsvRulesAsManualEdits() {
        val parsed = parse(
            """{
                "customSplitDomains":"https://a.org,https://b.org",
                "customBypassDomains":"example.org/path?a=x,bad.example https://ok.example?q=1,more.example"
            }""",
        )
        assertTrue(parsed.ok)
        assertEquals("a.org,b.org", parsed.customSplitDomains)
        assertEquals("example.org,ok.example", parsed.customBypassDomains)
    }

    @Test
    fun aSingleInvalidOrExcessDomainRejectsTheWholeNativeImport() {
        val full = List(SiteFilterRules.MAX_SITES) { "d$it.example" }.joinToString(",")
        for (key in listOf("customSplitDomains", "customBypassDomains")) {
            for (raw in listOf("good.example,bad..org", "good.example,invalid", "$full,extra.example")) {
                val parsed = parse("""{"largeFont":true,"$key":"$raw"}""")
                assertFalse(parsed.ok)
                assertEquals(key, parsed.invalidField)
                assertEquals(0, parsed.importedKeys)
            }
            val duplicate = parse("""{"$key":"$full,D0.example"}""")
            assertTrue(duplicate.ok)
            assertEquals(full, duplicate.customSplitDomains ?: duplicate.customBypassDomains)
            val empty = parse("""{"$key":""}""")
            assertTrue(empty.ok)
            assertEquals("", empty.customSplitDomains ?: empty.customBypassDomains)
        }
    }

    @Test
    fun recognizeExplicitLegacyFormatEvenWithSchemaVersion() {
        val parsed = VelaBackupManager.parseBackupJson(
            """{"app":"byedpi","schemaVersion":1,"settings":{"warp_routing_mode":"off"}}""",
        )
        assertTrue(parsed.ok)
        assertEquals(VelaBackupManager.FORMAT_LEGACY_BYEDPI, parsed.sourceFormat)
        assertEquals(TunnelRoutingMode.DPI_ONLY, parsed.routingMode)
        val foreign = VelaBackupManager.parseBackupJson(
            """{"app":"other","schemaVersion":1,"settings":{"autoConnect":true}}""",
        )
        assertFalse(foreign.ok)
    }
}
