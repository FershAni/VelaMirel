package app.velamirel.client.settings

import android.content.SharedPreferences
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.VelaAccentPreset
import app.velamirel.xraylab.InterfaceScale
import app.velamirel.client.ui.screens.forgetWarpAddress
import java.lang.reflect.Proxy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SettingsPersistenceTest {
    @Test fun interfaceScaleSurvivesRestartIndependentlyOfLargeFont() {
        val prefs = preferences()
        val original = VelaSettingsStore.readPreferences(prefs)
        assertEquals(InterfaceScale.AUTO, original.interfaceScale)
        for (mode in InterfaceScale.entries) {
            VelaSettingsStore.writePreferences(prefs, original.copy(interfaceScale = mode, largeFont = true))
            val restored = VelaSettingsStore.readPreferences(prefs)
            assertEquals(mode, restored.interfaceScale)
            assertTrue(restored.largeFont)
        }
    }

    // Exercise the real read/write mappings in host tests without a device or Android Context.
    private fun preferences(vararg initial: Pair<String, Any>): SharedPreferences {
        val values = initial.toMap().toMutableMap()
        val changes = mutableMapOf<String, Any>()
        val loader = javaClass.classLoader
        val editor = Proxy.newProxyInstance(loader, arrayOf(SharedPreferences.Editor::class.java)) { self, method, args ->
            when (method.name) {
                "putBoolean", "putInt", "putString" -> {
                    val fields = requireNotNull(args)
                    changes[fields[0] as String] = requireNotNull(fields[1])
                    self
                }
                "apply" -> {
                    values.putAll(changes)
                    changes.clear()
                    null
                }
                else -> error(method.name)
            }
        }
        return Proxy.newProxyInstance(loader, arrayOf(SharedPreferences::class.java)) { _, method, args ->
            when (method.name) {
                "edit" -> editor
                "getBoolean", "getInt", "getString" -> {
                    val fields = requireNotNull(args)
                    values[fields[0] as String] ?: fields[1]
                }
                else -> error(method.name)
            }
        } as SharedPreferences
    }

    @Test
    fun switchingPresetsKeepsTheCustomAddressUntilExplicitlyForgotten() {
        val prefs = preferences()
        val custom = VelaTuningSettings(warpEndpointPreset = "custom", customWarpEndpoint = "192.0.2.1:443")
        VelaSettingsStore.writePreferences(prefs, custom)
        for (preset in listOf("auto", "162.159.192.2:1014", "custom")) {
            val prior = VelaSettingsStore.readPreferences(prefs)
            VelaSettingsStore.writePreferences(prefs, prior.copy(warpEndpointPreset = preset))
            val reloaded = VelaSettingsStore.readPreferences(prefs)
            assertEquals(preset, reloaded.warpEndpointPreset)
            assertEquals(custom.customWarpEndpoint, reloaded.customWarpEndpoint)
        }
        VelaSettingsStore.writePreferences(prefs, VelaSettingsStore.readPreferences(prefs).forgetWarpAddress())
        val forgotten = VelaSettingsStore.readPreferences(prefs)
        assertEquals("auto", forgotten.warpEndpointPreset)
        assertEquals("", forgotten.customWarpEndpoint)
        assertEquals("162.159.192.2:1014", custom.copy(warpEndpointPreset = "162.159.192.2:1014").forgetWarpAddress().warpEndpointPreset)
    }

    @Test
    fun telegramHttpOnlyDefaultsToOnButKeepsAnExplicitOffChoice() {
        val prefs = preferences()
        val first = VelaSettingsStore.readPreferences(prefs)
        assertTrue(first.tgHttp80Enabled)
        VelaSettingsStore.writePreferences(prefs, first.copy(tgHttp80Enabled = false))
        repeat(2) { assertEquals(false, VelaSettingsStore.readPreferences(prefs).tgHttp80Enabled) }
    }

    @Test
    fun oldOverlappingPreferencesKeepDirectPriorityAfterRestart() {
        val prefs = preferences(
            "warp_custom_split_domains" to "Video.example,EXAMPLE.ORG",
            "custom_bypass_domains" to "example.org,local.example",
        )
        val loaded = VelaSettingsStore.readPreferences(prefs)
        assertEquals("video.example", loaded.customSplitDomains)
        assertEquals("example.org,local.example", loaded.customBypassDomains)
        val saved = VelaSettingsStore.writePreferences(
            prefs, loaded.copy(customSplitDomains = "video.example,local.example"),
        )
        assertEquals(loaded, saved)
        assertEquals("video.example", prefs.getString("warp_custom_split_domains", null))
        assertEquals(saved, VelaSettingsStore.readPreferences(prefs))
    }

    @Test
    fun explicitSettingsSurviveFirstReadAndRestart() {
        val prefs = preferences()
        val requested = VelaTuningSettings(
            largeFont = true,
            expertMode = true,
            showSocks5OnHome = true,
            surfaceTheme = SurfaceTheme.AMOLED,
            accentPreset = VelaAccentPreset.WARP_AMBER,
            animationsEnabled = false,
            autoConnect = true,
            autostartOnBoot = true,
            autoCheckUpdates = false,
            showWhatsNewOnUpdate = false,
            tgHttp80Enabled = false,
            tgAutostart = true,
            dnsProvider = "custom",
            customDohUrl = "https://dns.example/dns-query",
            aiDotSni = "resolver.example",
            customBypassDomains = "local.example",
            customSplitDomains = "video.example,media.example",
            appListType = "whitelist",
            excludedPackages = setOf("org.example.one", "org.example.two"),
        )
        val live = VelaSettingsStore.writePreferences(prefs, requested)
        assertEquals(requested, live)
        repeat(2) { assertEquals(live, VelaSettingsStore.readPreferences(prefs)) }
    }

    @Test
    fun legacyResolverUsesTheSameReplacementWhenSavingAndLoading() {
        val prefs = preferences()
        val live = VelaSettingsStore.writePreferences(prefs, VelaTuningSettings(aiDotSni = "DNS.MALW.LINK"))
        assertEquals(VelaSettingsStore.DEFAULT_AI_DOT_SNI, live.aiDotSni)
        assertEquals(live, VelaSettingsStore.readPreferences(prefs))
    }

    @Test
    fun oldDefaultsStillMigrateOnceWithoutResettingFontOrLaterChoices() {
        val prefs = preferences(
            "surface_theme_key" to SurfaceTheme.AMOLED.key,
            "ui_large_font" to true,
            "tg_http80_enabled" to false,
        )
        val first = VelaSettingsStore.readPreferences(prefs)
        assertEquals(SurfaceTheme.OCEAN, first.surfaceTheme)
        assertTrue(first.tgHttp80Enabled)
        assertTrue(first.largeFont)
        val chosen = first.copy(surfaceTheme = SurfaceTheme.AMOLED, tgHttp80Enabled = false)
        VelaSettingsStore.writePreferences(prefs, chosen)
        assertEquals(chosen, VelaSettingsStore.readPreferences(prefs))
    }
}
