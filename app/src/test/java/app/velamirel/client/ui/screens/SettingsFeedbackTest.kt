package app.velamirel.client.ui.screens

import app.velamirel.client.settings.VelaTuningSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SettingsFeedbackTest {
    private val self = "app.velamirel.client"
    private val system = setOf(
        self, "com.android.vending", "com.android.captiveportallogin", "com.google.android.captiveportallogin",
    )
    private val selected = setOf("org.example.one", "org.example.two")
    private val bank = "ru.sberbankmobile"
    private val visible = system + selected + bank + "org.other"

    @Test
    fun allAppsStillHasSystemExclusionsAndOptionalAutomaticBypass() {
        val tuning = VelaTuningSettings(appListType = "disable", bypassRuApps = false, excludedPackages = selected)
        assertEquals(system, vpnAppRules(tuning, self).direct(visible))
        assertEquals(system + bank, vpnAppRules(tuning.copy(bypassRuApps = true), self).direct(visible))
    }

    @Test
    fun bothManualAndAutomaticExclusionsAreShownOnce() {
        val tuning = VelaTuningSettings(appListType = "blacklist", excludedPackages = selected, bypassRuApps = true)
        assertEquals(system + selected + bank, vpnAppRules(tuning, self).direct(visible))
        assertEquals(system + selected, vpnAppRules(tuning.copy(bypassRuApps = false), self).direct(visible))
        val overlap = vpnAppRules(tuning.copy(excludedPackages = selected + bank), self)
        assertEquals(system + selected + bank, overlap.direct(visible))
        assertTrue(bank in overlap.manual && bank in overlap.automatic)
    }

    @Test
    fun onlySelectedTakesPrecedenceOverAutomaticAndSystemExclusions() {
        val allowed = selected + bank + "com.android.vending"
        val rules = vpnAppRules(
            VelaTuningSettings(appListType = "whitelist", excludedPackages = allowed + self, bypassRuApps = true),
            self,
        )
        assertEquals(allowed, rules.manual)
        assertTrue(rules.automatic.isEmpty() && rules.system.isEmpty())
        assertEquals(visible - allowed, rules.direct(visible))
    }

    @Test
    fun savedProxyChoiceDoesNotMeanCurrentSessionIsProxy() {
        assertNull(settingsModeNotice("proxy", false, false, false))
        assertEquals(SettingsModeNotice.VPN_TO_PROXY, settingsModeNotice("proxy", true, false, false))
        assertEquals(SettingsModeNotice.XRAY_TO_PROXY, settingsModeNotice("proxy", true, true, false))
        assertEquals(SettingsModeNotice.XRAY_TO_PROXY, settingsModeNotice("proxy", false, true, false))
        assertEquals(SettingsModeNotice.PROXY_ON, settingsModeNotice("proxy", false, false, true))
        assertEquals(SettingsModeNotice.PROXY_TO_VPN, settingsModeNotice("vpn", false, false, true))
        assertEquals(SettingsModeNotice.VPN_AND_PROXY, settingsModeNotice("proxy", true, false, true))
        assertEquals(SettingsModeNotice.XRAY_AND_PROXY, settingsModeNotice("proxy", false, true, true))
        assertNull(settingsModeNotice("vpn", true, false, false))
    }

    @Test
    fun proxyPortRejectsInvalidInputWithoutClamping() {
        listOf("", " ", "letters", "1023", "-1024", "+1080", "65536", "99999999999").forEach {
            assertNull(it, parseProxyPort(it))
        }
        assertEquals(1024, parseProxyPort("1024"))
        assertEquals(1080, parseProxyPort(" 1080 "))
        assertEquals(65535, parseProxyPort("65535"))
    }
}
