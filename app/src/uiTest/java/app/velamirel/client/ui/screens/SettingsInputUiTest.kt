package app.velamirel.client.ui.screens

import androidx.activity.ComponentActivity
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import app.velamirel.client.R
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.ui.mirrly.VelaMirelTheme
import app.velamirel.client.warp.WarpUiState
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "ru-rRU-w390dp-h844dp-port-xhdpi")
class SettingsInputUiTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()
    private var tuning by mutableStateOf(VelaTuningSettings(expertMode = true, proxyPort = 1080))
    private var saves = 0

    private fun text(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private fun launch(section: SettingsSection?) {
        rule.setContent {
            VelaMirelTheme(tuning.surfaceTheme, tuning.accentPreset) {
                SettingsScreen(
                    tuning = tuning, warpState = WarpUiState(), backupNotice = null,
                    requestedSection = section, onSaveTuning = { tuning = it; saves++ },
                    onSelectTheme = {}, onSelectAccent = {}, onToggleAnimations = {},
                    onRefreshWarpKey = {}, onBindWarpLicense = { _, _ -> }, onUnbindWarpLicense = {},
                    onRotateTgSecret = {}, onCopyTgLink = {}, onResetWarpOverrides = {},
                    onOpenBatterySettings = {}, onAddQuickTile = {}, onOpenAutopilot = {},
                    onOpenStrategyStudio = {}, onOpenExcludedAppsPicker = {}, onClearVelaCaches = {},
                    onOpenAppInfo = {}, onImportBackup = {}, onExportBackup = {},
                    onOpenDiagnostics = {}, onSaveLogFile = {}, onOpenExternalUrl = { _, _ -> },
                )
            }
        }
        rule.waitForIdle()
    }

    @Test
    fun russianDnsSummaryUsesTheSameLabelsAsThePicker() {
        tuning = tuning.copy(dohEnabled = true, dnsProvider = "auto")
        launch(null)
        val dnsRow = hasText(text(R.string.cat_dns_apps)) and hasClickAction()
        rule.onNode(dnsRow).performScrollTo().assert(hasText("Авто"))
        rule.onNodeWithText("AUTO").assertDoesNotExist()
        for ((key, label) in listOf("yandex" to "Яндекс", "custom" to "Свой", "cloudflare" to "Cloudflare")) {
            rule.runOnIdle { tuning = tuning.copy(dnsProvider = key) }
            rule.onNode(dnsRow).assert(hasText(label))
        }
        rule.runOnIdle { tuning = tuning.copy(dohEnabled = false) }
        rule.onNode(dnsRow).assert(hasText(text(R.string.dns_provider_off)))
        assertEquals(0, saves)
    }

    private fun tap(label: String) {
        rule.onNode(hasText(label) and hasClickAction()).performScrollTo().assertIsEnabled().performClick()
        rule.waitForIdle()
    }

    private fun enterAndSave(value: String) {
        rule.onNode(hasSetTextAction()).performTextReplacement(value)
        tap(text(R.string.action_save))
    }

    @Test
    fun invalidPortKeepsEditorOpenThenLowerBoundSavesOnce() {
        launch(SettingsSection.MODE_QUICK)
        tap(text(R.string.title_proxy_port))
        enterAndSave("1023")
        rule.onNodeWithText(text(R.string.settings_invalid_proxy_port)).performScrollTo().assertIsDisplayed()
        rule.onNode(hasSetTextAction()).assertTextContains("1023")
        rule.runOnIdle {
            assertEquals(0, saves)
            assertEquals(1080, tuning.proxyPort)
        }
        enterAndSave("1024")
        rule.onNode(hasSetTextAction()).assertDoesNotExist()
        rule.onNodeWithText(text(R.string.settings_invalid_proxy_port)).assertDoesNotExist()
        rule.runOnIdle {
            assertEquals(1, saves)
            assertEquals(1024, tuning.proxyPort)
        }
    }

    @Test
    fun changingServerPresetPreservesManualInputUntilConfirmedDeletion() {
        val endpoint = "192.0.2.1:443"
        launch(SettingsSection.WARP_TUNNELS)
        tap(text(R.string.dns_provider_custom))
        tap(text(R.string.title_custom_warp_endpoint))
        enterAndSave(endpoint)
        tap("192.2:1014")
        rule.onNodeWithText(text(R.string.settings_warp_address_saved)).performScrollTo().assertIsDisplayed()
        rule.runOnIdle {
            assertEquals("162.159.192.2:1014", tuning.warpEndpointPreset)
            assertEquals(endpoint, tuning.customWarpEndpoint)
        }
        tap(text(R.string.dns_provider_custom))
        rule.onNodeWithText(endpoint).performScrollTo().assertIsDisplayed()
        tap(text(R.string.settings_forget_warp_address))
        rule.runOnIdle { assertEquals(endpoint, tuning.customWarpEndpoint) }
        tap(text(R.string.settings_forget_warp_confirm))
        rule.runOnIdle {
            assertEquals("auto", tuning.warpEndpointPreset)
            assertEquals("", tuning.customWarpEndpoint)
        }
    }
}
