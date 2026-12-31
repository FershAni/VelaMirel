package app.velamirel.client.ui.screens

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.input.InputModeManager
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.unit.dp
import app.velamirel.client.R
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.VelaMirelTheme
import app.velamirel.client.warp.WarpUiState
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "ru-rRU-w320dp-h640dp-port-xhdpi")
class MasqueEndpointSettingsTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()
    private lateinit var input: InputModeManager
    private val saved = mutableListOf<String>()
    private val prefs get() = rule.activity.getSharedPreferences("masque_endpoint_test", Context.MODE_PRIVATE)

    @Test
    fun explicitAutoSurvivesRestartEvenWhenAwgStillUsesPort443() {
        prefs.edit().putString("warp_manual_endpoint", "custom")
            .putString("warp_custom_endpoint", "192.0.2.1:443")
            .putString("warp_masque_sni", "vpn.example")
            .putString("warp_masque_transport", "http2").apply()
        val migrated = VelaSettingsStore.readPreferences(prefs)
        assertEquals("192.0.2.1", migrated.masqueEndpoint)
        val manual = migrated.copy(masqueEndpoint = "2001:db8::4")
        VelaSettingsStore.writePreferences(prefs, manual)
        assertEquals(manual, VelaSettingsStore.readPreferences(prefs))
        val automatic = manual.copy(masqueEndpoint = "")
        VelaSettingsStore.writePreferences(prefs, automatic)
        assertEquals("", prefs.getString("warp_masque_endpoint", null))
        assertEquals(automatic, VelaSettingsStore.readPreferences(prefs))
    }

    @Test
    fun inactiveCustomAddressAndAwgOnlyPortDoNotPinMasque() {
        for (preset in listOf("auto", "188.114.96.2:859")) {
            prefs.edit().putString("warp_manual_endpoint", preset)
                .putString("warp_custom_endpoint", "192.0.2.1:443").apply()
            val settings = VelaSettingsStore.readPreferences(prefs)
            assertEquals("", settings.masqueEndpoint)
            assertEquals("192.0.2.1:443", settings.customWarpEndpoint)
        }
    }

    @Test
    fun telegramWebOptionPersistsBothStatesWithoutChangingServerSelection() {
        val initial = VelaSettingsStore.readPreferences(prefs)
        assertEquals(false, initial.telegramWebViaAwg)
        for (enabled in listOf(true, false)) {
            val settings = initial.copy(telegramWebViaAwg = enabled, masqueEndpoint = "192.0.2.1")
            VelaSettingsStore.writePreferences(prefs, settings)
            assertEquals(enabled, prefs.getBoolean("telegram_web_via_awg", !enabled))
            assertEquals(settings, VelaSettingsStore.readPreferences(prefs))
        }
    }

    private fun launch() {
        val tuning = VelaTuningSettings()
        var endpoint by mutableStateOf("")
        rule.setContent {
            input = LocalInputModeManager.current
            VelaMirelTheme(tuning.surfaceTheme, tuning.accentPreset) {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    MasqueEndpointSettings(endpoint) { next ->
                        endpoint = next
                        saved.add(next)
                    }
                }
            }
        }
        rule.waitForIdle()
    }

    private fun control(label: String): SemanticsNodeInteraction {
        val button = rule.onNode(hasText(label) and hasClickAction()).performScrollTo()
            .assertIsDisplayed().assertIsEnabled()
        val node = button.fetchSemanticsNode()
        val minTouch = with(rule.density) { 48.dp.toPx() } - 1
        check(node.touchBoundsInRoot.run { width >= minTouch && height >= minTouch })
        check(node.boundsInRoot.run { width >= node.size.width - 1 && height >= node.size.height - 1 })
        return button
    }

    @Test
    fun invalidPortKeepsEditorOpenThenManualIpv6CanBeCleared() {
        launch()
        val editor = rule.activity.getString(R.string.masque_custom_address)
        val save = rule.activity.getString(R.string.action_save)
        control(editor).performClick()
        rule.onNode(hasSetTextAction()).performTextReplacement("192.0.2.1:1014")
        control(save).performClick()
        rule.onNodeWithText(rule.activity.getString(R.string.masque_invalid_address))
            .performScrollTo().assertIsDisplayed()
        rule.onNode(hasSetTextAction()).assertTextContains("192.0.2.1:1014")
        rule.runOnIdle { check(saved.isEmpty()) }
        rule.onNode(hasSetTextAction()).performTextReplacement("[2001:db8::4]:443")
        control(save).performClick()
        rule.onNode(hasSetTextAction()).assertDoesNotExist()
        control(rule.activity.getString(R.string.value_auto)).performClick()
        rule.runOnIdle { assertEquals(listOf("2001:db8::4", ""), saved) }
    }

    @Test
    @Config(qualifiers = "ru-rRU-w390dp-h844dp-port-xhdpi")
    fun day() = checkSettings(SurfaceTheme.DAYLIGHT, "day")

    @Test
    @Config(qualifiers = "ru-rRU-w390dp-h844dp-port-xhdpi")
    fun night() = checkSettings(SurfaceTheme.OCEAN, "night")

    private fun checkSettings(theme: SurfaceTheme, suffix: String) {
        val initial = VelaTuningSettings(
            expertMode = true, surfaceTheme = theme, masqueSni = "vpn.example", masqueTransport = "http2",
            warpEndpointPreset = "custom", customWarpEndpoint = "192.0.2.1:1014",
        )
        var tuning by mutableStateOf(initial)
        rule.setContent {
            VelaMirelTheme(tuning.surfaceTheme, tuning.accentPreset) {
                Surface(color = LocalVelaPalette.current.bg) {
                    SettingsScreen(
                        tuning = tuning, warpState = WarpUiState(), backupNotice = null,
                        requestedSection = SettingsSection.WARP_TUNNELS, onSaveTuning = { tuning = it },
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
        }
        val telegram = rule.activity.getString(R.string.telegram_web_via_awg)
        control(telegram).assertIsOff().performClick()
        rule.runOnIdle { assertEquals(initial.copy(telegramWebViaAwg = true), tuning) }
        control(telegram).assertIsOn().performClick()
        rule.runOnIdle { assertEquals(initial, tuning) }
        control("162.159.198.2").performClick()
        control(rule.activity.getString(R.string.title_masque_sni))
        rule.onNodeWithText(rule.activity.getString(R.string.masque_server_fixed)).assertIsDisplayed()
        val bitmap = rule.runOnIdle {
            assertEquals(initial.copy(masqueEndpoint = "162.159.198.2"), tuning)
            val view = rule.activity.window.decorView
            Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888).apply { view.draw(Canvas(this)) }
        }
        val out = File(checkNotNull(System.getProperty("vela.screens"))).apply { mkdirs() }
        File(out, "masque_endpoint_$suffix.png").outputStream().use {
            check(bitmap.compress(Bitmap.CompressFormat.PNG, 100, it))
        }
        control("192.2:1014").performClick()
        rule.runOnIdle {
            assertEquals(initial.copy(warpEndpointPreset = "162.159.192.2:1014", masqueEndpoint = "162.159.198.2"), tuning)
        }
    }

    @Test
    @OptIn(ExperimentalTestApi::class)
    @Config(qualifiers = "en-rUS-w960dp-h540dp-land-television-xhdpi")
    fun remoteMovesBetweenPresetsWithoutSavingUntilCenter() {
        launch()
        rule.runOnIdle { check(input.requestInputMode(InputMode.Keyboard)) }
        control("162.159.198.1").requestFocus().assertIsFocused()
            .performKeyInput { pressKey(Key.DirectionRight) }
        val second = control("162.159.198.2").assertIsFocused()
        rule.runOnIdle { check(saved.isEmpty()) }
        second.performKeyInput { pressKey(Key.DirectionCenter) }
        rule.runOnIdle { assertEquals(listOf("162.159.198.2"), saved) }
    }
}
