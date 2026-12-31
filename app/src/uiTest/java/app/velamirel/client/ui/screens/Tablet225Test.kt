package app.velamirel.client.ui.screens

import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.activity.ComponentActivity
import androidx.compose.material3.Surface
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.input.InputModeManager
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import app.velamirel.client.R
import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.core.DpiPreset
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.VelaMirelTheme
import app.velamirel.client.warp.WarpUiState
import java.io.File
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@OptIn(ExperimentalTestApi::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "ru-rRU-w1280dp-h819dp-land-mdpi")
class Tablet225Test {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()
    private lateinit var input: InputModeManager

    private fun open(theme: SurfaceTheme, autopilot: Boolean = false, fontScale: Float = 1f) {
        var tuning by mutableStateOf(VelaTuningSettings(surfaceTheme = theme))
        var enabled by mutableStateOf(true)
        rule.setContent {
            input = LocalInputModeManager.current
            CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, fontScale)) {
                VelaMirelTheme(theme, tuning.accentPreset) {
                    Surface(color = LocalVelaPalette.current.bg) {
                        if (autopilot) AutopilotScreen(
                            autopilotState = AutopilotUiState(enabled = enabled),
                            currentMode = TunnelRoutingMode.DPI_ONLY,
                            currentManualPreset = DpiPreset.AUTO_BALANCED,
                            engineActive = false, vpnActive = false,
                            onSetEnabled = { enabled = it }, onRescanNow = {}, onSwitchToAutomatic = {},
                            onClearCache = {}, onSelectManualPreset = {}, onSwitchToWarp = {},
                        ) else SettingsScreen(
                            tuning = tuning, warpState = WarpUiState(), backupNotice = null,
                            onSaveTuning = { tuning = it }, onSelectTheme = {}, onSelectAccent = {},
                            onToggleAnimations = {}, onRefreshWarpKey = {}, onBindWarpLicense = { _, _ -> },
                            onUnbindWarpLicense = {}, onRotateTgSecret = {}, onCopyTgLink = {},
                            onResetWarpOverrides = {}, onOpenBatterySettings = {}, onAddQuickTile = {},
                            onOpenAutopilot = {}, onOpenStrategyStudio = {}, onOpenExcludedAppsPicker = {},
                            onClearVelaCaches = {}, onOpenAppInfo = {}, onImportBackup = {},
                            onExportBackup = {}, onOpenDiagnostics = {}, onSaveLogFile = {},
                            onOpenExternalUrl = { _, _ -> },
                        )
                    }
                }
            }
        }
    }

    private fun label(id: Int) = rule.onNodeWithText(rule.activity.getString(id))
    private fun control(id: Int) = rule.onNodeWithContentDescription(rule.activity.getString(id))

    private fun bounds(id: Int) = rule.onNodeWithText(rule.activity.getString(id), useUnmergedTree = true)
        .assertIsDisplayed().performSemanticsAction(SemanticsActions.GetTextLayoutResult) { read ->
            val layouts = mutableListOf<TextLayoutResult>()
            check(read(layouts) && layouts.isNotEmpty()) { "No text layout: ${rule.activity.getString(id)}" }
            layouts.forEach { text ->
                check(text.lineCount > 0 && text.getLineEnd(text.lineCount - 1) == text.layoutInput.text.length &&
                    text.getLineBottom(text.lineCount - 1) <= text.size.height + 1f &&
                    (0 until text.lineCount).all { line ->
                        !text.isLineEllipsized(line) && text.getLineRight(line) - text.getLineLeft(line) <= text.size.width + 1f
                    }
                ) { "Clipped text: ${text.layoutInput.text} in ${text.size}" }
            }
        }.fetchSemanticsNode().run {
            check(boundsInRoot.height >= size.height - 1 && boundsInRoot.width >= size.width - 1) {
                "Clipped ${rule.activity.getString(id)}: $boundsInRoot, expected $size"
            }
            boundsInRoot
        }

    @Test fun settingsDay() = settings(SurfaceTheme.DAYLIGHT, "day")
    @Test fun settingsNight() = settings(SurfaceTheme.OBSIDIAN, "night")
    @Test fun settingsLargeFont() = settings(SurfaceTheme.OBSIDIAN, "large", 1.5f)

    @Test @Config(qualifiers = "ru-rRU-w1080dp-h360dp-land-mdpi")
    fun landscapePhoneKeepsControlsVisibleWithoutBanner() {
        open(SurfaceTheme.OBSIDIAN, fontScale = 1.45f)
        val title = bounds(R.string.nav_settings)
        check(title.top < 40f)
        check(bounds(R.string.ui_expert_mode_title).right < bounds(R.string.cat_mode_quick).left)
        label(R.string.cat_about).performScrollTo().assertIsDisplayed()
        check(bounds(R.string.nav_settings) == title)
        capture("settings_landscape_phone")
    }

    @Test fun switchingOffExpertModeCollapsesAdvancedOptionsInOpenSection() {
        open(SurfaceTheme.OBSIDIAN)
        val expert = control(R.string.ui_expert_mode_title)
        expert.assertIsOff().performClick().assertIsOn()
        label(R.string.cat_mode_quick).performClick()
        label(R.string.tuning_lan_proxy).performScrollTo().assertIsDisplayed()
        expert.assertIsDisplayed().performClick().assertIsOff()
        label(R.string.tuning_lan_proxy).assertDoesNotExist()
        control(R.string.action_back_sections).assertExists()
    }

    private fun settings(theme: SurfaceTheme, suffix: String, scale: Float = 1f) {
        open(theme, fontScale = scale)
        capture("settings_$suffix")
        val expert = bounds(R.string.ui_expert_mode_title)
        check(bounds(R.string.nav_settings).bottom <= expert.top)
        check(expert.right < bounds(R.string.cat_mode_quick).left)
        label(R.string.cat_about).performScrollTo().assertIsDisplayed()
        val about = bounds(R.string.cat_about)
        check(about.left > expert.right && bounds(R.string.ui_expert_mode_title) == expert)
        label(R.string.cat_about).performClick()
        check(bounds(R.string.cat_about).left > expert.right)
        check(bounds(R.string.title_core_version).left > expert.right)
        check(bounds(R.string.ui_expert_mode_title) == expert)
        val back = control(R.string.action_back_sections).assertIsDisplayed()
        check(back.fetchSemanticsNode().boundsInRoot.left > expert.right)
        capture("about_$suffix")
        back.performClick()
        check(bounds(R.string.cat_about) == about)
        label(R.string.title_core_version).assertDoesNotExist()
    }

    @Test fun autopilotDay() = autopilot(SurfaceTheme.DAYLIGHT, "day")
    @Test fun autopilotNight() = autopilot(SurfaceTheme.OBSIDIAN, "night")

    private fun autopilot(theme: SurfaceTheme, suffix: String) {
        open(theme, autopilot = true)
        capture("autopilot_$suffix")
        val toggle = control(R.string.autopilot_card_title).assertIsOn()
        val right = toggle.fetchSemanticsNode().boundsInRoot.right
        check(bounds(R.string.autopilot_screen_title).bottom <= bounds(R.string.autopilot_card_title).top)
        check(right < bounds(R.string.tide_auto_tools).left)
        toggle.performClick().assertIsOff()
        label(R.string.section_manual_preset).performScrollTo().assertIsDisplayed()
        label(R.string.action_reset_cache).performScrollTo()
        check(right < bounds(R.string.action_reset_cache).left)
        toggle.assertIsDisplayed().performClick().assertIsOn()
        label(R.string.section_manual_preset).assertDoesNotExist()
    }

    @Test @Config(qualifiers = "ru-rRU-w800dp-h600dp-land-mdpi")
    fun narrowSettingsReplaceMenu() {
        open(SurfaceTheme.DAYLIGHT)
        label(R.string.cat_mode_quick).performScrollTo().performClick()
        label(R.string.ui_expert_mode_title).assertDoesNotExist()
        control(R.string.action_back_sections).performClick()
        label(R.string.cat_mode_quick).assertIsDisplayed()
    }

    @Test @Config(qualifiers = "ru-rRU-w800dp-h600dp-land-mdpi")
    fun narrowAutopilotStacksTools() {
        open(SurfaceTheme.DAYLIGHT, autopilot = true)
        val status = bounds(R.string.autopilot_card_title)
        check(bounds(R.string.tide_auto_tools).top > status.bottom)
    }

    @Test @Config(qualifiers = "ru-rRU-w320dp-h640dp-port-mdpi")
    fun phoneDoubleFontScrollsToDetails() {
        open(SurfaceTheme.OBSIDIAN, fontScale = 2f)
        label(R.string.cat_about).performScrollTo()
        bounds(R.string.cat_about)
        label(R.string.cat_about).performClick()
        bounds(R.string.cat_about)
        control(R.string.action_back_sections).assertIsDisplayed().performClick()
        label(R.string.cat_about).assertIsDisplayed()
    }

    @Test @Config(qualifiers = "ru-rRU-w960dp-h540dp-land-television-mdpi")
    fun tvRemoteCrossesColumns() {
        open(SurfaceTheme.OBSIDIAN)
        rule.runOnIdle { check(input.requestInputMode(InputMode.Keyboard)) }
        capture("settings_tv")
        val appearance = label(R.string.cat_system_appearance).requestFocus().assertIsFocused()
        check(bounds(R.string.cat_system_appearance).right < bounds(R.string.cat_mode_quick).left)
        appearance.performKeyInput { pressKey(Key.DirectionRight) }
        label(R.string.cat_mode_quick).assertIsFocused().performKeyInput { pressKey(Key.DirectionCenter) }
        control(R.string.action_back_sections).assertIsDisplayed()
    }

    private fun capture(name: String) {
        rule.waitForIdle()
        val bitmap = runCatching { rule.onRoot().captureToImage().asAndroidBitmap() }.getOrElse {
            // PixelCopy can time out under native Robolectric on Windows (CHG-140).
            rule.runOnIdle {
                val view = rule.activity.window.decorView
                Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888).apply { view.draw(Canvas(this)) }
            }
        }
        val dir = File("build/outputs/chg-225/captures").apply { mkdirs() }
        File(dir, "$name.png").outputStream().use { check(bitmap.compress(Bitmap.CompressFormat.PNG, 100, it)) }
    }
}
