package app.velamirel.client.ui.screens

import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.activity.ComponentActivity
import androidx.activity.ComponentDialog
import androidx.compose.material3.Surface
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.input.InputModeManager
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.text.TextLayoutResult
import app.velamirel.client.R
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
import org.robolectric.shadows.ShadowDialog

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "ru-rRU-w390dp-h844dp-port-xhdpi")
class OpenSourceLicensesUiTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()
    private val reader = SemanticsMatcher.keyIsDefined(SemanticsActions.ScrollToIndex)
    private lateinit var input: InputModeManager

    @Test fun daylight() = readAll(SurfaceTheme.DAYLIGHT, "day")
    @Test fun night() = readAll(SurfaceTheme.OCEAN, "night")

    private fun readAll(theme: SurfaceTheme, suffix: String) {
        openAbout(theme)
        rule.capture("licenses_about_$suffix")
        button(R.string.open_source_licenses).performClick()
        title(R.string.licenses_title)
        captureDialog("licenses_list_$suffix")
        for ((id, file) in listOf(
            R.string.license_app to "LICENSE",
            R.string.license_third_party to "THIRD_PARTY_LICENSES.txt",
            R.string.license_xray to "xray-notices.txt",
            R.string.license_zxing to "zxing-core-notices.txt",
        )) {
            button(id, scroll = true).performClick()
            val first = awaitDocument(id, file)
            if (id == R.string.license_app) captureDialog("licenses_gpl_$suffix")
            if (id == R.string.license_xray) {
                rule.onNode(reader).performScrollToIndex(4)
                rule.onNode(first).assertIsNotDisplayed()
                rule.onNode(reader).performScrollToIndex(0)
                rule.onNode(first).assertIsDisplayed()
            }
            button(R.string.tide_mode_back).performClick()
            title(R.string.licenses_title)
            rule.onNode(reader).assertDoesNotExist()
        }
        button(R.string.action_close).performClick()
        rule.onNode(isDialog()).assertDoesNotExist()
        button(R.string.open_source_licenses)
    }

    @Test
    @OptIn(ExperimentalTestApi::class)
    @Config(qualifiers = "en-rUS-w960dp-h540dp-land-television-xhdpi")
    fun remoteScrollAndSystemBackReturnToSelectedRowThenAbout() {
        openAbout(SurfaceTheme.OCEAN)
        rule.runOnIdle { check(input.requestInputMode(InputMode.Keyboard)) }
        button(R.string.open_source_licenses).requestFocus().assertIsFocused()
            .performKeyInput { pressKey(Key.DirectionCenter) }
        button(R.string.license_app).assertIsFocused().performKeyInput { pressKey(Key.DirectionDown) }
        button(R.string.license_third_party).assertIsFocused().performKeyInput { pressKey(Key.DirectionDown) }
        button(R.string.license_xray).assertIsFocused()
            .performKeyInput { pressKey(Key.DirectionCenter) }
        awaitDocument(R.string.license_xray, "xray-notices.txt")
        val back = button(R.string.tide_mode_back).assertIsFocused()
        val axis = rule.onNode(reader).fetchSemanticsNode().config[SemanticsProperties.VerticalScrollAxisRange]
        back.performKeyInput { pressKey(Key.DirectionDown) }
        rule.runOnIdle { check(axis.value() > 0f) }
        back.performKeyInput { pressKey(Key.DirectionUp) }
        rule.runOnIdle { check(axis.value() == 0f) }
        systemBack()
        title(R.string.licenses_title)
        button(R.string.license_xray).assertIsFocused()
        systemBack()
        rule.onNode(isDialog()).assertDoesNotExist()
        button(R.string.open_source_licenses)
    }

    private fun systemBack() = rule.runOnIdle {
        (ShadowDialog.getLatestDialog() as ComponentDialog).onBackPressedDispatcher.onBackPressed()
    }

    private fun openAbout(theme: SurfaceTheme) {
        val tuning = VelaTuningSettings(surfaceTheme = theme)
        rule.setContent {
            input = LocalInputModeManager.current
            VelaMirelTheme(theme, tuning.accentPreset) {
                Surface(color = LocalVelaPalette.current.bg) {
                    SettingsScreen(
                        tuning = tuning, warpState = WarpUiState(), backupNotice = null,
                        onSaveTuning = { error("Unexpected settings change") },
                        onSelectTheme = {}, onSelectAccent = {}, onToggleAnimations = {},
                        onRefreshWarpKey = {}, onBindWarpLicense = { _, _ -> }, onUnbindWarpLicense = {},
                        onRotateTgSecret = {}, onCopyTgLink = {}, onResetWarpOverrides = {},
                        onOpenBatterySettings = {}, onAddQuickTile = {}, onOpenAutopilot = {},
                        onOpenStrategyStudio = {}, onOpenExcludedAppsPicker = {}, onClearVelaCaches = {},
                        onOpenAppInfo = {}, onImportBackup = {}, onExportBackup = {},
                        onOpenDiagnostics = {}, onSaveLogFile = {},
                        onOpenExternalUrl = { _, _ -> error("Licenses must open offline") },
                    )
                }
            }
        }
        button(SettingsSection.ABOUT.titleRes, scroll = true).performClick()
        button(R.string.open_source_licenses, scroll = true)
    }

    private fun title(id: Int) {
        rule.onNode(hasText(rule.activity.getString(id)) and hasAnyAncestor(isDialog())).assertIsDisplayed()
    }

    private fun awaitDocument(id: Int, file: String): SemanticsMatcher {
        title(id)
        val start = rule.activity.assets.open(file).bufferedReader().useLines { lines ->
            lines.first { it.isNotBlank() }.trim()
        }
        val first = hasText(start, substring = true) and hasAnyAncestor(reader)
        rule.waitUntil(5_000) { rule.onAllNodes(first).fetchSemanticsNodes().isNotEmpty() }
        rule.onNode(first).assertIsDisplayed()
        return first
    }

    private fun button(id: Int, scroll: Boolean = false): SemanticsNodeInteraction {
        val label = rule.activity.getString(id)
        val control = rule.onNode(hasText(label) and hasClickAction())
        if (scroll) control.performScrollTo()
        val node = control.assertIsDisplayed().assertIsEnabled().fetchSemanticsNode()
        val bounds = node.boundsInRoot
        check(bounds.width >= node.size.width - 1 && bounds.height >= node.size.height - 1) {
            "$label clipped to $bounds, expected ${node.size}"
        }
        // The About row merges its title with the version. Measure the actual title lines,
        // since Compose can report the parent width for the paragraph.
        val text = rule.onNodeWithText(label, useUnmergedTree = true).assertIsDisplayed()
        text.performSemanticsAction(SemanticsActions.GetTextLayoutResult) { read ->
            val layouts = mutableListOf<TextLayoutResult>()
            check(read(layouts) && layouts.any { it.layoutInput.text.text == label } && layouts.all { layout ->
                !layout.didOverflowHeight && layout.lineCount > 0 &&
                    layout.getLineEnd(layout.lineCount - 1) == layout.layoutInput.text.length &&
                    (0 until layout.lineCount).all { line ->
                        !layout.isLineEllipsized(line) &&
                            layout.getLineRight(line) - layout.getLineLeft(line) <= layout.size.width + 1f
                    }
            }) {
                "$label text clipped: " + layouts.joinToString { layout ->
                    val widths = (0 until layout.lineCount).map { layout.getLineRight(it) - layout.getLineLeft(it) }
                    "size=${layout.size}, widths=$widths, heightOverflow=${layout.didOverflowHeight}"
                }
            }
        }
        return control
    }

    private fun captureDialog(name: String) {
        val bitmap = rule.runOnIdle {
            val dialog = checkNotNull(ShadowDialog.getLatestDialog())
            val view = checkNotNull(dialog.window).decorView
            Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888).apply { view.draw(Canvas(this)) }
        }
        val output = File(checkNotNull(System.getProperty("vela.screens")), "$name.png")
        output.outputStream().use { check(bitmap.compress(Bitmap.CompressFormat.PNG, 100, it)) }
    }
}
