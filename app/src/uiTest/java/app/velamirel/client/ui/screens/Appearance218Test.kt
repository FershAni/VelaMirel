package app.velamirel.client.ui.screens

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.pressKey
import androidx.compose.ui.test.requestFocus
import androidx.compose.ui.test.swipe
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.dp
import app.velamirel.client.R
import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.core.PrimaryControl
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.dpi.DpiProxyUiState
import app.velamirel.client.tg.TelegramProxyState
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.VelaAccentPreset
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.VelaMirelTheme
import app.velamirel.client.ui.mirrly.VelaUiPalette
import app.velamirel.client.warp.WarpUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

private const val LANDSCAPE_TABLET = "ru-rRU-w1080dp-h700dp-land-mdpi"

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "ru-rRU-w390dp-h844dp-port-xhdpi")
class Appearance218Test {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()
    private val classic = mutableStateOf(false)
    private lateinit var palette: VelaUiPalette

    private lateinit var input: androidx.compose.ui.input.InputModeManager

    private fun launch(
        longFeed: Boolean = true,
        theme: SurfaceTheme = SurfaceTheme.OCEAN,
        isolateStyles: Boolean = false,
    ) {
        rule.setContent {
            input = androidx.compose.ui.platform.LocalInputModeManager.current
            VelaMirelTheme(theme, VelaAccentPreset.CYAN_PRISM, classic = classic.value) {
                val current = LocalVelaPalette.current
                SideEffect { palette = current }
                if (isolateStyles) {
                    key(classic.value) {
                        Surface(color = current.bg) { HomeFixture(longFeed) }
                    }
                } else HomeFixture(longFeed)
            }
        }
    }

    @Composable
    private fun HomeFixture(longFeed: Boolean) {
        HomeScreen(
            vpnActive = false, tunSnap = null, primaryControl = PrimaryControl.VPN_OFF,
            warpState = WarpUiState(mode = TunnelRoutingMode.FULL_WARP_MASQUE),
            autopilotState = AutopilotUiState(enabled = false),
            dpiState = DpiProxyUiState(), tgState = TelegramProxyState(),
            animationsEnabled = false, xrayStatus = null, hybridActive = false,
            target = HybridTarget.WARP, xrayPanel = null, xrayAction = null, waiting = false,
            // Keep the Telegram row below the fold even on a wide tablet.
            statusHints = if (longFeed) { { Spacer(Modifier.height(900.dp)) } } else null,
            onToggleVpn = {}, onSelectMode = {}, chooseHybrid = {}, onOpenAutopilotTab = {},
            onSwitchToWarpRescue = {}, onDismissWarpRescue = {}, onToggleTg = {},
            onConnectTgDirect = {}, onOpenTgBackupPorts = {}, onToggleSocks5 = {},
            onOpenDiagnostics = {},
        )
    }

    private fun telegram() = rule.onNodeWithText(rule.activity.getString(R.string.tg_proxy_card_title))
    private fun connect() = rule.onNodeWithText(rule.activity.getString(R.string.action_connect))

    private fun checkTablet() {
        launch()
        val power = if (classic.value) connect() else rule.onNodeWithTag("tide_power")
        val before = power.assertIsDisplayed().fetchSemanticsNode().boundsInRoot
        telegram().assertIsNotDisplayed()
        val row = telegram().performScrollTo().assertIsDisplayed().fetchSemanticsNode().boundsInRoot
        assertTrue(before.right <= row.left)
        assertEquals(before, power.assertIsDisplayed().fetchSemanticsNode().boundsInRoot)
    }

    @Test
    @Config(qualifiers = LANDSCAPE_TABLET)
    fun tabletKeepsPowerAndModeVisibleWhenScrollingTheRightPane() {
        checkTablet()
        rule.onNodeWithTag("tide_mode_open").assertIsDisplayed()
    }

    @Test
    @Config(qualifiers = LANDSCAPE_TABLET)
    fun classicTabletKeepsTheConnectButtonOnTheLeft() {
        classic.value = true
        checkTablet()
        rule.onNodeWithTag("tide_power").assertDoesNotExist()
    }

    private fun captureHome(name: String) {
        rule.waitForIdle()
        rule.runOnIdle {
            val view = rule.activity.window.decorView
            val bitmap = android.graphics.Bitmap.createBitmap(view.width, view.height, android.graphics.Bitmap.Config.ARGB_8888)
            view.draw(android.graphics.Canvas(bitmap))
            val folder = java.io.File("build/outputs/chg-226/captures").apply { mkdirs() }
            java.io.File(folder, "home_$name.png").outputStream().use {
                check(bitmap.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it))
            }
        }
    }

    private fun checkHarbour() {
        val art = rule.onNodeWithTag("tide_harbour", useUnmergedTree = true)
        assertEquals(rule.onRoot().fetchSemanticsNode().boundsInRoot, art.assertIsDisplayed().fetchSemanticsNode().boundsInRoot)
    }

    @Test @Config(qualifiers = "ru-rRU-w1280dp-h819dp-land-mdpi")
    fun dayTabletHasOneContinuousBackdrop() {
        launch(longFeed = false, theme = SurfaceTheme.DAYLIGHT)
        checkHarbour()
        captureHome("day")
    }

    @Test @Config(qualifiers = LANDSCAPE_TABLET)
    fun tabletShowsBothPanelsWithoutExtraHints() {
        launch(longFeed = false)
        checkHarbour()
        rule.onNodeWithTag("tide_power").assertIsDisplayed()
        telegram().assertIsDisplayed()
        captureHome("tablet")
    }

    @Test @Config(qualifiers = "ru-rRU-w1080dp-h360dp-land-mdpi")
    fun landscapeSwipesUseBothEdgesInBothStyles() {
        checkLandscapePhone(longFeed = true)
    }

    @Test @Config(qualifiers = "ru-rRU-w640dp-h300dp-land-mdpi")
    fun smallLandscapePhoneKeepsBothPanesReachableAtLargeFont() {
        val initial = RuntimeEnvironment.getFontScale()
        try {
            RuntimeEnvironment.setFontScale(1.45f)
            checkLandscapePhone(longFeed = false)
        } finally {
            RuntimeEnvironment.setFontScale(initial)
        }
    }

    private fun checkLandscapePhone(longFeed: Boolean) {
        launch(longFeed = longFeed, isolateStyles = true)
        val root = rule.onRoot()
        val middle = root.fetchSemanticsNode().boundsInRoot.center.x
        fun label(id: Int) = rule.onNodeWithText(rule.activity.getString(id), useUnmergedTree = true)
        fun SemanticsNodeInteraction.visibleBounds() = assertIsDisplayed().fetchSemanticsNode().run {
            check(boundsInRoot.height >= size.height - 1 && boundsInRoot.width >= size.width - 1) {
                "Clipped control: $boundsInRoot, expected $size"
            }
            boundsInRoot
        }
        for (old in listOf(false, true)) {
            rule.runOnIdle { classic.value = old }
            val button = if (old) label(R.string.action_connect) else rule.onNodeWithTag("tide_power")
            val before = button.performScrollTo().visibleBounds()
            assertTrue(before.right <= middle)
            val action = label(R.string.action_connect)
            action.visibleBounds()
            action.performSemanticsAction(SemanticsActions.GetTextLayoutResult) { read ->
                val layouts = mutableListOf<TextLayoutResult>()
                check(read(layouts) && layouts.isNotEmpty())
                layouts.forEach { text ->
                    assertEquals("Connect label wraps", 1, text.lineCount)
                    // Allow the same subpixel rounding as Tablet225Test.
                    check(!text.isLineEllipsized(0) && text.getLineEnd(0) == text.layoutInput.text.length &&
                        text.getLineBottom(0) <= text.size.height + 1f &&
                        text.getLineRight(0) - text.getLineLeft(0) <= text.size.width + 1f
                    ) { "Clipped connection label in ${text.size}" }
                }
            }
            val size = if (longFeed) "landscape" else "small"
            val style = if (old) "classic" else "modern"
            rule.capture("home_227_${size}_$style")
            val mode = if (old) label(R.string.mode_short_masque).performScrollTo()
                else rule.onNodeWithTag("tide_mode_open")
            assertTrue(mode.visibleBounds().left >= middle)
            val network = rule.onNodeWithText(rule.activity.getString(R.string.action_network_test), substring = true)
            val items = listOf(network, label(R.string.section_modules), label(R.string.auto_setup_row_title),
                label(R.string.autopilot_card_title), label(R.string.tg_proxy_card_title))
            for (item in items) {
                assertTrue(item.performScrollTo().visibleBounds().left >= middle)
                assertEquals(before, button.visibleBounds())
            }
            if (longFeed) {
                root.performTouchInput {
                    swipe(Offset(width - 12f, height * .1f), Offset(width - 12f, height * .9f), 260)
                }
                telegram().assertIsNotDisplayed()
                assertEquals(before, button.visibleBounds())
                telegram().performScrollTo().assertIsDisplayed()
                root.performTouchInput {
                    swipe(Offset(12f, height * .1f), Offset(12f, height * .9f), 260)
                }
                telegram().assertIsDisplayed()
            }
        }
    }

    @OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)
    @Test @Config(qualifiers = "ru-rRU-w960dp-h460dp-land-television-mdpi")
    fun tvRemoteReachesModeFromTidePower() {
        launch(longFeed = false)
        checkHarbour()
        rule.runOnIdle { check(input.requestInputMode(androidx.compose.ui.input.InputMode.Keyboard)) }
        captureHome("tv")
        rule.onNodeWithTag("tide_power").assertIsDisplayed().requestFocus().assertIsFocused()
            .performKeyInput { pressKey(Key.DirectionDown) }
        rule.onNodeWithTag("tide_mode_open").assertIsFocused().assertIsDisplayed()
            .performKeyInput { pressKey(Key.DirectionUp) }
        rule.onNodeWithTag("tide_power").assertIsFocused()
            .performKeyInput { pressKey(Key.DirectionRight) }
        rule.onNodeWithTag("tide_mode_open").assertIsFocused()
            .performKeyInput { pressKey(Key.DirectionLeft) }
        rule.onNodeWithTag("tide_power").assertIsFocused()
    }

    @Test fun phoneScrollsPowerAndTelegramTogether() {
        launch()
        val power = rule.onNodeWithTag("tide_power")
        power.assertIsDisplayed()
        telegram().assertIsNotDisplayed()
        telegram().performScrollTo().assertIsDisplayed()
        power.assertIsNotDisplayed()
        power.performScrollTo().assertIsDisplayed()
        telegram().assertIsNotDisplayed()
    }

    @Test fun switchingToClassicAndBackRestoresTheHomeControlsAndPalette() {
        launch()
        val tide = rule.runOnIdle { palette }
        rule.onNodeWithTag("tide_mode_open").assertIsDisplayed()
        rule.runOnIdle { classic.value = true }
        rule.onNodeWithTag("tide_power").assertDoesNotExist()
        rule.onNodeWithTag("tide_mode_open").assertDoesNotExist()
        connect().assertIsDisplayed()
        rule.runOnIdle {
            assertEquals(Color(0xFF030914), palette.bg)
            assertEquals(Color(0xFF00D8FF), palette.primary)
            classic.value = false
        }
        rule.onNodeWithTag("tide_power").assertIsDisplayed()
        rule.onNodeWithTag("tide_mode_open").assertIsDisplayed()
        rule.runOnIdle { assertEquals(tide, palette) }
    }
}
