package app.velamirel.client.ui.screens

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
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

    private fun launch() {
        rule.setContent {
            VelaMirelTheme(SurfaceTheme.OCEAN, VelaAccentPreset.CYAN_PRISM, classic = classic.value) {
                val current = LocalVelaPalette.current
                SideEffect { palette = current }
                HomeScreen(
                    vpnActive = false, tunSnap = null, primaryControl = PrimaryControl.VPN_OFF,
                    warpState = WarpUiState(mode = TunnelRoutingMode.FULL_WARP_MASQUE),
                    autopilotState = AutopilotUiState(enabled = false),
                    dpiState = DpiProxyUiState(), tgState = TelegramProxyState(),
                    animationsEnabled = false, xrayStatus = null, hybridActive = false,
                    target = HybridTarget.WARP, xrayPanel = null, xrayAction = null, waiting = false,
                    // Keep the Telegram row below the fold even on a wide tablet.
                    statusHints = { Spacer(Modifier.height(900.dp)) },
                    onToggleVpn = {}, onSelectMode = {}, chooseHybrid = {}, onOpenAutopilotTab = {},
                    onSwitchToWarpRescue = {}, onDismissWarpRescue = {}, onToggleTg = {},
                    onConnectTgDirect = {}, onOpenTgBackupPorts = {}, onToggleSocks5 = {},
                    onOpenDiagnostics = {},
                )
            }
        }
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
