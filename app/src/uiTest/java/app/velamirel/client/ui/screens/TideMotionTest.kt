package app.velamirel.client.ui.screens

import android.content.Context
import androidx.activity.ComponentActivity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import app.velamirel.client.R
import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.core.PrimaryControl
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.dpi.DpiProxyUiState
import app.velamirel.client.tg.TelegramProxyState
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.VelaAccentPreset
import app.velamirel.client.ui.mirrly.VelaMirelTheme
import app.velamirel.client.warp.WarpUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "ru-rRU-w390dp-h844dp-port-xhdpi")
class TideMotionTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()

    @Test fun reducedMotionRequiresAnIndependentOptInAcrossFreshCompositions() {
        val prefs = rule.activity.applicationContext.getSharedPreferences("tide_appearance", Context.MODE_PRIVATE)
        val setting = "landscape_when_reduced"
        val previous = prefs.getBoolean(setting, false).takeIf { prefs.contains(setting) }
        val reduced = mutableStateOf(true)
        val ordinary = mutableStateOf(true)
        val generation = mutableStateOf(0)
        val changes = mutableListOf<Boolean>()
        lateinit var choice: TideMotionChoice
        try {
            prefs.edit().remove(setting).apply()
            rule.setContent {
                key(generation.value) {
                    val current = rememberTideMotionChoice(reduced.value, ordinary.value) {
                        changes.add(it)
                        ordinary.value = it
                    }
                    SideEffect { choice = current }
                }
            }
            rule.runOnIdle {
                assertTrue(choice.reduced)
                assertFalse(choice.enabled)
                choice.onChange(true)
            }
            rule.runOnIdle {
                assertTrue(choice.enabled)
                generation.value++
            }
            rule.runOnIdle {
                assertTrue(choice.enabled)
                assertTrue(changes.isEmpty())
                reduced.value = false
            }
            rule.runOnIdle {
                assertFalse(choice.reduced)
                assertTrue(choice.enabled)
                choice.onChange(false)
            }
            rule.runOnIdle {
                assertFalse(choice.enabled)
                assertEquals(listOf(false), changes)
                reduced.value = true
                generation.value++
            }
            rule.runOnIdle {
                assertTrue(choice.enabled)
                choice.onChange(false)
                generation.value++
            }
            rule.runOnIdle {
                assertFalse(choice.enabled)
                assertEquals(listOf(false), changes)
            }
        } finally {
            if (previous == null) prefs.edit().remove(setting).apply()
            else prefs.edit().putBoolean(setting, previous).apply()
        }
    }

    @Test fun togglingMotionOnlyChangesTheDecorativeLayer() {
        val motion = mutableStateOf(true)
        val mode = rule.activity.getString(R.string.tide_mode_current, rule.activity.getString(R.string.mode_short_masque))
        rule.setContent {
            VelaMirelTheme(SurfaceTheme.OCEAN, VelaAccentPreset.CYAN_PRISM) {
                HomeFixture(animationsEnabled = motion.value)
            }
        }
        for (enabled in listOf(true, false, true)) {
            rule.runOnIdle { motion.value = enabled }
            val layer = rule.onNodeWithTag("tide_motion", useUnmergedTree = true)
            if (enabled) layer.assertExists() else layer.assertDoesNotExist()
            rule.onNode(hasTestTag("tide_mode_open") and hasText(mode)).assertExists()
            rule.onNodeWithTag("tide_power").assertIsEnabled()
        }
    }

    @Test
    @Config(qualifiers = "ru-rRU-w320dp-h740dp-port-xhdpi")
    fun telegramHintAndErrorFitAtDoubleFontScale() = checkTelegramRow(classic = false)

    @Test
    @Config(qualifiers = "en-rUS-w320dp-h740dp-port-xhdpi")
    fun classicTelegramHintAndErrorFitAtDoubleFontScale() = checkTelegramRow(classic = true)

    private fun checkTelegramRow(classic: Boolean) {
        val state = mutableStateOf(TelegramProxyState())
        var toggles = 0
        rule.setContent {
            CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, 2f)) {
                val theme = if (classic) SurfaceTheme.DAYLIGHT else SurfaceTheme.OCEAN
                VelaMirelTheme(theme, VelaAccentPreset.CYAN_PRISM, classic = classic) {
                    HomeFixture(animationsEnabled = false, telegram = state.value, sync = true) { toggles++ }
                }
            }
        }
        val title = rule.activity.getString(R.string.tg_proxy_card_title)
        val row = rule.onNodeWithText(title)
        row.performScrollTo().assertIsDisplayed()
        assertFullText(title)
        assertFullText(rule.activity.getString(R.string.tg_sync_idle_hint))
        rule.runOnIdle { state.value = TelegramProxyState(lastError = "port_busy") }
        row.performScrollTo().assertIsDisplayed().assertIsOff()
        assertFullText(rule.activity.getString(R.string.err_port_busy))
        row.performClick()
        rule.runOnIdle { assertEquals(1, toggles) }
    }

    private fun assertFullText(text: String) {
        rule.onNodeWithText(text, useUnmergedTree = true)
            .assertIsDisplayed()
            .performSemanticsAction(SemanticsActions.GetTextLayoutResult) { read ->
                val results = mutableListOf<TextLayoutResult>()
                assertTrue(read(results))
                val layout = results.single()
                assertFalse(text, layout.hasVisualOverflow)
                assertEquals(text.length, layout.getLineEnd(layout.lineCount - 1))
                for (line in 0 until layout.lineCount) assertFalse(text, layout.isLineEllipsized(line))
            }
    }

    @Composable
    private fun HomeFixture(
        animationsEnabled: Boolean,
        telegram: TelegramProxyState = TelegramProxyState(),
        sync: Boolean = false,
        onToggleTg: () -> Unit = {},
    ) {
        HomeScreen(
            vpnActive = false, tunSnap = null, primaryControl = PrimaryControl.VPN_OFF,
            warpState = WarpUiState(mode = TunnelRoutingMode.FULL_WARP_MASQUE),
            autopilotState = AutopilotUiState(enabled = false),
            dpiState = DpiProxyUiState(), tgState = telegram, tgSyncWithVpn = sync,
            animationsEnabled = animationsEnabled,
            xrayStatus = null, hybridActive = false, target = HybridTarget.WARP,
            xrayPanel = null, xrayAction = null, waiting = false,
            onToggleVpn = { error("Unexpected VPN action") },
            onSelectMode = { error("Unexpected mode change") },
            chooseHybrid = { error("Unexpected hybrid selection") },
            onOpenAutopilotTab = {}, onSwitchToWarpRescue = {}, onDismissWarpRescue = {},
            onToggleTg = onToggleTg, onConnectTgDirect = {}, onOpenTgBackupPorts = {},
            onToggleSocks5 = {}, onOpenDiagnostics = {},
        )
    }
}
