package app.velamirel.client.ui.screens

import androidx.activity.ComponentActivity
import androidx.compose.runtime.remember
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.input.InputModeManager
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import app.velamirel.client.R
import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.core.VelaNative
import app.velamirel.client.dpi.DpiProxyUiState
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.tg.TelegramProxyState
import app.velamirel.client.warp.WarpUiState
import app.velamirel.xraylab.LabState
import app.velamirel.xraylab.LiveState
import java.io.File
import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** All state, logs and files are confined to the Robolectric sandbox. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "ru-rRU-w390dp-h844dp-port-xhdpi")
class DiagnosticUiTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()
    private var networkResets = 0
    private var networkTests = 0
    private var logClears = 0
    private var proxyToggles = 0
    private lateinit var input: InputModeManager

    private fun text(id: Int) = rule.activity.getString(id)
    private fun item(id: Int) = rule.onNodeWithText(text(id))
    private fun click(id: Int) {
        item(id).assertIsEnabled().performClick()
        rule.waitForIdle()
    }

    private fun open(
        mode: TunnelRoutingMode = TunnelRoutingMode.DPI_ONLY,
        telegram: TelegramProxyState = TelegramProxyState(),
        logs: List<String> = emptyList(),
    ) {
        VelaNative.clearLogs()
        logs.forEach { VelaNative.appendHostLog("fixture", it) }
        rule.setContent {
            input = LocalInputModeManager.current
            VelaMirelRoot(
                tuning = VelaTuningSettings(animationsEnabled = false),
                vpnActive = true, labState = LabState.IDLE, xrayHealth = LiveState.IDLE,
                hybridActive = false, tunSnap = null, warpState = WarpUiState(mode = mode, runtimeMode = mode),
                autopilotState = AutopilotUiState(), dpiState = DpiProxyUiState(), tgState = telegram,
                backupNotice = null, awgEditor = remember { AwgConfigDraft() },
                onImportCustomAwgText = {}, onCopyText = { _, _ -> },
                onToggleVpn = {}, onSelectMode = {}, onSwitchToWarpRescue = {}, onDismissWarpRescue = {},
                onSetAutopilotEnabled = {}, onRescanAutopilot = { _, _ -> }, onClearAutopilotCache = {},
                onSelectManualPreset = {}, onToggleTg = { proxyToggles++ }, onConnectTgDirect = {},
                onAddTgPort = {}, onCopyTgLink = {}, onToggleSocks5 = {}, onSaveTuning = {},
                onAddQuickTile = {}, onSelectTheme = {}, onSelectAccent = {}, onToggleAnimations = {},
                onRefreshWarpKey = {}, onBindWarpLicense = { _, _ -> }, onUnbindWarpLicense = {},
                onRotateTgSecret = { error("unexpected rotation") }, onResetWarpOverrides = {},
                onOpenBatterySettings = {}, onClearVelaCaches = { networkResets++ }, onOpenAppInfo = {},
                onOpenExternalUrl = { _, _ -> }, onImportBackup = {}, onExportBackup = {}, onSaveLogFile = {},
                onRunNetworkTest = { networkTests++; throw IOException("offline fixture") },
                onClearLogs = { logClears++; VelaNative.clearLogs(); Unit },
            )
        }
        rule.onNodeWithContentDescription(text(R.string.diagnostics_title)).performClick()
    }

    private fun awaitAction(id: Int) {
        val label = text(id)
        rule.waitUntil(5_000) {
            rule.onAllNodes(hasText(label) and isEnabled()).fetchSemanticsNodes().isNotEmpty()
        }
        item(id).performScrollTo().assertIsDisplayed()
    }

    @Test fun repeatedVideoFailuresRunTestWithoutResettingData() {
        open(logs = List(4) { "upstream fail sni=r1.googlevideo.com" })
        awaitAction(R.string.diag_action_retry_network)
        item(R.string.diag_yt_throttle_title).assertExists()
        click(R.string.diag_action_retry_network)
        item(R.string.network_test_title).assertIsDisplayed()
        assertEquals(1, networkTests)
        assertEquals(0, networkResets)
        assertEquals(0, logClears)
    }

    @Test fun analysisAndJournalNeverClearEachOthersData() {
        val updates = File(rule.activity.cacheDir, "updates").apply { mkdirs() }
        val part = File(updates, "velamirel-test.apk.part").apply { writeText("temporary") }
        val complete = File(updates, "velamirel-test.apk").apply { writeText("finished") }
        open(logs = listOf("fixture log entry"))
        item(R.string.diag_action_clear_logs).assertDoesNotExist()
        awaitAction(R.string.diag_action_clear_cache)
        click(R.string.diag_action_clear_cache)
        item(R.string.diag_network_reset_confirm).assertIsDisplayed()
        click(android.R.string.cancel)
        assertEquals(0, networkResets)
        click(R.string.diag_action_clear_cache)
        click(R.string.action_reset_cache)
        assertEquals(1, networkResets)
        assertTrue(part.exists())
        awaitAction(R.string.diag_cache_clear_temporary)
        click(R.string.diag_cache_clear_temporary)
        click(android.R.string.cancel)
        assertTrue(part.exists())
        click(R.string.diag_cache_clear_temporary)
        click(R.string.diag_delete)
        rule.waitUntil(5_000) { !part.exists() }
        assertTrue(complete.exists())
        assertTrue(VelaNative.snapshotLogs().any { "fixture log entry" in it })
        click(R.string.diag_tab_logs)
        item(R.string.diag_action_clear_cache).assertDoesNotExist()
        item(R.string.diag_cache_clear_temporary).assertDoesNotExist()
        click(R.string.diag_action_clear_logs)
        item(R.string.log_clear_confirm).assertIsDisplayed()
        click(android.R.string.cancel)
        assertEquals(0, logClears)
        click(R.string.diag_action_clear_logs)
        click(R.string.diag_delete)
        assertEquals(1, logClears)
        assertEquals(1, networkResets)
        assertTrue(complete.exists())
        assertTrue(VelaNative.snapshotLogs().none { "fixture log entry" in it })
    }

    @OptIn(ExperimentalTestApi::class)
    @Test fun busyProxyLinksToHomeWithoutStartingIt() {
        open(telegram = TelegramProxyState(lastError = "port_busy"))
        awaitAction(R.string.diag_action_proxy_home)
        item(R.string.diag_action_open_tg).assertExists()
        rule.runOnIdle { check(input.requestInputMode(InputMode.Keyboard)) }
        item(R.string.diag_action_proxy_home).requestFocus().assertIsFocused()
            .performKeyInput { pressKey(Key.DirectionCenter) }
        rule.waitForIdle()
        item(R.string.diag_action_proxy_home).assertDoesNotExist()
        item(R.string.tg_proxy_card_title).assertIsDisplayed().assertIsFocused()
        assertEquals(0, proxyToggles)
    }

    @Test fun runningProxyOffersCurrentPortAlongsideSettings() {
        open(
            mode = TunnelRoutingMode.FULL_WARP_MASQUE,
            telegram = TelegramProxyState(running = true, listenPort = 1082),
            logs = listOf("[MIRRLY] ws timeout on DC2"),
        )
        awaitAction(R.string.diag_action_proxy_port)
        item(R.string.diag_action_open_tg).assertExists()
        click(R.string.diag_action_proxy_port)
        item(R.string.diag_action_proxy_port).assertDoesNotExist()
        item(R.string.tg_proxy_card_title).assertIsDisplayed().assertIsFocused()
        rule.onNodeWithText("127.0.0.1:1082", substring = true).assertIsDisplayed()
        assertEquals(0, proxyToggles)
    }
}
