package app.velamirel.client.ui.screens

import androidx.activity.ComponentActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import app.velamirel.client.R
import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.core.AutopilotStatusSnapshot
import app.velamirel.client.core.AwgTrafficState
import app.velamirel.client.core.PrimaryControl
import app.velamirel.client.core.TunTelemetrySnapshot
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.dpi.DpiProxyUiState
import app.velamirel.client.tg.TelegramProxyState
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.VelaAccentPreset
import app.velamirel.client.ui.mirrly.LocalVelaPalette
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

/** Only the home composable, with scripted network state and no Android services. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "ru-rRU-w390dp-h844dp-port-xhdpi")
class HomeStatusFlowTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()
    private val physical = mutableStateOf<Boolean?>(true)
    private val active = mutableStateOf(true)
    private val proxyMode = mutableStateOf(false)
    private val runtime = mutableStateOf(TunnelRoutingMode.HYBRID_WARP_SPLIT)
    private val awgTraffic = mutableStateOf<AwgTrafficState?>(null)
    private var settingsOpened = 0
    private var networkTests = 0

    private fun text(id: Int, vararg args: Any) = RuntimeEnvironment.getApplication().getString(id, *args)
    private fun launch(
        autopilot: AutopilotUiState = AutopilotUiState(enabled = false),
        socks: Boolean = false,
        privateDns: String? = null,
    ) {
        rule.setContent {
            VelaMirelTheme(SurfaceTheme.OCEAN, VelaAccentPreset.CYAN_PRISM) {
                Box(Modifier.background(LocalVelaPalette.current.bg)) {
                    HomeScreen(
                        vpnActive = active.value,
                        primaryControl = PrimaryControl.resolve(
                            if (proxyMode.value) "proxy" else "vpn", active.value, socks,
                        ),
                        physicalAvailable = physical.value,
                        tunSnap = TunTelemetrySnapshot(running = true, rxBytes = 16, txBytes = 32),
                        warpState = WarpUiState(
                            mode = if (awgTraffic.value == null) TunnelRoutingMode.HYBRID_WARP_SPLIT else TunnelRoutingMode.FULL_WARP_AWG,
                            runtimeMode = runtime.value.takeIf { active.value },
                            awgConnected = awgTraffic.value != null,
                            lastError = if (awgTraffic.value != null) "MASQUE enroll failed" else null,
                            awgTraffic = awgTraffic.value ?: AwgTrafficState.NO_DATA,
                        ),
                        autopilotState = autopilot,
                        dpiState = DpiProxyUiState(running = socks, listenPort = 1080),
                        tgState = TelegramProxyState(),
                        strictPrivateDnsHost = privateDns,
                        animationsEnabled = false,
                        xrayStatus = null, hybridActive = false, target = HybridTarget.WARP,
                        chooseHybrid = {}, xrayPanel = null, xrayAction = null, waiting = false,
                        onToggleVpn = { active.value = !active.value }, onSelectMode = {},
                        onOpenPrivateDnsSettings = { settingsOpened++ }, onOpenAutopilotTab = {},
                        onSwitchToWarpRescue = {}, onDismissWarpRescue = {}, onToggleTg = {},
                        onConnectTgDirect = {}, onOpenTgBackupPorts = {}, onToggleSocks5 = {},
                        onOpenDiagnostics = {}, onOpenNetworkTest = { networkTests++ },
                    )
                }
            }
        }
    }

    @Test fun physicalLossAndReturnWithAutopilotOff() {
        launch()
        val traffic = text(R.string.home_traffic, "16 B", "32 B")
        rule.onAllNodesWithText(traffic, useUnmergedTree = true).assertCountEquals(1)
        rule.onNodeWithText(text(R.string.home_not_checked), substring = true).assertIsDisplayed()
        rule.capture("home_started")
        rule.runOnIdle { physical.value = false }
        rule.onNodeWithText(text(R.string.home_no_network)).assertIsDisplayed()
        rule.onNodeWithText(text(R.string.status_pill_connected)).assertDoesNotExist()
        rule.onNodeWithText(text(R.string.action_disconnect)).assertIsEnabled()
        rule.onNodeWithText(traffic).assertDoesNotExist()
        rule.capture("home_offline")
        rule.runOnIdle { physical.value = true }
        rule.onNodeWithText(text(R.string.home_network_back), substring = true).assertIsDisplayed()
        rule.capture("home_restored")
        rule.onNodeWithText(text(R.string.action_network_test), substring = true).performClick()
        rule.runOnIdle { assertEquals(1, networkTests) }
        rule.onNodeWithText(text(R.string.home_not_checked), substring = true).assertIsDisplayed()
    }

    @Test fun currentLinkOverridesPreviousOfflineAndShowsPendingMode() {
        physical.value = null
        launch(AutopilotUiState(snapshot = AutopilotStatusSnapshot(state = "offline")))
        rule.onNodeWithText(text(R.string.home_no_internet)).assertIsDisplayed()
        rule.runOnIdle {
            physical.value = true
            runtime.value = TunnelRoutingMode.DPI_ONLY
        }
        rule.onNodeWithText(text(R.string.home_no_internet)).assertDoesNotExist()
        rule.onNodeWithText(text(R.string.status_vpn_starting)).assertIsDisplayed()
        rule.onNodeWithText(text(R.string.home_switching_mode, "DPI", "DPI + WARP")).assertIsDisplayed()
        rule.capture("home_switching")
    }

    @Test fun stoppingVpnKeepsStandaloneSocksAndPrivateDnsSettingsReachable() {
        launch(socks = true, privateDns = "dns.example")
        rule.onNodeWithText(text(R.string.action_disconnect)).performClick()
        rule.onNodeWithText(text(R.string.status_pill_idle)).assertIsDisplayed()
        rule.onNodeWithText(text(R.string.home_socks_separate, 1080)).assertIsDisplayed()
        rule.capture("home_separate_socks")
        rule.onNodeWithText(text(R.string.private_dns_banner_desc)).performScrollTo().assertIsDisplayed()
        rule.onNodeWithText(text(R.string.action_open_network_settings)).performScrollTo().performClick()
        rule.runOnIdle { assertEquals(1, settingsOpened) }
        rule.capture("home_private_dns")
    }

    @Test fun proxyModeUsesProxyActionAndNamesItsScope() {
        active.value = false
        proxyMode.value = true
        launch(socks = true)
        rule.onNodeWithText(text(R.string.home_socks_running)).assertIsDisplayed()
        rule.onNodeWithText(text(R.string.home_socks_scope, 1080)).assertIsDisplayed()
        rule.onNodeWithText(text(R.string.action_socks_stop)).assertIsEnabled()
        rule.onNodeWithText(text(R.string.action_disconnect)).assertDoesNotExist()
        rule.capture("home_socks")
    }

    @Test fun awgStatusTracksDataStallRecoveryAndPhysicalLoss() {
        runtime.value = TunnelRoutingMode.FULL_WARP_AWG
        awgTraffic.value = AwgTrafficState.NO_DATA
        launch()
        rule.onNodeWithText(text(R.string.home_awg_waiting), substring = true).assertIsDisplayed()
        rule.runOnIdle { awgTraffic.value = AwgTrafficState.STALLED }
        rule.onNodeWithText(text(R.string.home_awg_limited)).assertIsDisplayed()
        rule.onNodeWithText(text(R.string.home_awg_stalled), substring = true).assertIsDisplayed()
        rule.onNodeWithText(text(R.string.action_disconnect)).assertIsEnabled()
        rule.capture("home_awg_no_reply")
        rule.runOnIdle { awgTraffic.value = AwgTrafficState.DATA_AFTER_STALL }
        rule.onNodeWithText(text(R.string.home_awg_recovered), substring = true).assertIsDisplayed()
        rule.runOnIdle { physical.value = false }
        rule.onNodeWithText(text(R.string.home_no_network)).assertIsDisplayed()
        rule.onNodeWithText(text(R.string.home_awg_recovered), substring = true).assertDoesNotExist()
    }
}
