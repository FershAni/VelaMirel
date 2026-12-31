package app.velamirel.client.ui.screens

import android.graphics.Bitmap
import android.graphics.Canvas
import android.view.WindowManager.LayoutParams.FLAG_SECURE
import androidx.activity.ComponentActivity
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.input.InputModeManager
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.junit4.AndroidComposeTestRule
import app.velamirel.client.R
import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.core.VelaNative
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.dpi.DpiProxyUiState
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.tg.TelegramProxyState
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.warp.WarpUiState
import app.velamirel.xraylab.HeldRecoveryUiFixture
import app.velamirel.xraylab.R as XrayR
import app.velamirel.xraylab.LabState
import app.velamirel.xraylab.LiveState
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowDialog

/** Opt-in render and click tests use local data and no network services. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "ru-rRU-w390dp-h844dp-port-xhdpi")
class VisualFlowTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()
    private lateinit var input: InputModeManager
    private var checks = 0
    private var telegram = 0
    private var saved: VelaTuningSettings? = null
    private var toggles = 0
    private var mode by mutableStateOf<TunnelRoutingMode?>(null)
    private fun text(id: Int) = RuntimeEnvironment.getApplication().getString(id)
    private val lab = mutableStateOf(LabState.IDLE)
    private val showRoot = mutableStateOf(true)
    private var stoppedXray: Boolean? = null
    private var requests = 0
    private var setup = 0
    private var motion by mutableStateOf(false)
    private fun launch(
        large: Boolean = false, surface: SurfaceTheme = SurfaceTheme.OCEAN, state: LabState = LabState.IDLE,
        active: Boolean = false, notice: VpnEntryNotice? = null, background: Boolean = false,
        proxyNext: Boolean = false, health: LiveState = LiveState.IDLE,
    ) {
        lab.value = state
        rule.setContent {
            input = LocalInputModeManager.current
            if (showRoot.value) VelaMirelRoot(
                tuning = VelaTuningSettings(surfaceTheme = surface, largeFont = large, animationsEnabled = motion,
                    vpnMode = if (proxyNext) "proxy" else "vpn"),
                vpnActive = active, labState = lab.value, xrayHealth = health,
                hybridActive = false, tunSnap = null,
                warpState = WarpUiState(
                    mode = mode ?: TunnelRoutingMode.HYBRID_WARP_SPLIT,
                    runtimeMode = if (active) TunnelRoutingMode.HYBRID_WARP_SPLIT else null,
                ),
                entryNotice = notice, showBackgroundSetup = background,
                onRequestVpn = { requests++ }, onOpenPermissionsWizard = { setup++ },
                onStopForSwitch = { stoppedXray = it },
                autopilotState = AutopilotUiState(), dpiState = DpiProxyUiState(),
                tgState = TelegramProxyState(), backupNotice = null, awgEditor = remember { AwgConfigDraft() },
                onImportCustomAwgText = {}, onCopyText = { _, _ -> },
                onToggleVpn = { toggles++ }, onSelectMode = { mode = it },
                onSwitchToWarpRescue = {}, onDismissWarpRescue = {}, onSetAutopilotEnabled = {},
                onRescanAutopilot = { _, _ -> }, onClearAutopilotCache = {}, onSelectManualPreset = {},
                onToggleTg = { telegram++ }, onConnectTgDirect = {}, onAddTgPort = {}, onCopyTgLink = {},
                onToggleSocks5 = {}, onSaveTuning = { saved = it }, onAddQuickTile = {}, onSelectTheme = {},
                onSelectAccent = {}, onToggleAnimations = { motion = it }, onRefreshWarpKey = {},
                onBindWarpLicense = { _, _ -> }, onUnbindWarpLicense = {}, onRotateTgSecret = { error("no keys") },
                onResetWarpOverrides = {}, onOpenBatterySettings = {}, onClearVelaCaches = {},
                onOpenAppInfo = {}, onOpenExternalUrl = { _, _ -> }, onImportBackup = {},
                onRunNetworkTest = { checks++; throw java.io.IOException("offline fixture") },
                onExportBackup = {}, onSaveLogFile = {}, onClearLogs = {},
            )
        }
    }

    private fun tap(id: Int) {
        rule.onNodeWithText(text(id)).assertHasClickAction().assertIsEnabled().performClick()
        rule.waitForIdle()
    }

    private fun isHybrid(choice: ModeChoice) = choice == ModeChoice.WARP || choice == ModeChoice.MIXED

    private fun modeOption(choice: ModeChoice): SemanticsNodeInteraction {
        rule.onNodeWithTag("tide_mode_open").performScrollTo().assertIsDisplayed().performClick()
        if (isHybrid(choice)) {
            rule.onNodeWithTag("tide_select_hybrid").performScrollTo().assertIsDisplayed().performClick()
        }
        return rule.onNodeWithTag("tide_select_${choice.name.lowercase()}")
            .performScrollTo().assertIsDisplayed().assertIsEnabled().assertHasClickAction()
            .assert(hasText(text(choice.label)) and isSelectable())
    }

    private fun selectMode(choice: ModeChoice) {
        modeOption(choice).assertIsNotSelected().performTouchInput { click() }
        rule.waitForIdle()
    }

    private fun assertMode(choice: ModeChoice) {
        modeOption(choice).assertIsSelected()
        if (isHybrid(choice)) rule.onNodeWithTag("tide_mode_back").performClick()
        rule.onNodeWithTag("tide_mode_back").performClick()
        rule.onNodeWithTag("tide_mode_back").assertDoesNotExist()
    }

    @Test fun allSettingsSections() {
        launch()
        tap(R.string.nav_settings)
        rule.onNodeWithText("Профили и подписки", useUnmergedTree = true).assertDoesNotExist()
        val sectionLabels = SettingsSection.entries.map { hasText(text(it.titleRes)) }.reduce { a, b -> a or b }
        val sections = rule.onAllNodes(sectionLabels and hasClickAction())
        sections.assertCountEquals(SettingsSection.entries.size)
        sections[SettingsSection.entries.lastIndex].assert(hasText(text(SettingsSection.ABOUT.titleRes)))
        for (section in SettingsSection.entries) {
            val item = rule.onNodeWithText(text(section.titleRes))
            item.performScrollTo().assertIsDisplayed().assertHasClickAction().performTouchInput { click() }
            rule.waitForIdle()
            rule.capture(section.name.lowercase(java.util.Locale.ROOT))
            rule.onNodeWithContentDescription(text(R.string.action_back_sections))
                .assertHasClickAction().performClick()
            rule.waitForIdle()
        }
    }

    @Test fun diagnosticsShowsLastBoundXrayDnsTimeoutWithoutStartingNetworkTest() {
        VelaNative.appendHostLog("xray",
            "auto session=17 attempt=2 engine=xray vpn stage=INTERNET_UNAVAILABLE route=true dns=false " +
                "confidence=LOW baseline=false control=0/TIMEOUT body=0/TIMEOUT rx=0 " +
                "before=0 now=0 restored=0 preserved=0 degraded=0 unchanged=0 total_ms=12000 " +
                "timeout_phase_control=DNS timeout_phase_body=DNS")
        launch()
        rule.onNodeWithContentDescription(text(R.string.diagnostics_title)).performTouchInput { click() }
        val title = text(R.string.diag_xray_proof_title)
        rule.waitUntil(5_000) { rule.onAllNodesWithText(title).fetchSemanticsNodes().isNotEmpty() }
        rule.onNodeWithText(title).assertIsDisplayed()
        rule.onNodeWithText(text(R.string.diag_xray_dns_timeout_desc)).assertIsDisplayed()
        rule.runOnIdle { assertEquals(0, checks) }
    }

    @Test fun diagnosticsSplitsSuccessfulDnsAndHttpsFromRejectedDownload() {
        VelaNative.appendHostLog("xray",
            "vpn stage=PARTIAL_CONNECTIVITY route=true dns=true confidence=MODERATE baseline=false " +
                "control=204/NONE body=403/HTTP rx=0 before=0 now=1 restored=0 preserved=0 degraded=0 unchanged=0 total_ms=245")
        launch()
        rule.onNodeWithContentDescription(text(R.string.diagnostics_title)).performTouchInput { click() }
        val detail = RuntimeEnvironment.getApplication().getString(R.string.diag_xray_download_http, 403)
        rule.waitUntil(5_000) { rule.onAllNodesWithText(detail).fetchSemanticsNodes().isNotEmpty() }
        rule.onNodeWithText(detail).assertIsDisplayed()
        rule.onNodeWithText(text(R.string.diag_xray_dns_timeout_desc)).assertDoesNotExist()
        rule.runOnIdle { assertEquals(0, checks) }
    }

    @Test fun powerDiagnosticsAndJournal() {
        launch()
        rule.onNodeWithText(text(R.string.action_connect)).assertHasClickAction().assertIsEnabled()
            .performTouchInput { click() }
        rule.runOnIdle { assertEquals(1, toggles) }
        rule.onNodeWithText(text(R.string.action_connect), useUnmergedTree = true)
            .assertIsDisplayed().performTouchInput { click() }
        rule.runOnIdle { assertEquals(2, toggles) }
        rule.onNodeWithContentDescription(text(R.string.diagnostics_title)).performTouchInput { click() }
        tap(R.string.diag_tab_logs)
        rule.onNodeWithText(text(R.string.diag_to_file)).assertHasClickAction()
        tap(R.string.diag_tab_analyzer)
    }

    @Test fun networkErrorRetryAndClose() {
        launch()
        rule.onNodeWithText(text(R.string.action_network_test), substring = true)
            .performScrollTo().assertIsDisplayed().performTouchInput { click() }
        rule.onNodeWithText(text(R.string.network_test_title)).assertIsDisplayed()
        tap(R.string.action_retry)
        rule.runOnIdle { assertEquals(2, checks) }
        tap(R.string.action_close)
        rule.onNodeWithText(text(R.string.network_test_title)).assertDoesNotExist()
    }

    @Test fun stoppingXrayIsDisabledAndAnnouncedOnce() {
        launch(state = LabState.STOPPING)
        rule.onAllNodesWithText(text(R.string.home_xray_stopping), useUnmergedTree = true)
            .assertCountEquals(1)
        rule.onNodeWithText(text(R.string.home_xray_stopping)).assertIsNotEnabled()
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    @Config(qualifiers = "ru-rRU-w320dp-h640dp-port-xhdpi")
    fun narrowDaylightAndRemote() {
        launch(large = true, surface = SurfaceTheme.DAYLIGHT)
        val power = rule.onNodeWithText(text(R.string.action_connect))
        rule.runOnIdle { check(input.requestInputMode(InputMode.Keyboard)) }
        power.performScrollTo().assertIsDisplayed().requestFocus().assertIsFocused()
        power.performKeyInput { pressKey(Key.DirectionCenter) }
        rule.runOnIdle { assertEquals(1, toggles) }
        selectMode(ModeChoice.MASQUE)
        rule.runOnIdle { assertEquals(TunnelRoutingMode.FULL_WARP_MASQUE, mode) }
        rule.capture("narrow")
        tap(R.string.nav_settings)
        rule.onNodeWithText(text(SettingsSection.ABOUT.titleRes)).performScrollTo().assertIsDisplayed().performClick()
        rule.onNodeWithContentDescription(text(R.string.action_back_sections)).performClick()
    }

    @Test fun proxyRowAndHelpTargetsAreIndependent() {
        launch()
        val proxy = rule.onNodeWithText(text(R.string.tg_proxy_card_title))
        proxy.performScrollTo().assertIsOff().performTouchInput { click() }
        rule.runOnIdle { assertEquals(1, telegram) }
        tap(R.string.nav_settings)
        tap(R.string.ui_expert_mode_title)
        rule.onNodeWithText(text(R.string.help_expert_mode)).assertIsDisplayed()
        rule.runOnIdle { assertEquals(null, saved) }
        for (id in listOf(R.string.ui_expert_mode_title, R.string.ui_large_font_title, R.string.home_socks_title)) {
            val control = rule.onNodeWithContentDescription(text(id))
            control.performScrollTo().assertIsEnabled().performTouchInput { click() }
            rule.runOnIdle {
                val settings = checkNotNull(saved)
                when (id) {
                    R.string.ui_expert_mode_title -> check(settings.expertMode)
                    R.string.ui_large_font_title -> check(settings.largeFont)
                    else -> check(settings.showSocks5OnHome)
                }
                saved = null
            }
        }
    }

    @Test fun activeXrayOwnsStop() {
        launch(state = LabState.RUNNING)
        selectMode(ModeChoice.AWG)
        rule.runOnIdle { assertEquals(null, mode) }
        tap(android.R.string.cancel)
        tap(R.string.action_disconnect)
        rule.runOnIdle { assertEquals(1, toggles) }
    }

    @Test fun firstRunLeavesPowerAccessibleAndSetupOptional() {
        launch(background = true)
        rule.capture("first_launch")
        tap(R.string.action_connect)
        rule.runOnIdle { assertEquals(0, setup); assertEquals(1, toggles) }
        tap(R.string.entry_background)
        rule.runOnIdle { assertEquals(1, setup) }
    }

    @Test fun heldXrayContinueRequestsOneRecheckFromMainHomeAndKeepsStop() {
        HeldRecoveryUiFixture().use { held ->
            val initial = held.rechecks
            val search = text(XrayR.string.xa_continue)
            launch(state = LabState.RUNNING, health = LiveState.LIMITED)

            button(search).performScrollTo().assertIsDisplayed().assertIsEnabled().performClick()
            rule.runOnIdle { assertEquals(initial + 1, held.rechecks) }
            rule.onNodeWithText(text(R.string.status_pill_connected)).assertDoesNotExist()
            rule.onNodeWithText(text(R.string.action_disconnect)).assertIsEnabled()

            rule.runOnIdle { held.publish(total = 0) }
            rule.onNodeWithText(text(XrayR.string.xa_no_source)).performScrollTo().assertIsDisplayed()
            button(search).assertDoesNotExist()
            rule.onNodeWithText(text(R.string.action_disconnect)).assertIsEnabled()

            rule.runOnIdle { held.stop(); lab.value = LabState.IDLE }
            button(search).assertDoesNotExist()
            rule.runOnIdle { assertEquals(initial + 1, held.rechecks) }
        }
    }

    @Test fun limitedXrayShowsRecheckAndRetainsStop() {
        launch(state = LabState.RUNNING, health = LiveState.LIMITED)
        rule.onNodeWithText(text(app.velamirel.xraylab.R.string.xr_vpn_recheck))
            .assertIsDisplayed().assertIsEnabled().assertHasClickAction()
        rule.capture("xray_limited")
        tap(R.string.action_disconnect)
        rule.runOnIdle { assertEquals(1, toggles); assertEquals(0, requests) }
    }

    @Test fun rejectedStartFromTileOffersRetryWithoutStartingAutomatically() {
        launch(notice = VpnEntryNotice.FAILED)
        rule.onNodeWithText(text(R.string.entry_failed)).assertIsDisplayed()
        rule.runOnIdle { assertEquals(0, requests) }
        tap(R.string.action_retry)
        rule.runOnIdle { assertEquals(1, requests); assertEquals(0, toggles) }
    }

    @Test fun tileAndDenialPromptRequireExplicitVpnAction() {
        launch(notice = VpnEntryNotice.DENIED)
        rule.onNodeWithText(text(R.string.entry_denied)).assertIsDisplayed()
        rule.runOnIdle { assertEquals(0, requests) }
        rule.capture("vpn_denied")
        tap(R.string.entry_request_again)
        rule.runOnIdle { assertEquals(1, requests); assertEquals(0, toggles) }
    }

    @Test fun tileOpensWithoutPermissionLoop() {
        launch(notice = VpnEntryNotice.NEED_PERMISSION)
        rule.onNodeWithText(text(R.string.entry_permission_needed)).assertIsDisplayed()
        rule.runOnIdle { assertEquals(0, requests) }
        tap(R.string.entry_request)
        rule.runOnIdle { assertEquals(1, requests) }
    }

    @Test fun liveNativeModeNeedsConfirmation() {
        launch(active = true)
        selectMode(ModeChoice.AWG)
        rule.runOnIdle { assertEquals(null, mode) }
        tap(android.R.string.cancel)
        rule.runOnIdle { assertEquals(null, mode) }
        selectMode(ModeChoice.AWG)
        val label = RuntimeEnvironment.getApplication().getString(R.string.entry_switch_to, text(R.string.mode_short_awg))
        rule.onNodeWithText(label).performClick()
        rule.runOnIdle { assertEquals(TunnelRoutingMode.FULL_WARP_AWG, mode); assertEquals(null, stoppedXray) }
    }

    @Test fun switchFromXrayDoesNotStartAnotherVpn() {
        launch(state = LabState.RUNNING)
        selectMode(ModeChoice.AWG)
        val label = RuntimeEnvironment.getApplication().getString(
            R.string.entry_stop_to_select, text(R.string.vmh_only), text(R.string.mode_short_awg),
        )
        rule.onNodeWithText(label).performClick()
        rule.runOnIdle { assertEquals(true, stoppedXray); assertEquals(null, mode); lab.value = LabState.STOPPING }
        rule.runOnIdle { assertEquals(null, mode); lab.value = LabState.IDLE }
        rule.runOnIdle { assertEquals(TunnelRoutingMode.FULL_WARP_AWG, mode); assertEquals(0, toggles) }
    }

    @Test fun proxyNextDoesNotStopVpnForAnUnavailableHybridTarget() {
        launch(active = true, proxyNext = true)
        selectMode(ModeChoice.MIXED)
        rule.onNodeWithText(text(R.string.entry_switch_title)).assertDoesNotExist()
        rule.runOnIdle { assertEquals(null, stoppedXray); assertEquals(null, mode) }
    }

    @Test fun mainDockHasThreeTabsWithoutOpeningXray() {
        launch()
        for (label in listOf("РЕЖИМ РАБОТЫ", "Xray · DPI + Xray")) {
            rule.onNodeWithText(label, ignoreCase = true, useUnmergedTree = true).assertDoesNotExist()
        }
        assertDock()
        for (tab in listOf(VelaTab.AUTOPILOT, VelaTab.SETTINGS, VelaTab.HOME)) {
            rule.onNodeWithTag("dock_${tab.name}").performTouchInput { click() }
            assertDock(selected = tab)
        }
        rule.runOnIdle {
            assertEquals(null, org.robolectric.Shadows.shadowOf(rule.activity).nextStartedActivity)
            assertEquals(null, mode)
            assertEquals(0, toggles)
        }
    }

    @Test fun xrayHasOneServerCenterWithTwoTabs() {
        rule.runOnIdle { app.velamirel.xraylab.installHubFixture(rule.activity) }
        launch()
        selectMode(ModeChoice.XRAY)
        waitFor("Профили · 6")
        assertDock(xray = true)
        rule.onNodeWithTag("dock_SERVERS").performTouchInput { click() }
        rule.onNodeWithTag("hub_tab_servers").assertIsSelected()
        rule.onNodeWithTag("hub_tab_subscriptions").performClick().assertIsSelected()
        rule.onNodeWithTag("dock_SERVERS").assertIsSelected()
        rule.onNodeWithTag("hub_tab_servers").performClick()
        rule.onNodeWithTag("hub_quick_search").performScrollTo().performTextReplacement("rome")
        rule.onNode(hasText("rome.example", substring = true) and isSelectable()).performScrollTo().assertIsDisplayed()
        rule.onNodeWithText("helsinki.example", substring = true).assertDoesNotExist()
        rule.onNodeWithTag("hub_quick_search").performScrollTo().performTextClearance()
        rule.onNodeWithTag("hub_quick_ping").performScrollTo().assertIsEnabled()
        rule.onNodeWithTag("dock_HOME").performClick()
        rule.runOnIdle { assertEquals(null, org.robolectric.Shadows.shadowOf(rule.activity).nextStartedActivity) }
        rule.runOnIdle {
            assertEquals(HybridTarget.XRAY, HybridTargetPreference.read(rule.activity))
            assertEquals(0, toggles)
        }
    }

    @Test
    @Config(qualifiers = "ru-rRU-w320dp-h640dp-port-xxhdpi")
    fun largeXrayDockHasFourCompleteSingleLineLabels() {
        rule.runOnIdle { HybridTargetPreference.save(rule.activity, HybridTarget.XRAY) }
        val old = RuntimeEnvironment.getFontScale()
        try {
            RuntimeEnvironment.setFontScale(2f)
            launch(large = true)
            rule.onNodeWithTag("tide_profiles").assertDoesNotExist()
            listOf(VelaTab.HOME, VelaTab.SERVERS, VelaTab.ROUTES, VelaTab.SETTINGS).forEach { tab ->
                val button = rule.onNodeWithTag("dock_${tab.name}")
                val node = button.assertIsDisplayed().assert(hasText(text(tab.labelRes))).fetchSemanticsNode()
                check(node.boundsInRoot.width >= node.size.width - 1)
                button.performSemanticsAction(androidx.compose.ui.semantics.SemanticsActions.GetTextLayoutResult) { read ->
                    val lines = mutableListOf<androidx.compose.ui.text.TextLayoutResult>()
                    check(read(lines) && lines.isNotEmpty())
                    lines.forEach {
                        check(it.lineCount == 1 && !it.isLineEllipsized(0) && !it.didOverflowHeight)
                        check(it.getLineRight(0) - it.getLineLeft(0) <= it.size.width + 1f)
                    }
                }
            }
        } finally {
            RuntimeEnvironment.setFontScale(old)
        }
    }

    @Test @Config(qualifiers = "ru-rRU-w490dp-h1089dp-port-xhdpi")
    fun comparePortrait226() = compareStyles("portrait")

    @Test @Config(qualifiers = "ru-rRU-w1089dp-h490dp-land-xhdpi")
    fun compareLandscape226() = compareStyles("landscape", wide = true)

    @Test @Config(qualifiers = "ru-rRU-w1280dp-h819dp-land-mdpi")
    fun compareTablet226() = compareStyles("tablet", wide = true)

    @Test @Config(qualifiers = "ru-rRU-w960dp-h540dp-land-television-xhdpi")
    fun compareTv226() = compareStyles("tv", wide = true)

    private fun compareStyles(device: String, wide: Boolean = false) {
        val appearance = app.velamirel.client.ui.VelaAppearance(rule.activity)
        val initial = appearance.classic
        try {
            mode = TunnelRoutingMode.FULL_WARP_MASQUE
            appearance.setClassic(false)
            launch(active = false)
            assertDock()
            rule.onNodeWithText(text(R.string.action_connect)).assertIsDisplayed()
            val power = rule.onNodeWithTag("tide_power").assertIsDisplayed().fetchSemanticsNode().boundsInRoot
            val masque = text(R.string.mode_short_masque)
            val picker = rule.onNodeWithTag("tide_mode_open")
                .assert(hasText(rule.activity.getString(R.string.tide_mode_current, masque)))
            if (wide) {
                val modeBounds = picker.assertIsDisplayed().fetchSemanticsNode().boundsInRoot
                val tools = rule.onNodeWithText(text(R.string.action_network_test), substring = true)
                    .assertIsDisplayed().fetchSemanticsNode().boundsInRoot
                check(modeBounds.left > power.right && modeBounds.bottom <= tools.top)
            }
            rule.capture("home_226_${device}_modern")
            rule.runOnIdle { showRoot.value = false }
            rule.waitForIdle()
            rule.runOnIdle { appearance.setClassic(true); showRoot.value = true }
            assertDock()
            rule.onNodeWithTag("tide_power").assertDoesNotExist()
            val connect = rule.onNodeWithText(text(R.string.action_connect), useUnmergedTree = true)
                .assertIsDisplayed().fetchSemanticsNode().boundsInRoot
            val selected = rule.onNodeWithText(masque).assertIsSelected()
            if (wide) {
                val modeBounds = selected.assertIsDisplayed().fetchSemanticsNode().boundsInRoot
                val tools = rule.onNodeWithText(text(R.string.action_network_test), substring = true)
                    .assertIsDisplayed().fetchSemanticsNode().boundsInRoot
                check(modeBounds.left > connect.right && tools.left > connect.right)
            }
            rule.capture("home_226_${device}_classic")
        } finally {
            appearance.setClassic(initial)
        }
    }

    private fun assertDock(xray: Boolean = false, selected: VelaTab = VelaTab.HOME) {
        val tabs = if (xray) {
            listOf(VelaTab.HOME, VelaTab.SERVERS, VelaTab.ROUTES, VelaTab.SETTINGS)
        } else {
            listOf(VelaTab.HOME, VelaTab.AUTOPILOT, VelaTab.SETTINGS)
        }
        rule.onNodeWithTag("tide_profiles").assertDoesNotExist()
        for (tab in VelaTab.entries) {
            val item = rule.onNodeWithTag("dock_${tab.name}")
            if (tab !in tabs) {
                item.assertDoesNotExist()
                continue
            }
            item.assertIsDisplayed().assertIsEnabled().assertHasClickAction().assert(hasText(text(tab.labelRes)))
            if (tab == selected) item.assertIsSelected() else item.assertIsNotSelected()
        }
    }

    private fun button(label: String) = rule.onNode(hasText(label) and hasClickAction())
    private fun waitFor(label: String) {
        rule.waitUntil(5000) { rule.onAllNodesWithText(label, substring = true).fetchSemanticsNodes().isNotEmpty() }
        rule.waitForIdle()
    }

    @Test
    @Config(qualifiers = "en-rUS-w390dp-h844dp-port-xhdpi")
    fun manualServerPagingReturnsToSelectedProfile() {
        rule.runOnIdle { app.velamirel.xraylab.installHubFixture(rule.activity, profileCount = 101) }
        launch()
        selectMode(ModeChoice.MIXED)
        waitFor("Profiles · 101")
        button("Select server").performScrollTo().performTouchInput { click() }

        waitFor("1–100 of 101")
        rule.onNodeWithText("1–100 of 101").assertIsDisplayed()
        val selected = rule.onNode(hasText("rome.example", substring = true) and isSelectable())
        selected.performScrollTo().assertIsNotSelected().performClick()
        selected.assertIsSelected()

        button("Next").assertIsDisplayed().assertIsEnabled().performClick()
        rule.onNodeWithText("101–101 of 101").assertIsDisplayed()
        rule.onNode(hasText("pager-101.example", substring = true) and isSelectable())
            .performScrollTo().assertIsDisplayed().assertIsNotSelected()
        selected.assertDoesNotExist()
        button("Next").assertIsNotEnabled()

        button("Show selected").assertIsDisplayed().assertIsEnabled().performClick()
        rule.onNodeWithText("1–100 of 101").assertIsDisplayed()
        selected.performScrollTo().assertIsDisplayed().assertIsSelected()
        rule.onNode(SemanticsMatcher.keyIsDefined(androidx.compose.ui.semantics.SemanticsActions.ScrollToIndex))
            .performScrollToIndex(0)
        button("Automatic").performScrollTo().assertIsOff()
    }

    @Test fun explicitHybridTargetSurvivesFreshRootWithoutSavedComposition() {
        rule.runOnIdle { app.velamirel.xraylab.installHubFixture(rule.activity) }
        launch()
        assertMode(ModeChoice.WARP)
        selectMode(ModeChoice.MIXED)
        assertMode(ModeChoice.MIXED)

        rule.runOnIdle { showRoot.value = false }
        rule.waitForIdle()
        rule.runOnIdle { showRoot.value = true }
        rule.waitForIdle()
        assertMode(ModeChoice.MIXED)
        rule.runOnIdle { assertEquals(0, toggles); assertEquals(0, telegram) }
    }

    @Test fun startupEntryOverrideDoesNotReplacePersistedHybridTarget() {
        rule.runOnIdle { HybridTargetPreference.save(rule.activity, HybridTarget.MIXED) }
        launch(notice = VpnEntryNotice.FAILED)
        rule.onNodeWithText(text(R.string.entry_failed)).assertIsDisplayed()
        assertMode(ModeChoice.WARP)
        rule.runOnIdle {
            assertEquals(HybridTarget.MIXED, HybridTargetPreference.read(rule.activity))
            assertEquals(0, requests)
            assertEquals(0, toggles)
        }
    }

    private fun assertCatalogCapacity(active: Int) {
        val summary = rule.activity.getString(XrayR.string.xr_catalog_capacity, 2, 8, active)
        rule.waitUntil(5_000) { rule.onAllNodesWithText(summary).fetchSemanticsNodes().isNotEmpty() }
        rule.onNodeWithText(summary).assertIsDisplayed()
    }

    @Test fun embeddedXrayCatalogTabsAllowScreenshots() {
        fun assertCaptureAllowed(page: String) {
            rule.runOnIdle { assertEquals(page, 0, rule.activity.window.attributes.flags and FLAG_SECURE) }
        }
        rule.runOnIdle { app.velamirel.xraylab.installHubFixture(rule.activity) }
        launch()
        selectMode(ModeChoice.XRAY)
        waitFor("Профили · 6")
        assertCaptureAllowed("Главная")
        button("Подписки").performScrollTo().performClick()
        waitFor("Основная")
        assertCaptureAllowed("Подписки")
        tap(R.string.nav_home)
        button("Выбрать сервер").performScrollTo().performClick()
        waitFor("rome.example")
        assertCaptureAllowed("Серверы")
        tap(R.string.nav_home)
        waitFor("Профили · 6")
        assertCaptureAllowed("Главная")
    }

    @Test fun hybridTabsAndRoutes() {
        rule.runOnIdle { app.velamirel.xraylab.installHubFixture(rule.activity) }
        launch()
        assertMode(ModeChoice.WARP)
        selectMode(ModeChoice.MIXED)
        waitFor("Профили · 6")
        assertDock(xray = true)
        rule.capture("hybrid")
        button("Выбрать сервер").performScrollTo().performTouchInput { click() }
        waitFor("rome.example")
        rule.capture("servers")
        rule.onNodeWithTag("hub_quick_filters").performScrollTo().performClick()
        button("По названию").performScrollTo().performClick()
        rule.onNodeWithText("amsterdam.example", substring = true).performScrollTo().performTouchInput { click() }
        button("Автоподбор").performScrollTo().assertIsOff()
        tap(R.string.nav_home)
        rule.onNodeWithText("amsterdam.example", substring = true).assertIsDisplayed()
        button("Маршрутизация").performScrollTo().performClick()
        rule.capture("routes")
        button("Выбрать приложения и сайты").performClick()
        rule.onAllNodes(hasSetTextAction()).onFirst().performTextInput("video.example")
        rule.runOnIdle {
            val editor = checkNotNull(ShadowDialog.getLatestDialog())
            check(editor.isShowing)
            assertEquals("RouteEditor", FLAG_SECURE, checkNotNull(editor.window).attributes.flags and FLAG_SECURE)
        }
        button("Применить").assertIsDisplayed().assertIsEnabled().performClick()
        waitFor("Правила · 1")
        rule.capture("chosen")
        button("Подписки").performScrollTo().performClick()
        waitFor("Основная")
        rule.capture("subscriptions")
        rule.onAllNodes(isToggleable()).onFirst().performTouchInput { click() }
        assertCatalogCapacity(active = 3)
        rule.onNodeWithText(rule.activity.getString(XrayR.string.xr_profile_capacity, 3, 256, 0)).assertIsDisplayed()
        tap(R.string.nav_home)
        rule.onNodeWithText("amsterdam.example", substring = true).assertDoesNotExist()
        selectMode(ModeChoice.XRAY)
        assertMode(ModeChoice.XRAY)
        button("Автоподбор").performScrollTo().performClick()
        button("Автоподбор").assertIsOn()
        selectMode(ModeChoice.WARP)
        assertMode(ModeChoice.WARP)
        assertDock()
        rule.runOnIdle { assertEquals(0, toggles) }
    }

    @Test fun emptyXrayUsesImportNotRegularVpn() {
        launch()
        selectMode(ModeChoice.XRAY)
        waitFor(text(XrayR.string.xd_add))
        button(text(XrayR.string.xd_add)).performClick()
        assertOnlyImportLaunched()
        rule.onNodeWithTag("dock_SERVERS").performClick()
        rule.onNodeWithTag("hub_tab_subscriptions").performClick().assertIsSelected()
        assertDock(xray = true, selected = VelaTab.SERVERS)
        button(text(XrayR.string.hub_add)).performScrollTo().assertIsDisplayed().assertIsEnabled().performClick()
        assertOnlyImportLaunched()
        tap(R.string.nav_home)
        assertMode(ModeChoice.XRAY)
    }

    private fun assertOnlyImportLaunched() {
        rule.runOnIdle {
            assertEquals(0, toggles)
            val activity = org.robolectric.Shadows.shadowOf(rule.activity)
            val intent = checkNotNull(activity.nextStartedActivity)
            assertEquals(app.velamirel.xraylab.XrayActivity::class.java.name, intent.component?.className)
            check(intent.getBooleanExtra("app.velamirel.xraylab.IMPORT_ONLY", false))
            assertEquals(null, activity.nextStartedActivity)
        }
    }

    @Test fun mixedRefreshShowsCachedSourceAndClearsObsoleteNoticeAfterRecovery() {
        val recover = rule.runOnIdle {
            app.velamirel.xraylab.installHubFixture(rule.activity, failFirstFeed = true)
        }
        launch()
        selectMode(ModeChoice.XRAY)
        waitFor("Профили · 6")
        button("Подписки").performScrollTo().performClick()
        button("Обновить все").performClick()
        waitFor("Обновлено подписок · 1 из 2")
        waitFor("Запланирована одна повторная проверка")
        waitFor("Используется сохранённый список")
        assertCatalogCapacity(active = 4)
        recover()
        assertCatalogCapacity(active = 1)
        rule.onAllNodesWithText("Запланирована одна повторная проверка", substring = true).assertCountEquals(0)
        rule.onAllNodesWithText("Используется сохранённый список").assertCountEquals(0)
    }

    @Test fun combinedRefreshShowsEachSkipReasonAcrossFeedsWithoutRepeatsOrRawValues() {
        val profile = "vless://00000000-0000-4000-8000-000000000001@new.example:443?security=tls"
        rule.runOnIdle {
            app.velamirel.xraylab.installHubFixture(rule.activity, extraFeedLines = listOf(
                profile,
                "$profile&type=unknown-a",
                "$profile&type=unknown-b",
                "$profile&fm=%7B%22private-marker%22%3Anull%7D",
            ))
        }
        launch()
        selectMode(ModeChoice.XRAY)
        waitFor("Профили · 6")
        button("Подписки").performScrollTo().performClick()
        button("Обновить все").performClick()
        waitFor("Обновлено подписок · 2 из 2")
        assertCatalogCapacity(active = 1)
        rule.onNodeWithText(rule.activity.getString(XrayR.string.xr_manager_skipped, 6)).assertIsDisplayed()
        for ((label, count) in listOf(XrayR.string.xr_reason_transport to 4, XrayR.string.xr_reason_mask_unknown to 2)) {
            val reason = rule.activity.getString(XrayR.string.xr_import_reason_count, text(label), count)
            rule.onNodeWithText(reason).assertIsDisplayed()
        }
        rule.onNodeWithText(text(XrayR.string.xr_reason_duplicate), substring = true).assertDoesNotExist()
        rule.onNodeWithText("private-marker", substring = true).assertDoesNotExist()
    }

    @Test fun subscriptionFilterPreservesManualServerUntilLastSuccessIsChosen() {
        rule.runOnIdle { app.velamirel.xraylab.installHubFixture(rule.activity, confirmedProfileNumber = 1) }
        launch()
        selectMode(ModeChoice.XRAY)
        waitFor("Профили · 6")
        rule.onNodeWithTag("dock_SERVERS").performClick()
        val list = rule.onNode(SemanticsMatcher.keyIsDefined(androidx.compose.ui.semantics.SemanticsActions.ScrollToIndex))
        fun server(host: String): SemanticsNodeInteraction {
            val row = hasText(host, substring = true) and isSelectable()
            list.performScrollToNode(row)
            return rule.onNode(row).performScrollTo().assertIsDisplayed()
        }
        server("warsaw.example").performClick().assertIsSelected()
        rule.onNodeWithTag("hub_tab_subscriptions").performClick()
        rule.onAllNodesWithContentDescription(text(XrayR.string.hub_details)).onFirst()
            .performScrollTo().assertIsDisplayed().performClick()
        rule.onNodeWithTag("hub_source_servers_0").performScrollTo().assertIsDisplayed().performClick()
        rule.onNodeWithTag("hub_tab_servers").assertIsSelected()
        rule.onNodeWithText(rule.activity.getString(XrayR.string.hub_profiles, 3)).performScrollTo().assertIsDisplayed()
        server("rome.example").assertIsNotSelected()
        list.performScrollToIndex(0)
        rule.onNodeWithTag("hub_source_reset").performScrollTo().assertIsDisplayed().performClick()
        rule.onNodeWithText(rule.activity.getString(XrayR.string.hub_profiles, 6)).performScrollTo().assertIsDisplayed()
        server("warsaw.example").assertIsSelected()
        list.performScrollToIndex(0)
        rule.onNodeWithTag("hub_last_success").performScrollTo().assertIsDisplayed().assertIsEnabled().performClick()
        server("rome.example").assertIsSelected()
        rule.runOnIdle {
            assertEquals(0, toggles)
            assertEquals(null, org.robolectric.Shadows.shadowOf(rule.activity).nextStartedActivity)
        }
    }

    @Test fun clearCatalogKeepsBothSubscriptionsUntilConfirmed() {
        rule.runOnIdle { app.velamirel.xraylab.installHubFixture(rule.activity) }
        launch()
        selectMode(ModeChoice.MIXED)
        waitFor("Профили · 6")
        rule.onNodeWithTag("dock_SERVERS").performClick()
        rule.onNodeWithTag("hub_tab_subscriptions").performClick()
        val list = rule.onNodeWithTag("hub_subscription_list")
        val title = rule.onNodeWithText(text(XrayR.string.xr_clear_confirm))
        fun openClearDialog() {
            list.performScrollToNode(hasTestTag("hub_clear_catalog"))
            rule.onNodeWithTag("hub_clear_catalog").performScrollTo().assertIsDisplayed().assertIsEnabled().performClick()
            title.assertIsDisplayed()
        }
        openClearDialog()
        button(text(XrayR.string.xr_cancel)).assertIsDisplayed().performClick()
        title.assertDoesNotExist()
        rule.onNodeWithTag("hub_tab_subscriptions").assertIsSelected()
        list.performScrollToIndex(0)
        assertCatalogCapacity(active = 6)
        for (name in listOf("Основная", "Резервная")) {
            val source = hasText(name, substring = true)
            list.performScrollToNode(source)
            rule.onNode(source).performScrollTo().assertIsDisplayed()
        }
        openClearDialog()
        rule.onNode(hasText(text(XrayR.string.xr_clear_all)) and hasClickAction() and hasAnyAncestor(isDialog()))
            .assertIsDisplayed().assertIsEnabled().performClick()
        title.assertDoesNotExist()
        list.performScrollToIndex(0)
        waitFor(text(XrayR.string.xd_empty))
        rule.onNodeWithText(text(XrayR.string.xd_empty)).performScrollTo().assertIsDisplayed()
        rule.onNodeWithTag("hub_clear_catalog").assertDoesNotExist()
        rule.runOnIdle {
            assertEquals(0, toggles)
            assertEquals(null, org.robolectric.Shadows.shadowOf(rule.activity).nextStartedActivity)
        }
    }

    @Test fun individualAndCombinedRefreshAndRemoveDialog() {
        rule.runOnIdle { app.velamirel.xraylab.installHubFixture(rule.activity) }
        launch()
        selectMode(ModeChoice.XRAY)
        waitFor("Профили · 6")
        button("Подписки").performScrollTo().performClick()
        rule.onAllNodesWithText("Обновить").onFirst().performTouchInput { click() }
        assertCatalogCapacity(active = 4)
        button("Обновить все").performClick()
        assertCatalogCapacity(active = 1)
        waitFor("Обновлено подписок · 2 из 2")
        rule.onAllNodesWithContentDescription("Подробнее").onFirst().performClick()
        button("Удалить").performClick()
        button("Отмена").performClick()
        rule.onAllNodes(isToggleable()).assertCountEquals(2)
        rule.onNodeWithTag("hub_tab_servers").performClick()
        waitFor("new.example")
        rule.onNodeWithText("new.example", substring = true).performClick()
        button("На главную").performClick()
        button("Подключить").assertIsEnabled()
        rule.onNodeWithText("new.example", substring = true).assertIsDisplayed()
    }

    @Test fun daylightPagesAndAppearanceMotionSwitch() {
        launch(surface = SurfaceTheme.DAYLIGHT)
        tap(R.string.nav_autopilot)
        rule.onNodeWithText(text(R.string.autopilot_card_title)).assertIsDisplayed()
        rule.capture("tide_autopilot_day")
        tap(R.string.nav_settings)
        rule.onNodeWithText(text(R.string.ui_expert_mode_title)).assertIsDisplayed()
        rule.capture("tide_settings_day")
        rule.onNodeWithText(text(SettingsSection.SYSTEM_APPEARANCE.titleRes)).performScrollTo().performClick()
        val switch = rule.onNodeWithContentDescription(text(R.string.title_animations_particles))
        switch.performScrollTo().assertIsDisplayed().assertIsOff().performTouchInput { click() }
        switch.assertIsOn()
        rule.capture("tide_appearance_day")
        switch.performClick().assertIsOff()
        rule.onNodeWithContentDescription(text(R.string.action_back_sections)).performScrollTo().performClick()
        tap(R.string.nav_home)
        rule.onNodeWithTag("tide_power").assertIsDisplayed()
        rule.runOnIdle { assertEquals(0, toggles); assertEquals(0, telegram) }
    }

    @Test fun tabsAndModes() {
        launch()
        rule.capture("home")
        tap(R.string.nav_autopilot)
        rule.capture("autopilot")
        tap(R.string.nav_settings)
        rule.capture("settings")
        tap(R.string.nav_home)
        for ((choice, value) in listOf(
            ModeChoice.DPI to TunnelRoutingMode.DPI_ONLY,
            ModeChoice.AWG to TunnelRoutingMode.FULL_WARP_AWG,
            ModeChoice.MASQUE to TunnelRoutingMode.FULL_WARP_MASQUE,
            ModeChoice.WARP to TunnelRoutingMode.HYBRID_WARP_SPLIT,
        )) {
            selectMode(choice)
            assertEquals(value, mode)
            assertMode(choice)
            assertDock()
        }
    }
}

internal fun AndroidComposeTestRule<*, *>.capture(name: String) {
    waitForIdle()
    val out = File(checkNotNull(System.getProperty("vela.screens"))).apply { mkdirs() }
    val bitmap = runOnIdle {
        val view = activity.window.decorView
        Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888).apply { view.draw(Canvas(this)) }
    }
    File(out, "$name.png").outputStream().use { check(bitmap.compress(Bitmap.CompressFormat.PNG, 100, it)) }
}
