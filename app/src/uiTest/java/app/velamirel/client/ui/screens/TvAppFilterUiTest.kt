package app.velamirel.client.ui.screens

import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.ApplicationInfo
import android.content.pm.ResolveInfo
import androidx.activity.ComponentActivity
import androidx.compose.runtime.remember
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.input.InputModeManager
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import app.velamirel.client.R
import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.dpi.DpiProxyUiState
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.tg.TelegramProxyState
import app.velamirel.client.warp.WarpUiState
import app.velamirel.xraylab.LabState
import app.velamirel.xraylab.LiveState
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "ru-rRU-w960dp-h540dp-land-television-xhdpi")
class TvAppFilterUiTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()
    private val initial = VelaTuningSettings(animationsEnabled = false, appListType = "blacklist", bypassRuApps = false)
    private val saves = mutableListOf<VelaTuningSettings>()
    private lateinit var input: InputModeManager

    private fun item(id: Int) = rule.onNode(hasText(rule.activity.getString(id)) and hasClickAction())
    private fun app(index: Int) = "test.tvlist.app${index.toString().padStart(2, '0')}"

    @Suppress("DEPRECATION")
    private fun openFilter() {
        val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val packages = shadowOf(rule.activity.packageManager)
        repeat(30) { index ->
            packages.addResolveInfoForIntent(launcher, ResolveInfo().apply {
                activityInfo = ActivityInfo().apply {
                    packageName = app(index)
                    name = "TestActivity"
                    applicationInfo = ApplicationInfo().apply { packageName = app(index) }
                }
                nonLocalizedLabel = app(index)
            })
        }
        rule.setContent {
            input = LocalInputModeManager.current
            VelaMirelRoot(
                tuning = initial, vpnActive = false, labState = LabState.IDLE, xrayHealth = LiveState.IDLE,
                hybridActive = false, tunSnap = null, warpState = WarpUiState(),
                autopilotState = AutopilotUiState(), dpiState = DpiProxyUiState(), tgState = TelegramProxyState(),
                backupNotice = null, awgEditor = remember { AwgConfigDraft() },
                onImportCustomAwgText = {}, onCopyText = { _, _ -> },
                onToggleVpn = {}, onSelectMode = {}, onSwitchToWarpRescue = {}, onDismissWarpRescue = {},
                onSetAutopilotEnabled = {}, onRescanAutopilot = { _, _ -> }, onClearAutopilotCache = {},
                onSelectManualPreset = {}, onToggleTg = {}, onConnectTgDirect = {}, onAddTgPort = {},
                onCopyTgLink = {}, onToggleSocks5 = {}, onSaveTuning = { saves.add(it) },
                onAddQuickTile = {}, onSelectTheme = {}, onSelectAccent = {}, onToggleAnimations = {},
                onRefreshWarpKey = {}, onBindWarpLicense = { _, _ -> }, onUnbindWarpLicense = {},
                onRotateTgSecret = { error("unexpected rotation") }, onResetWarpOverrides = {},
                onOpenBatterySettings = {}, onClearVelaCaches = {}, onOpenAppInfo = {},
                onOpenExternalUrl = { _, _ -> }, onImportBackup = {}, onExportBackup = {}, onSaveLogFile = {},
                onClearLogs = {},
            )
        }
        rule.runOnIdle { check(input.requestInputMode(InputMode.Keyboard)) }
        item(R.string.nav_settings).performClick()
        item(R.string.cat_app_site_filters).performScrollTo().performClick()
        item(R.string.title_app_filter).performScrollTo().performClick()
        rule.waitForIdle()
    }

    @Test fun closingEditedListRequiresExplicitDiscard() {
        openFilter()
        rule.onNode(hasSetTextAction()).performScrollTo().performTextReplacement("tvlist")
        val list = rule.onNode(SemanticsMatcher.keyIsDefined(SemanticsActions.ScrollToIndex))
        list.performScrollToNode(hasText(app(0)))
        rule.onNodeWithText(app(0)).assertIsOff().performClick().assertIsOn()
        item(R.string.action_close).performClick()
        item(R.string.site_filter_keep).performClick()
        list.performScrollToNode(hasText(app(0)))
        rule.onNodeWithText(app(0)).assertIsOn()
        assertEquals(0, saves.size)
        item(R.string.action_close).performClick()
        item(R.string.site_filter_discard).performClick()
        item(R.string.title_app_filter).performScrollTo().assertIsDisplayed()
        assertEquals(0, saves.size)
    }

    @Test fun searchDoneMovesFocusWithoutApplying() {
        openFilter()
        val field = rule.onNode(hasSetTextAction()).performScrollTo().requestFocus()
        field.performTextReplacement("tvlist")
        field.assertIsFocused().performImeAction()
        item(R.string.action_apply_selection).assertIsDisplayed().assertIsFocused()
        assertEquals(0, saves.size)
    }

    @OptIn(ExperimentalTestApi::class)
    @Test fun scrollAndApplyFromMiddleOfLongList() {
        openFilter()
        val list = rule.onNode(SemanticsMatcher.keyIsDefined(SemanticsActions.ScrollToIndex))
        rule.onNode(hasSetTextAction()).performScrollTo().performTextReplacement("tvlist")
        list.performScrollToNode(hasText(app(0)))
        rule.onNodeWithText(app(0)).requestFocus().assertIsFocused()
        repeat(12) { index ->
            rule.onNodeWithText(app(index)).assertIsFocused().performKeyInput { pressKey(Key.DirectionDown) }
            rule.waitForIdle()
        }
        val row = rule.onNodeWithText(app(12)).assertIsDisplayed().assertIsFocused().assertIsOff()
        row.performKeyInput { pressKey(Key.DirectionCenter) }
        row.assertIsOn().performKeyInput { pressKey(Key.DirectionRight) }
        val apply = item(R.string.action_apply_selection).assertIsDisplayed().assertIsFocused()
        assertEquals(0, saves.size)
        apply.performKeyInput { pressKey(Key.DirectionCenter) }
        rule.waitForIdle()
        assertEquals(listOf(initial.copy(excludedPackages = setOf(app(12)))), saves)
    }
}
