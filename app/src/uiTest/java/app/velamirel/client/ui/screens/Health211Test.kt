package app.velamirel.client.ui.screens

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.unit.dp
import app.velamirel.client.R
import app.velamirel.client.core.DiagnosticSession
import app.velamirel.client.core.EchResult
import app.velamirel.client.core.HealthReport
import app.velamirel.client.core.HealthRow
import app.velamirel.client.core.HealthStage
import app.velamirel.client.core.HealthTarget
import app.velamirel.client.core.ProbeLink
import app.velamirel.client.core.ProbeTransport
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.VelaMirelTheme
import app.velamirel.client.warp.WarpUiState
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "ru-rRU-w390dp-h844dp-port-xhdpi")
class Health211Test {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()

    private fun button(id: Int) = rule.onNode(hasText(rule.activity.getString(id)) and hasClickAction())

    @Test fun thanksDay() = thanks(SurfaceTheme.DAYLIGHT, "day")
    @Test fun thanksNight() = thanks(SurfaceTheme.OCEAN, "night")

    private fun thanks(theme: SurfaceTheme, suffix: String) {
        val tuning = VelaTuningSettings(surfaceTheme = theme)
        rule.setContent {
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
                        onOpenExternalUrl = { _, _ -> error("Opening the card must stay in the app") },
                    )
                }
            }
        }
        val about = button(R.string.cat_about).performScrollTo().assertIsDisplayed()
        val backup = button(R.string.cat_backup_logs).assertIsDisplayed()
        val thanks = button(R.string.action_support_cloudtips).assertIsDisplayed().assert(hasText(rule.activity.getString(R.string.tips211_subtitle, "CloudTips")))
        val bounds = listOf(backup, thanks, about).map { it.fetchSemanticsNode().boundsInRoot }
        check(bounds.zipWithNext().all { (first, next) -> first.bottom <= next.top + 1f })
        rule.capture("tips211_$suffix")
        thanks.performClick()
        rule.onNodeWithText(rule.activity.getString(R.string.about_card_cloudtips_desc)).assertIsDisplayed()
        button(R.string.about_card_cloudtips_cta).assertIsEnabled().assertIsDisplayed()
        button(R.string.action_copy_link).assertIsEnabled().assertIsDisplayed()
        button(R.string.action_close).performClick()
        rule.onNode(isDialog()).assertDoesNotExist()
        about.performClick()
        button(R.string.open_source_licenses).performScrollTo().assertIsDisplayed()
        button(R.string.action_support_cloudtips).assertDoesNotExist()
    }

    @Test fun diagnosisDay() = diagnosis(SurfaceTheme.DAYLIGHT, "day")
    @Test fun diagnosisNight() = diagnosis(SurfaceTheme.OCEAN, "night")

    private fun diagnosis(theme: SurfaceTheme, suffix: String) {
        val sample = HealthReport(
            ProbeLink(1, 2, ProbeTransport.WIFI),
            DiagnosticSession(true, 2, 1, 1, TunnelRoutingMode.DPI_ONLY),
            listOf(
                HealthRow(HealthTarget.GSTATIC, null, 46, true),
                HealthRow(HealthTarget.CLOUDFLARE, HealthStage.TCP, 1500, false),
                HealthRow(HealthTarget.DEFO, null, 71, true),
            ),
            EchResult.ACCEPTED,
        )
        var report by mutableStateOf<HealthReport?>(null)
        var exports = 0
        rule.setContent {
            VelaMirelTheme(theme, VelaTuningSettings().accentPreset) {
                Surface(color = LocalVelaPalette.current.bg) {
                    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
                        DpiHealthCard(report, running = false, failure = false,
                            onRun = { report = sample }, onExport = { exports++ })
                    }
                }
            }
        }
        button(R.string.health_export).assertDoesNotExist()
        button(R.string.health_run).assertIsDisplayed().performClick()
        rule.onNodeWithText("TCP", substring = true).assertIsDisplayed()
        rule.capture("health211_$suffix")
        button(R.string.health_export).performScrollTo().assertIsDisplayed().performClick()
        rule.runOnIdle { check(exports == 1) }
    }
}
