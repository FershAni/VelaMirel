package app.velamirel.client.ui.screens

import android.content.ClipboardManager
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.Surface
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import app.velamirel.client.R
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.mirrly.VelaMirelTheme
import app.velamirel.client.update.ApkSignerCheck
import app.velamirel.client.warp.WarpUiState
import kotlinx.coroutines.CompletableDeferred
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "ru-rRU-w390dp-h844dp-port-xhdpi")
class ApkAuthenticityUiTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()
    private val official = "8f67e48b05478d3fc64cb3a38cf9953bbb45794c38997ecab810f450bce738fb"
    private val other = official.dropLast(1) + "0"

    private fun button(id: Int) = rule.onNode(hasText(rule.activity.getString(id)) and hasClickAction())

    @Test
    fun opensFromAboutAndClosesWithoutLeavingSettings() {
        val tuning = VelaTuningSettings(surfaceTheme = SurfaceTheme.OCEAN)
        rule.setContent {
            VelaMirelTheme(tuning.surfaceTheme, tuning.accentPreset) {
                Surface {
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
                        onOpenExternalUrl = { _, _ -> error("Certificate check must stay in the app") },
                    )
                }
            }
        }
        button(SettingsSection.ABOUT.titleRes).performScrollTo().assertIsDisplayed().performClick()
        button(R.string.apk_check_title).performScrollTo().assertIsDisplayed().performClick()
        rule.onNode(hasText(rule.activity.getString(R.string.apk_check_title)) and hasAnyAncestor(isDialog()))
            .assertIsDisplayed()
        button(R.string.action_close).assertIsDisplayed().performClick()
        rule.onNode(isDialog()).assertDoesNotExist()
        button(R.string.apk_check_title).assertIsDisplayed()
    }

    @Test
    fun githubCheckRunsOnlyOnTapAndCanRetry() {
        fun document(hash: String) = "SHA-256 сертификата официальной сборки\n\n```text\n$hash\n```"
        val retry = CompletableDeferred<String?>()
        var requests = 0
        suspend fun readme() = when (++requests) {
            1 -> null
            2 -> document(other)
            3 -> document(official)
            4 -> retry.await()
            else -> error("Unexpected GitHub request")
        }
        rule.setContent {
            VelaMirelTheme(SurfaceTheme.OCEAN, VelaTuningSettings().accentPreset) {
                Column {
                    ApkAuthenticityContent(ApkSignerCheck(listOf(official)), readme = ::readme)
                }
            }
        }
        rule.onNodeWithText(rule.activity.getString(R.string.apk_check_match)).assertIsDisplayed()
        rule.runOnIdle { assertEquals(0, requests) }

        fun expectResult(expected: Int, count: Int) {
            val label = rule.activity.getString(expected)
            rule.waitUntil(5_000) { rule.onAllNodesWithText(label).fetchSemanticsNodes().isNotEmpty() }
            rule.onNodeWithText(label).performScrollTo().assertIsDisplayed()
            rule.runOnIdle { assertEquals(count, requests) }
        }
        fun tapAndCheck(expected: Int, count: Int) {
            button(R.string.apk_check_github).performScrollTo().assertIsDisplayed().assertIsEnabled().performClick()
            expectResult(expected, count)
        }
        tapAndCheck(R.string.apk_check_github_unavailable, 1)
        tapAndCheck(R.string.apk_check_github_mismatch, 2)
        tapAndCheck(R.string.apk_check_github_match, 3)
        tapAndCheck(R.string.apk_check_github_loading, 4)
        rule.onNodeWithText(rule.activity.getString(R.string.apk_check_github_match)).assertDoesNotExist()
        retry.complete(document(other))
        expectResult(R.string.apk_check_github_mismatch, 4)
    }

    @Test
    @Config(qualifiers = "en-rUS-w390dp-h844dp-port-xhdpi")
    fun onlySingleOfficialSignerMatchesAndCopyUsesActualFingerprint() {
        val result = mutableStateOf<ApkSignerCheck?>(null)
        rule.setContent {
            VelaMirelTheme(SurfaceTheme.DAYLIGHT, VelaTuningSettings().accentPreset) {
                Column {
                    ApkAuthenticityContent(result.value)
                }
            }
        }

        fun status(id: Int) = rule.onNodeWithText(rule.activity.getString(id))
        status(R.string.apk_check_loading).assertIsDisplayed()
        button(R.string.apk_check_copy).assertDoesNotExist()
        rule.runOnIdle { result.value = ApkSignerCheck(emptyList()) }
        status(R.string.apk_check_unavailable).assertIsDisplayed()
        button(R.string.apk_check_copy).assertDoesNotExist()
        rule.runOnIdle { result.value = ApkSignerCheck(listOf(official)) }
        status(R.string.apk_check_match).assertIsDisplayed()
        rule.onNodeWithContentDescription(official).assertIsDisplayed()
        rule.runOnIdle { result.value = ApkSignerCheck(listOf(official, other)) }
        status(R.string.apk_check_mismatch).assertIsDisplayed()
        status(R.string.apk_check_match).assertDoesNotExist()
        button(R.string.apk_check_copy_all).performScrollTo().assertIsDisplayed()
        rule.runOnIdle { result.value = ApkSignerCheck(listOf(other)) }
        status(R.string.apk_check_mismatch).performScrollTo().assertIsDisplayed()
        rule.onNodeWithContentDescription(other).performScrollTo().assertIsDisplayed()
        button(R.string.apk_check_copy).performScrollTo().assertIsDisplayed().performClick()
        rule.runOnIdle {
            val clipboard = rule.activity.getSystemService(ClipboardManager::class.java)
            assertEquals(other, clipboard?.primaryClip?.getItemAt(0)?.text?.toString())
        }
    }
}
