package app.velamirel.client.ui.screens

import androidx.activity.ComponentActivity
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import app.velamirel.client.BuildConfig
import app.velamirel.client.R
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.mirrly.VelaMirelTheme
import app.velamirel.client.update.AppUpdateState
import app.velamirel.client.update.ReleaseAsset
import app.velamirel.client.update.UpdateKind
import app.velamirel.client.update.UpdateReleaseInfo
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "ru-rRU-w320dp-h720dp-port-xhdpi")
class UpdateSheet222Test {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()

    private val info = UpdateReleaseInfo(
        tagName = "v1.2.0",
        version = "1.2.0",
        releaseNotes = "Release notes for the test build",
        htmlUrl = "https://example.invalid/release",
        apkAsset = ReleaseAsset("test.apk", "https://example.invalid/test.apk", 1024),
        sha256SumsAsset = ReleaseAsset("SHA256SUMS.txt", "https://example.invalid/checksums", 80),
    )
    private val ready = AppUpdateState.ReadyToInstall(info, File("test.apk"), "a".repeat(64))
    private val state = mutableStateOf<AppUpdateState>(AppUpdateState.Available(info))
    private val categories = mapOf(
        UpdateKind.MAIN to R.string.update_kind_main,
        UpdateKind.FIX to R.string.update_kind_fix,
        UpdateKind.HOTFIX to R.string.update_kind_hotfix,
    )
    private val downloads = mutableListOf<UpdateReleaseInfo>()
    private val installs = mutableListOf<File>()
    private var checks = 0

    private fun node(id: Int, vararg args: Any) = rule.onNodeWithText(rule.activity.getString(id, *args))

    private fun showSheet(onDismiss: () -> Unit = {}) {
        rule.setContent {
            VelaMirelTheme(SurfaceTheme.OCEAN, VelaTuningSettings().accentPreset) {
                AppUpdateSheet(
                    visible = true,
                    state = state.value,
                    onDismiss = onDismiss,
                    onCheckAgain = { checks++ },
                    onDownload = { downloads.add(it) },
                    onInstall = { installs.add(it) },
                    onOpenGitHub = { error("Unexpected external navigation") },
                )
            }
        }
    }

    @Test
    fun everyStateHasOneCloseButtonAndNoLaterButton() {
        var dismissals = 0
        showSheet { dismissals++ }
        val states = listOf(
            AppUpdateState.Idle,
            AppUpdateState.Checking,
            AppUpdateState.NoUpdate(BuildConfig.VERSION_NAME, installedIsNewer = false),
            AppUpdateState.NoUpdate("1.1.0", installedIsNewer = true),
            AppUpdateState.Available(info),
            AppUpdateState.Downloading(info, 512, 1024),
            ready,
            ready.copy(verifying = true),
            AppUpdateState.Error(info, "signature_failed"),
        )
        node(R.string.action_close).assertIsDisplayed()
        val initialAutoAdvance = rule.mainClock.autoAdvance
        rule.mainClock.autoAdvance = false
        try {
            states.forEachIndexed { index, current ->
                rule.runOnUiThread { state.value = current }
                rule.mainClock.advanceTimeBy(100L)
                rule.onAllNodesWithText(rule.activity.getString(R.string.action_close)).assertCountEquals(1)
                rule.onNodeWithText("Позже").assertDoesNotExist()
                node(R.string.action_close).assertIsDisplayed().assertIsEnabled().performClick()
                rule.mainClock.advanceTimeBy(100L)
                rule.runOnIdle { assertEquals(index + 1, dismissals) }
            }
        } finally {
            rule.runOnUiThread { state.value = AppUpdateState.Available(info) }
            rule.mainClock.advanceTimeBy(100L)
            rule.mainClock.autoAdvance = initialAutoAdvance
        }
    }

    @Test
    fun categoryVersionsAndNotesSurviveDownloadAndInstallationWaitsForVerification() {
        showSheet()
        for ((kind, title) in categories) {
            val release = info.copy(kind = kind)
            rule.runOnIdle { state.value = AppUpdateState.Available(release) }
            node(title).assertIsDisplayed()
            node(R.string.update_versions, BuildConfig.VERSION_NAME, release.version).assertIsDisplayed()
            node(R.string.update_before_install).assertIsDisplayed()
            rule.onNodeWithText(release.releaseNotes).performScrollTo().assertIsDisplayed()
            node(R.string.update_install_btn).assertDoesNotExist()
            node(R.string.update_download_btn).assertIsDisplayed().performClick()
            rule.runOnIdle {
                assertEquals(release, downloads.last())
                state.value = AppUpdateState.Downloading(release, 512, 1024)
            }
            node(title).assertIsDisplayed()
            node(R.string.update_downloading).assertIsDisplayed()
            node(R.string.update_install_btn).assertDoesNotExist()
            rule.runOnIdle { state.value = ready.copy(info = release) }
            node(title).assertIsDisplayed()
            node(R.string.update_verified).assertIsDisplayed()
            node(R.string.update_install_perm_note).assertIsDisplayed()
            rule.onNodeWithText(release.releaseNotes).performScrollTo().assertIsDisplayed()
            node(R.string.update_install_btn).assertIsDisplayed().assertIsEnabled().performClick()
            rule.runOnIdle { state.value = ready.copy(info = release, verifying = true) }
            node(R.string.update_verifying).performScrollTo().assertIsDisplayed()
            node(R.string.update_verified).assertDoesNotExist()
            node(R.string.update_install_btn).assertIsNotEnabled()
        }
        rule.runOnIdle { assertEquals(List(categories.size) { ready.apkFile }, installs) }
    }

    @Test
    fun rejectedApkExplainsTheReasonAndRetriesWithoutAnInstallOrExternalLink() {
        showSheet()
        val errors = mapOf(
            "signature_failed" to R.string.update_err_signature,
            "invalid_apk" to R.string.update_err_invalid_apk,
            "wrong_package" to R.string.update_err_wrong_package,
            "wrong_version" to R.string.update_err_wrong_version,
            "sha256_mismatch" to R.string.update_err_sha256,
            "checksum_failed" to R.string.update_err_checksum,
        )
        for ((code, message) in errors) {
            rule.runOnIdle { state.value = AppUpdateState.Error(info, code, detail = "raw error") }
            node(message).assertIsDisplayed()
            rule.onNodeWithText("raw error").assertDoesNotExist()
            node(R.string.update_install_btn).assertDoesNotExist()
            node(R.string.update_open_github).assertDoesNotExist()
            node(R.string.action_retry).assertIsDisplayed().performClick()
        }
        rule.runOnIdle {
            assertEquals(errors.size, checks)
            assertEquals(0, downloads.size)
            state.value = AppUpdateState.Error(info, "download_failed")
        }
        node(R.string.update_err_download).assertIsDisplayed()
        node(R.string.action_retry).performClick()
        rule.runOnIdle { assertEquals(listOf(info), downloads) }
    }

    @Test
    fun reportsBothVersionsEvenWithoutAnAvailableApk() {
        showSheet()
        for (newer in listOf(true, false)) {
            val version = if (newer) "1.1.0" else BuildConfig.VERSION_NAME
            rule.runOnIdle { state.value = AppUpdateState.NoUpdate(version, installedIsNewer = newer) }
            node(R.string.update_versions, BuildConfig.VERSION_NAME, version).assertIsDisplayed()
            node(if (newer) R.string.update_installed_newer else R.string.update_up_to_date).assertIsDisplayed()
        }
        rule.runOnIdle { state.value = AppUpdateState.Error(null, "no_apk", publishedVersion = info.version) }
        node(R.string.update_versions, BuildConfig.VERSION_NAME, info.version).assertIsDisplayed()
        node(R.string.update_err_no_apk).assertIsDisplayed()
        node(R.string.update_download_btn).assertDoesNotExist()
    }

    @Test
    @Config(qualifiers = "en-rUS-w320dp-h720dp-port-xhdpi")
    fun bannerNamesEachKindAndOpensDetailsWithoutInstalling() {
        var opens = 0
        rule.setContent {
            VelaMirelTheme(SurfaceTheme.DAYLIGHT, VelaTuningSettings().accentPreset) {
                HomeUpdateBanner(
                    state.value,
                    onOpen = { opens++ },
                    onDismiss = { state.value = AppUpdateState.Available(info, bannerDismissed = true) },
                )
            }
        }
        for ((kind, title) in categories) {
            val label = rule.activity.getString(title)
            val release = info.copy(kind = kind)
            rule.runOnIdle { state.value = AppUpdateState.Available(release) }
            node(R.string.update_banner_available, label, release.version).assertIsDisplayed()
            node(R.string.update_banner_open).assertIsDisplayed().performClick()
            rule.runOnIdle { state.value = ready.copy(info = release) }
            node(R.string.update_banner_ready, label, release.version).assertIsDisplayed()
            node(R.string.update_banner_open).assertIsDisplayed().performClick()
            node(R.string.update_install_btn).assertDoesNotExist()
            rule.runOnIdle { state.value = ready.copy(info = release, verifying = true) }
            node(R.string.update_banner_verifying, label, release.version).assertIsDisplayed()
        }
        rule.runOnIdle {
            assertEquals(categories.size * 2, opens)
            state.value = AppUpdateState.Available(info)
        }
        node(R.string.action_dismiss).assertIsDisplayed().performClick()
        node(R.string.update_banner_open).assertDoesNotExist()
    }
}
