package app.velamirel.client.ui.screens

import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.activity.ComponentActivity
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.text.TextLayoutResult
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
import org.robolectric.shadows.ShadowDialog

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

    private fun showSheet(theme: SurfaceTheme = SurfaceTheme.OCEAN, onDismiss: () -> Unit = {}) {
        rule.setContent {
            VelaMirelTheme(theme, VelaTuningSettings().accentPreset) {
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
    fun hotfixNotesInLightTheme() = checkHotfix(SurfaceTheme.DAYLIGHT, "light")

    @Test
    fun hotfixNotesInDarkTheme() = checkHotfix(SurfaceTheme.OBSIDIAN, "dark")

    private fun checkHotfix(theme: SurfaceTheme, name: String) {
        val release = info.copy(
            kind = UpdateKind.HOTFIX,
            apkAsset = info.apkAsset.copy(name = "Vela-Mirel-1.2.0-arm64-v8a.apk", sizeBytes = 24_000_000),
            releaseNotes = """
                ![Vela Mirel HOTFIX](https://raw.githubusercontent.com/FershAni/VelaMirel/abc/docs/design/releases/vela-mirel-hotfix.png)

                ### Звонки Telegram
                > [!WARNING]
                > После перехода с Wi-Fi на LTE первый звонок может зависнуть.
                > Выберите **AWG** или **MASQUE** и позвоните снова.

                ### Как обновиться
                Установите APK поверх текущей версии.

                | APK | Для каких устройств |
                | --- | --- |
                | `arm64-v8a` | Большинство телефонов |
                | `universal` | Если не знаете архитектуру |
            """.trimIndent(),
        )
        state.value = AppUpdateState.Available(release)
        showSheet(theme)
        checkNotes("hotfix_235_${name}_available")
        node(R.string.update_download_btn).assertIsDisplayed().performClick()
        rule.runOnIdle {
            assertEquals(release, downloads.single())
            state.value = ready.copy(info = release)
        }
        checkNotes("hotfix_235_${name}_ready")
        node(R.string.update_install_btn).assertIsDisplayed().assertIsEnabled()
    }

    private fun checkNotes(captureName: String) {
        node(R.string.update_kind_hotfix).assertIsDisplayed()
        val notes = rule.onNodeWithText("первый звонок может зависнуть", substring = true)
            .performScrollTo().assertIsDisplayed()
        val bitmap = rule.runOnIdle {
            val dialog = checkNotNull(ShadowDialog.getLatestDialog())
            val view = checkNotNull(dialog.window).decorView
            Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888).apply { view.draw(Canvas(this)) }
        }
        val out = File(checkNotNull(System.getProperty("vela.screens"))).apply { mkdirs() }
        File(out, "$captureName.png").outputStream().use { check(bitmap.compress(Bitmap.CompressFormat.PNG, 100, it)) }
        for (markup in listOf("![Vela Mirel", "raw.githubusercontent.com", "[!WARNING]", "###", "**", "`", "|")) {
            rule.onNodeWithText(markup, substring = true).assertDoesNotExist()
        }
        for (text in listOf("Выберите AWG или MASQUE", "Установите APK поверх текущей версии", "universal")) {
            rule.onNodeWithText(text, substring = true).assertIsDisplayed()
        }
        notes.performSemanticsAction(SemanticsActions.GetTextLayoutResult) { read ->
            val layouts = mutableListOf<TextLayoutResult>()
            check(read(layouts) && !layouts.single().hasVisualOverflow)
        }
    }

    @Test
    fun longNotesScrollToChecksumWhileDownloadAndInstallStayEnabled() {
        val changes = "Описание изменений в приложении.\n".repeat(80)
        val release = info.copy(releaseNotes = "$changes\n### Проверка APK\nСверьте SHA-256 с файлом\n`SHA256SUMS.txt`")
        state.value = AppUpdateState.Available(release)
        showSheet()

        fun checkEnd(action: Int) {
            node(action).assertIsDisplayed().assertIsEnabled()
            val scroll = rule.onNode(SemanticsMatcher.keyIsDefined(SemanticsActions.ScrollBy))
            val range = scroll.fetchSemanticsNode().config[SemanticsProperties.VerticalScrollAxisRange]
            scroll.performSemanticsAction(SemanticsActions.ScrollBy) { move ->
                check(range.maxValue() > 0f && move(0f, range.maxValue()))
            }
            val notes = rule.onNodeWithText("SHA256SUMS.txt", substring = true).assertIsDisplayed()
            val textNode = notes.fetchSemanticsNode()
            notes.performSemanticsAction(SemanticsActions.GetTextLayoutResult) { read ->
                val layouts = mutableListOf<TextLayoutResult>()
                check(read(layouts))
                val layout = layouts.single()
                check(!layout.hasVisualOverflow && layout.layoutInput.text.text.endsWith("SHA256SUMS.txt"))
                val last = layout.lineCount - 1
                check(textNode.positionInRoot.y + layout.getLineTop(last) >= textNode.boundsInRoot.top - 1f)
                check(textNode.positionInRoot.y + layout.getLineBottom(last) <= textNode.boundsInRoot.bottom + 1f)
            }
            node(action).assertIsDisplayed().assertIsEnabled()
        }

        checkEnd(R.string.update_download_btn)
        node(R.string.update_open_github).assertIsDisplayed().assertIsEnabled()
        rule.runOnIdle { state.value = ready.copy(info = release) }
        checkEnd(R.string.update_install_btn)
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
