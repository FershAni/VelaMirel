package app.velamirel.client.ui.screens

import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.activity.ComponentActivity
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.dp
import app.velamirel.client.R
import app.velamirel.client.core.ProbeLink
import app.velamirel.client.core.ProbeTransport
import app.velamirel.client.core.SniLibrary
import app.velamirel.client.core.SniStore
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.mirrly.VelaMirelTheme
import app.velamirel.client.warp.WarpUiState
import java.io.File
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowDialog

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "ru-rRU-w390dp-h844dp-port-xhdpi")
class MasqueSniUiTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()
    private var tuning by mutableStateOf(VelaTuningSettings(expertMode = true))
    private var saves = 0

    @Test fun day() = capture(SurfaceTheme.DAYLIGHT, "day")
    @Test fun night() = capture(SurfaceTheme.OCEAN, "night")

    private fun launch(initial: VelaTuningSettings) {
        tuning = initial
        rule.setContent {
            VelaMirelTheme(tuning.surfaceTheme, tuning.accentPreset) {
                SettingsScreen(
                    tuning = tuning, warpState = WarpUiState(), backupNotice = null,
                    requestedSection = SettingsSection.WARP_TUNNELS, onSaveTuning = { tuning = it; saves++ },
                    onSelectTheme = {}, onSelectAccent = {}, onToggleAnimations = {},
                    onRefreshWarpKey = {}, onBindWarpLicense = { _, _ -> }, onUnbindWarpLicense = {},
                    onRotateTgSecret = {}, onCopyTgLink = {}, onResetWarpOverrides = {},
                    onOpenBatterySettings = {}, onAddQuickTile = {}, onOpenAutopilot = {},
                    onOpenStrategyStudio = {}, onOpenExcludedAppsPicker = {}, onClearVelaCaches = {},
                    onOpenAppInfo = {}, onImportBackup = {}, onExportBackup = {},
                    onOpenDiagnostics = {}, onSaveLogFile = {}, onOpenExternalUrl = { _, _ -> },
                )
            }
        }
        rule.waitForIdle()
        val label = rule.activity.getString(R.string.title_masque_sni)
        rule.onNode(hasText(label) and hasClickAction()).performScrollTo().assertIsDisplayed()
    }

    private fun capture(theme: SurfaceTheme, suffix: String) {
        launch(tuning.copy(surfaceTheme = theme))
        snapshot("sni_$suffix", dialog = false)
        openPicker()
        rule.onNodeWithTag("sni-auto").assertIsDisplayed().assertIsSelected()
        snapshot("sni_picker_$suffix", dialog = true)
    }

    private fun snapshot(name: String, dialog: Boolean) {
        val bitmap = rule.runOnIdle {
            val view = if (dialog) {
                checkNotNull(checkNotNull(ShadowDialog.getLatestDialog()).window).decorView
            } else rule.activity.window.decorView
            Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888).apply { view.draw(Canvas(this)) }
        }
        val out = File(checkNotNull(System.getProperty("vela.screens"))).apply { mkdirs() }
        File(out, "$name.png").outputStream().use { check(bitmap.compress(Bitmap.CompressFormat.PNG, 100, it)) }
    }

    private fun openPicker() {
        button("picker").performClick()
        rule.waitUntil(5_000) {
            rule.onAllNodes(hasTestTag("sni-auto") and isEnabled()).fetchSemanticsNodes().isNotEmpty()
        }
    }

    private fun save() {
        button("save").performClick()
        rule.waitUntil(5_000) { rule.onAllNodesWithTag("sni-save").fetchSemanticsNodes().isEmpty() }
    }

    private fun button(tag: String): SemanticsNodeInteraction {
        val control = rule.onNodeWithTag("sni-$tag")
        if (tag != "save" && tag != "cancel") control.performScrollTo()
        control.assertIsDisplayed().assertIsEnabled()
        val node = control.fetchSemanticsNode()
        val visible = node.boundsInRoot
        check(visible.width >= node.size.width - 1 && visible.height >= node.size.height - 1) {
            "$tag clipped to $visible, expected ${node.size}"
        }
        val minTouch = with(rule.density) { 48.dp.toPx() } - 1
        check(node.touchBoundsInRoot.run { width >= minTouch && height >= minTouch }) {
            "$tag touch target ${node.touchBoundsInRoot}"
        }
        if (tag.startsWith("star-") || tag.startsWith("remove-")) {
            return control.assertHasClickAction()
        }
        control.performSemanticsAction(SemanticsActions.GetTextLayoutResult) { read ->
            val layouts = mutableListOf<TextLayoutResult>()
            check(read(layouts) && layouts.isNotEmpty() && layouts.all { text ->
                !text.didOverflowHeight && text.lineCount > 0 &&
                    text.getLineEnd(text.lineCount - 1) == text.layoutInput.text.length &&
                    (0 until text.lineCount).all { line ->
                        !text.isLineEllipsized(line) &&
                            text.getLineRight(line) - text.getLineLeft(line) <= text.size.width + 1f
                    }
            }) { "$tag text clipped" }
        }
        return control
    }

    private fun expect(initial: VelaTuningSettings, domain: String, count: Int) {
        rule.runOnIdle {
            assertEquals(count, saves)
            assertEquals(initial.copy(masqueSni = domain), tuning)
        }
    }

    @Test
    @OptIn(ExperimentalTestApi::class)
    @Config(qualifiers = "ru-rRU-w960dp-h540dp-land-television-xhdpi")
    fun tvCustomInputMovesToSaveWithoutCommittingUntilCenter() {
        val initial = tuning.copy(masqueSni = "ya.ru")
        launch(initial)
        openPicker()
        button("custom").performClick()
        val field = rule.onNodeWithTag("sni-input").performScrollTo().requestFocus().assertIsFocused()
        field.performTextReplacement("bad/path")
        field.performImeAction()
        rule.onNodeWithTag("sni-save").assertIsNotEnabled()
        field.requestFocus().performTextReplacement("Edge.Example")
        field.performKeyInput { pressKey(Key.DirectionLeft) }
        field.assertIsFocused().performKeyInput { pressKey(Key.DirectionDown) }
        button("save").assertIsFocused()
        expect(initial, "ya.ru", 0)
        field.requestFocus().assertIsFocused().performImeAction()
        button("save").assertIsFocused()
        expect(initial, "ya.ru", 0)
        button("save").performKeyInput { pressKey(Key.DirectionCenter) }
        rule.waitUntil(5_000) { rule.onAllNodesWithTag("sni-save").fetchSemanticsNodes().isEmpty() }
        expect(initial, "edge.example", 1)
    }

    @Test fun presetsAndAutoOnlyChangeSniAfterSave() {
        val initial = tuning.copy(
            masqueTransport = "http2", warpEndpointPreset = "custom", customWarpEndpoint = "192.0.2.1:443",
        )
        val saved = SniLibrary(wifi = "vk.ru", mobile = "yandex.ru")
        check(SniStore.save(rule.activity, SniLibrary(), saved))
        launch(initial)
        var previous = ""
        for ((index, domain) in listOf("ya.ru", "chatgpt.com", "").withIndex()) {
            openPicker()
            button(previous.ifEmpty { "auto" }).assertIsSelected()
            button(domain.ifEmpty { "auto" }).performClick()
            if (domain.isEmpty()) {
                rule.onNodeWithTag("sni-check").performScrollTo().assertIsDisplayed()
            } else {
                rule.onNodeWithTag("sni-check").assertDoesNotExist()
                rule.onNodeWithText(rule.activity.getString(R.string.sni_check_auto))
                    .performScrollTo().assertIsDisplayed()
            }
            expect(initial, previous, index)
            save()
            expect(initial, domain, index + 1)
            val retained = SniStore.read(rule.activity)
            assertEquals(saved, retained)
            assertEquals(domain.ifEmpty { "vk.ru" }, retained.effective(tuning.masqueSni, isMobile = false))
            assertEquals(domain.ifEmpty { "yandex.ru" }, retained.effective(tuning.masqueSni, isMobile = true))
            button("picker").assertTextContains(domain.ifEmpty { rule.activity.getString(R.string.value_auto) })
            previous = domain
        }
    }

    @Test fun invalidInputAndCancelKeepPreviousDomain() {
        val initial = tuning.copy(masqueSni = "ya.ru", masqueTransport = "http3")
        launch(initial)
        openPicker()
        button("custom").performClick()
        rule.onNodeWithTag("sni-save").assertIsNotEnabled()
        rule.onNodeWithTag("sni-input").performScrollTo().performTextReplacement("https://edge.example")
        rule.onNodeWithText(rule.activity.getString(R.string.sni_invalid)).performScrollTo().assertIsDisplayed()
        rule.onNodeWithTag("sni-save").assertIsNotEnabled()
        expect(initial, "ya.ru", 0)
        rule.onNodeWithTag("sni-input").performScrollTo().performTextReplacement("edge.example")
        button("save")
        button("cancel").performClick()
        expect(initial, "ya.ru", 0)
        openPicker()
        button("ya.ru").assertIsSelected()
        rule.onNodeWithTag("sni-input").assertDoesNotExist()
        button("mine").performClick()
        rule.onNodeWithTag("sni-edge.example").assertDoesNotExist()
    }

    @Test fun categoriesSearchAndFavoritesDoNotReplaceManualChoice() {
        val initial = tuning.copy(masqueSni = "ya.ru")
        launch(initial)
        openPicker()
        button("all").assertIsSelected()
        button("ru").performClick()
        button("ya.ru").assertIsSelected()
        rule.onNodeWithTag("sni-chatgpt.com").assertDoesNotExist()
        button("foreign").performClick()
        button("chatgpt.com").assertIsNotSelected()
        rule.onNodeWithTag("sni-ya.ru").assertDoesNotExist()
        button("all").performClick()
        val search = rule.onNodeWithTag("sni-search")
        search.performScrollTo().performTextReplacement("ChAtGpT")
        button("chatgpt.com").assertIsNotSelected()
        rule.onNodeWithTag("sni-ya.ru").assertDoesNotExist()
        button("star-chatgpt.com").assertIsOff().performClick()
        search.performScrollTo().performTextReplacement("no-such-name.invalid")
        rule.onNodeWithTag("sni-empty").performScrollTo().assertIsDisplayed()
        search.performScrollTo().performTextClearance()
        button("favorites").performClick()
        button("star-chatgpt.com").assertIsOn()
        rule.onNodeWithTag("sni-ya.ru").assertDoesNotExist()
        assertEquals(emptySet<String>(), SniStore.read(rule.activity).favorites)
        save()
        expect(initial, "ya.ru", 0)
        assertEquals(setOf("chatgpt.com"), SniStore.read(rule.activity).favorites)
        openPicker()
        button("ya.ru").assertIsSelected()
        button("favorites").performClick()
        button("star-chatgpt.com").assertIsOn().performClick()
        rule.onNodeWithTag("sni-empty").performScrollTo().assertIsDisplayed()
        button("cancel").performClick()
        assertEquals(setOf("chatgpt.com"), SniStore.read(rule.activity).favorites)
        expect(initial, "ya.ru", 0)
    }

    @Test fun handoverClearsOfflineStatusAndDiscardsUnsavedResetButKeepsManualChoice() = runBlocking {
        val context = rule.activity
        val original = SniLibrary(wifi = "ya.ru", mobile = "vk.ru")
        check(SniStore.save(context, SniLibrary(), original))
        val state = SniPickerState(context, this, "") { error("Unexpected save") }
        val wifi = ProbeLink(10L, 1L, ProbeTransport.WIFI)
        val lte = ProbeLink(20L, 2L, ProbeTransport.MOBILE)
        state.load()
        state.search()
        assertEquals(context.getString(R.string.sni_offline), state.status)
        state.onLink(wifi)
        assertEquals("", state.status)
        assertEquals(original.wifi, state.saved)
        state.clearResult()
        assertEquals("", state.saved)
        state.onLink(lte)
        assertEquals(original.mobile, state.saved)
        state.onLink(wifi.copy(generation = 3L))
        assertEquals(original.wifi, state.saved)
        state.choose("chatgpt.com")
        state.onLink(lte.copy(generation = 4L))
        assertEquals("chatgpt.com", state.choice)
        assertEquals(original, SniStore.read(context))
    }

    @Test fun readdingFavoriteSavesNewOrderEvenWhenMembershipIsUnchanged() {
        val library = SniLibrary(favorites = linkedSetOf("ya.ru", "vk.ru"))
        check(SniStore.save(rule.activity, SniLibrary(), library))
        launch(tuning)
        openPicker()
        button("all").assertIsSelected()
        button("star-ya.ru").assertIsOn().performClick()
        button("star-ya.ru").assertIsOff().performClick()
        button("star-ya.ru").assertIsOn()
        save()
        assertEquals(listOf("vk.ru", "ya.ru"), SniStore.read(rule.activity).favorites.toList())
    }

    @Test fun removingActiveCustomNameIsReversibleUntilSave() {
        val name = "edge.example"
        val initial = tuning.copy(masqueSni = name, masqueTransport = "http2")
        val library = SniLibrary(custom = setOf(name), favorites = setOf(name), wifi = name, mobile = "ya.ru")
        check(SniStore.save(rule.activity, SniLibrary(), library))
        launch(initial)
        fun remove() {
            openPicker()
            button("mine").performClick()
            button(name).assertIsSelected()
            button("remove-$name").performClick()
            rule.onNodeWithTag("sni-$name").assertDoesNotExist()
            button("auto").assertIsSelected()
            expect(initial, name, 0)
            assertEquals(library, SniStore.read(rule.activity))
        }
        remove()
        button("cancel").performClick()
        remove()
        save()
        expect(initial, "", 1)
        assertEquals(SniLibrary(mobile = "ya.ru"), SniStore.read(rule.activity))
        openPicker()
        button("auto").assertIsSelected()
        button("mine").performClick()
        rule.onNodeWithTag("sni-empty").performScrollTo().assertIsDisplayed()
    }

    @Test
    @Config(qualifiers = "ru-rRU-w320dp-h640dp-port-xhdpi")
    fun largeTextKeepsOptionsAndCustomDomainAccessible() {
        val original = RuntimeEnvironment.getFontScale()
        try {
            RuntimeEnvironment.setFontScale(2f)
            check(rule.activity.resources.configuration.fontScale == 2f)
            val initial = tuning.copy(masqueTransport = "http3", warpEndpointPreset = "162.159.198.1:443")
            launch(initial)
            openPicker()
            button("auto").assertIsSelected()
            button("ru").performClick()
            button("ya.ru").assertIsNotSelected()
            button("star-ya.ru").assertIsOff().performClick()
            button("favorites").performClick()
            button("star-ya.ru").assertIsOn()
            button("foreign").performClick()
            button("chatgpt.com").assertIsNotSelected()
            button("all").performClick()
            button("custom").performClick()
            rule.onNodeWithTag("sni-input").performScrollTo().assertIsDisplayed().performTextReplacement("Edge.Example")
            button("cancel")
            save()
            expect(initial, "edge.example", 1)
            button("picker").assertTextContains("edge.example")
            openPicker()
            button("mine").performClick()
            button("edge.example").assertIsSelected()
            button("remove-edge.example")
            rule.onNodeWithTag("sni-input").assertDoesNotExist()
            button("cancel").performClick()
            expect(initial, "edge.example", 1)
        } finally {
            RuntimeEnvironment.setFontScale(original)
            check(RuntimeEnvironment.getFontScale() == original)
        }
    }
}
