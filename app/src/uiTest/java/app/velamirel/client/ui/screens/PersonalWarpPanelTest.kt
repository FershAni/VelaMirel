package app.velamirel.client.ui.screens

import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import app.velamirel.client.core.PersonalWarp
import app.velamirel.client.core.PersonalWarpState
import app.velamirel.client.core.WarpAction
import app.velamirel.client.core.WarpBlock
import app.velamirel.client.core.WarpCheck
import app.velamirel.client.core.WarpProfile
import app.velamirel.client.core.WarpSample
import app.velamirel.client.core.WarpSlot
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.VelaAccentPreset
import app.velamirel.client.ui.mirrly.VelaMirelTheme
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
@Config(sdk = [35], qualifiers = "ru-rRU-w390dp-h844dp-port-xhdpi")
class PersonalWarpPanelTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()
    private val ready = PersonalWarpState(slot = WarpSlot.WIFI, block = WarpBlock.NONE)
    private val measured = ready.copy(
        samples = listOf(
            WarpSample(PersonalWarp.points[0], 84, 10),
            WarpSample(PersonalWarp.points[1], 37, 100, 25),
            WarpSample(PersonalWarp.points[2], null),
            WarpSample(PersonalWarp.points[3], 65),
        ),
        candidate = WarpProfile(WarpSlot.WIFI, PersonalWarp.points[1]),
    )
    private val state = mutableStateOf(ready)
    private val requests = mutableListOf<WarpAction>()

    private fun show(initial: PersonalWarpState, theme: SurfaceTheme, scale: Float = 1f) {
        state.value = initial
        rule.setContent {
            val density = Density(LocalDensity.current.density, scale)
            CompositionLocalProvider(LocalDensity provides density) {
                VelaMirelTheme(theme, VelaAccentPreset.CYAN_PRISM) {
                    PersonalWarpPanel(state.value, onPick = { sample ->
                        PersonalWarp.choose(state.value, sample)?.let { profile ->
                            state.value = state.value.copy(candidate = profile)
                        }
                    }) { requests += it }
                }
            }
        }
        rule.onNodeWithText("Персональный WARP").assertIsDisplayed()
    }

    private fun tap(label: String, expected: WarpAction) {
        val target = rule.onNode(hasText(label) and hasClickAction())
        val scroll = SemanticsMatcher.keyIsDefined(SemanticsActions.ScrollBy)
        if (hasAnyAncestor(scroll).matches(target.fetchSemanticsNode())) target.performScrollTo()
        val bounds = target.assertIsEnabled().assertIsDisplayed().fetchSemanticsNode().touchBoundsInRoot
        val minimum = with(rule.density) { 48.dp.toPx() } - 1
        check(bounds.width >= minimum && bounds.height >= minimum) { "$label touch bounds $bounds" }
        target.performClick()
        rule.runOnIdle {
            assertEquals(listOf(expected), requests)
            requests.clear()
        }
    }

    private fun results(theme: SurfaceTheme, name: String) {
        show(measured, theme)
        rule.onNodeWithText("Нет ответа").assertExists()
        rule.onNodeWithText("DNS + HTTPS · 125 мс").assertExists()
        // MirrlyBottomSheet has a separate window. The activity decor misses its contents.
        val bitmap = rule.runOnIdle {
            val dialog = checkNotNull(ShadowDialog.getLatestDialog())
            val view = checkNotNull(dialog.window).decorView
            Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888).apply { view.draw(Canvas(this)) }
        }
        val out = File(checkNotNull(System.getProperty("vela.screens"))).apply { mkdirs() }
        File(out, "$name.png").outputStream().use { check(bitmap.compress(Bitmap.CompressFormat.PNG, 100, it)) }
        tap("Применить", WarpAction.APPLY)
    }

    @Test fun daylightResults() = results(SurfaceTheme.DAYLIGHT, "personal_day")

    @Test fun nightResults() = results(SurfaceTheme.OCEAN, "personal_night")

    @Test fun anotherRespondingPointCanBePreviewedBeforeApply() {
        show(measured, SurfaceTheme.OCEAN)
        val recommended = rule.onNode(hasText("DNS + HTTPS · 125 мс") and isSelectable())
        val other = rule.onNode(hasText("DNS не подтверждён") and isSelectable())
        recommended.assertIsSelected()
        rule.onNodeWithText("Нет ответа").assertHasNoClickAction()
        rule.onNode(hasText("Нет ответа") and isSelectable()).assertDoesNotExist()
        other.performScrollTo().assertIsDisplayed().assertIsNotSelected().performClick()
        other.assertIsSelected()
        recommended.assertIsNotSelected()
        rule.onNodeWithText("Ваш выбор").assertExists()
        rule.runOnIdle {
            val chosen = WarpProfile(WarpSlot.WIFI, measured.samples.first().endpoint)
            assertEquals(measured.copy(candidate = chosen), state.value)
            assertEquals(emptyList<WarpAction>(), requests)
        }
        tap("Применить", WarpAction.APPLY)
    }

    @Test fun quickHttpsWithoutDnsRequiresManualSelection() {
        val samples = measured.samples.map { it.copy(httpMs = null) }.toMutableList()
        samples[0] = measured.samples.first()
        show(ready.copy(samples = samples, candidate = PersonalWarp.best(WarpSlot.WIFI, samples)), SurfaceTheme.OCEAN)
        rule.onNodeWithText("Рекомендуем").assertDoesNotExist()
        rule.onNodeWithText("Применить").assertDoesNotExist()
        val manual = rule.onNode(hasText("DNS не подтверждён") and isSelectable())
        manual.performScrollTo().assertIsDisplayed().assertIsNotSelected().performClick()
        manual.assertIsSelected()
        tap("Применить", WarpAction.APPLY)
    }

    @Test fun fileOperationCanBeDismissedButProfileCommitCannot() {
        show(ready.copy(busy = true, fileBusy = true), SurfaceTheme.DAYLIGHT)
        tap("Закрыть", WarpAction.CLOSE)
        rule.runOnIdle { state.value = measured.copy(busy = true) }
        rule.onNodeWithText("Закрыть").assertDoesNotExist()
        rule.onNodeWithText("Применить").assertDoesNotExist()
        rule.runOnIdle { state.value = ready }
        tap("Закрыть", WarpAction.CLOSE)
    }

    @Test fun settingsCardCanReopenWithoutStartingAMeasurement() {
        rule.setContent {
            VelaMirelTheme(SurfaceTheme.OCEAN, VelaAccentPreset.CYAN_PRISM) {
                PersonalWarpCard()
            }
        }
        repeat(2) {
            rule.onNodeWithText("Персональный WARP").assertHasClickAction().performClick()
            rule.onNodeWithText("Прервать").assertDoesNotExist()
            rule.onNodeWithText("Применить").assertDoesNotExist()
            rule.onNodeWithText("Закрыть").assertIsDisplayed().performClick()
            rule.onNode(isDialog()).assertDoesNotExist()
        }
    }

    @Test
    @Config(qualifiers = "ru-rRU-w320dp-h640dp-port-xhdpi")
    fun largeTextKeepsActionsReachableAndCancellationSeparateFromApply() {
        show(ready, SurfaceTheme.DAYLIGHT, scale = 2f)
        rule.onNodeWithText("Применить").assertDoesNotExist()
        tap("Импорт", WarpAction.IMPORT)
        tap("Подобрать точки", WarpAction.START)
        rule.runOnIdle { state.value = ready.copy(running = true, samples = measured.samples.take(1)) }
        rule.onNodeWithText("Подобрать точки").assertDoesNotExist()
        rule.onNodeWithText("Применить").assertDoesNotExist()
        tap("Прервать", WarpAction.CANCEL)
        rule.runOnIdle { state.value = measured }
        tap("Применить", WarpAction.APPLY)
        rule.runOnIdle { state.value = ready.copy(active = measured.candidate) }
        tap("Экспорт", WarpAction.EXPORT)
        tap("Отменить выбор", WarpAction.UNDO)
        tap("Закрыть", WarpAction.CLOSE)
    }

    @Test fun activeVpnAllowsExportWithoutChangingTheConnection() {
        val active = WarpProfile(WarpSlot.MOBILE, PersonalWarp.points.first())
        show(ready.copy(slot = WarpSlot.MOBILE, active = active, block = WarpBlock.VPN), SurfaceTheme.OCEAN)
        for (label in listOf("Подобрать точки", "Проверить все 14 точек", "Применить", "Импорт", "Отменить выбор")) {
            rule.onNodeWithText(label).assertDoesNotExist()
        }
        tap("Экспорт", WarpAction.EXPORT)
        tap("Закрыть", WarpAction.CLOSE)
    }

    @Test
    @Config(qualifiers = "ru-rRU-w320dp-h640dp-port-xhdpi")
    fun fullCheckReportsHttpsAndKeepsManualSelectionAndApplyReachable() {
        show(ready, SurfaceTheme.OCEAN, scale = 2f)
        tap("Проверить все 14 точек", WarpAction.START_FULL)
        val samples = PersonalWarp.points.mapIndexed { i, point ->
            WarpSample(point, i + 1, httpMs = if (i == 13) 166 else null, dnsMs = if (i == 13) 24 else null)
        }
        val running = ready.copy(check = WarpCheck.FULL, running = true, samples = samples.take(4))
        rule.runOnIdle { state.value = running }
        rule.onNodeWithText("Проверено 4 из 14").assertExists()
        rule.onNodeWithText("Применить").assertDoesNotExist()
        tap("Прервать", WarpAction.CANCEL)
        rule.runOnIdle {
            state.value = running.copy(
                running = false, samples = samples, candidate = PersonalWarp.best(WarpSlot.WIFI, samples, WarpCheck.FULL),
            )
        }
        rule.onNodeWithText("DNS и HTTPS работают через 1 из 14 точек").performScrollTo().assertIsDisplayed()
        rule.onNode(hasText("DNS + HTTPS · 190 мс") and isSelectable()).assertIsSelected()
        val other = rule.onNode(hasText("Только рукопожатие · 13 мс") and isSelectable())
        other.performScrollTo().assertIsDisplayed().performClick()
        other.assertIsSelected()
        rule.runOnIdle {
            assertEquals(samples[12].endpoint, state.value.candidate?.endpoint)
            assertEquals(emptyList<WarpAction>(), requests)
        }
        tap("Применить", WarpAction.APPLY)
    }

    @Test fun fullCheckWithNoHttpsDoesNotRecommendOrApplyTheFastestHandshake() {
        val samples = PersonalWarp.points.mapIndexed { i, point -> WarpSample(point, i + 1) }
        val preview = ready.copy(
            check = WarpCheck.FULL, samples = samples,
            candidate = PersonalWarp.best(WarpSlot.WIFI, samples, WarpCheck.FULL),
        )
        show(preview, SurfaceTheme.DAYLIGHT)
        rule.onNodeWithText("Можно выбрать ответившую точку вручную.").assertExists()
        rule.onNodeWithText("Рекомендуем").assertDoesNotExist()
        rule.onNodeWithText("Применить").assertDoesNotExist()
        val manual = rule.onNode(hasText("Только рукопожатие · 14 мс") and isSelectable())
        manual.performScrollTo().assertIsNotSelected().performClick()
        manual.assertIsSelected()
        rule.onNodeWithText("Ваш выбор").assertExists()
        rule.onNodeWithText("Рекомендуем").assertDoesNotExist()
        rule.runOnIdle { assertEquals(emptyList<WarpAction>(), requests) }
        tap("Применить", WarpAction.APPLY)
    }
}
