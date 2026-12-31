package app.velamirel.client.ui.screens

import android.app.Activity
import android.app.Application
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ActivityScenario
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.VelaAccentPreset
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.VelaMirelTheme
import app.velamirel.xraylab.XrayActivity
import app.velamirel.xraylab.installHubFixture
import app.velamirel.xraylab.xrayImportIntent
import java.io.File
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** Standalone catalog with two synthetic subscriptions. No import, probe or VPN. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "ru-rRU-w390dp-h844dp-port-xhdpi")
class TideCatalogFlowTest {
    @get:Rule val rule = createEmptyComposeRule()

    @Test fun dayCatalog() = catalog(SurfaceTheme.DAYLIGHT, "day")
    @Test fun nightCatalog() = catalog(SurfaceTheme.OCEAN, "night")

    @Test
    @Config(qualifiers = "ru-rRU-w320dp-h640dp-port-xhdpi")
    fun narrowSubscriptionsKeepMenuAndSourceActionsReachable() = largeCatalog(SurfaceTheme.DAYLIGHT) {
        action("Подписки").performClick()
        action("+ Добавить подписку")
        action("Обновить все")
        action("Ещё").performClick()
        action("Выбрать файл")
        action("Удалить все")
        action("Скрыть подписки").performClick()
        action("Показать подписки").performClick()
        item(isToggleable()).assertIsDisplayed().assertIsEnabled().assertIsOn()
        action("К серверам")
        action("Обновить")
        action("Подробнее").performClick()
        action("Удалить")
        action("Скрыть").performClick()
    }

    @Test
    @Config(qualifiers = "ru-rRU-w320dp-h640dp-port-xhdpi")
    fun narrowServersKeepHelpAndManualActionsReachable() = largeCatalog(SurfaceTheme.OCEAN) {
        action("Серверы").performClick()
        action("Проверить профили")
        action("О проверке профилей", icon = true).performClick()
        action("Закрыть").performClick()
        action("Как выбрать сервер", icon = true).performClick()
        action("Закрыть").performClick()
        action("По адресу").assertIsNotSelected().performClick()
        action("По адресу").assertIsSelected()
        item(server("amsterdam")).assertIsDisplayed().assertIsNotSelected().performClick()
        item(server("amsterdam")).assertIsSelected()
        action("Проверить")
        action("Подключить")
    }

    @Test
    @Config(qualifiers = "ru-rRU-w320dp-h640dp-port-xhdpi")
    fun firstSubscriptionFiltersTheListAndAllProfilesRestoresIt() = largeCatalog(SurfaceTheme.DAYLIGHT) {
        action("Подписки").performClick()
        item(hasText("Основная", substring = true)).assertIsDisplayed()
        action("К серверам").performClick()
        rule.onNode(hasText("Серверы") and isSelectable()).assertIsSelected()
        item(hasText("first.example", substring = true)).assertIsDisplayed()
        item(hasText("Ручной выбор · 3")).assertIsDisplayed()
        item(server("paris")).assertIsDisplayed()
        action("Все профили").performClick()
        item(hasText("Ручной выбор · 6")).assertIsDisplayed()
        item(server("helsinki")).assertIsDisplayed().assertIsEnabled()
    }

    private fun largeCatalog(theme: SurfaceTheme, exercise: () -> Unit) {
        val original = RuntimeEnvironment.getFontScale()
        try {
            RuntimeEnvironment.setFontScale(2f)
            withCatalog(theme) { scenario ->
                scenario.onActivity { check(it.resources.configuration.fontScale == 2f) }
                rule.waitUntil(5_000) {
                    rule.onAllNodesWithText("Серверы · 6", substring = true).fetchSemanticsNodes().isNotEmpty()
                }
                try {
                    exercise()
                } catch (failure: Throwable) {
                    capture(scenario, "narrow_${theme.name}")
                    throw failure
                }
            }
        } finally {
            RuntimeEnvironment.setFontScale(original)
            check(RuntimeEnvironment.getFontScale() == original)
        }
    }

    private fun server(city: String) = hasText("$city.example", substring = true) and isSelectable()

    private val list get() = rule.onNode(SemanticsMatcher.keyIsDefined(SemanticsActions.ScrollToIndex))

    private fun item(matcher: SemanticsMatcher): SemanticsNodeInteraction {
        if (rule.onAllNodes(matcher).fetchSemanticsNodes().isEmpty()) list.performScrollToNode(matcher)
        val item = rule.onAllNodes(matcher).onFirst()
        if (hasAnyAncestor(SemanticsMatcher.keyIsDefined(SemanticsActions.ScrollBy)).matches(item.fetchSemanticsNode())) {
            item.performScrollTo()
        }
        return item
    }

    private fun action(label: String, icon: Boolean = false): SemanticsNodeInteraction {
        val name = if (icon) hasContentDescription(label) else hasText(label)
        val control = item(name and hasClickAction()).assertIsEnabled().assertIsDisplayed()
        val node = control.fetchSemanticsNode()
        val bounds = node.boundsInRoot
        check(bounds.width >= node.size.width - 1 && bounds.height >= node.size.height - 1) {
            "$label clipped to $bounds, expected ${node.size}"
        }
        val minTouch = with(rule.density) { 48.dp.toPx() } - 1
        check(node.touchBoundsInRoot.run { width >= minTouch && height >= minTouch }) {
            "$label touch target ${node.touchBoundsInRoot}"
        }
        if (!icon) control.performSemanticsAction(SemanticsActions.GetTextLayoutResult) { read ->
            val layouts = mutableListOf<TextLayoutResult>()
            val fetched = read(layouts)
            if (isSelectable().matches(node) && label in setOf("Серверы", "Подписки", "Главная")) {
                check(layouts.isNotEmpty() && layouts.all { it.lineCount == 1 })
            }
            // Compose may report the whole dock as paragraph width for a centered label.
            // Compare the laid-out lines with the actual text box, including truncation.
            check(fetched && layouts.isNotEmpty() && layouts.all { text ->
                !text.didOverflowHeight && text.lineCount > 0 &&
                    text.getLineEnd(text.lineCount - 1) == text.layoutInput.text.length &&
                    (0 until text.lineCount).all { line ->
                        !text.isLineEllipsized(line) &&
                            text.getLineRight(line) - text.getLineLeft(line) <= text.size.width + 1f
                    }
            }) {
                "$label layout fetched=$fetched, " + layouts.joinToString { result ->
                    "size=${result.size}, lines=${result.lineCount}, " +
                        "width=${result.multiParagraph.width}, height=${result.multiParagraph.height}, " +
                        "overflow=${result.didOverflowWidth}/${result.didOverflowHeight}"
                }
            }
        }
        return control
    }

    private fun catalog(theme: SurfaceTheme, suffix: String) = withCatalog(theme) { scenario ->
        fun tab(label: String) = rule.onNode(hasText(label) and hasClickAction())
        fun backToHome() {
            scenario.onActivity { it.onBackPressedDispatcher.onBackPressed() }
            rule.onNodeWithText("Только Xray").assertIsDisplayed().assertIsSelected()
        }
        tab("Подписки").assertIsEnabled().performClick()
        rule.waitUntil(5_000) {
            rule.onAllNodesWithText("Основная", substring = true).fetchSemanticsNodes().isNotEmpty()
        }
        rule.onNodeWithText("Основная", substring = true).assertIsDisplayed()
        rule.onNodeWithText("1 · first.example").assertIsDisplayed()
        capture(scenario, "catalog_subscriptions_$suffix")
        backToHome()

        tab("Серверы").assertIsEnabled().performClick()
        val rome = server("rome")
        val amsterdam = server("amsterdam")
        rule.onNode(rome).assertIsDisplayed().assertIsSelected()
        capture(scenario, "catalog_servers_$suffix")

        list.performScrollToNode(amsterdam)
        rule.onNode(amsterdam).assertIsDisplayed().assertIsNotSelected().performClick()
        rule.onNode(amsterdam).assertIsSelected()
        backToHome()
        tab("Серверы").performClick()
        list.performScrollToNode(amsterdam)
        rule.onNode(amsterdam).assertIsDisplayed().assertIsSelected()
    }

    private fun withCatalog(theme: SurfaceTheme, exercise: (ActivityScenario<XrayActivity>) -> Unit) {
        val app = RuntimeEnvironment.getApplication()
        val intent = catalogIntent(app, theme)
        val fixture = object : Application.ActivityLifecycleCallbacks {
            override fun onActivityPreCreated(activity: Activity, state: Bundle?) {
                if (activity is XrayActivity) installHubFixture(activity)
            }
            override fun onActivityCreated(activity: Activity, state: Bundle?) = Unit
            override fun onActivityStarted(activity: Activity) = Unit
            override fun onActivityResumed(activity: Activity) = Unit
            override fun onActivityPaused(activity: Activity) = Unit
            override fun onActivityStopped(activity: Activity) = Unit
            override fun onActivitySaveInstanceState(activity: Activity, state: Bundle) = Unit
            override fun onActivityDestroyed(activity: Activity) = Unit
        }
        app.registerActivityLifecycleCallbacks(fixture)
        try {
            ActivityScenario.launch<XrayActivity>(intent).use(exercise)
        } finally {
            app.unregisterActivityLifecycleCallbacks(fixture)
        }
    }

    // Use the app's Material colors and the same appearance extras as SettingsScreen.
    private fun catalogIntent(app: Application, theme: SurfaceTheme): Intent {
        val host = Robolectric.buildActivity(ComponentActivity::class.java).setup()
        try {
            lateinit var intent: Intent
            host.get().setContent {
                VelaMirelTheme(theme, VelaAccentPreset.CYAN_PRISM) {
                    intent = xrayImportIntent(app, MaterialTheme.colorScheme, LocalVelaPalette.current.isLight, largeFont = false)
                }
            }
            rule.waitForIdle()
            return intent
        } finally {
            host.pause().stop().destroy()
        }
    }

    private fun capture(scenario: ActivityScenario<XrayActivity>, name: String) {
        rule.waitForIdle()
        val out = File(checkNotNull(System.getProperty("vela.screens"))).apply { mkdirs() }
        lateinit var bitmap: Bitmap
        scenario.onActivity {
            val view = it.window.decorView
            bitmap = Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888)
            view.draw(Canvas(bitmap))
        }
        File(out, "$name.png").outputStream().use { check(bitmap.compress(Bitmap.CompressFormat.PNG, 100, it)) }
    }
}
