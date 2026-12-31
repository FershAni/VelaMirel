package app.velamirel.client.ui.screens

import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.activity.ComponentActivity
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.remember
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.unit.dp
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.VelaAccentPreset
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.VelaMirelTheme
import app.velamirel.xraylab.FinderFixture
import app.velamirel.xraylab.xrayImportIntent
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
class FinderUiTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()
    private val fixture = FinderFixture()
    private val entry = hasText("Поиск подписок") and hasClickAction()
    private val checkNetwork = hasText("Подобрать для моей сети") and hasClickAction()
    private val github = hasText("GitHub") and isSelectable()

    private fun show(theme: SurfaceTheme = SurfaceTheme.DAYLIGHT) {
        val activity = rule.activity
        rule.setContent {
            VelaMirelTheme(theme, VelaAccentPreset.CYAN_PRISM) {
                val colors = MaterialTheme.colorScheme
                val light = LocalVelaPalette.current.isLight
                fixture.Render(remember { xrayImportIntent(activity, colors, light, largeFont = false) })
            }
        }
        rule.onNode(entry).assertIsDisplayed().assertIsEnabled().performClick()
        rule.onNodeWithText("Мои").assertIsSelected()
    }

    private fun item(matcher: SemanticsMatcher): SemanticsNodeInteraction {
        if (rule.onAllNodes(matcher).fetchSemanticsNodes().isEmpty()) {
            rule.onNodeWithTag("finder_list").performScrollToNode(matcher)
        }
        return rule.onNode(matcher).performScrollTo().assertIsDisplayed()
    }

    private fun tap(matcher: SemanticsMatcher) {
        val target = item(matcher).assertIsEnabled()
        val node = target.fetchSemanticsNode()
        val visible = node.boundsInRoot
        check(visible.width >= node.size.width - 1 && visible.height >= node.size.height - 1) {
            "$matcher clipped to $visible, expected ${node.size}"
        }
        val bounds = node.touchBoundsInRoot
        val minimum = with(rule.density) { 48.dp.toPx() } - 1
        check(bounds.width >= minimum && bounds.height >= minimum) { "$matcher touch bounds $bounds" }
        target.performClick()
    }

    private fun openGithub() {
        tap(github)
        rule.onNode(github).assertIsSelected()
        item(hasTestTag("finder-public-query")).performTextReplacement("Vela demo")
        rule.runOnIdle { assertEquals("Vela demo", fixture.publicQuery) }
    }

    private fun capture(theme: SurfaceTheme, name: String) {
        show(theme)
        rule.onNodeWithText("Wi-Fi").assertIsDisplayed()
        rule.onNodeWithTag("finder-mine-query").assertIsDisplayed()
        rule.onNode(checkNetwork).assertIsDisplayed().assertIsEnabled()
        val bitmap = rule.runOnIdle {
            val dialog = checkNotNull(ShadowDialog.getLatestDialog())
            val view = checkNotNull(dialog.window).decorView
            Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888).apply { view.draw(Canvas(this)) }
        }
        val out = File(checkNotNull(System.getProperty("vela.screens"))).apply { mkdirs() }
        File(out, "$name.png").outputStream().use { check(bitmap.compress(Bitmap.CompressFormat.PNG, 100, it)) }
    }

    @Test fun daylightFinder() = capture(SurfaceTheme.DAYLIGHT, "finder_day")
    @Test fun nightFinder() = capture(SurfaceTheme.OCEAN, "finder_night")

    @Test
    @Config(qualifiers = "ru-rRU-w320dp-h640dp-port-xhdpi")
    fun largeTextKeepsBothSearchesAndExplicitConfirmationReachable() {
        val original = RuntimeEnvironment.getFontScale()
        try {
            RuntimeEnvironment.setFontScale(2f)
            check(rule.activity.resources.configuration.fontScale == 2f)
            show()
            item(hasTestTag("finder-mine-query")).performTextReplacement("berlin")
            rule.runOnIdle {
                assertEquals("berlin", fixture.query)
                assertEquals(0, fixture.checks)
            }
            tap(checkNetwork)
            rule.runOnIdle { assertEquals(1, fixture.checks) }
            item(github).assertIsNotEnabled()
            tap(hasText("Отменить") and hasClickAction())
            openGithub()
            tap(hasTestTag("finder-public-search"))
            tap(hasText("demo/vela-list") and hasClickAction())
            tap(hasText("Северная Европа") and hasClickAction())
            item(hasTestTag("finder-public-add")).assertIsEnabled()
            rule.runOnIdle { assertEquals(0, fixture.additions) }
            tap(hasTestTag("finder-public-add"))
            rule.runOnIdle { assertEquals(1, fixture.additions) }
            rule.runOnIdle { fixture.block() }
            item(hasTestTag("finder-public-add")).assertIsNotEnabled()
            item(checkNetwork).assertIsNotEnabled()
            tap(hasContentDescription("Закрыть"))
            rule.onNode(entry).assertIsDisplayed()
            rule.runOnIdle { fixture.enabled = false }
            rule.onNode(entry).assertIsNotEnabled()
        } finally {
            RuntimeEnvironment.setFontScale(original)
            check(RuntimeEnvironment.getFontScale() == original)
        }
    }

    @Test fun blockedNetworkLeavesLocalInputAvailableButDisablesBothNetworkActions() {
        fixture.block()
        show(SurfaceTheme.OCEAN)
        item(hasTestTag("finder-mine-query")).performTextReplacement("paris")
        item(checkNetwork).assertIsNotEnabled()
        item(hasText("Выбрать") and hasClickAction()).assertIsNotEnabled()
        openGithub()
        item(hasTestTag("finder-public-search")).assertIsNotEnabled()
        item(hasTestTag("finder-public-query")).performClick().performImeAction()
        rule.runOnIdle {
            assertFalse(fixture.searched)
            assertEquals(0, fixture.checks)
            assertEquals(0, fixture.additions)
        }
    }
}
