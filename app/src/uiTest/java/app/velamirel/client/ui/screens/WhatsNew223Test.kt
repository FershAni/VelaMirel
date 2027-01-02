package app.velamirel.client.ui.screens

import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.activity.ComponentActivity
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import app.velamirel.client.BuildConfig
import app.velamirel.client.R
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.mirrly.VelaMirelTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowDialog
import java.io.File

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35])
class WhatsNew223Test {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()

    @Test
    fun upgradeFrom114ShowsNewsOnceWhenEnabled() {
        val current = BuildConfig.VERSION_CODE
        assertEquals(17, current)
        assertTrue(updateIsDue(baseline = 15, lastSeen = 15, current = current, enabled = true))
        assertTrue(updateIsDue(baseline = 16, lastSeen = 16, current = current, enabled = true))
        assertFalse(updateIsDue(baseline = 16, lastSeen = 16, current = current, enabled = false))
        assertFalse(updateIsDue(baseline = 16, lastSeen = current, current = current, enabled = true))
        assertFalse(updateIsDue(baseline = current, lastSeen = 0, current = current, enabled = true))
    }

    @Test
    @Config(qualifiers = "ru-rRU-w320dp-h720dp-port-xhdpi")
    fun russianDarkSheet() = checkSheet(SurfaceTheme.OCEAN, R.string.whats_new_got_it, "news_249_ru")

    @Test
    @Config(qualifiers = "en-rUS-w320dp-h720dp-port-xhdpi")
    fun englishLightSheet() = checkSheet(SurfaceTheme.DAYLIGHT, R.string.action_close, "news_249_en")

    @Test
    @Config(qualifiers = "ru-rRU-w640dp-h300dp-land-mdpi")
    fun compactLandscapeSheet() = checkSheet(SurfaceTheme.OCEAN, R.string.whats_new_got_it, "news_249_landscape")

    @Test
    @Config(qualifiers = "en-rUS-sw600dp-w960dp-h600dp-land-mdpi")
    fun tabletSheet() = checkSheet(SurfaceTheme.DAYLIGHT, R.string.whats_new_got_it, "news_249_tablet")

    private fun checkSheet(theme: SurfaceTheme, closeLabel: Int, captureName: String) {
        val visible = mutableStateOf(true)
        val showOnUpdate = mutableStateOf(true)
        val opened = mutableListOf<SettingsSection>()
        rule.setContent {
            VelaMirelTheme(theme, VelaTuningSettings().accentPreset) {
                WhatsNewSheet(
                    visible = visible.value,
                    showOnUpdate = showOnUpdate.value,
                    onToggleShowOnUpdate = { showOnUpdate.value = it },
                    onOpenSection = { opened.add(it) },
                    onDismiss = { visible.value = false },
                )
            }
        }

        fun label(id: Int) = rule.activity.getString(id)
        val title = rule.activity.getString(R.string.whats_new_title, BuildConfig.VERSION_NAME)
        assertEquals("1.1.5", BuildConfig.VERSION_NAME.removeSuffix("-debug"))
        assertTrue(title.contains(BuildConfig.VERSION_NAME))
        rule.onNodeWithText(title).assertIsDisplayed()
        val subtitle = label(R.string.whats_new_subtitle)
        assertTrue(subtitle.contains("1.1.4"))
        val hybrid = label(R.string.whats_new_hybrid_desc)
        val russian = rule.activity.resources.configuration.locales[0].language == "ru"
        assertTrue(hybrid.contains(if (russian) "с Wi-Fi на LTE" else "from Wi-Fi to LTE"))
        assertTrue(hybrid.contains(if (russian) "иногда зависает" else "can still get stuck"))
        val about = "${label(SettingsSection.ABOUT.titleRes)} ›"
        val toggle = label(R.string.tuning_show_whats_new)
        val expected = listOf(
            subtitle,
            label(R.string.whats_new_video_title), label(R.string.whats_new_video_desc),
            label(R.string.whats_new_restore_title), label(R.string.whats_new_restore_desc),
            label(R.string.whats_new_status_title), label(R.string.whats_new_status_desc),
            label(R.string.whats_new_vpn_title), label(R.string.whats_new_vpn_desc),
            label(R.string.whats_new_details_title), label(R.string.whats_new_details_desc), about,
            label(R.string.whats_new_hybrid_title), hybrid,
            toggle,
        )
        val scroll = SemanticsMatcher.keyIsDefined(SemanticsActions.ScrollBy)
        val scrollText = hasAnyAncestor(scroll) and SemanticsMatcher.keyIsDefined(SemanticsProperties.Text)
        val actual = rule.onAllNodes(scrollText).fetchSemanticsNodes().flatMap { node ->
            node.config[SemanticsProperties.Text].map { it.text }
        }
        assertEquals(expected, actual)
        captureDialog(captureName)
        for (text in expected) {
            val row = rule.onNodeWithText(text).performScrollTo().assertIsDisplayed()
            when (text) {
                about -> row.performClick()
                toggle -> row.assertIsOn().performClick().assertIsOff()
            }
        }
        rule.runOnIdle { assertEquals(listOf(SettingsSection.ABOUT), opened) }
        rule.onNodeWithText(label(closeLabel)).assertIsDisplayed().performClick()
        rule.onNodeWithText(title).assertDoesNotExist()
    }

    private fun captureDialog(name: String) {
        val bitmap = rule.runOnIdle {
            val dialog = checkNotNull(ShadowDialog.getLatestDialog())
            val view = checkNotNull(dialog.window).decorView
            Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888).apply { view.draw(Canvas(this)) }
        }
        val out = File(checkNotNull(System.getProperty("vela.screens"))).apply { mkdirs() }
        File(out, "$name.png").outputStream().use { check(bitmap.compress(Bitmap.CompressFormat.PNG, 100, it)) }
    }
}
