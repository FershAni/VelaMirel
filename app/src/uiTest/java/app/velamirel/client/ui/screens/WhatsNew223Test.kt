package app.velamirel.client.ui.screens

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
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35])
class WhatsNew223Test {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()

    @Test
    @Config(qualifiers = "ru-rRU-w320dp-h720dp-port-xhdpi")
    fun russianDarkSheet() = checkSheet(SurfaceTheme.OCEAN, R.string.whats_new_got_it)

    @Test
    @Config(qualifiers = "en-rUS-w320dp-h720dp-port-xhdpi")
    fun englishLightSheet() = checkSheet(SurfaceTheme.DAYLIGHT, R.string.action_close)

    private fun checkSheet(theme: SurfaceTheme, closeLabel: Int) {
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
        assertTrue(title.contains("1.1.1"))
        rule.onNodeWithText(title).assertIsDisplayed()
        val subtitle = label(R.string.whats_new_subtitle)
        assertTrue(subtitle.contains("1.1.0"))
        val about = "${label(SettingsSection.ABOUT.titleRes)} ›"
        val appearance = "${label(SettingsSection.SYSTEM_APPEARANCE.titleRes)} ›"
        val toggle = label(R.string.tuning_show_whats_new)
        val expected = listOf(
            subtitle,
            label(R.string.whats_new_updates_title), label(R.string.whats_new_updates_desc),
            label(R.string.whats_new_downloads_title), label(R.string.whats_new_downloads_desc),
            label(R.string.apk_check_title), label(R.string.whats_new_apk_check_desc), about,
            label(R.string.whats_new_xray_title), label(R.string.whats_new_xray_desc),
            label(R.string.whats_new_appearance_title), label(R.string.whats_new_appearance_desc), appearance,
            label(R.string.whats_new_tablet_title), label(R.string.whats_new_tablet_desc),
            label(R.string.whats_new_discord_title), label(R.string.whats_new_discord_desc),
            label(R.string.whats_new_interface_title), label(R.string.whats_new_interface_desc),
            toggle,
        )
        val scroll = SemanticsMatcher.keyIsDefined(SemanticsActions.ScrollBy)
        val scrollText = hasAnyAncestor(scroll) and SemanticsMatcher.keyIsDefined(SemanticsProperties.Text)
        val actual = rule.onAllNodes(scrollText).fetchSemanticsNodes().flatMap { node ->
            node.config[SemanticsProperties.Text].map { it.text }
        }
        assertEquals(expected, actual)
        for (text in expected) {
            val row = rule.onNodeWithText(text).performScrollTo().assertIsDisplayed()
            when (text) {
                about, appearance -> row.performClick()
                toggle -> row.assertIsOn().performClick().assertIsOff()
            }
        }
        rule.runOnIdle { assertEquals(listOf(SettingsSection.ABOUT, SettingsSection.SYSTEM_APPEARANCE), opened) }
        rule.onNodeWithText(label(closeLabel)).assertIsDisplayed().performClick()
        rule.onNodeWithText(title).assertDoesNotExist()
    }
}
