package app.velamirel.client.ui.screens

import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.VelaAccentPreset
import app.velamirel.client.ui.mirrly.VelaMirelTheme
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
class TideModePickerTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()
    private val current = mutableStateOf(ModeChoice.DPI)
    private val requested = mutableListOf<ModeChoice>()

    private fun launch(theme: SurfaceTheme, fontScale: Float = 1f, accept: Boolean = true) {
        rule.setContent {
            val density = Density(LocalDensity.current.density, fontScale)
            CompositionLocalProvider(LocalDensity provides density) {
                VelaMirelTheme(theme, VelaAccentPreset.CYAN_PRISM) {
                    TideModePicker(selected = current.value, onSelect = {
                        requested += it
                        if (accept) current.value = it
                    })
                }
            }
        }
    }

    private fun open() = rule.onNodeWithTag("tide_mode_open")
        .assertHasClickAction().assertIsEnabled().assertHeightIsAtLeast(48.dp).performClick()

    private fun row(key: String) = rule.onNodeWithTag("tide_select_$key")
        .performScrollTo().assertIsDisplayed().assertHasClickAction().assertIsEnabled()
        .assertHeightIsAtLeast(48.dp)

    private fun back() = rule.onNodeWithTag("tide_mode_back")
        .performScrollTo().assertIsDisplayed().assertHasClickAction().performClick()

    @Test fun fiveEntriesDispatchSixDistinctModesAndPreserveTheExplicitHybridPair() {
        launch(SurfaceTheme.OCEAN)
        val path = listOf(
            ModeChoice.AWG, ModeChoice.MASQUE, ModeChoice.XRAY,
            ModeChoice.WARP, ModeChoice.MIXED, ModeChoice.DPI,
        )
        path.forEachIndexed { index, next ->
            open()
            rule.onNodeWithTag("tide_select_warp").assertDoesNotExist()
            rule.onNodeWithTag("tide_select_mixed").assertDoesNotExist()
            if (next == ModeChoice.WARP || next == ModeChoice.MIXED) {
                row("hybrid").performClick()
                rule.onNodeWithTag("tide_select_xray").assertDoesNotExist()
                if (next == ModeChoice.MIXED) row("warp").assertIsSelected()
            }
            rule.runOnIdle { assertEquals(path.take(index), requested) }
            row(next.name.lowercase()).assertIsNotSelected().performClick()
            rule.onNodeWithTag("tide_mode_back").assertDoesNotExist()
            rule.runOnIdle { assertEquals(path.take(index + 1), requested) }
        }
        open()
        row("dpi").assertIsSelected().performClick()
        rule.onNodeWithTag("tide_mode_back").assertDoesNotExist()
        rule.runOnIdle { assertEquals(path, requested) }
    }

    @Test
    @Config(qualifiers = "en-rUS-w320dp-h640dp-port-xhdpi")
    fun largeTextBackAndReselectLeaveTheCurrentHybridUntouched() {
        current.value = ModeChoice.MIXED
        launch(SurfaceTheme.DAYLIGHT, fontScale = 2f)
        open()
        row("hybrid").assertIsSelected().performClick()
        row("mixed").assertIsSelected()
        row("warp").assertIsNotSelected()
        back()
        row("hybrid").assertIsSelected()
        back()
        rule.onNodeWithTag("tide_mode_back").assertDoesNotExist()
        open()
        row("hybrid").performClick()
        row("mixed").assertIsSelected().performClick()
        rule.onNodeWithTag("tide_mode_back").assertDoesNotExist()
        rule.runOnIdle { assertEquals(emptyList<ModeChoice>(), requested) }
    }

    @Test fun pendingConfirmationDoesNotChangeTheSelectionUntilTheOwnerAccepts() {
        launch(SurfaceTheme.DAYLIGHT, accept = false)
        open()
        row("xray").performClick()
        open()
        row("dpi").assertIsSelected()
        row("xray").assertIsNotSelected()
        rule.runOnIdle {
            assertEquals(listOf(ModeChoice.XRAY), requested)
            current.value = ModeChoice.XRAY
        }
        row("xray").assertIsSelected()
        row("dpi").assertIsNotSelected()
    }
}
