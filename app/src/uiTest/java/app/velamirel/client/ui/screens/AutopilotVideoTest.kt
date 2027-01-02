package app.velamirel.client.ui.screens

import android.os.SystemClock
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.Density
import app.velamirel.client.R
import app.velamirel.client.core.AutopilotStatusSnapshot
import app.velamirel.client.core.VideoTcpObservation
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.mirrly.VelaMirelTheme
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "ru-rRU-w320dp-h640dp-port-mdpi")
class AutopilotVideoTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()

    @Test fun narrowRussianScreen() = checkObservation(SurfaceTheme.DAYLIGHT, 2f)

    @Test @Config(qualifiers = "en-rUS-w960dp-h540dp-land-television-mdpi")
    fun englishTv() = checkObservation(SurfaceTheme.OCEAN, 1f)

    private fun checkObservation(theme: SurfaceTheme, scale: Float) {
        val state = mutableStateOf(AutopilotStatusSnapshot(state = "active"))
        rule.setContent {
            CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, scale)) {
                VelaMirelTheme(theme, VelaTuningSettings().accentPreset) {
                    Column(Modifier.verticalScroll(rememberScrollState())) { VideoTcpEvidence(state.value) }
                }
            }
        }
        val activity = rule.activity
        val pending = activity.getString(R.string.diag_video_pending)
        val historical = activity.getString(R.string.diag_video_seen)
        val volume = activity.getString(R.string.diag_video_mib, 2.5)
        val summary = activity.getString(R.string.diag_video_window, volume, 8, 320L)
        val gap = activity.getString(R.string.diag_video_gap, 4)
        val disclaimer = activity.getString(R.string.diag_video_unverified)
        rule.onNodeWithText(pending).assertIsDisplayed()
        rule.runOnIdle {
            val recent = VideoTcpObservation(2_621_440, 8, 4, 320, SystemClock.elapsedRealtime())
            state.value = state.value.copy(videoTcpSeen = true, videoObservation = recent)
        }
        rule.onNodeWithText(listOf(summary, gap, disclaimer).joinToString("\n")).performScrollTo().assertIsDisplayed()
        rule.mainClock.advanceTimeBy(6_100L)
        rule.onNodeWithText(historical).assertIsDisplayed()
        rule.onNodeWithText(summary, substring = true).assertDoesNotExist()
        rule.runOnIdle {
            val resumed = VideoTcpObservation(2_621_440, 8, 0, 320, SystemClock.elapsedRealtime())
            state.value = state.value.copy(videoObservation = resumed)
        }
        rule.onNodeWithText("$summary\n$disclaimer").performScrollTo().assertIsDisplayed()
        rule.runOnIdle { state.value = AutopilotStatusSnapshot(state = "active") }
        rule.onNodeWithText(pending).assertIsDisplayed()
        rule.onNodeWithText(summary, substring = true).assertDoesNotExist()
    }
}
