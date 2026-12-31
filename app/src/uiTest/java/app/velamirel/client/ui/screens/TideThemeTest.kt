package app.velamirel.client.ui.screens

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.ui.SurfaceTheme
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class TideThemeTest {
    @Test fun daylightRemembersTheMostRecentlySelectedDarkTheme() {
        val app = RuntimeEnvironment.getApplication()
        val fixture = app.getSharedPreferences("tide_theme_test", Context.MODE_PRIVATE)
        val context = object : ContextWrapper(app) {
            override fun getApplicationContext(): Context = this
            override fun getSharedPreferences(name: String, mode: Int): SharedPreferences = fixture
        }
        val store = VelaSettingsStore
        val before = store.state.value.surfaceTheme
        try {
            for (dark in listOf(SurfaceTheme.OBSIDIAN, SurfaceTheme.AMOLED)) {
                store.setSurfaceTheme(context, dark)
                assertEquals(dark, store.lastDarkTheme(context))
                repeat(2) {
                    store.setSurfaceTheme(context, SurfaceTheme.DAYLIGHT)
                    assertEquals(SurfaceTheme.DAYLIGHT, store.state.value.surfaceTheme)
                    assertEquals(SurfaceTheme.DAYLIGHT, store.readPreferences(fixture).surfaceTheme)
                    assertEquals(dark, store.lastDarkTheme(context))
                }
                store.setSurfaceTheme(context, store.lastDarkTheme(context))
                assertEquals(dark, store.state.value.surfaceTheme)
                assertEquals(dark, store.readPreferences(fixture).surfaceTheme)
            }
        } finally {
            store.setSurfaceTheme(context, before)
            fixture.edit().clear().apply()
        }
    }
}
