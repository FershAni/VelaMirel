package app.velamirel.client.ui.screens

import android.content.ComponentName
import android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_DEFAULT
import android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_DISABLED
import android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_ENABLED
import android.content.pm.PackageManager.DONT_KILL_APP
import android.content.pm.ShortcutManager
import android.graphics.drawable.Icon
import app.velamirel.client.R
import app.velamirel.client.ui.MainActivity
import app.velamirel.client.ui.VelaAppearance
import app.velamirel.client.ui.changeLauncherIcon
import app.velamirel.client.ui.currentLauncherClassic
import app.velamirel.client.ui.requestHomeShortcut
import app.velamirel.client.ui.updatePinnedHomeIcon
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.util.ReflectionHelpers

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [24, 35])
class Launcher219Test {
    private val context = RuntimeEnvironment.getApplication()
    private val pm = context.packageManager
    private val pkg = context.packageName
    private val modern = ComponentName(pkg, "$pkg.ui.VelaLauncher")
    private val classic = ComponentName(pkg, "$pkg.ui.VelaClassicLauncher")
    private val original = listOf(modern, classic).associateWith(pm::getComponentEnabledSetting)
    private val appearance = VelaAppearance(context)
    private val originalTheme = appearance.classic

    @After fun restore() {
        original.forEach { (component, state) ->
            pm.setComponentEnabledSetting(component, state, DONT_KILL_APP)
        }
        appearance.setClassic(originalTheme)
    }

    private fun assertAliases(modernState: Int, classicState: Int) {
        assertEquals("VelaLauncher", modernState, pm.getComponentEnabledSetting(modern))
        assertEquals("VelaClassicLauncher", classicState, pm.getComponentEnabledSetting(classic))
    }

    @Test fun confirmedIconChangeAndReturnPreserveTheme() = runBlocking {
        appearance.setClassic(true)
        assertTrue(changeLauncherIcon(context, classic = true))
        assertAliases(COMPONENT_ENABLED_STATE_DISABLED, COMPONENT_ENABLED_STATE_ENABLED)
        assertEquals(true, currentLauncherClassic(context))
        assertTrue(VelaAppearance(context).classic)
        assertTrue(changeLauncherIcon(context, classic = false))
        assertAliases(COMPONENT_ENABLED_STATE_DEFAULT, COMPONENT_ENABLED_STATE_DEFAULT)
        assertEquals(false, currentLauncherClassic(context))
        assertTrue(VelaAppearance(context).classic)
    }

    @Test
    @Config(sdk = [24])
    fun explicitChoiceRepairsInterruptedLauncherSwitch() = runBlocking {
        for (state in listOf(COMPONENT_ENABLED_STATE_ENABLED, COMPONENT_ENABLED_STATE_DISABLED)) {
            pm.setComponentEnabledSetting(modern, state, DONT_KILL_APP)
            pm.setComponentEnabledSetting(classic, state, DONT_KILL_APP)
            assertNull(currentLauncherClassic(context))
            assertTrue(changeLauncherIcon(context, classic = true))
            assertAliases(COMPONENT_ENABLED_STATE_DISABLED, COMPONENT_ENABLED_STATE_ENABLED)
            assertEquals(true, currentLauncherClassic(context))
        }
    }

    @Test fun keepsModernLauncherFromManifestDefaults() = checkLauncher(
        COMPONENT_ENABLED_STATE_DEFAULT, COMPONENT_ENABLED_STATE_DEFAULT,
    )

    @Test fun keepsClassicLauncherFromChg218() = checkLauncher(
        COMPONENT_ENABLED_STATE_DISABLED, COMPONENT_ENABLED_STATE_ENABLED,
    )

    @Test
    @Config(sdk = [35])
    fun changingAppearanceDoesNotCreateShortcuts() = runBlocking {
        val manager = requireNotNull(context.getSystemService(ShortcutManager::class.java))
        assertTrue(manager.isRequestPinShortcutSupported)
        for (choice in listOf(true, false)) {
            appearance.setClassic(choice)
            assertEquals(choice, VelaAppearance(context).classic)
            assertAliases(COMPONENT_ENABLED_STATE_DEFAULT, COMPONENT_ENABLED_STATE_DEFAULT)
            assertFalse(updatePinnedHomeIcon(context, classic = !choice))
            assertAliases(COMPONENT_ENABLED_STATE_DEFAULT, COMPONENT_ENABLED_STATE_DEFAULT)
            assertTrue(manager.pinnedShortcuts.isEmpty())
            assertTrue(manager.dynamicShortcuts.isEmpty())
        }
    }

    @Test
    @Config(sdk = [35])
    fun updatesPinnedIconInPlace() = checkLauncher(
        COMPONENT_ENABLED_STATE_DEFAULT, COMPONENT_ENABLED_STATE_DEFAULT, pin = true,
    )

    private fun checkLauncher(modernState: Int, classicState: Int, pin: Boolean = false) = runBlocking {
        pm.setComponentEnabledSetting(modern, modernState, DONT_KILL_APP)
        pm.setComponentEnabledSetting(classic, classicState, DONT_KILL_APP)
        val initial = classicState == COMPONENT_ENABLED_STATE_ENABLED
        var iconClassic = initial
        if (pin) assertTrue(requestHomeShortcut(context, classic = initial))
        for (choice in listOf(initial, !initial, !initial, initial, !initial)) {
            appearance.setClassic(choice)
            assertEquals(choice, VelaAppearance(context).classic)
            assertAliases(modernState, classicState)
            if (pin) assertPinnedIcon(iconClassic)
            iconClassic = !choice
            assertEquals(pin, updatePinnedHomeIcon(context, classic = iconClassic))
            assertEquals(choice, VelaAppearance(context).classic)
            assertAliases(modernState, classicState)
            if (pin) assertPinnedIcon(iconClassic)
        }
    }

    private fun assertPinnedIcon(iconClassic: Boolean) {
        val manager = requireNotNull(context.getSystemService(ShortcutManager::class.java))
        val shortcut = manager.pinnedShortcuts.single()
        assertEquals("vela_home", shortcut.id)
        assertEquals(modern, shortcut.activity)
        assertEquals(ComponentName(context, MainActivity::class.java), shortcut.intent?.component)
        assertEquals(iconClassic, shortcut.extras?.getBoolean("classic", !iconClassic))
        // ShortcutInfo.getIcon() is hidden in the SDK but available in Robolectric.
        val icon = ReflectionHelpers.callInstanceMethod<Icon>(shortcut, "getIcon")
        assertEquals(if (iconClassic) R.mipmap.ic_classic_launcher else R.mipmap.ic_launcher, icon.resId)
    }
}
