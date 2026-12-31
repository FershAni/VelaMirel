package app.velamirel.client.ui.screens

import android.Manifest
import android.app.NotificationManager
import app.velamirel.client.vpn.AndroidChecks
import app.velamirel.client.vpn.OemBackgroundHelper
import app.velamirel.client.vpn.OemFamily
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class Power211Test {
    @Test fun hyperOsActionsNeverOpenEachOthersMenu() {
        val family = OemFamily.XIAOMI_HYPEROS
        val battery = OemBackgroundHelper.buildOemIntents(family, "app.example").single()
        val autostart = OemBackgroundHelper.buildOemAutostartIntents(family, "app.example").single()
        assertTrue(battery.component?.className == "com.miui.powerkeeper.ui.HiddenAppsConfigActivity")
        assertTrue(battery.getStringExtra("package_name") == "app.example")
        assertTrue(autostart.component?.className == "com.miui.permcenter.autostart.AutoStartManagementActivity")
    }

    @Test fun oemNotesAndSystemHistoryRoundTripIndependently() {
        val app = RuntimeEnvironment.getApplication()
        val granted = AndroidChecks(notifications = true, battery = true, restricted = false)
        OemBackgroundHelper.setAutostartReviewed(app, true)
        OemBackgroundHelper.setBatteryReviewed(app, false)
        OemBackgroundHelper.acknowledgeBatteryBanner(app)
        assertFalse(OemBackgroundHelper.recordChecks(app, granted).batteryReviewed)
        OemBackgroundHelper.setBatteryReviewed(app, true)
        OemBackgroundHelper.setAutostartReviewed(app, false)
        val next = app.createConfigurationContext(app.resources.configuration)
        val unavailable = OemBackgroundHelper.recordChecks(next, AndroidChecks(null, null, null))
        assertTrue(unavailable.restrictionUnavailable)
        assertFalse(unavailable.backgroundChanged)
        val current = OemBackgroundHelper.recordChecks(next, AndroidChecks(false, false, true))
        assertTrue(current.batteryReviewed)
        assertTrue(current.batteryChanged)
        assertTrue(current.notificationsChanged)
        assertTrue(current.backgroundChanged)
        assertFalse(OemBackgroundHelper.isAutostartReviewed(next))
        assertTrue(OemBackgroundHelper.isBannerAcknowledged(next))
        OemBackgroundHelper.setBatteryReviewed(next, false)
        assertFalse(OemBackgroundHelper.recordChecks(app, granted).batteryReviewed)
    }

    @Test fun permissionDoesNotOverrideBlockedAppNotifications() {
        val app = RuntimeEnvironment.getApplication()
        val manager = checkNotNull(app.getSystemService(NotificationManager::class.java))
        shadowOf(app).grantPermissions(Manifest.permission.POST_NOTIFICATIONS)
        shadowOf(manager).setNotificationsEnabled(false)
        assertFalse(OemBackgroundHelper.isNotificationPermissionGranted(app))
        shadowOf(manager).setNotificationsEnabled(true)
        assertTrue(OemBackgroundHelper.isNotificationPermissionGranted(app))
        shadowOf(app).denyPermissions(Manifest.permission.POST_NOTIFICATIONS)
        assertFalse(OemBackgroundHelper.isNotificationPermissionGranted(app))
    }
}
