package app.velamirel.client.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OemBackgroundHelperTest {

    @Test
    fun classifyXiaomiFamily() {
        val xiaomi = OemBackgroundHelper.classifyOem("Xiaomi", "Redmi")
        assertEquals(OemFamily.XIAOMI_HYPEROS, xiaomi.family)
        assertTrue(xiaomi.aggressiveBgKiller)

        val poco = OemBackgroundHelper.classifyOem("Google", "POCO")
        assertEquals(OemFamily.XIAOMI_HYPEROS, poco.family)
        assertTrue(poco.aggressiveBgKiller)
    }

    @Test
    fun classifySamsungHuaweiOppoVivo() {
        val samsung = OemBackgroundHelper.classifyOem("samsung", "samsung")
        assertEquals(OemFamily.SAMSUNG_ONEUI, samsung.family)
        assertTrue(samsung.aggressiveBgKiller)

        val honor = OemBackgroundHelper.classifyOem("HONOR", "HONOR")
        assertEquals(OemFamily.HUAWEI_HONOR, honor.family)
        assertTrue(honor.aggressiveBgKiller)

        val huawei = OemBackgroundHelper.classifyOem("HUAWEI", "HUAWEI")
        assertEquals(OemFamily.HUAWEI_HONOR, huawei.family)

        val oneplus = OemBackgroundHelper.classifyOem("OnePlus", "OnePlus")
        assertEquals(OemFamily.OPPO_REALME_ONEPLUS, oneplus.family)
        assertTrue(oneplus.aggressiveBgKiller)

        val realme = OemBackgroundHelper.classifyOem("realme", "realme")
        assertEquals(OemFamily.OPPO_REALME_ONEPLUS, realme.family)

        val iqoo = OemBackgroundHelper.classifyOem("vivo", "iQOO")
        assertEquals(OemFamily.VIVO_IQOO, iqoo.family)
        assertTrue(iqoo.aggressiveBgKiller)
    }

    @Test
    fun classifyTranssionAsusMeizuAndGeneric() {
        val tecno = OemBackgroundHelper.classifyOem("TECNO MOBILE LIMITED", "TECNO")
        assertEquals(OemFamily.TRANSSION, tecno.family)
        assertTrue(tecno.aggressiveBgKiller)

        val infinix = OemBackgroundHelper.classifyOem("INFINIX MOBILITY LIMITED", "Infinix")
        assertEquals(OemFamily.TRANSSION, infinix.family)

        val asus = OemBackgroundHelper.classifyOem("asus", "asus")
        assertEquals(OemFamily.ASUS, asus.family)
        assertTrue(asus.aggressiveBgKiller)

        val meizu = OemBackgroundHelper.classifyOem("Meizu", "meizu")
        assertEquals(OemFamily.MEIZU, meizu.family)
        assertTrue(meizu.aggressiveBgKiller)

        val pixel = OemBackgroundHelper.classifyOem("Google", "google")
        assertEquals(OemFamily.GENERIC, pixel.family)
        assertFalse(pixel.aggressiveBgKiller)

        val empty = OemBackgroundHelper.classifyOem(null, null)
        assertEquals(OemFamily.GENERIC, empty.family)
        assertFalse(empty.aggressiveBgKiller)
    }

    @Test
    fun shouldShowBatteryBannerRespectsAcknowledgedStateAndEngineStatus() {
        // Shown only when restricted, not yet acknowledged, and an engine is active
        assertTrue(
            OemBackgroundHelper.shouldShowBatteryBanner(
                ignoringBatteryOptimizations = false,
                bannerAcknowledged = false,
                anyEngineRunning = true,
            )
        )
        // Hidden when Android reports unrestricted
        assertFalse(
            OemBackgroundHelper.shouldShowBatteryBanner(
                ignoringBatteryOptimizations = true,
                bannerAcknowledged = false,
                anyEngineRunning = true,
            )
        )
        // Hidden permanently on HyperOS/MIUI false-negatives once acknowledged
        assertFalse(
            OemBackgroundHelper.shouldShowBatteryBanner(
                ignoringBatteryOptimizations = false,
                bannerAcknowledged = true,
                anyEngineRunning = true,
            )
        )
        // Hidden when nothing is running
        assertFalse(
            OemBackgroundHelper.shouldShowBatteryBanner(
                ignoringBatteryOptimizations = false,
                bannerAcknowledged = false,
                anyEngineRunning = false,
            )
        )
    }

    @Test
    fun shouldShowPermissionsOnboardingCases() {
        // Fresh install or cleared data
        assertTrue(
            OemBackgroundHelper.shouldShowPermissionsOnboarding(
                onboardingCompleted = false,
                notificationsGranted = false,
                batteryUnrestricted = false,
                autostartConfirmed = false,
            )
        )
        // Partial setup still prompts onboarding until completed
        assertTrue(
            OemBackgroundHelper.shouldShowPermissionsOnboarding(
                onboardingCompleted = false,
                notificationsGranted = true,
                batteryUnrestricted = true,
                autostartConfirmed = false,
            )
        )
        // All 3 permissions already granted
        assertFalse(
            OemBackgroundHelper.shouldShowPermissionsOnboarding(
                onboardingCompleted = false,
                notificationsGranted = true,
                batteryUnrestricted = true,
                autostartConfirmed = true,
            )
        )
        // User already completed or dismissed onboarding
        assertFalse(
            OemBackgroundHelper.shouldShowPermissionsOnboarding(
                onboardingCompleted = true,
                notificationsGranted = false,
                batteryUnrestricted = false,
                autostartConfirmed = false,
            )
        )
    }

    @Test
    fun buildOemAutostartIntentsPrioritizesXiaomiAutostartAndCoversAllFamilies() {
        val xiaomi = OemBackgroundHelper.autostartComponentTargets(OemFamily.XIAOMI_HYPEROS)
        assertEquals(2, xiaomi.size)
        assertEquals("com.miui.securitycenter", xiaomi[0].first)
        assertEquals("com.miui.permcenter.autostart.AutoStartManagementActivity", xiaomi[0].second)
        assertEquals("com.miui.powerkeeper", xiaomi[1].first)
        assertEquals("com.miui.powerkeeper.ui.HiddenAppsConfigActivity", xiaomi[1].second)

        val coveredFamilies = listOf(
            OemFamily.SAMSUNG_ONEUI,
            OemFamily.HUAWEI_HONOR,
            OemFamily.OPPO_REALME_ONEPLUS,
            OemFamily.VIVO_IQOO,
            OemFamily.TRANSSION,
            OemFamily.ASUS,
            OemFamily.MEIZU,
        )
        for (family in coveredFamilies) {
            assertTrue(
                "Expected non-empty autostart targets for $family",
                OemBackgroundHelper.autostartComponentTargets(family).isNotEmpty(),
            )
        }
        assertTrue(OemBackgroundHelper.autostartComponentTargets(OemFamily.GENERIC).isEmpty())
    }
}
