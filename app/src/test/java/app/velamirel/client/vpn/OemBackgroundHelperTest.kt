package app.velamirel.client.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OemBackgroundHelperTest {
    @Test fun temporaryHyperOsReadingIsNotSavedAsALostExemption() {
        val granted = AndroidChecks(true, true, false)
        val first = granted.duringConfirmation(hyperOs = true, confirmed = false)
        assertTrue(first.access(0, false).confirmingBattery)
        val later = granted.copy(battery = false)
        assertFalse(later.access(first.observedFlags(), true).batteryChanged)
        assertFalse(later.access(2, true).batteryChanged)
        val stable = granted.duringConfirmation(hyperOs = true, confirmed = true)
        assertTrue(later.access(stable.observedFlags(), true).batteryChanged)
        assertFalse(granted.duringConfirmation(hyperOs = false, confirmed = false).confirmingBattery)
        assertFalse(later.duringConfirmation(hyperOs = true, confirmed = false).confirmingBattery)
    }


    @Test fun backgroundRestrictionDoesNotCancelTheBatteryExemptionOrDismissal() {
        val earlier = AndroidChecks(notifications = true, battery = true, restricted = false)
        val restricted = earlier.copy(restricted = true).access(earlier.observedFlags(), batteryReviewed = true)
        assertTrue(restricted.backgroundChanged)
        assertFalse(restricted.batteryChanged)
        assertFalse(restricted.notificationsChanged)
        assertTrue(OemBackgroundHelper.shouldShowPermissionsOnboarding(false, true, true, backgroundRestricted = true))
        assertFalse(OemBackgroundHelper.shouldShowPermissionsOnboarding(true, true, true, backgroundRestricted = true))
    }

    @Test fun failedReadsAreNotReportedAsLossOfAccess() {
        val previous = AndroidChecks(true, true, false).observedFlags()
        val unknown = AndroidChecks(null, null, null).access(previous, batteryReviewed = true)
        assertTrue(unknown.batteryUnavailable)
        assertTrue(unknown.notificationsUnavailable)
        assertFalse(unknown.batteryChanged)
        assertFalse(unknown.notificationsChanged)
        assertFalse(unknown.backgroundChanged)
        assertTrue(unknown.batteryReviewed)
    }

    @Test fun onlyExplicitChangesToPreviouslyConfirmedChecksAreReported() {
        val blocked = AndroidChecks(false, false, true)
        assertEquals(0, blocked.observedFlags())
        assertFalse(blocked.access(0, batteryReviewed = true).batteryChanged)
        val history = AndroidChecks(null, true, null).observedFlags() or AndroidChecks(true, null, null).observedFlags()
        val current = blocked.access(history, batteryReviewed = true)
        assertTrue(current.batteryChanged)
        assertTrue(current.notificationsChanged)
        assertFalse(current.backgroundChanged)
        assertFalse(AndroidChecks(true, true, false).access(history, batteryReviewed = true).batteryChanged)
    }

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
    fun hiddenBatteryBannerDoesNotChangeThePermissionCheck() {
        val androidExemption = false
        assertFalse(
            OemBackgroundHelper.shouldShowBatteryBanner(
                ignoringBatteryOptimizations = androidExemption,
                bannerAcknowledged = true,
                anyEngineRunning = true,
            )
        )
        assertFalse(OemBackgroundHelper.areSystemPermissionsReady(true, androidExemption))
    }

    @Test
    fun shouldShowPermissionsOnboardingCases() {
        // Fresh install or cleared data
        assertTrue(
            OemBackgroundHelper.shouldShowPermissionsOnboarding(
                onboardingCompleted = false,
                notificationsGranted = false,
                batteryUnrestricted = false,
            )
        )
        // Partial setup still prompts onboarding until completed
        assertTrue(
            OemBackgroundHelper.shouldShowPermissionsOnboarding(
                onboardingCompleted = false,
                notificationsGranted = true,
                batteryUnrestricted = false,
            )
        )
        // Android-confirmed permissions are ready; OEM autostart is checked manually.
        assertFalse(
            OemBackgroundHelper.shouldShowPermissionsOnboarding(
                onboardingCompleted = false,
                notificationsGranted = true,
                batteryUnrestricted = true,
            )
        )
        // User already completed or dismissed onboarding
        assertFalse(
            OemBackgroundHelper.shouldShowPermissionsOnboarding(
                onboardingCompleted = true,
                notificationsGranted = false,
                batteryUnrestricted = false,
            )
        )
    }

    @Test
    fun oemReviewCanPromptWhenSystemPermissionsAreReady() {
        assertTrue(OemBackgroundHelper.shouldShowPermissionsOnboarding(false, true, true, needsAutostartReview = true))
        assertFalse(OemBackgroundHelper.shouldShowPermissionsOnboarding(true, true, true, needsAutostartReview = true))
        assertFalse(OemBackgroundHelper.shouldShowPermissionsOnboarding(false, true, true, needsAutostartReview = false))
    }

    @Test
    fun grantedNotificationsAloneDoNotCountAsBatteryExemption() {
        assertFalse(OemBackgroundHelper.areSystemPermissionsReady(
            notificationsGranted = true,
            batteryUnrestricted = false,
        ))
        assertTrue(OemBackgroundHelper.areSystemPermissionsReady(
            notificationsGranted = true,
            batteryUnrestricted = true,
        ))
    }

    @Test
    fun xiaomiAutostartDoesNotPointToBatterySettingsAndOtherFamiliesRemainCovered() {
        val xiaomi = OemBackgroundHelper.autostartComponentTargets(OemFamily.XIAOMI_HYPEROS)
        assertEquals(1, xiaomi.size)
        assertEquals("com.miui.securitycenter", xiaomi[0].first)
        assertEquals("com.miui.permcenter.autostart.AutoStartManagementActivity", xiaomi[0].second)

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
