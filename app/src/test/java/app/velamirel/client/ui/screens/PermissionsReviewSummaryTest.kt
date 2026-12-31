package app.velamirel.client.ui.screens

import app.velamirel.client.R
import app.velamirel.client.vpn.BackgroundAccess
import org.junit.Assert.assertEquals
import org.junit.Test

class PermissionsReviewSummaryTest {
    @Test fun firstHyperOsReadingNeedsConfirmationEvenWithBothManualChecks() {
        assertEquals(
            R.string.power211_checking,
            permissionsReviewSummary(
                notificationsGranted = true, batteryUnrestricted = true, needsOemReview = true,
                autostartReviewed = true, backgroundAccess = BackgroundAccess(
                    confirmingBattery = true, batteryReviewed = true,
                ),
            ),
        )
    }

    @Test
    fun androidRestrictionOverridesManualBatteryReview() {
        val access = BackgroundAccess(restricted = true, batteryReviewed = true)
        assertEquals(
            R.string.power211_restricted,
            permissionsReviewSummary(true, true, true, true, backgroundAccess = access),
        )
        assertEquals(
            R.string.onboarding_perm_needed,
            permissionsReviewSummary(false, true, true, true, backgroundAccess = access),
        )
    }

    @Test
    fun unavailableCheckDoesNotShowDenialOrSuccess() {
        for (access in listOf(
            BackgroundAccess(batteryUnavailable = true),
            BackgroundAccess(notificationsUnavailable = true),
            BackgroundAccess(restrictionUnavailable = true),
        )) {
            assertEquals(
                R.string.power211_unknown,
                permissionsReviewSummary(
                    notificationsGranted = !access.notificationsUnavailable,
                    batteryUnrestricted = !access.batteryUnavailable,
                    needsOemReview = true,
                    autostartReviewed = true,
                    backgroundAccess = access,
                ),
            )
        }
    }

    @Test
    fun hyperOsAutostartReviewDoesNotConfirmOemBattery() {
        assertEquals(
            R.string.onboarding_perm_battery_status,
            permissionsReviewSummary(true, true, true, true, oemBatteryPending = true),
        )
    }

    @Test
    fun unconfirmedAndroidExemptionIsShownSeparatelyFromManualReview() {
        assertEquals(
            R.string.onboarding_perm_battery_status,
            permissionsReviewSummary(true, false, needsOemReview = true, autostartReviewed = true),
        )
        assertEquals(
            R.string.onboarding_perm_check_autostart,
            permissionsReviewSummary(true, false, needsOemReview = true, autostartReviewed = false),
        )
        assertEquals(
            R.string.onboarding_perm_needed,
            permissionsReviewSummary(false, true, needsOemReview = true, autostartReviewed = true),
        )
        assertEquals(
            R.string.onboarding_perm_reviewed_badge,
            permissionsReviewSummary(true, true, needsOemReview = true, autostartReviewed = true),
        )
    }
}
