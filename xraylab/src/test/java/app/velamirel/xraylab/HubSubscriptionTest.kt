package app.velamirel.xraylab

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class HubSubscriptionTest {
    private val source = SourceRow("demo", "feed.example", 3, 0, 0, 0)

    @Test fun missingOrZeroLimitDoesNotInventUsage() {
        assertNull(source.usageFraction())
        assertNull(source.copy(usedBytes = 1L, limitBytes = 0L).usageFraction())
        assertNull(source.copy(limitBytes = 45L).usageFraction())
    }

    @Test fun progressIsBoundedEvenAfterLimit() {
        assertEquals(.368f, source.copy(usedBytes = 18_400_000_000L, limitBytes = 50_000_000_000L).usageFraction()!!, .0001f)
        assertEquals(1f, source.copy(usedBytes = Long.MAX_VALUE, limitBytes = 1L).usageFraction()!!, 0f)
    }

    @Test fun revokedOrExpiredSourcesCannotPromiseTimeRemaining() {
        val today = 1_800_000_000_000L
        val saved = source.copy(expiresAt = today + 3 * 86_400_000L)
        assertNull(saved.copy(failure = SubscriptionFailure.GONE).daysLeft(today))
        assertNull(saved.copy(failure = SubscriptionFailure.EXPIRED).daysLeft(today))
        assertEquals(3L, saved.copy(failure = SubscriptionFailure.NETWORK).daysLeft(today))
    }

    @Test fun expirationDoesNotHideTheLastPartialDay() {
        val today = 1_800_000_000_000L
        assertNull(source.daysLeft(today))
        assertNull(source.copy(expiresAt = today).daysLeft(today))
        assertEquals(1L, source.copy(expiresAt = today + 1).daysLeft(today))
        assertEquals(17L, source.copy(expiresAt = today + 17 * 86_400_000L).daysLeft(today))
    }
}
