package app.velamirel.xraylab

import org.junit.Assert.*
import org.junit.Test

class RefreshPresentationTest {
    private val feed = SourceRow("a", "feed.example", 4, 100, 1, 0)

    @Test fun previousCatalogIsOnlyPresentedForAnEnabledSourceWithActiveProfiles() {
        val saved = feed.copy(failure = SubscriptionFailure.NETWORK, retryAfter = 900)
        assertTrue(saved.usesSavedCatalog)
        assertFalse(feed.usesSavedCatalog)
        assertFalse(saved.copy(enabled = false).usesSavedCatalog)
        assertFalse(saved.copy(count = 0).usesSavedCatalog)
        assertFalse(saved.copy(host = null).usesSavedCatalog)
        for (reason in listOf(SubscriptionFailure.EXPIRED, SubscriptionFailure.GONE)) {
            val unavailable = saved.copy(failure = reason)
            assertFalse(unavailable.usesSavedCatalog)
            assertNull(unavailable.hubStateLabel)
            assertEquals(R.string.hub_disabled, unavailable.copy(enabled = false).hubStateLabel)
        }
    }

    @Test fun refreshAllSkipsDisabledAndLocalSourcesAndWaitsOnlyForServerLimits() {
        val local = feed.copy(host = null)
        val disabled = feed.copy(enabled = false)
        assertNull(listOf(local, disabled).firstManualRefresh())
        val delayed = feed.copy(serverRetryAfter = 650, retryAfter = 900)
        val other = delayed.copy(id = "b", serverRetryAfter = 500)
        assertEquals(500L, listOf(disabled, local, delayed, other).firstManualRefresh())
        assertEquals(0L, listOf(delayed, feed.copy(retryAfter = 900)).firstManualRefresh())
    }

    @Test fun refreshCountsSourcesEvenWhenNoProfilesWereAdded() {
        assertNull(ManagerNotice(added = 2).refreshTotal)
        assertEquals(3, ManagerNotice(refreshed = 2, failed = 1).refreshTotal)
        assertEquals(1, ManagerNotice(refreshed = 1).refreshTotal)
        assertEquals(1, ManagerNotice(refreshed = 0, failed = 1).refreshTotal)
        assertEquals(0, ManagerNotice(refreshed = 0).refreshTotal)
    }

    @Test fun refreshReasonsBelongOnlyToTheCatalogVersionThatProducedThem() {
        val reasons = mapOf(ImportReason.UNSUPPORTED_TRANSPORT to 12, ImportReason.FINAL_MASK to 1)
        val notice = ManagerNotice(refreshed = 3, skipped = 13, reasons = reasons, refreshVersion = 7L)
        assertEquals(3, notice.refreshTotal)
        assertEquals(reasons, notice.forCatalog(7L)?.reasons)
        assertNull(notice.forCatalog(8L))
    }
}
