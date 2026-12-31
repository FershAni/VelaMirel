package app.velamirel.xraylab

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AutoUiTest {
    @Test fun durationTracksOnlyTheConfirmedGenerationIncludingAHealthyRecheck() {
        fun timer(live: LiveState, stage: AutoStage?, since: Long, now: Long, state: LabState = LabState.RUNNING) =
            verifiedDuration(state, live, stage, since, now)
        assertNull(timer(LiveState.CHECKING, AutoStage.VERIFYING, 0, 800))
        assertNull(timer(LiveState.VERIFIED, AutoStage.CONNECTED, 1_000, 900))
        assertEquals("00:00:00", timer(LiveState.VERIFIED, null, 1_000, 1_500))
        assertEquals("01:01:01", timer(LiveState.VERIFIED, AutoStage.CONNECTED, 1_000, 3_662_999))
        assertEquals("01:01:02", timer(LiveState.CHECKING, AutoStage.VERIFYING, 1_000, 3_663_000))
        assertEquals("25:00:00", timer(LiveState.VERIFIED, null, 1_000, 90_001_000))
        assertNull(timer(LiveState.LIMITED, AutoStage.DEGRADED, 1_000, 5_000))
        assertNull(timer(LiveState.RECONNECTING, null, 1_000, 5_000))
        assertNull(timer(LiveState.VERIFIED, AutoStage.SEARCHING, 1_000, 5_000))
        assertNull(timer(LiveState.VERIFIED, AutoStage.CONNECTED, 1_000, 5_000, LabState.STOPPING))
    }

    @Test fun autoConsentCoversOnlyTheReviewedCatalogRegardlessOfManualFilter() {
        val ticket = AutoConsentTicket(9)
        assertEquals(9L, ticket.approved(true, false, 9L, 400))
        assertNull(ticket.approved(false, false, 9L, 400))
        assertNull(ticket.approved(true, true, 9L, 400))
        assertNull(ticket.approved(true, false, 10L, 400))
        assertNull(ticket.approved(true, false, 9L, 0))
    }

    @Test fun staleConnectedDoesNotWinAgainstStopNetworkLossOrNewAttempt() {
        for (stage in AutoStage.entries) {
            for (state in LabState.entries) {
                for (live in LiveState.entries) {
                    val displayed = stage.visibleStage(state, live)
                    assertEquals(
                        state == LabState.RUNNING && live == LiveState.VERIFIED && stage == AutoStage.CONNECTED,
                        displayed == AutoStage.CONNECTED,
                    )
                    if (state == LabState.STOPPING || state == LabState.IDLE) assertNull(displayed)
                }
            }
        }
        assertEquals(AutoStage.EXHAUSTED, AutoStage.EXHAUSTED.visibleStage(LabState.ERROR, LiveState.IDLE))
        assertNull(AutoStage.SEARCHING.visibleStage(LabState.ERROR, LiveState.IDLE))
    }

    @Test fun restorationRequiresComparableVerifiedSamples() {
        assertTrue(AutoStage.CONNECTED.showsRestoration(0, 2, 2, 0))
        assertFalse(AutoStage.CONNECTED.showsRestoration(null, 2, 2, 0))
        assertFalse(AutoStage.CONNECTED.showsRestoration(2, 2, 0, 0))
        assertFalse(AutoStage.CONNECTED.showsRestoration(1, 2, 1, 1))
        assertFalse(AutoStage.CONNECTED.showsRestoration(0, 1, 1, 0))
        assertFalse(AutoStage.CONNECTED.showsRestoration(1, 2, 2, 0))
        assertFalse(AutoStage.VERIFYING.showsRestoration(0, 2, 2, 0))
        assertFalse(AutoStage.DEGRADED.showsRestoration(0, 1, 1, 0))
    }

    @Test fun manualListFilteringAndSortingNeverChangeTheSmartPool() {
        fun profile(host: String, network: String) = Vless.parse(
            "vless://00000000-0000-4000-8000-000000000001@$host:443?security=tls&type=$network",
        ).single()
        val first = profile("z.example", "tcp")
        val second = profile("a.example", "ws")
        val third = profile("b.example", "tcp")
        val pool = listOf(first, second, third)
        assertEquals(listOf(third, first), pool.forManualSelection("tcp", true))
        assertEquals(listOf(second), pool.forManualSelection("ws", false))
        assertEquals(listOf(first, second, third), pool.forManualSelection(null, false))
        assertEquals(listOf(first, second, third), pool)
    }

    @Test fun displayedReasonsAreDistinctAndNeverRepurposeSuccess() {
        assertEquals(SubscriptionFailure.entries.size, SubscriptionFailure.entries.map { it.failureMessageRes }.distinct().size)
        assertEquals(NetworkEnvironmentState.entries.size, NetworkEnvironmentState.entries.map { it.networkMessageRes }.distinct().size)
        assertTrue(AutoStage.entries.none { it != AutoStage.CONNECTED && it.stageMessageRes == AutoStage.CONNECTED.stageMessageRes })
    }

    @Test fun expiredWhileScreenWasOffMustRefreshBeforeProbeOrConsent() {
        val server = Vless.parse("vless://00000000-0000-4000-8000-000000000001@one.example:443?security=tls").single()
        val entry = SubscriptionState("https://provider.example/feed", listOf(server), 10L,
            metadata = FeedMetadata(expiresAt = 50L))
        val catalog = SubscriptionCatalog(listOf(entry))
        val beforeSleep = SubscriptionOverview(catalog, 20L)
        assertFalse(beforeSleep.expiredSinceRead(49L))
        assertTrue(beforeSleep.expiredSinceRead(50L))
        assertTrue(beforeSleep.expiredSinceRead(300L))
        val refreshed = SubscriptionOverview(catalog, 300L)
        assertFalse(refreshed.expiredSinceRead(300L))
        assertTrue(refreshed.profiles.isEmpty())
    }

    @Test fun manualFilterIsReleasedWhenItsSourceIsDisabledOrRemoved() {
        val source = SourceRow("one", "one.example", 2, 0, 0, 0)
        val other = source.copy(id = "two")
        val local = source.copy(host = null)
        assertEquals("one", listOf(source, other).activeFilter("one"))
        assertEquals("one", listOf(local, other).activeFilter("one"))
        assertNull(listOf(source.copy(enabled = false), other).activeFilter("one"))
        assertNull(listOf(source.copy(count = 0), other).activeFilter("one"))
        assertNull(listOf(other).activeFilter("one"))
        assertNull(listOf(source).activeFilter(null))
    }
}
