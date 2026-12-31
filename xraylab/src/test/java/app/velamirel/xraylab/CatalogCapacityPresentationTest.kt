package app.velamirel.xraylab

import org.junit.Assert.*
import org.junit.Test

class CatalogCapacityPresentationTest {
    @Test fun retainedCountsAndSlotsDoNotReintroduceInactiveOrDuplicateProfiles() {
        val profiles = (1..256).map {
            requireNotNull(Vless.parseStoredLine(
                "vless://00000000-0000-4000-8000-000000000001@edge-$it.example:443?security=tls",
            ))
        }
        val catalog = SubscriptionCatalog(List(8) { index ->
            SubscriptionState(
                "https://feed-$index.example/config",
                when (index) {
                    0 -> profiles
                    1 -> profiles.take(255)
                    else -> profiles.take(1)
                },
                timestamp = 100L,
                id = "source-$index",
                metadata = FeedMetadata(expiresAt = if (index == 3) 150L else 0L),
                enabled = index != 2,
                failure = SubscriptionFailure.GONE.takeIf { index == 4 },
            )
        })
        val result = SubscriptionOverview(catalog, now = 200L)

        assertEquals(8, result.sources.size)
        assertEquals(listOf(256, 255, 1, 1, 1, 1, 1, 1), result.sources.map { it.retainedCount })
        assertEquals(listOf(256, 255, 0, 0, 0, 1, 1, 1), result.sources.map { it.count })
        assertEquals(profiles, result.profiles)
        assertEquals(5, result.snapshot(42L).groups.size)
        assertTrue(result.profilesFor("source-2").isEmpty())
        assertTrue(result.profilesFor("source-3").isEmpty())
        assertTrue(result.profilesFor("source-4").isEmpty())
    }
}
