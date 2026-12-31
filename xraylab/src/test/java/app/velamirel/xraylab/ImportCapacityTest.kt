package app.velamirel.xraylab

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class ImportCapacityTest {
    private fun profile(index: Int) = Vless.parse(
        "vless://00000000-0000-4000-8000-000000000001@edge$index.example:443?security=tls",
    ).single()

    private fun url(index: Int) = "https://feed.example/list?group=$index"

    private fun remote(index: Int) =
        SubscriptionState(url(index), listOf(profile(index)), 1, id = "feed-$index")

    private fun batch(profiles: List<Profile>, sources: List<String>) =
        TxtImport(profiles, sources, duplicates = 5, skipped = 7, happ = 2)

    @Test fun firstLocalProfileUsesASlotBeforeRemoteSubscriptions() {
        val overview = SubscriptionOverview(SubscriptionCatalog())
        val links = List(MAX_SOURCES, ::url)
        assertEquals(
            ImportCapacity(1, links.indices.toList().dropLast(1), 1, 0),
            overview.plan(batch(listOf(profile(0)), links)),
        )
        assertEquals(ImportCapacity(0, links.indices.toList(), 0, 0), overview.plan(batch(emptyList(), links)))
        assertEquals(ImportCapacity(0, emptyList(), 0, 0), overview.plan(batch(emptyList(), emptyList())))
    }

    @Test fun addingALocalOwnerForASharedProfileStillNeedsLocalSpace() {
        val overview = SubscriptionOverview(SubscriptionCatalog(listOf(remote(0))))
        val input = batch(listOf(profile(0)), listOf(url(0), url(1)))
        assertEquals(ImportCapacity(1, listOf(1), 0, 1), overview.plan(input))
        val local = SubscriptionState("", listOf(profile(0)), 1, id = "local")
        val after = SubscriptionOverview(SubscriptionCatalog(listOf(remote(0), remote(1), local)))
        assertEquals(ImportCapacity(0, emptyList(), 0, 3), after.plan(input))
    }

    @Test fun existingLocalGroupCanGrowEvenIfAllSourceSlotsAreTaken() {
        val local = SubscriptionState("", List(Vless.MAX_PROFILES - 1, ::profile), 1, id = "local")
        val overview = SubscriptionOverview(SubscriptionCatalog(List(MAX_SOURCES - 1, ::remote) + local))
        val candidates = listOf(profile(0), profile(300), profile(301))
        val input = batch(candidates, listOf(url(0), url(300)))
        assertEquals(ImportCapacity(1, emptyList(), 2, 2), overview.plan(input))
        assertEquals(Vless.MAX_PROFILES - 1, overview.profilesFor(local.id).size)
    }

    @Test fun fullCatalogDistinguishesKnownSourcesFromNewOnesWithoutALocalGroup() {
        val overview = SubscriptionOverview(SubscriptionCatalog(List(MAX_SOURCES, ::remote)))
        val input = batch(listOf(profile(0), profile(300)), listOf(url(1), url(300)))
        assertEquals(ImportCapacity(0, emptyList(), 3, 1), overview.plan(input))
    }

    @Test fun urlComparisonNormalizesAuthorityAndIgnoresLabelsButPreservesQuery() {
        val original = "https://feed.example/list?part=%23alpha"
        val source = SubscriptionState(original, listOf(profile(1)), 1)
        val overview = SubscriptionOverview(SubscriptionCatalog(listOf(source)))
        val input = batch(emptyList(), listOf(
            "https://FEED.example:443/list?part=%23alpha#new-label",
            "https://feed.example/list?part=%23beta",
            "https://feed.example/list?part=%23beta#alias",
        ))
        assertEquals(ImportCapacity(0, listOf(1), 0, 2), overview.plan(input))
        assertEquals("feed.example", overview.sources.single().host)
        assertFalse(overview.sources.toString().contains("alpha"))
    }
}
