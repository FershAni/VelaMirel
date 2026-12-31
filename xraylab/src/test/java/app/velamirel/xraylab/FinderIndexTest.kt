package app.velamirel.xraylab

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FinderIndexTest {
    private fun vless(host: String, options: String = "") = requireNotNull(
        Vless.parseLine("vless://00000000-0000-4000-8000-000000000001@$host:443?security=tls$options"),
    )

    private val berlin = vless("de-berlin.example", "&type=ws&sni=hiddenname.example")
    private val amsterdam = requireNotNull(Vless.parseLine("ss://aes-256-gcm:samplemarker@nl-amsterdam.example:8443"))
    private val helsinki = requireNotNull(Vless.parseLine("hy2://samplemarker@fi-helsinki.example:443"))
    private val inactive = vless("inactive.example")
    private val first = SubscriptionState(
        "https://first.example/privatepath", listOf(berlin, amsterdam), 1L,
        id = "first", metadata = FeedMetadata(title = "Белые списки"),
    )
    private val second = SubscriptionState(
        "https://second.example/feed", listOf(berlin.copy(), helsinki), 1L,
        id = "second", metadata = FeedMetadata(title = "Резерв"),
    )
    private val disabled = SubscriptionState("", listOf(inactive, berlin), 1L, id = "local", enabled = false)
    private val overview = SubscriptionOverview(SubscriptionCatalog(listOf(first, disabled, second)), now = 100L)

    private fun find(
        query: String = "",
        filter: FinderFilter = FinderFilter.ALL,
        report: FinderReport = FinderReport(),
        preview: FinderPreview? = null,
    ) = FinderIndex.list(overview, preview, query, filter, report)

    @Test fun oneHitRetainsAllActiveOwnersAndOriginalNumbers() {
        val hits = find()
        assertEquals(listOf(berlin, amsterdam, helsinki), hits.map { it.profile })
        assertEquals(listOf(listOf(0, 2), listOf(0), listOf(2)), hits.map { it.sources })
        assertTrue(hits.all { it.known })
        assertEquals(3, find("резерв Хельсинки").single().number)
        assertTrue(find(filter = FinderFilter.NEW).isEmpty())
    }

    @Test fun queryCombinesVisibleLabelsHostAndProtocolAcrossLanguages() {
        for (alias in listOf("БС", "белые списки", "Белый список", "WHITELIST", "white lists")) {
            assertEquals(berlin, find("  $alias  ГерМания берлин VLESS websocket 443  ").single().profile)
        }
        assertEquals(berlin, find("Резерв DE WS TLS").single().profile)
        assertEquals(amsterdam, find("first амстердам Netherlands ss 8443").single().profile)
        assertEquals(amsterdam, find("ss").single().profile)
        assertEquals(helsinki, find("Финляндия HY2 QUIC").single().profile)
        assertEquals(helsinki, find("Hysteria 2").single().profile)
        assertTrue(find("амстердам VLESS").isEmpty())
        assertTrue(find("Berlin отсутствует").isEmpty())
    }

    @Test fun privateConnectionOptionsAndSubscriptionPathsAreNotSearchable() {
        for (term in listOf("hiddenname", "samplemarker", "privatepath", "00000000")) {
            assertTrue(find(term).isEmpty())
        }
    }

    @Test fun onlyAnUnambiguousHostLabelCanSetCountry() {
        assertEquals(listOf("DE", "NL", "FI"), find().map { it.country })
        val source = first.copy(
            profiles = listOf(vless("node.example"), vless("de-nl.example")),
            metadata = FeedMetadata(title = "Germany Berlin"),
        )
        val catalog = SubscriptionOverview(SubscriptionCatalog(listOf(source)), now = 100L)
        val hits = FinderIndex.list(catalog, null, "Германия Берлин", FinderFilter.ALL, FinderReport())
        assertEquals(2, hits.size)
        assertTrue(hits.all { it.country == null })
    }

    @Test fun previewDistinguishesStoredProfilesFromNewVariantsWithoutAddingThem() {
        val variant = vless("de-berlin.example")
        val profiles = listOf(berlin.copy(), berlin, variant, amsterdam)
        val preview = FinderPreview(
            FinderLink("Public sample", "https://preview.example/unlistedpath"),
            ProfileDocument(DocumentKind.TEXT), ImportCapacity(1, emptyList(), 0, 0),
            profiles, duplicateCount = 1, skipped = 0, truncated = false, newCount = 1,
        )
        val hits = find("public", preview = preview)
        assertEquals(listOf(berlin, variant, amsterdam), hits.map { it.profile })
        assertEquals(listOf(true, false, true), hits.map { it.known })
        assertEquals(listOf(0, 2), hits.first().sources)
        val fresh = find("Berlin tcp", FinderFilter.NEW, preview = preview).single()
        assertEquals(variant, fresh.profile)
        assertEquals(3, fresh.number)
        assertTrue(fresh.sources.isEmpty())
        assertTrue(find("unlistedpath", preview = preview).isEmpty())
        assertFalse(variant in overview.profiles)
    }

    @Test fun confirmedHttpsWinsThenLowerTimeWithStableTiesAndOriginalNumbers() {
        val report = FinderReport(
            direct = FinderDirect.FAILED,
            results = mapOf(
                berlin to FinderCheck(false, 1),
                amsterdam to FinderCheck(true, 180),
                helsinki to FinderCheck(true, 40),
                inactive to FinderCheck(true, 2),
            ),
        )
        assertEquals(listOf(3, 2, 1), find(report = report).map { it.number })
        assertEquals(listOf(helsinki, amsterdam),
            find(filter = FinderFilter.PASSED, report = report).map { it.profile })
        val tied = report.copy(results = report.results + (amsterdam to FinderCheck(true, 40)))
        assertEquals(listOf(2, 3, 1), find(report = tied).map { it.number })
        val partial = report.copy(results = report.results - amsterdam, direct = FinderDirect.PASSED)
        assertEquals(listOf(3, 2, 1), find(report = partial).map { it.number })
        assertEquals(helsinki, find(filter = FinderFilter.PASSED, report = partial).single().profile)
    }
}
