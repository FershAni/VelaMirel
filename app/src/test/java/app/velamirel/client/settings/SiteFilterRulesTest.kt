package app.velamirel.client.settings

import org.junit.Assert.*
import org.junit.Test

class SiteFilterRulesTest {
    @Test fun pastingAnotherPageOnTheSameForumReportsADuplicate() {
        val first = SiteFilterRules.add(emptyList(), emptyList(), "https://4pda.to/forum/index.php?showtopic=928862")
        val next = SiteFilterRules.add(first.selected, first.other, "https://4PDA.to:443/other#abc")
        assertEquals(listOf("4pda.to"), first.selected)
        assertEquals(1, first.added)
        assertEquals(0, next.added)
        assertEquals(0, next.moved)
        assertEquals(first.selected, next.selected)
    }

    @Test fun pastedQueryIsNeverInterpretedAsAnotherSite() {
        val change = SiteFilterRules.add(emptyList(), emptyList(), "https://example.com:443/a?next=https://site.org,bad.net;also.test")
        assertEquals(listOf("example.com"), change.selected)
        assertNull(change.error)
    }

    @Test fun csvSeparatesBareDomainsAndUrlsBeforeTheirPathsBegin() {
        val expected = listOf("a.org", "b.org")
        for (input in listOf(
            "a.org,b.org",
            "https://a.org,https://b.org",
            "https://A.org:443;b.org",
            "a.org,https://b.org/path",
            "https://a.org/forum?q=1, https://b.org",
        )) {
            val change = SiteFilterRules.add(emptyList(), emptyList(), input)
            assertNull(input, change.error)
            assertEquals(input, expected, change.selected)
            assertEquals(input, expected, SiteFilterRules.parseListOrNull(input))
        }
    }

    @Test fun urlSuffixCannotMoveAnotherDomainOutOfTheOppositeList() {
        val kept = listOf("bad.example")
        for (url in listOf(
            "example.org/path?a=x,bad.example",
            "example.org?x=1;bad.example",
            "example.org#fragment,bad.example",
            "https://example.org/a,bad.example",
            "https://example.org?redirect=1,https://bad.example",
        )) {
            val change = SiteFilterRules.add(emptyList(), kept, url)
            assertEquals(url, listOf("example.org"), change.selected)
            assertEquals(url, kept, change.other)
            assertEquals(url, 0, change.moved)
        }
    }

    @Test fun capacityFailureNeverRemovesSitesFromTheOtherList() {
        val full = List(256) { "d$it.example" }
        val other = listOf("important.example")
        val rejected = SiteFilterRules.add(full, other, "important.example")
        assertEquals(SiteEditError.FULL, rejected.error)
        assertEquals(full, rejected.selected)
        assertEquals(other, rejected.other)
        val exact = SiteFilterRules.add(full.dropLast(1), other, "important.example")
        assertNull(exact.error)
        assertEquals(256, exact.selected.size)
        assertTrue(exact.other.isEmpty())
        assertEquals(1, exact.moved)
        assertEquals(0, exact.added)
    }

    @Test fun invalidBatchNeverPartiallyApplies() {
        val original = listOf("kept.example")
        for (invalid in listOf("invalid", "bad..org", "-bad.org", "foo.com:99999", "a@b.ru", "http://example.org:xx")) {
            val result = SiteFilterRules.add(emptyList(), original, "kept.example $invalid")
            assertEquals(invalid, SiteEditError.INVALID, result.error)
            assertTrue(result.selected.isEmpty())
            assertEquals(original, result.other)
        }
    }

    @Test fun roundTripThroughSettingsRetainsNormalizedInternationalDomains() {
        val result = SiteFilterRules.add(listOf("x.test"), listOf("y.test"), "*.X.test; y.test,пример.рф")
        assertEquals(listOf("x.test", "y.test", "xn--e1afmkfd.xn--p1ai"), result.selected)
        assertEquals(1, result.added)
        assertEquals(1, result.moved)
        assertEquals(result.selected, VelaSettingsStore.normalizeDomainList(VelaSettingsStore.formatDomainList(result.selected)))
    }
}
