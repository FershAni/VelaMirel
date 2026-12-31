package app.velamirel.client.ui.screens

import app.velamirel.client.settings.DirectParentRule
import app.velamirel.client.settings.SiteEditError
import app.velamirel.client.settings.SiteFilterRules
import app.velamirel.client.settings.VelaSettingsStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SiteFilterTabTest {
    private val warp = listOf("warp.example")
    private val bypass = listOf("direct.example")

    @Test
    fun directParentBlocksNewWarpChildAndLeavesTheWholeBatchUntouched() {
        val direct = listOf("example.org", "direct.example", "media.example.org")
        val result = checkNotNull(editSiteTab(
            0, 0, warp, direct, "direct.example https://VIDEO.media.Example.org/path",
        ))
        assertEquals(SiteEditError.DIRECT_PARENT, result.error)
        assertEquals(DirectParentRule("media.example.org", "video.media.example.org"), result.blockedBy)
        assertEquals(warp, result.selected)
        assertEquals(direct, result.other)
    }

    @Test
    fun addingDirectParentCannotInvalidateExistingWarpChild() {
        val viaWarp = listOf("video.example.org", "keep.example")
        val result = checkNotNull(editSiteTab(1, 1, viaWarp, bypass, "*.EXAMPLE.ORG"))
        assertEquals(SiteEditError.DIRECT_PARENT, result.error)
        assertEquals(DirectParentRule("example.org", "video.example.org"), result.blockedBy)
        assertEquals(bypass, result.selected)
        assertEquals(viaWarp, result.other)
    }

    @Test
    fun directChildExceptionsAndUnrelatedSuffixesRemainValid() {
        val viaWarp = listOf("example.org")
        val exception = checkNotNull(editSiteTab(1, 1, viaWarp, bypass, "direct.example.org"))
        assertNull(exception.error)
        assertEquals(viaWarp, exception.other)
        assertEquals(bypass + "direct.example.org", exception.selected)
        val unrelated = checkNotNull(editSiteTab(0, 0, warp, listOf("example.org"), "notexample.org"))
        assertNull(unrelated.error)
        assertEquals(warp + "notexample.org", unrelated.selected)
    }

    @Test
    fun previousTabCallbackCannotReplaceTheOtherList() {
        assertNull(editSiteTab(0, 1, warp, bypass, "direct.example"))
        assertNull(editSiteTab(1, 0, warp, bypass, "warp.example"))
        val next = checkNotNull(editSiteTab(1, 1, warp, bypass, "another.example"))
        assertEquals(bypass + "another.example", next.selected)
        assertEquals(warp, next.other)
    }

    @Test
    fun consecutiveEditsKeepBothAdditionsAndOnlyMoveRequestedSites() {
        val first = checkNotNull(editSiteTab(0, 0, warp, bypass, "new.example"))
        val second = checkNotNull(editSiteTab(0, 0, first.selected, first.other, "direct.example"))
        assertEquals(listOf("warp.example", "new.example", "direct.example"), second.selected)
        assertEquals(emptyList<String>(), second.other)
        assertEquals(1, second.moved)
    }

    @Test
    fun formattedTextPastesRoundTripThroughTheStore() {
        val pasted = "one.example\u00a0two.example;\u202fпример.рф\u2003one.example"
        val result = checkNotNull(editSiteTab(1, 1, warp, bypass, pasted))
        assertNull(result.error)
        assertEquals(bypass + listOf("one.example", "two.example", "xn--e1afmkfd.xn--p1ai"), result.selected)
        assertEquals(warp, result.other)
        val stored = VelaSettingsStore.formatDomainList(result.selected)
        assertEquals(result.selected, VelaSettingsStore.normalizeDomainList(stored))
        assertEquals(result.selected, SiteFilterRules.parseListOrNull(stored))
    }

    @Test
    fun invalidFormattedBatchDoesNotMoveAnExistingSite() {
        val result = checkNotNull(editSiteTab(1, 1, warp, bypass, "warp.example\u00a0bad_host"))
        assertEquals(SiteEditError.INVALID, result.error)
        assertEquals(bypass, result.selected)
        assertEquals(warp, result.other)
    }
}
