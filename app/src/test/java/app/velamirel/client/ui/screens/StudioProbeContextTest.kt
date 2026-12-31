package app.velamirel.client.ui.screens

import app.velamirel.client.core.ProbeLink
import app.velamirel.client.core.ProbeTransport

import app.velamirel.client.dpi.StrategyProbeProfile
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class StudioProbeContextTest {
    @Test
    fun cancelledProbeIsNotReportedAsAnOrdinaryFailure() = runBlocking {
        assertNull(studioProbeOrNull<String> { throw IllegalStateException() })
        val result = runCatching { studioProbeOrNull<String> { throw CancellationException() } }
        assertTrue(result.exceptionOrNull() is CancellationException)
    }

    @Test
    fun previousFrameCannotApplyAfterEditingOrSwitchingToIdenticalArgs() {
        val drafts = StudioDrafts(false, "Home", "same", "SIM", "same")
        val inspected = drafts.args.value
        assertTrue(drafts.matches(false, inspected))
        drafts.select(true)
        assertFalse(drafts.matches(false, inspected))
        assertTrue(drafts.matches(true, inspected))
        drafts.args.value = "edited"
        assertFalse(drafts.matches(true, inspected))
        drafts.select(false)
        assertTrue(drafts.matches(false, inspected))
    }

    @Test
    fun catalogTapOnlyUpdatesTheSlotItWasRenderedFor() {
        val drafts = StudioDrafts(false, "Home", "home draft", "SIM", "SIM draft")
        drafts.select(true)
        assertFalse(drafts.replace(false, "stale", "stale"))
        assertEquals("SIM draft", drafts.args.value)
        assertTrue(drafts.replace(true, "Catalog", "selected"))
        drafts.select(false)
        assertEquals("Home", drafts.name.value)
        assertEquals("home draft", drafts.args.value)
        drafts.select(true)
        assertEquals("Catalog", drafts.name.value)
        assertEquals("selected", drafts.args.value)
    }

    @Test
    fun anotherWifiOrAnotherGenerationInvalidatesResults() {
        val first = ProbeLink(42, 7, ProbeTransport.WIFI)
        val key = StudioProbeKey(false, false, StrategyProbeProfile.GITHUB, listOf("github.com"), first)
        assertFalse(key == key.copy(link = first.copy(handle = 44)))
        assertFalse(key == key.copy(link = first.copy(generation = 8)))
        assertFalse(key == key.copy(link = null))
    }

    @Test
    fun previousCatalogResultsDoNotMatchAnotherProfileDomainNetworkOrSlot() {
        val key = StudioProbeKey(false, false, StrategyProbeProfile.CUSTOM, listOf("one.example"))
        val results = mapOf(key to "done")
        assertEquals("done", results[key.copy(domains = listOf("one.example"))])
        assertFalse(results.containsKey(key.copy(domains = listOf("two.example"))))
        assertFalse(results.containsKey(key.copy(profile = StrategyProbeProfile.FAST)))
        assertFalse(results.containsKey(key.copy(networkMobile = true)))
        assertFalse(results.containsKey(key.copy(slotMobile = true)))
    }
}
