package app.velamirel.client.vpn

import org.junit.Assert.assertEquals
import org.junit.Test

class VpnAppAllowlistTest {
    @Test
    fun emptyAndVpnOnlySelectionsHaveNoAcceptedApps() {
        val vpn = "example.vpn"
        assertEquals(0, countAllowedVpnApps(emptySet(), vpn) { error("Unexpected package") })
        assertEquals(0, countAllowedVpnApps(setOf(vpn), vpn) { error("Unexpected package") })
    }

    @Test
    fun countsOnlyPackagesAcceptedByAndroid() {
        val vpn = "example.vpn"
        val missing = "example.removed"
        val browser = "example.browser"
        val attempted = mutableListOf<String>()
        val accept: (String) -> Unit = {
            attempted.add(it)
            require(it == browser)
        }
        assertEquals(1, countAllowedVpnApps(linkedSetOf(vpn, missing, browser), vpn, accept))
        assertEquals(listOf(missing, browser), attempted)
        assertEquals(0, countAllowedVpnApps(setOf(missing), vpn, accept))
    }
}
