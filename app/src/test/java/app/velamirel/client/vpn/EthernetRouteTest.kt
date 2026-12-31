package app.velamirel.client.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EthernetRouteTest {
    private val addresses = PhysicalNetworkTracker.buildAddressSignature(false, listOf("192.0.2.10"), null)
    private val ipv4 = "0.0.0.0/0:192.0.2.1:eth0"
    private val ipv6 = "::/0:fe80::1:eth0"

    private fun signature(vararg routes: String) = PhysicalNetworkTracker.ethernetSignature(addresses, routes.toList())

    private fun changed(before: String, after: String) =
        PhysicalNetworkTracker.shouldTriggerPhysicalHandover(42, 42, before, after)

    @Test
    fun sameHandleAndLeaseRecoverOnlyOnceWhenGatewayReturns() {
        val ready = signature(ipv4)
        val waiting = signature()
        assertFalse(changed(ready, waiting))
        assertFalse(changed(waiting, waiting))
        assertTrue(changed(waiting, ready))
        assertFalse(changed(ready, ready))
    }

    @Test
    fun replacementGatewayAndFamilyChangeRefreshSocketsWithoutRouteOrderNoise() {
        val ready = signature(ipv4, ipv6)
        assertFalse(changed(ready, signature(ipv6, ipv4, ipv4)))
        assertTrue(changed(ready, signature(ipv4)))
        assertTrue(changed(ready, signature("0.0.0.0/0:192.0.2.254:eth0", ipv6)))
        assertFalse(changed(ready, PhysicalNetworkTracker.ethernetSignature("", listOf(ipv4))))
    }

    @Test
    fun missingLinkPropertiesBlockEarlyWarmupUntilTheRouteReturns() {
        val missing = PhysicalNetworkTracker.ethernetSignature("", null)
        val snapshot = PhysicalNetworkSnapshot(null, 1L, false, false, 1, addressSignature = missing)
        assertTrue(snapshot.waitingForLanRoute)
        assertEquals(signature(), missing)
        assertTrue(changed(missing, signature(ipv4)))
        assertFalse(snapshot.copy(addressSignature = signature(ipv4)).waitingForLanRoute)
        assertFalse(snapshot.copy(addressSignature = addresses).waitingForLanRoute)
    }

    @Test
    fun staleCableDoesNotWinAgainstWifiWhileDhcpIsPending() {
        val cable = PhysicalChoice(42, PhysicalTransport.LAN, true, true, true, missingLanRoute = true)
        val wifi = PhysicalChoice(97, PhysicalTransport.WIFI, true, false, false)
        assertEquals(wifi, minOf(cable, wifi))
        assertEquals(wifi.copy(validated = false), minOf(wifi.copy(validated = false), cable.copy(validated = false)))
        val restored = cable.copy(missingLanRoute = false)
        assertEquals(restored, minOf(wifi, restored))
    }
}
