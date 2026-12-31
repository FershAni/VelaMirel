package app.velamirel.client.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MasqueSniCacheTest {
    @Test fun aFailureOnAManualAddressDoesNotPoisonAutomaticOrOtherManualServers() {
        val key = "wifi_endpoint_206"
        VelaVpnService.markMasqueH3Blackholed(key, 1_000L, "example.test", "2001:DB8::9")
        assertTrue(VelaVpnService.isMasqueH3BlackholedForNetwork(key, 2_000L, "example.test", "2001:db8::9"))
        assertFalse(VelaVpnService.isMasqueH3BlackholedForNetwork(key, 2_000L, "example.test"))
        assertFalse(VelaVpnService.isMasqueH3BlackholedForNetwork(key, 2_000L, "example.test", "192.0.2.1"))
    }

    @Test
    fun manualFailureStaysOnTheSameNetworkAndNormalizedHost() {
        val wifi = "wifi_sni_manual"
        VelaVpnService.markMasqueH3Blackholed(" $wifi ", nowMs = 1_000L, sni = " Edge.Example ")

        assertTrue(VelaVpnService.isMasqueH3BlackholedForNetwork(wifi, nowMs = 2_000L, sni = "edge.example"))
        assertFalse(VelaVpnService.isMasqueH3BlackholedForNetwork(wifi, nowMs = 2_000L, sni = "other.example"))
        assertFalse(VelaVpnService.isMasqueH3BlackholedForNetwork(wifi, nowMs = 2_000L))
        assertFalse(VelaVpnService.isMasqueH3BlackholedForNetwork("cell_sni_manual", nowMs = 2_000L, sni = "edge.example"))
    }

    @Test
    fun automaticAndManualFailuresExpireIndependentlyAtThirtyMinutes() {
        val network = "cell_sni_ttl"
        val host = "edge.example"
        val ttl = 30L * 60L * 1_000L
        VelaVpnService.markMasqueH3Blackholed(network, nowMs = 1_000L)
        assertTrue(VelaVpnService.isMasqueH3BlackholedForNetwork(network, nowMs = 1_001L, sni = "  "))
        assertFalse(VelaVpnService.isMasqueH3BlackholedForNetwork(network, nowMs = 1_001L, sni = host))

        VelaVpnService.markMasqueH3Blackholed(network, nowMs = 2_000L, sni = host)
        assertTrue(VelaVpnService.isMasqueH3BlackholedForNetwork(network, nowMs = ttl + 999L))
        assertFalse(VelaVpnService.isMasqueH3BlackholedForNetwork(network, nowMs = ttl + 1_000L))
        assertTrue(VelaVpnService.isMasqueH3BlackholedForNetwork(network, nowMs = ttl + 1_999L, sni = host))
        assertFalse(VelaVpnService.isMasqueH3BlackholedForNetwork(network, nowMs = ttl + 2_000L, sni = host))
    }

    @Test
    fun manualHostDoesNotTurnAnUnknownNetworkIntoACacheKey() {
        VelaVpnService.markMasqueH3Blackholed("  ", nowMs = 1_000L, sni = "edge.example")
        assertFalse(VelaVpnService.isMasqueH3BlackholedForNetwork("  ", nowMs = 1_001L, sni = "edge.example"))
    }
}
