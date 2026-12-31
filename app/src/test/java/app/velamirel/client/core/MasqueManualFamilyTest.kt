package app.velamirel.client.core

import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Test

class MasqueManualFamilyTest {
    @Test
    fun onlyTheExplicitOuterAddressIsUsedWithoutChangingTheInnerTun() {
        for (transport in listOf("http2", "http3")) {
            for ((endpoint, innerPolicy, expected) in listOf(
                Triple("192.0.2.1", "auto", "ipv4_only"),
                Triple("2001:db8::1", "ipv4_only", "ipv6_only"),
                Triple("", "auto", "auto"),
                Triple("", "ipv4_only", "ipv4_only"),
            )) {
                val (v4, v6) = MasqueConfigBuilder.sanitizeMasqueEndpoints(endpoint)
                val payload = MasqueConfigBuilder.buildStartPayload(
                    transport, innerPolicy, false, v4, v6, "vpn.example", null, null,
                    "auto", false, false, false, emptyList(),
                )
                val config = JsonParser.parseString(MasqueConfigBuilder.buildConfigJson(payload)).asJsonObject
                assertEquals(expected, config.get("ipPolicy").asString)
                assertEquals("vpn.example", config.get("sni").asString)
                assertEquals(v4, payload.customEndpointV4)
                assertEquals(v6, payload.customEndpointV6)
            }
        }
    }
}
