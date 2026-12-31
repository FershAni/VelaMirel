package app.velamirel.xraylab

import java.net.URLEncoder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtocolPresentationTest {
    @Test fun previewCountsUniqueProfilesAcrossTransportsWithoutDisplayingConnectionData() {
        val id = "00000000-0000-4000-8000-000000000201"
        val links = listOf(
            "hy2://private-marker@hy.example:443",
            "vmess://$id@ws.example:80?type=ws&security=none&encryption=auto",
            "trojan://private-marker@relay.example:443?security=tls",
            "ss://aes-256-gcm:private-marker@ss.example:443",
            "vmess://$id@tls.example:443?security=tls&encryption=auto",
            "vless://$id@node.example:443?security=tls",
        )
        val body = (links + links.first() + "unrecognized").joinToString("\n")
        val batch = readProfileDocument(body.byteInputStream()).batch
        assertEquals(1, batch.duplicates)
        assertEquals(1, batch.skipped)
        assertEquals("VLESS × 1, VMess × 2, Trojan × 1, Shadowsocks × 1, Hysteria 2 × 1",
            batch.profiles.protocolSummary())
        assertEquals(batch.profiles.protocolSummary(), batch.profiles.reversed().protocolSummary())
    }

    @Test fun previewGroupsBothVlessIdentitiesAndDoesNotInventProfilesForAnUnfetchedUrl() {
        val node = Vless.parse("vless://00000000-0000-4000-8000-000000000201@node.example:443?security=tls").single()
        assertEquals("VLESS × 2", listOf(node, node.copy(security = "reality")).protocolSummary())
        val source = readProfileDocument("https://source.example/feed".byteInputStream()).batch
        assertEquals(1, source.sources.size)
        assertEquals("", source.profiles.protocolSummary())
    }

    @Test fun activeMasksAreDistinguishableAndTransportFiltersKeepTheRightProfiles() {
        val vless = "vless://00000000-0000-4000-8000-000000000001@node.example:443?security=tls"
        val fm = """{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20","delay":"0-1","maxSplit":8}}]}"""
        val profiles = Vless.parse(listOf(
            vless,
            "$vless&fm=" + URLEncoder.encode(fm, "UTF-8"),
            "ss://aes-256-gcm:test-marker@node.example:443",
            "hy2://test-marker@node.example:443",
        ).joinToString("\n"))
        assertEquals(listOf("VLESS · TCP · TLS", "VLESS · TCP · TLS · fm", "Shadowsocks · TCP/UDP"),
            profiles.forManualSelection("tcp", false).map { it.protocolLabel })
        assertEquals("Hysteria 2 · QUIC", profiles.forManualSelection("quic", true).single().protocolLabel)
        assertEquals(4, profiles.forManualSelection(null, false).size)
    }

    @Test fun relayLabelsKeepTransportFiltersAndSearchAccurate() {
        val id = "00000000-0000-4000-8000-000000000002"
        val profiles = Vless.parse(listOf(
            "vmess://$id@one.example:80?type=tcp&security=none&encryption=auto",
            "vmess://$id@two.example:443?type=ws&security=tls&encryption=auto&path=%2Fhiddenpath",
            "trojan://hiddenmarker@three.example:443?type=grpc&security=tls&serviceName=hiddensvc",
            "trojan://hiddenmarker@four.example:443?type=xhttp&security=tls&path=%2Fhiddenpath",
        ).joinToString("\n"))
        assertEquals(4, profiles.size)
        val source = SubscriptionState("", profiles, 1L)
        val overview = SubscriptionOverview(SubscriptionCatalog(listOf(source)), now = 1L)
        fun find(query: String) = FinderIndex.list(overview, null, query, FinderFilter.ALL, FinderReport())
            .map { it.profile.protocolLabel }
        for ((transport, label) in mapOf(
            "tcp" to "VMess · TCP · AEAD", "ws" to "VMess · WS · TLS",
            "grpc" to "Trojan · GRPC · TLS", "xhttp" to "Trojan · XHTTP · TLS",
        )) {
            assertEquals(label, profiles.forManualSelection(transport, false).single().protocolLabel)
            assertEquals(listOf(label), find(transport))
        }
        assertEquals(listOf("VMess · WS · TLS"), find("vmess TLS"))
        assertEquals(listOf("VMess · TCP · AEAD"), find("vmess aead"))
        assertEquals(listOf("Trojan · GRPC · TLS"), find("trojan grpc"))
        for (term in listOf("vless", "ss", "hiddenmarker", "hiddenpath", "hiddensvc", "00000000")) {
            assertTrue(find(term).isEmpty())
        }
    }

    @Test fun quicProbeShowsTotalTimeAndServerAttemptsWithoutTcpLabels() {
        val result = ProbeResult(ProbeStage.NO_REPLY_TIMEOUT, tcpMs = 0, elapsedMs = 800, attempts = 2)
        val fields = mutableListOf<Int>()
        result.summary(quic = true) { id, value -> fields.add(id); value.toString() }
        assertTrue(R.string.xr_probe_total in fields)
        assertTrue(R.string.xr_probe_quic_attempts in fields)
        assertFalse(R.string.xr_probe_tcp in fields)
        assertFalse(R.string.xr_probe_attempts in fields)
        assertEquals(R.string.xr_probe_quic_no_reply_timeout, result.stage.probeMessage(true))
        assertEquals(R.string.xr_probe_no_reply_timeout, result.stage.probeMessage(false))
        assertFalse(result.confirmed)
    }
}
