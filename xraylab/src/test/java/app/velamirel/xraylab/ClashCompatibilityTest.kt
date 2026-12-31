package app.velamirel.xraylab

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ClashCompatibilityTest {
    private val id = "00000000-0000-4000-8000-000000000001"
    private val base = "type: vless, server: edge.example, uuid: $id, tls: true"
    private val uri = "vless://$id@edge.example:443?security=tls"

    private fun yaml(vararg options: String) = options.joinToString("\n", prefix = "proxies:\n") { "  - {$base, $it}" }

    @Test fun quotedPortAndDisabledOptionsKeepOneProfileInBothReaders() {
        val text = yaml("port: '443', tfo: false, mptcp: false, smux: {enabled: false}", "port: 443")
        val report = readSubscriptionReport(text.byteInputStream(), -1)
        assertEquals(1, report.counts[ImportReason.DUPLICATE])
        val json = """{"proxies":[{"type":"vless","server":"edge.example","port":"443","tls":true,"uuid":"$id","smux":{"enabled":false}}]}"""
        for (input in listOf(text, json)) {
            assertEquals(Vless.parse(uri), readProfileDocument(input.byteInputStream()).batch.profiles)
            assertEquals(Vless.parse(uri), readSubscriptionReport(input.byteInputStream(), -1).profiles)
        }
    }

    @Test fun websocketPreservesHostTlsIdentityAndExplicitProtocolHeaderEarlyData() {
        val yaml = yaml("port: 443, network: ws, ws-opts: {path: /socket, headers: {HOST: cdn.example}, " +
            "max-early-data: 2048, early-data-header-name: Sec-WebSocket-Protocol}")
        val json = """{"proxies":[{"type":"vless","server":"edge.example","port":443,"tls":true,"uuid":"$id",
            "network":"ws","ws-opts":{"path":"/socket","headers":{"Host":"cdn.example"},
            "max-early-data":"2048","early-data-header-name":"sec-websocket-protocol"}}]}"""
        val expected = Vless.parse("$uri&type=ws&sni=cdn.example&host=cdn.example&path=%2Fsocket%3Fed%3D2048").single()
        for (input in listOf(yaml, json)) {
            val stored = readSubscriptionReport(input.byteInputStream(), -1).profiles.single()
            assertEquals(expected, stored)
            assertEquals(expected.config("192.0.2.1"), Vless.parse(Vless.compact(listOf(stored))).single().config("192.0.2.1"))
        }
    }

    @Test fun explicitServerNameWinsAndZeroEarlyDataDoesNotChangeThePath() {
        val input = yaml("port: 443, network: ws, servername: tls.example, ws-opts: {headers: {Host: cdn.example}, " +
            "max-early-data: 0, v2ray-http-upgrade: false, v2ray-http-upgrade-fast-open: false}")
        assertEquals(Vless.parse("$uri&type=ws&sni=tls.example&host=cdn.example"),
            readProfileDocument(input.byteInputStream()).batch.profiles)
    }

    @Test fun invalidScalarOrUnsupportedOptionsCannotSilentlyChangeMeaning() {
        val badPorts = listOf("0443", "'0443'", "'+443'", "0", "65536", "443.9", "true", "' 443'").map { "port: $it" }
        val unsupported = listOf("tfo: true", "mptcp: true", "smux: {enabled: true}", "smux: {other: 1}",
            "skip-cert-verify: true", "skip-cert-verify: 'false'").map { "port: '443', $it" }
        val early = "max-early-data: 1024, early-data-header-name: Sec-WebSocket-Protocol"
        val invalidWs = listOf("headers: {Host: a.example, host: b.example}", "headers: {Authorization: value}",
            "max-early-data: 1024", "max-early-data: 1024, early-data-header-name: Other",
            "early-data-header-name: Sec-WebSocket-Protocol", "$early, path: '/ws?ed=1'",
            early.replace("1024", "4097"), "v2ray-http-upgrade: true", "v2ray-http-upgrade-fast-open: true")
            .map { "port: 443, network: ws, ws-opts: {$it}" }
        val invalid = badPorts + unsupported + invalidWs
        val text = yaml(*(invalid + "port: 443").toTypedArray())
        val report = readSubscriptionReport(text.byteInputStream(), -1)
        assertEquals(Vless.parse(uri), report.profiles)
        assertEquals(invalid.size, report.counts.values.sum())
        assertTrue(ImportReason.DUPLICATE !in report.counts)
    }
}
