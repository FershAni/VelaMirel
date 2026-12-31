package app.velamirel.xraylab

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VlessTransportTest {
    private val id = "00000000-0000-4000-8000-000000000001"
    private val base = "vless://$id@node.example:443?"
    private val tls = base + "security=tls"
    private val dummy = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT).encode(ByteArray(32) { it.toByte() })
    private val reality = base + "security=reality&pbk=$dummy&sni=front.example"

    /** Exercise the path from an imported link through a cold start to the exact native JSON. */
    private fun stream(link: String): JsonObject {
        val parsed = Vless.classifyLine("$link#private label")
        assertNull(parsed.reason)
        val original = checkNotNull(parsed.profile)
        val compact = Vless.compact(listOf(original))
        assertFalse(compact.contains('#'))
        val restored = Vless.parse(compact).single()
        assertEquals(original, restored)
        val root = JsonParser.parseString(restored.config("2001:db8::1")).asJsonObject
        assertEquals(0, root["inbounds"].asJsonArray.size())
        val outbound = root["outbounds"].asJsonArray.single().asJsonObject
        assertEquals("2001:db8::1", outbound["settings"].asJsonObject["address"].asString)
        return outbound["streamSettings"].asJsonObject.also {
            assertEquals(original.network, it["network"].asString)
            assertEquals(original.security, it["security"].asString)
        }
    }

    @Test fun grpcExplicitEmptyServiceSurvivesColdStart() {
        val settings = stream("$reality&type=grpc&serviceName=")
        assertEquals("", settings["grpcSettings"].asJsonObject["serviceName"].asString)
        assertEquals(ImportReason.GRPC, Vless.classifyLine("$reality&type=grpc").reason)
    }

    @Test fun qqFingerprintReachesGrpcWithoutChangingTls() {
        val settings = stream("$tls&type=grpc&serviceName=demo&fp=qq")
        assertEquals("qq", settings["tlsSettings"].asJsonObject["fingerprint"].asString)
        assertFalse(settings["tlsSettings"].asJsonObject.has("allowInsecure"))
    }

    @Test fun tlsRawKeepsAlpnOrderAndCertificateChecks() {
        val settings = stream("$tls&type=raw&alpn=h2%2Chttp%2F1.1&fp=&allowInsecure=0")
        assertEquals("tcp", settings["network"].asString)
        val identity = settings["tlsSettings"].asJsonObject
        assertEquals("node.example", identity["serverName"].asString)
        assertEquals(listOf("h2", "http/1.1"), identity["alpn"].asJsonArray.map { it.asString })
        assertFalse(identity.has("fingerprint"))
        assertFalse(identity.has("allowInsecure"))
        val profile = Vless.parse("$tls\n$tls&fp=\n$tls&allowInsecure=false\n$tls&alpn=h2")
        assertEquals(2, profile.size)
        assertEquals("h2", stream("$tls&alpn=h2")["tlsSettings"].asJsonObject["alpn"].asJsonArray.single().asString)
    }

    @Test fun realityUsesChromeForEmptyFingerprintAndKeepsSpiderPath() {
        val default = stream("$reality&spx=%2F&fp=")["realitySettings"].asJsonObject
        assertEquals("chrome", default["fingerprint"].asString)
        assertEquals("/", default["spiderX"].asString)
        assertFalse(default.has("alpn"))
        val custom = "$reality&spx=%2Fdocs%2Findex.html&fp=firefox"
        val settings = stream(custom)["realitySettings"].asJsonObject
        assertEquals("firefox", settings["fingerprint"].asString)
        assertEquals("/docs/index.html", settings["spiderX"].asString)
        assertEquals(2, Vless.parse("$reality\n$reality&spx=/&fp=\n$custom").size)
        val vision = checkNotNull(Vless.parseLine("$reality&flow=xtls-rprx-vision-udp443"))
        val root = JsonParser.parseString(vision.config("192.0.2.1")).asJsonObject
        val out = root["outbounds"].asJsonArray.single().asJsonObject
        assertEquals("xtls-rprx-vision-udp443", out["settings"].asJsonObject["flow"].asString)
    }

    @Test fun websocketSeparatesHttpHostFromTlsIdentityAndDialAddress() {
        val link = "$tls&type=ws&host=edge.example&sni=front.example&path=%2Fa%3Fed%3D512&alpn=http%2F1.1"
        val settings = stream(link)
        assertEquals("ws", settings["network"].asString)
        assertEquals("front.example", settings["tlsSettings"].asJsonObject["serverName"].asString)
        val ws = settings["wsSettings"].asJsonObject
        assertEquals("edge.example", ws["host"].asString)
        assertEquals("/a?ed=512", ws["path"].asString)
        assertFalse(ws.has("mode"))
        assertEquals("/", stream("$tls&type=websocket")["wsSettings"].asJsonObject["path"].asString)
    }

    @Test fun xhttpModesRoundTripAndDoNotCollapseDistinctConnections() {
        val modes = listOf("auto", "packet-up", "stream-up", "stream-one")
        for (link in listOf(tls, reality)) {
            val paths = modes.map { "$link&type=xhttp&path=%2Fapi%2Fv1&host=edge.example&mode=$it" }
            val original = Vless.parse(paths.joinToString("\n"))
            assertEquals(4, original.size)
            assertEquals(original, SubscriptionHttp.read(Vless.compact(original).byteInputStream()))
            paths.forEachIndexed { index, path ->
                val http = stream(path)["xhttpSettings"].asJsonObject
                assertEquals(modes[index], http["mode"].asString)
                assertEquals("edge.example", http["host"].asString)
                assertEquals("/api/v1", http["path"].asString)
            }
        }
        val aliases = "$tls&type=splithttp\n$tls&type=xhttp&path=/&mode=auto"
        assertEquals("xhttp", Vless.parse(aliases).single().network)
    }

    @Test fun unsupportedFieldsAreNeverDroppedOrForwardedAsConfiguration() {
        val rejected = mapOf(
            ImportReason.TROJAN to listOf("trojan://ignored"),
            ImportReason.MALFORMED to listOf("$tls&fp=chrome&%66p=firefox", "$tls&fp=%GG", "$reality&sid=abc"),
            ImportReason.UNSAFE to listOf(
                "${base}security=none", "$tls&allowInsecure=true", "$tls&fp=unsafe", "$tls&sni=fromMitm",
                "$tls&type=ws&host=front.example%0d%0aHeader", tls.replace("node.example", "127.0.0.1"),
            ),
            ImportReason.COMMENT to listOf("# header", " #subscription-title: list"),
            ImportReason.GRPC to listOf("$tls&type=grpc", "$tls&type=grpc&serviceName=/invalid"),
            ImportReason.PACKET_ENCODING to listOf("$tls&packetEncoding=xudp", "$reality&packetEncoding=packet"),
            ImportReason.UNSUPPORTED_TRANSPORT to listOf("$reality&type=ws"),
            ImportReason.UNSUPPORTED_OPTION to listOf(
                "$tls&spx=/", "$reality&alpn=h2",
                "$tls&type=xhttp&extra=%7B%7D", "$tls&host=edge.example", "$tls&type=ws&mode=stream-one",
            ),
            ImportReason.UNSUPPORTED_VALUE to listOf(
                "$tls&type=xhttp&mode=unknown", "$tls&type=ws&alpn=h2", "$tls&type=xhttp&alpn=h3",
                "$tls&type=ws&flow=xtls-rprx-vision", "$reality&type=xhttp&flow=xtls-rprx-vision",
                "$tls&alpn=h2,h2", "$tls&alpn=fromMitm", "$tls&fp=unknown", "$tls&encryption=unknown",
                "$reality&fp=android", "$tls&fp=android&flow=xtls-rprx-vision", "$tls&fp=android&alpn=h2",
                "$reality&spx=%2F%3Fc%3D999999", "$reality&spx=//other.example", "$reality&spx=%252F",
                "$tls&type=ws&path=/../other", "$tls&type=xhttp&path=%2F%3Fed%3D1",
                "$tls&type=ws&path=/a?ed=-1", "$tls&type=ws&path=/a?ed=4294967297", "$tls&type=ws&path=/a?ed=4097",
            ),
        )
        for ((reason, links) in rejected) for (link in links) {
            val line = Vless.classifyLine(link)
            assertEquals(reason, line.reason)
            assertNull(line.profile)
            assertFalse(line.toString().contains(id))
        }
        val accepted = Vless.classifyLine("$reality&spx=/private")
        for (field in listOf(id, dummy, "node.example", "private")) assertFalse(accepted.toString().contains(field))
    }

    @Test fun canonicalEscapingCannotOverflowAnEncryptedSnapshot() {
        val link = "$tls&type=ws&path=" + "/a".repeat(1100)
        assertTrue(link.length < Vless.MAX_LINK)
        assertEquals(ImportReason.TOO_LONG, Vless.classifyLine(link).reason)
        val prefix = "$tls&type=ws&path=/"
        val limit = Vless.MAX_LINK - 1 - checkNotNull(Vless.parseLine(prefix + "a")).subscriptionLink().length
        val nearLimit = prefix + "a".repeat(limit + 1)
        val full = List(Vless.MAX_PROFILES) { checkNotNull(Vless.parseLine(nearLimit.replace(":443", ":${it + 100}"))) }
        val compact = Vless.compact(full)
        assertEquals(Vless.MAX_BYTES - 1, compact.length)
        assertEquals(full, Vless.parse(compact))
    }
}
