package app.velamirel.xraylab

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class RelayLinkTest {
    private val id = "12345678-1234-4321-8123-123456789abc"
    private val vmess = "vmess://$id@relay.example:8080?type=ws&security=none&encryption=auto"
    private val trojan = "trojan://password@relay.example:443?security=tls"

    private fun legacyVmess(port: Int) = "vmess://" + Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT)
        .encode("auto:$id@relay.example:$port".encodeToByteArray())

    private fun v2rayN(tls: Boolean, aid: Int = 0, extra: String = ""): String {
        val security = if (tls) "tls" else ""
        val sni = if (tls) "front.example" else ""
        val json = """{"v":"2","ps":"fixture","add":"relay.example","port":"8080","id":"$id",
            "aid":"$aid","scy":"auto","net":"ws","type":"none","host":"ws.example","path":"/socket",
            "tls":"$security","sni":"$sni"$extra}"""
        return "vmess://" + Base64.encode(json.encodeToByteArray())
    }

    private fun reopen(link: String, protocol: String, port: Int): JsonObject {
        val profile = Vless.parse(link).single()
        assertEquals("relay.example", profile.host)
        assertEquals(port, profile.port)
        val saved = Vless.compact(listOf(profile))
        assertEquals(profile, Vless.parseStoredLine(saved))
        val restored = Vless.parse(saved).single()
        assertEquals(profile, restored)
        val config = JsonParser.parseString(restored.config("192.0.2.7")).asJsonObject
        val outbound = config.getAsJsonArray("outbounds").single().asJsonObject
        assertEquals(protocol, outbound["protocol"].asString)
        return outbound
    }

    @Test fun v2rayNBase64KeepsWebSocketAndOptionalTlsAfterReopen() {
        for (tls in listOf(false, true)) {
            val stream = reopen(v2rayN(tls), "vmess", 8080).getAsJsonObject("streamSettings")
            assertEquals("ws", stream["network"].asString)
            assertEquals("/socket", stream.getAsJsonObject("wsSettings")["path"].asString)
            if (tls) {
                assertEquals("tls", stream["security"].asString)
                assertEquals("front.example", stream.getAsJsonObject("tlsSettings")["serverName"].asString)
            } else {
                assertEquals("none", stream["security"]?.asString ?: "none")
                assertFalse(stream.has("tlsSettings"))
            }
        }
    }

    @Test fun vmessUriKeepsAeadWithoutTls() {
        val out = reopen(vmess, "vmess", 8080)
        val stream = out.getAsJsonObject("streamSettings")
        assertEquals("ws", stream["network"].asString)
        assertFalse(stream.has("tlsSettings"))
        val settings = out.getAsJsonObject("settings")
        val peer = settings.getAsJsonArray("vnext")?.single()?.asJsonObject ?: settings
        val user = peer.getAsJsonArray("users")?.single()?.asJsonObject ?: peer
        assertEquals("192.0.2.7", peer["address"].asString)
        assertEquals(id, user["id"].asString)
        assertEquals("auto", user["security"].asString)
    }

    @Test fun unpaddedLegacyVmessKeepsWebSocketHostPathAndTlsPeer() {
        val query = "?obfs=websocket&obfsParam=ws.example&path=%2Fa&tls=1&peer=front.example&alterId=0"
        // The 8080 fixture is exactly 60 bytes. Port 443 also exercises a missing padding character.
        for (port in listOf(8080, 443)) {
            val out = reopen(legacyVmess(port) + query, "vmess", port)
            val settings = out.getAsJsonObject("settings")
            assertEquals(id, settings["id"].asString)
            assertEquals("auto", settings["security"].asString)
            val stream = out.getAsJsonObject("streamSettings")
            assertEquals("ws", stream["network"].asString)
            assertEquals("ws.example", stream.getAsJsonObject("wsSettings")["host"].asString)
            assertEquals("/a", stream.getAsJsonObject("wsSettings")["path"].asString)
            assertEquals("tls", stream["security"].asString)
            assertEquals("front.example", stream.getAsJsonObject("tlsSettings")["serverName"].asString)
        }
    }

    @Test fun duplicateDecodedOptionsAndMissingGrpcServiceAreRejected() {
        val legacy = legacyVmess(8080)
        for (link in listOf(
            "$legacy?aid=0&alterId=0", "$legacy?tls=1&security=none",
            "$vmess&%74ype=ws", "$trojan&%73ecurity=tls",
            "$legacy?type=grpc", "$trojan&type=grpc",
        )) {
            assertNull(Vless.parseLine(link))
            assertNull(Vless.parseStoredLine(link))
        }
    }

    @Test fun trojanRetainsTlsIdentityAndDecodesPasswordOnlyOnce() {
        for ((encoded, expected) in listOf(
            "password" to "password", "demo%2B%40%3A%23%2F%252B" to "demo+@:#/%2B",
        )) {
            val out = reopen(trojan.replace("password", encoded), "trojan", 443)
            val settings = out.getAsJsonObject("settings")
            val peer = settings.getAsJsonArray("servers")?.single()?.asJsonObject ?: settings
            assertEquals("192.0.2.7", peer["address"].asString)
            assertEquals(expected, peer["password"].asString)
            val stream = out.getAsJsonObject("streamSettings")
            assertEquals("tls", stream["security"].asString)
            assertEquals("relay.example", stream.getAsJsonObject("tlsSettings")["serverName"].asString)
        }
    }

    @Test fun legacyAlterIdAndDisabledTlsVerificationAreNeverIgnored() {
        for (link in listOf(
            v2rayN(false, aid = 1), v2rayN(true, aid = 64),
            v2rayN(true, extra = ""","allowInsecure":true"""),
            "$vmess&aid=1", trojan + "&allowInsecure=1", trojan + "&insecure=true",
        )) {
            assertNull(Vless.parseLine(link))
            assertNull(Vless.parseStoredLine(link))
        }
    }
}
