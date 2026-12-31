package app.velamirel.xraylab

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RelayConfigTest {
    private val id = "00000000-0000-4000-8000-000000000094"
    private val vmess = "vmess://$id@node.example:8443?"
    private val trojan = "trojan://demo-pass@node.example:8443?"

    /** Read the JSON passed to Xray after a cold start, including its resolved address. */
    private fun outbound(link: String, ip: String): JsonObject {
        val parsed = Vless.classifyLine("$link#private-marker")
        assertNull(parsed.reason)
        val original = checkNotNull(parsed.profile)
        val stored = Vless.compact(listOf(original))
        assertFalse(stored.contains("private-marker"))
        val restored = checkNotNull(Vless.parseStoredLine(stored))
        assertEquals(original, restored)
        for (marker in listOf(id, "demo-pass", "node.example", "front.example", "rpc.example", "private-marker")) {
            assertFalse(parsed.toString().contains(marker))
            assertFalse(restored.toString().contains(marker))
        }
        val root = JsonParser.parseString(restored.config(ip)).asJsonObject
        assertEquals(0, root["inbounds"].asJsonArray.size())
        val out = root["outbounds"].asJsonArray.single().asJsonObject
        assertEquals(link.substringBefore("://"), out["protocol"].asString)
        val settings = out.getAsJsonObject("settings")
        assertEquals(ip, settings["address"].asString)
        assertTrue(settings["port"].asJsonPrimitive.isNumber)
        assertEquals(8443, settings["port"].asInt)
        assertFalse(settings.has("vnext"))
        assertFalse(settings.has("servers"))
        if (link.startsWith(vmess)) {
            assertEquals(id, settings["id"].asString)
            assertFalse(settings.has("password"))
        } else {
            assertEquals("demo-pass", settings["password"].asString)
            assertFalse(settings.has("id"))
        }
        return out
    }

    @Test fun vmessWebSocketKeepsAeadSeparateFromTransportSecurity() {
        val link = vmess + "type=ws&security=none&encryption=auto&host=front.example&path=%2Fa"
        val out = outbound(link, "192.0.2.9")
        assertEquals("auto", out["settings"].asJsonObject["security"].asString)
        val stream = out.getAsJsonObject("streamSettings")
        assertEquals("ws", stream["network"].asString)
        assertEquals("none", stream["security"].asString)
        assertFalse(stream.has("tlsSettings"))
        assertFalse(stream.has("sockopt"))
        val ws = stream.getAsJsonObject("wsSettings")
        assertEquals("front.example", ws["host"].asString)
        assertEquals("/a", ws["path"].asString)
    }

    @Test fun vmessWithoutTlsDoesNotReplaceImplicitVirtualHostWithResolvedIp() {
        val ws = outbound(vmess + "type=ws&security=none&encryption=auto", "2001:db8::11")
            .getAsJsonObject("streamSettings")
        assertEquals("node.example", ws.getAsJsonObject("wsSettings")["host"].asString)
        val grpc = outbound(vmess + "type=grpc&security=none&encryption=auto&serviceName=Echo", "192.0.2.11")
            .getAsJsonObject("streamSettings")
        assertEquals("node.example", grpc.getAsJsonObject("grpcSettings")["authority"].asString)
        assertEquals(JsonObject(), grpc["sockopt"])
        assertFalse(grpc.has("tlsSettings"))
    }

    @Test fun trojanTcpKeepsOriginalTlsNameWhenConnectingToIpv6() {
        val out = outbound(trojan + "security=tls", "2001:db8::9")
        val stream = out.getAsJsonObject("streamSettings")
        assertEquals("tcp", stream["network"].asString)
        assertEquals("tls", stream["security"].asString)
        val tls = stream.getAsJsonObject("tlsSettings")
        assertEquals("node.example", tls["serverName"].asString)
        assertFalse(tls["allowInsecure"]?.asBoolean == true)
        assertFalse(stream.has("sockopt"))
    }

    @Test fun tlsWebSocketKeepsHttpHostSeparateFromSniAndPhysicalAddress() {
        for (base in listOf(vmess + "encryption=aes-128-gcm&", trojan)) {
            val link = base + "type=ws&security=tls&sni=front.example&host=edge.example&path=%2Fstream"
            val out = outbound(link, "2001:db8::10")
            if (base.startsWith(vmess)) assertEquals("aes-128-gcm", out["settings"].asJsonObject["security"].asString)
            val stream = out.getAsJsonObject("streamSettings")
            assertEquals("tls", stream["security"].asString)
            assertEquals("ws", stream["network"].asString)
            assertEquals("front.example", stream.getAsJsonObject("tlsSettings")["serverName"].asString)
            assertEquals("edge.example", stream.getAsJsonObject("wsSettings")["host"].asString)
            assertEquals("/stream", stream.getAsJsonObject("wsSettings")["path"].asString)
        }
    }

    @Test fun grpcHasIsolatedSocketOptionsAndPreservesServiceAndAuthority() {
        for (base in listOf(vmess + "encryption=auto&", trojan)) {
            val link = base + "type=grpc&security=tls&serviceName=Echo&authority=rpc.example&mode=multi" +
                "&sni=front.example&alpn=h2"
            val stream = outbound(link, "192.0.2.10").getAsJsonObject("streamSettings")
            assertEquals("grpc", stream["network"].asString)
            assertEquals(JsonObject(), stream["sockopt"])
            val grpc = stream.getAsJsonObject("grpcSettings")
            assertEquals("Echo", grpc["serviceName"].asString)
            assertEquals("rpc.example", grpc["authority"].asString)
            assertTrue(grpc["multiMode"].asBoolean)
            assertEquals("tls", stream["security"].asString)
            val tls = stream.getAsJsonObject("tlsSettings")
            assertEquals("front.example", tls["serverName"].asString)
            assertEquals("h2", tls["alpn"].asJsonArray.single().asString)
            assertFalse(tls["allowInsecure"]?.asBoolean == true)
        }
    }
}
