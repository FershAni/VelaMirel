package app.velamirel.xraylab

import com.google.gson.JsonParser
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class VlessTest {
    private val id = "00000000-0000-4000-8000-000000000001"
    private val base = "vless://$id@node.example:443?"
    private val tls = base + "type=tcp&security=tls&encryption=none"
    private val dummy = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT).encode(ByteArray(32) { it.toByte() })
    private val reality = base + "security=reality&pbk=$dummy&sid=f0A1&fp=chrome&sni=test.example&flow=xtls-rprx-vision"

    @Test fun importsWrappedSubscriptionsAndDeduplicatesByConnection() {
        val text = "$tls#First entry\r\n$reality\n$base" + "security=tls#Second"
        val expected = Vless.parse(text)
        assertEquals(listOf("tls", "reality"), expected.map { it.security })
        for (codec in listOf(Base64.Default, Base64.UrlSafe)) {
            val encoded = codec.encode(text.encodeToByteArray()).trimEnd('=').chunked(72).joinToString("\n")
            assertEquals(expected, Vless.parse(encoded))
        }
    }

    @Test fun normalizedSnapshotKeepsTlsAndRealityParametersWithoutSourceMetadata() {
        val ipv6 = tls.replace("node.example", "[2606:4700:4700::1111]")
        val source = listOf(
            "$tls&sni=ALT.example&fp=safari&flow=xtls-rprx-vision#label",
            "$reality#label", "$ipv6#label", "$ipv6&sni=node.example#label",
            reality.replace("test.example", "node.example").replace("&fp=chrome", ""),
        ).joinToString("\n")
        val original = Vless.parse(source)
        assertEquals(5, original.size)
        val snapshot = Vless.compact(SubscriptionHttp.read(source.byteInputStream()))
        assertFalse(snapshot.contains('#'))
        assertFalse(snapshot.contains("encryption="))
        assertEquals(original, Vless.parse(snapshot))
    }

    @Test fun probePinsServerIpKeepsSniAndOpensNoLocalPorts() {
        val profile = Vless.parse(tls).single()
        val config = JsonParser.parseString(profile.config("192.0.2.10")).asJsonObject
        assertEquals(0, config["inbounds"].asJsonArray.size())
        val out = config["outbounds"].asJsonArray.single().asJsonObject
        assertEquals("vless", out["protocol"].asString)
        assertEquals("192.0.2.10", out["settings"].asJsonObject["address"].asString)
        val stream = out["streamSettings"].asJsonObject
        assertEquals("node.example", stream["tlsSettings"].asJsonObject["serverName"].asString)
        assertEquals("none", config["log"].asJsonObject["loglevel"].asString)
        assertFalse(profile.toString().contains(id))
        assertFalse(profile.toString().contains(profile.host))
        assertThrows(IllegalArgumentException::class.java) { profile.config("other.example") }
    }

    @Test fun tunnelUsesNoListenersAndPreservesRealitySettings() {
        val profile = Vless.parse(reality).single()
        val root = JsonParser.parseString(profile.config("2001:db8::1")).asJsonObject
        assertEquals(0, root["inbounds"].asJsonArray.size())
        val out = root["outbounds"].asJsonArray.single().asJsonObject
        assertEquals("xtls-rprx-vision", out["settings"].asJsonObject["flow"].asString)
        val options = out["streamSettings"].asJsonObject["realitySettings"].asJsonObject
        assertEquals(dummy, options["password"].asString)
        assertEquals("f0a1", options["shortId"].asString)
        assertEquals("chrome", options["fingerprint"].asString)
        assertEquals("test.example", options["serverName"].asString)
    }

    @Test fun malformedUnsupportedOrUnsafeProfilesAreNotDowngraded() {
        val rejected = listOf(
            base, tls + "&allowInsecure=1", tls + "&security=none", tls + "&extra=foo",
            tls.replace("tcp", "kcp"), tls.replace(id, "bad"), tls.replace("443", "0"),
            reality.replace(dummy, "broken"), reality.replace("f0A1", "abc"),
            reality.replace("chrome", "unknown"), reality.replace("sni=test.example", "sni=%00"),
            reality.replace("xtls-rprx-vision", "unknown"), reality + "&fp=chrome",
        )
        assertTrue(Vless.parse(rejected.joinToString("\n")).isEmpty())
        assertEquals(1, Vless.parse(rejected.joinToString("\n") + "\n" + tls).size)
    }

    @Test fun unusableLiteralOnlyRefreshCannotReplaceTheStoredSubscription() {
        val rejected = listOf(
            "127.0.0.1", "127.1", "2130706433", "192.168.10.2", "100.64.0.10",
            "169.254.1.1", "[::1]", "[::ffff:127.0.0.1]", "[fd00::1]", "[2001:db8::1]",
        ).joinToString("\n") { tls.replace("node.example", it) }
        assertTrue(Vless.parse(rejected).isEmpty())
        val global = reality.replace("node.example", "[2606:4700:4700::1111]")
        val v4 = tls.replace("node.example", "1.1.1.1")
        val kept = Vless.parse("$rejected\n$tls\n$global\n$v4")
        assertEquals(listOf("node.example", "2606:4700:4700::1111", "1.1.1.1"), kept.map { it.host })
    }

    @Test fun boundsAreEnforcedBeforeBuildingConfigs() {
        assertTrue(Vless.parse(tls + "#" + "x".repeat(4096)).isEmpty())
        assertTrue(Vless.parse(tls + "\n" + "x".repeat(1_048_576)).isEmpty())
        val many = (1..300).joinToString("\n") { tls.replace(":443", ":$it") }
        assertEquals(256, Vless.parse(many).size)
        val v6 = Vless.parse(tls.replace("node.example", "[2606:4700:4700::1111]") + "&sni=node.example").single()
        assertEquals("2606:4700:4700::1111", v6.host)
    }
}
