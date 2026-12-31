package app.velamirel.xraylab

import com.google.gson.JsonParser
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class Hysteria2Test {
    private val link = "hy2://demo:p+%40ss@hy.example/?sni=front.example&obfs=salamander&obfs-password=a%2Bb%26c"
    private val auth = "demo:p+@ss"
    private val mask = """{"udp":[{"type":"salamander","settings":{"password":"a+b&c"}}]}"""
    private val xray = """{"protocol":"hysteria","settings":{"version":2,"address":"hy.example","port":443},
        "streamSettings":{"network":"hysteria","security":"tls","finalmask":$mask,
        "tlsSettings":{"serverName":"front.example","alpn":["h3"],"allowInsecure":false},
        "hysteriaSettings":{"version":2,"auth":"$auth"}}}"""
    private val sing = """{"type":"hysteria2","server":"hy.example","server_port":443,"password":"$auth",
        "tls":{"enabled":true,"server_name":"front.example","insecure":false,"alpn":["h3"]},
        "obfs":{"type":"salamander","password":"a+b&c"}}"""
    private val clash = """{"proxies":[{"name":"test","type":"hysteria2","server":"hy.example","port":443,
        "password":"$auth","sni":"front.example","obfs":"salamander","obfs-password":"a+b&c","alpn":["h3"]}]}"""

    private fun outbound(p: Profile, ip: String) =
        JsonParser.parseString(p.config(ip)).asJsonObject["outbounds"].asJsonArray.single().asJsonObject

    @Test fun allFormatsRoundTripTheSameProfileWithPhysicalIpAndOriginalIdentity() {
        val p = Vless.parse(link).single()
        assertEquals("hysteria2", p.security)
        assertEquals("quic", p.network)
        assertEquals("Hysteria 2 · QUIC · fm", p.protocolLabel)
        for (text in listOf(
            xray, sing, clash, """{"outbounds":[$xray,$sing]}""",
            link.replace("hy2://", "hysteria2://").replace("p+", "p%2B") + "&alpn=h3&insecure=0#private-marker",
            Base64.encode(link.encodeToByteArray()),
        )) {
            assertEquals(listOf(p), parseSubscriptionReport(text).profiles)
            assertEquals(listOf(p), readProfileDocument(text.byteInputStream()).batch.profiles)
        }
        assertEquals(p, Vless.parseStoredLine(p.subscriptionLink()))
        assertEquals(listOf(p), Vless.parse(Vless.compact(listOf(p))))
        for (ip in listOf("192.0.2.1", "2001:db8::1")) {
            val out = outbound(p, ip)
            assertEquals("hysteria", out["protocol"].asString)
            val settings = out.getAsJsonObject("settings")
            assertEquals(ip, settings["address"].asString)
            assertEquals(443, settings["port"].asInt)
            assertEquals(2, settings["version"].asInt)
            val stream = out.getAsJsonObject("streamSettings")
            assertEquals("hysteria", stream["network"].asString)
            assertEquals("tls", stream["security"].asString)
            assertEquals(2, stream.getAsJsonObject("hysteriaSettings")["version"].asInt)
            assertEquals(auth, stream.getAsJsonObject("hysteriaSettings")["auth"].asString)
            assertEquals("front.example", stream.getAsJsonObject("tlsSettings")["serverName"].asString)
            assertEquals(JsonParser.parseString("""["h3"]"""), stream.getAsJsonObject("tlsSettings")["alpn"])
            assertEquals(JsonParser.parseString(mask), stream["finalmask"])
        }
    }

    @Test fun identityIncludesAuthMaskAndTlsNameAndDoesNotPrintThem() {
        val forms = listOf(
            link, link.replace("demo", "other"), link.replace("front", "other"),
            link.replace("a%2B", "b%2B"), link.substringBefore("&obfs"),
        )
        val report = parseSubscriptionReport(forms.joinToString("\n") + "\n$link#duplicate")
        assertEquals(forms.size, report.profiles.size)
        assertEquals(mapOf(ImportReason.DUPLICATE to 1), report.counts)
        assertFalse(report.profiles.last().config("192.0.2.1").contains("finalmask"))
        for (marker in listOf(auth, "a+b&c", "front.example", "hy.example")) {
            assertFalse((report.toString() + report.profiles).contains(marker))
        }
    }

    @Test fun ipv6AndImplicitSniRetainTheLogicalServerAfterReopen() {
        for (host in listOf("[2606:4700:4700::1111]", "hy.example")) {
            val p = Vless.parse("hysteria2://demo%3Apass@$host:8443").single()
            assertEquals(p, Vless.parseStoredLine(p.subscriptionLink()))
            val stream = outbound(p, "192.0.2.1").getAsJsonObject("streamSettings")
            assertEquals(p.host, stream.getAsJsonObject("tlsSettings")["serverName"].asString)
        }
    }

    @Test fun ambiguousOrInsecureParametersAreNeverDiscarded() {
        for (bad in listOf(
            "&insecure=1", "&allowInsecure=true", "&alpn=h2", "&sni=other.example", "&%73ni=other.example",
            "&insecure=0&allowInsecure=false", "&pinSHA256=00", "&obfs=other", "&hop-interval=4", "&unknown=1",
            "&insecure=disabled",
        )) assertNull(Vless.parseLine(link + bad))
        assertEquals(ImportReason.HYSTERIA2_INSECURE, Vless.classifyLine("$link&insecure=1").reason)
        assertEquals(ImportReason.HYSTERIA2_OBFS, Vless.classifyLine(link.replace("salamander", "other")).reason)
        for (bad in listOf(
            link.replace("demo", "%ff"), link.replace("demo", "%0D%0A"), link.replace("front.example", "frommitm"),
            link.replace("hy.example", "127.0.0.1"), link.replace("hy.example", "hy.example:0"),
            link.replace("hy.example", "hy.example:443-444"), link.replace("/?", "/extra?"),
            link.substringBefore("&obfs-password"), link.replace("obfs=salamander&", ""),
        )) assertNull(Vless.parseLine(bad))
    }

    @Test fun malformedStructuredEntriesAreIsolatedWithoutDroppingSettings() {
        for (bad in listOf(
            xray.replace("\"version\":2", "\"version\":1"),
            xray.replace("\"network\":", "\"method\":\"hysteria\",\"network\":"),
            xray.replace("false", "true"), xray.replace("salamander", "unknown"),
            xray.replace("a+b&c", ""), xray.replace("\"udp\":", "\"tcp\":[{}],\"udp\":"),
            sing.replace("false", "true"), sing.replace("true", "false"),
            sing.replace("443,", "443,\"up_mbps\":10,"), sing.replace("[\"h3\"]", "[\"h3\",\"h2\"]"),
            clash.replace("443,", "443,\"skip-cert-verify\":true,"), clash.replace("443,", "443,\"ports\":\"1-2\","),
        )) {
            val report = parseSubscriptionReport(bad)
            assertTrue(report.profiles.isEmpty())
            assertEquals(1, report.counts.values.sum())
        }
    }
}
