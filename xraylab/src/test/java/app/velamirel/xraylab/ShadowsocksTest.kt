package app.velamirel.xraylab

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.net.URLEncoder
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ShadowsocksTest {
    private val peer = "ss.example:8388"
    private val marker = "fixture+:@/пароль %"
    private val uri = "ss://aes-128-gcm:" + URLEncoder.encode(marker, "UTF-8").replace("+", "%20") + "@$peer"
    private val fields = """"address":"ss.example","port":8388,"method":"aes-128-gcm","password":"$marker""""
    private val xray = """{"protocol":"shadowsocks","settings":{$fields}}"""
    private val singBox = """{"type":"shadowsocks","server":"ss.example","server_port":8388,"method":"aes-128-gcm","password":"$marker"}"""
    private val clash = """{"type":"ss","server":"ss.example","port":"8388","cipher":"aes-128-gcm","password":"$marker","udp":true}"""
    private fun settings(profile: Profile): JsonObject {
        val json = JsonParser.parseString(profile.config("192.0.2.2")).asJsonObject
        val outbound = json.getAsJsonArray("outbounds").single().asJsonObject
        assertEquals("shadowsocks", outbound.get("protocol").asString)
        val settings = outbound.getAsJsonObject("settings")
        assertEquals(setOf("address", "port", "method", "password"), settings.keySet())
        assertEquals("192.0.2.2", settings.get("address").asString)
        assertEquals(8388, settings.get("port").asInt)
        return settings
    }

    @Test fun sip002AndLegacyPreserveLiteralPlusPunctuationAndUtf8() {
        val credentials = "aes-128-gcm:$marker"
        val encoded = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT).encode(credentials.encodeToByteArray())
        val legacy = Base64.encode("$credentials@$peer".encodeToByteArray())
        val profile = checkNotNull(Vless.parseLine(uri))
        assertEquals("shadowsocks", profile.security)
        val aliases = listOf(uri, uri.replace("%2B", "+"), "ss://$encoded@$peer/#test", "ss://$legacy", "shadowsocks://$encoded@$peer")
        for (input in aliases) {
            assertEquals(profile, Vless.parseLine(input))
            assertEquals(profile, readTxtImport(input.byteInputStream()).profiles.single())
        }
        val report = parseSubscriptionReport(aliases.joinToString("\n"))
        assertEquals(listOf(profile), report.profiles)
        assertEquals(mapOf(ImportReason.DUPLICATE to aliases.size - 1), report.counts)
        assertEquals(profile, Vless.parseStoredLine(profile.subscriptionLink()))
        assertEquals(profile, Vless.parse(Base64.encode(Vless.compact(listOf(profile)).encodeToByteArray())).single())
        assertFalse("fixture" in "$profile $report")
        assertFalse(encoded in "$profile $report")
        assertNotEquals(profile, Vless.parseLine(uri.replace("fixture", "different")))
        val fields = settings(profile)
        assertEquals("aes-128-gcm", fields.get("method").asString)
        assertEquals(marker, fields.get("password").asString)
    }

    @Test fun xrayLegacyServersSingBoxClashAndYamlMapToOnePinnedPeer() {
        val profile = checkNotNull(Vless.parseLine(uri))
        for (doc in listOf(
            xray, """{"outbounds":[{"protocol":"shadowsocks","settings":{"servers":[{$fields}]},"streamSettings":{"network":"tcp","security":"none"}}]}""",
            singBox, """{"outbounds":[$singBox]}""", """{"proxies":[$clash]}""",
            "proxies:\n  - {type: ss, server: ss.example, port: 8388, cipher: aes-128-gcm, password: '$marker', udp: true}",
        )) {
            assertEquals(listOf(profile), parseSubscriptionReport(doc).profiles)
            assertEquals(listOf(profile), readProfileDocument(doc.byteInputStream()).batch.profiles)
        }
    }

    @Test fun ss2022KeyMaterialIsKeptExactlyAndIpv6IsBracketed() {
        for ((method, size) in listOf(
            "2022-blake3-aes-128-gcm" to 16, "2022-blake3-aes-256-gcm" to 32, "2022-blake3-chacha20-poly1305" to 32,
        )) {
            val part = Base64.encode(ByteArray(size) { (250 + it).toByte() })
            val password = if ("chacha" in method) part else "$part:$part"
            val user = URLEncoder.encode(password, "UTF-8")
            val profile = checkNotNull(Vless.parseLine("ss://$method:$user@[2606:4700:4700::1111]:8388"))
            assertTrue(profile.subscriptionLink().contains("@["))
            assertEquals(profile, Vless.parseStoredLine(profile.subscriptionLink()))
            assertEquals(password, settings(profile).get("password").asString)
            assertEquals(method, settings(profile).get("method").asString)
            assertNull(Vless.parseLine("ss://$method:YWJj@$peer"))
            if ("chacha" in method) assertNull(Vless.parseLine("ss://$method:$user%3A$user@$peer"))
        }
    }

    @Test fun localAndReservedServersAreNeverDialedOrMisreportedAsUnsupportedCiphers() {
        for ((address, reason) in listOf(
            "127.0.0.1" to ImportReason.SS_LOOPBACK, "[::1]" to ImportReason.SS_LOOPBACK,
            "0" to ImportReason.SS_NUMERIC, "123" to ImportReason.SS_NUMERIC,
            "localhost" to ImportReason.SS_LOOPBACK, "node.local" to ImportReason.SS_LOCAL,
            "192.168.0.1" to ImportReason.SS_RESERVED, "0.0.0.0" to ImportReason.SS_RESERVED,
        )) assertEquals(reason, Vless.classifyLine(uri.replace("ss.example", address)).reason)
        assertEquals(ImportReason.SS_CREDENTIAL, Vless.classifyLine(uri.replace("fixture", "%00")).reason)
    }

    @Test fun unsafeOrUnrepresentableSettingsNeverBecomePlainShadowsocks() {
        assertEquals(ImportReason.SS_PLUGIN, Vless.classifyLine("$uri/?plugin=obfs-local").reason)
        assertEquals(ImportReason.SS_METHOD, Vless.classifyLine(uri.replace("aes-128-gcm", "none")).reason)
        for (bad in listOf(
            uri.replace("ss.example", "127.0.0.1"), uri.replace("ss.example", "internal.local"),
            uri.replace("fixture", "%FF"), uri.replace("fixture", "%00"), uri.replace(":8388", ":65536"),
            "$uri/path", "$uri/?type=tcp&type=raw", "$uri?unknown=1", "$uri?security=tls",
            "ss://aes-128-gcm:@$peer", "ss://%XX@$peer",
        )) assertNull(Vless.parseLine(bad))
        val broken = listOf(
            """{"protocol":"shadowsocks","settings":{"servers":[{$fields},{$fields}]}}""",
            xray.dropLast(1) + ""","streamSettings":{"security":"tls"}}""",
            xray.replace("8388", "8388.0"),
            singBox.dropLast(1) + ""","plugin":"simple-obfs"}""",
            singBox.dropLast(1) + ""","network":"tcp"}""",
            """{"proxies":[${clash.replace("true", "false")}]}""",
            """{"proxies":[${clash.dropLast(1)},"dialer-proxy":"another"}]}""",
        )
        for (doc in broken) {
            val report = parseSubscriptionReport(doc)
            assertTrue(report.profiles.isEmpty())
            assertEquals(1, report.counts.values.sum())
            assertFalse("fixture" in report.toString())
        }
    }
}
