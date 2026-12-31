package app.velamirel.xraylab

import com.google.gson.JsonParser
import java.io.IOException
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SingBoxOutboundTest {
    private val id = "00000000-0000-4000-8000-000000000001"
    private val base = """"type":"vless","server":"node.example","server_port":443,"uuid":"$id""""
    private val tls = """"tls":{"enabled":true,"server_name":"front.example"}"""
    private val simple = """{$base,$tls}"""
    private val link = "vless://$id@node.example:443?security=tls&sni=front.example"

    private fun parse(json: String) = parseSingBoxOutbound(JsonParser.parseString(json).asJsonObject)
    private fun group(entries: String) = """{"outbounds":[$entries]}"""

    @Test fun streamRecognizesBothFormatsAndDeduplicatesAcrossSchemas() {
        val xray = """{"protocol":"vless","settings":{"address":"node.example","port":443,"id":"$id"},
            "streamSettings":{"security":"tls","tlsSettings":{"serverName":"front.example"}}}"""
        val document = """{"route":{"final":"ignored"},"outbounds":[
            {"type":"direct"},$simple,$xray,{$base,$tls,"tag":"ignored"}]}"""
        val report = parseSubscriptionReport(document)
        assertTrue(report.json)
        assertEquals(4, report.total)
        assertEquals(1, report.accepted)
        assertEquals(1, report.counts[ImportReason.DIRECT_OUTBOUND])
        assertEquals(2, report.counts[ImportReason.DUPLICATE])
        assertEquals(Vless.parse(link), readSubscription(document.byteInputStream(), -1))
        assertFalse("ignored" in report.profiles.single().config("192.0.2.1"))
        assertFalse(id in report.toString())
    }

    @Test fun compatibleWebSocketHostAndTlsArePreservedInStoredProfileAndRuntime() {
        val entry = """{$base,"network":["tcp","udp"],"multiplex":{"enabled":false},
            "tls":{"enabled":true,"server_name":"front.example","alpn":"http/1.1","insecure":false},
            "transport":{"type":"ws","path":"/stream","headers":{"Host":["web.example"]}}}"""
        val profiles = readSubscription(group(entry).byteInputStream(), -1)
        assertEquals(Vless.parse("$link&type=ws&path=/stream&host=web.example&alpn=http/1.1"), profiles)
        val restored = Vless.parse(Vless.compact(profiles)).single()
        val runtime = JsonParser.parseString(restored.config("192.0.2.2")).asJsonObject
        val stream = runtime["outbounds"].asJsonArray.single().asJsonObject["streamSettings"].asJsonObject
        assertEquals("ws", stream["network"].asString)
        assertEquals("web.example", stream["wsSettings"].asJsonObject["host"].asString)
        assertEquals("/stream", stream["wsSettings"].asJsonObject["path"].asString)
        assertEquals("http/1.1", stream["tlsSettings"].asJsonObject["alpn"].asJsonArray.single().asString)
    }

    @Test fun realityWithVisionUsesValidatedIdentityAndDefaultUtlsFingerprint() {
        val publicValue = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT).encode(ByteArray(32) { it.toByte() })
        val entry = """{$base,"flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"front.example",
            "utls":{"enabled":true},"reality":{"enabled":true,"public_key":"$publicValue","short_id":"0a12"}}}"""
        val expected = link.replace("security=tls", "security=reality") +
            "&pbk=$publicValue&sid=0a12&fp=chrome&flow=xtls-rprx-vision"
        assertEquals(Vless.parse(expected).single(), parse(entry).profile)
        assertNull(parse(entry.replace(publicValue, "invalid")).profile)
        assertNull(parse(entry.replace("0a12", "f")).profile)
        assertNull(parse(entry.replace(""""utls":{"enabled":true},""", "")).profile)
        assertNull(parse(entry.replace(""""flow":""", """"transport":{"type":"ws"},"flow":""")).profile)
    }

    @Test fun unsupportedFieldsAreNeverSilentlyDiscarded() {
        val cases = listOf(
            """"packet_encoding":"xudp"""" to ImportReason.PACKET_ENCODING,
            """"packet_encoding":""""" to ImportReason.PACKET_ENCODING,
            """"transport":{"type":"grpc"}""" to ImportReason.GRPC,
            """"transport":{"type":"http"}""" to ImportReason.UNSUPPORTED_TRANSPORT,
            """"transport":{"type":"ws","max_early_data":512}""" to ImportReason.UNSUPPORTED_OPTION,
            """"transport":{"type":"ws","headers":{"Host":"a.example","host":"b.example"}}""" to ImportReason.MALFORMED,
            """"transport":{"type":"ws","headers":{"Other":"x"}}""" to ImportReason.UNSUPPORTED_OPTION,
            """"transport":{"type":"ws","path":"/?ed=128"}""" to ImportReason.UNSUPPORTED_VALUE,
            """"multiplex":{"enabled":true}""" to ImportReason.UNSUPPORTED_OPTION,
            """"network":"udp"""" to ImportReason.UNSUPPORTED_OPTION,
            """"network":"tcp"""" to ImportReason.UNSUPPORTED_OPTION,
            """"detour":"chain"""" to ImportReason.UNSUPPORTED_OPTION,
            """"protocol":"vless"""" to ImportReason.UNSUPPORTED_OPTION,
        )
        for ((option, reason) in cases) {
            assertEquals(option, reason, parse("""{$base,$tls,$option}""").reason)
        }
    }

    @Test fun insecureMalformedAndAmbiguousRecordsNeverBecomeProfiles() {
        val invalid = listOf(
            """{$base}""",
            simple.replace("true", "false"),
            simple.replace("true", "\"true\""),
            simple.replace("true", """true,"insecure":true"""),
            simple.replace("true", """true,"disable_sni":true"""),
            simple.replace("true", """true,"certificate":"ignored""""),
            simple.replace("true", """true,"alpn":["h2","unexpected"]"""),
            simple.replace("node.example", "127.0.0.1"),
            simple.replace("node.example", "::1"),
            simple.replace("node.example", "node.example:443?security=none#"),
            simple.replace("443", "443.9"),
            simple.replace("443", "\"443\""),
            simple.replace(id, "invalid"),
            simple.replace("\"vless\"", "[]"),
        )
        for (entry in invalid) assertNull(parse(entry).profile)
        val bad = group(invalid.joinToString(","))
        assertThrows(IOException::class.java) { readSubscription(bad.byteInputStream(), -1) }
        val mixed = group("$simple," + invalid.joinToString(","))
        assertEquals(Vless.parse(link), readSubscription(mixed.byteInputStream(), -1))
        val repeatedKey = group(simple.replace("443", """443,"server_port":444"""))
        assertThrows(IOException::class.java) { readSubscription(repeatedKey.byteInputStream(), -1) }
    }
}
