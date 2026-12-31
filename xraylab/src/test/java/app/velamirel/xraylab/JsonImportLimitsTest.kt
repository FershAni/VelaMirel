package app.velamirel.xraylab

import java.io.IOException
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class JsonImportLimitsTest {
    private val id = "00000000-0000-4000-8000-000000000001"
    private val target = """{"address":"node.example","port":443,"id":"$id","encryption":"none"}"""
    private val identity = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT).encode(ByteArray(32) { it.toByte() })
    private val raw = """{"security":"tls","network":"raw","tlsSettings":{"alpn":["h2","http/1.1"]}}"""
    private val ws = """{"security":"tls","network":"ws","wsSettings":{"path":"/stream?ed=64","headers":{"Host":"ws.example"}}}"""
    private val xhttp = """{"security":"reality","network":"xhttp","realitySettings":{"serverName":"front.example","publicKey":"$identity","shortId":"ab"},"xhttpSettings":{"path":"/path","mode":"stream-up"}}"""

    private fun group(vararg streams: String): String {
        val records = streams.joinToString(",") {
            """{"protocol":"vless","settings":$target,"streamSettings":$it}"""
        }
        return """{"outbounds":[$records]}"""
    }

    @Test fun flatSettingsAndTransportFieldsSurviveSnapshotAndNormalizeAliases() {
        val report = parseSubscriptionReport(group(raw, ws, xhttp, raw.replace("raw", "tcp")))
        val base = "vless://$id@node.example:443?"
        val expected = Vless.parse(listOf(
            base + "security=tls&alpn=h2,http/1.1",
            base + "security=tls&type=ws&path=%2Fstream%3Fed%3D64&host=ws.example",
            base + "security=reality&type=xhttp&pbk=$identity&sni=front.example&sid=ab&path=%2Fpath&mode=stream-up",
        ).joinToString("\n"))
        assertEquals(3, expected.size)
        assertEquals(expected, report.profiles)
        assertEquals(expected, Vless.parse(Vless.compact(report.profiles)))
        assertEquals(1, report.counts[ImportReason.DUPLICATE])
    }

    @Test fun doNotDowngradeUnrecognizedSettingsOrAcceptInjectedFields() {
        val unsafe = listOf(
            raw.replace("\"alpn\"", "\"allowInsecure\":\"false\",\"alpn\""),
            raw.replace("\"h2\",\"http/1.1\"", "\"h2,http/1.1\""),
            raw.replace("\"raw\"", "\"raw\",\"sockopt\":{\"dialerProxy\":\"untrusted\"}"),
            ws.replace("\"Host\"", "\"other\""),
            ws.replace("ws.example", "ws.example&security=none"),
            xhttp.replace("\"mode\"", "\"extra\":{\"downloadSettings\":{}},\"mode\""),
            xhttp.replace("\"publicKey\"", "\"password\":\"$identity\",\"publicKey\""),
        )
        assertTrue(parseSubscriptionReport(group(*unsafe.toTypedArray())).profiles.isEmpty())
        for (invalid in listOf("443.9", "true", "\"443\"", "null", "-1")) {
            assertTrue(Vless.parse(group(raw).replace("443", invalid)).isEmpty())
        }
        assertTrue(Vless.parse(group(raw).replace("node.example", "10.0.0.1")).isEmpty())
        assertTrue(Vless.parse(group(raw).replace("node.example", "::1")).isEmpty())
    }

    @Test fun longPreamblePreservesLineNumbersAndCountsTowardTheJsonLimit() {
        val blanks = "\r\n".repeat(9000)
        val link = "vless://$id@node.example:443?security=tls"
        val report = parseSubscriptionReport(blanks + link + "\n" + link)
        assertEquals(9002, report.skipped.single().line)
        assertEquals(1, parseSubscriptionReport("\uFEFF" + blanks + group(raw)).accepted)
        val tooLong = " ".repeat(8 * 1024 * 1024) + group(raw)
        assertThrows(IOException::class.java) { readSubscriptionReport(tooLong.byteInputStream(), -1) }
        assertThrows(IOException::class.java) { readSubscriptionReport(group(raw).byteInputStream(), 8_388_609L) }
    }

    @Test fun boundIgnoredStringsAndGroupCountEvenAfterAValidProfile() {
        val tooMany = "[" + group(raw) + ",{}".repeat(1024) + "]"
        val longValue = group(raw).dropLast(1) + ",\"remarks\":\"" + "x".repeat(65537) + "\"}"
        for (document in listOf(tooMany, longValue)) {
            assertThrows(IOException::class.java) { parseSubscriptionReport(document) }
        }
        val escaped = group(raw).dropLast(1) + ",\"remarks\":\"" + "\\\"".repeat(9000) + "\"}"
        assertEquals(1, parseSubscriptionReport(escaped).accepted)
    }
}
