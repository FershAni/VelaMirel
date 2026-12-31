package app.velamirel.xraylab

import java.io.ByteArrayInputStream
import java.io.IOException
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SubscriptionReaderTest {
    private val id = "00000000-0000-4000-8000-000000000001"
    private val tls = "vless://$id@edge.example:443?security=tls"

    @Test fun lineNumbersSurviveBomSplitCrLfAndWrappedInput() {
        val source = "\uFEFF\r\n$tls#узел\r\n  \t\rskip://ignored.example\n$tls&type=tcp#copy\rvless://bad"
        val expected = parseSubscriptionReport(source)
        assertEquals(4, expected.total)
        assertEquals(1, expected.accepted)
        assertEquals(listOf(
            SkippedLine(4, ImportReason.UNSUPPORTED_PROTOCOL),
            SkippedLine(5, ImportReason.DUPLICATE),
            SkippedLine(6, ImportReason.MALFORMED),
        ), expected.skipped)
        assertEquals(expected.skipped.associate { it.reason to 1 }, expected.counts)
        val encoded = listOf(Base64.Default, Base64.UrlSafe).map { codec ->
            "\uFEFF\r\n" + codec.encode(source.encodeToByteArray()).trimEnd('=').chunked(17).joinToString(" \r\n")
        }
        for (text in encoded + source) {
            val input = object : ByteArrayInputStream(text.encodeToByteArray()) {
                override fun read(b: ByteArray, off: Int, len: Int) = super.read(b, off, 1)
            }
            assertEquals(expected, readSubscriptionReport(input, -1))
        }
    }

    @Test fun unsupportedOnlyDocumentHasAnExplanationButCannotReplaceProfiles() {
        val source = "\nother://invalid.example\n\nother://second.example"
        for (text in listOf(source, Base64.Default.encode(source.encodeToByteArray()))) {
            val report = readSubscriptionReport(text.byteInputStream(), -1)
            assertEquals(0, report.accepted)
            assertTrue(report.profiles.isEmpty())
            assertEquals(listOf(2, 4), report.skipped.map { it.line })
            assertEquals(mapOf(ImportReason.UNSUPPORTED_PROTOCOL to 2), report.counts)
            assertThrows(IOException::class.java) { readSubscription(text.byteInputStream(), -1) }
        }
    }

    @Test fun protocolAliasesUseOnlyFixedReasonsAndNeverTurnNestedUrlsIntoProxyProfiles() {
        val aliases = mapOf(
            ImportReason.VMESS to listOf("VMess"),
            ImportReason.TROJAN to listOf("trojan"),
            ImportReason.SHADOWSOCKS to listOf("ss", "shadowsocks"),
            ImportReason.HYSTERIA to listOf("hy", "hysteria"),
            ImportReason.HYSTERIA2 to listOf("hy2", "hysteria2"),
            ImportReason.TUIC to listOf("tuic"),
            ImportReason.WIREGUARD to listOf("wg", "wireguard"),
            ImportReason.SOCKS to listOf("socks", "socks4", "socks5"),
            ImportReason.ANYTLS to listOf("anytls"),
            ImportReason.MIERU to listOf("mieru"),
            ImportReason.NAIVE to listOf("naive", "naive+https", "naive+quic"),
            ImportReason.UNSUPPORTED_PROTOCOL to listOf("private-marker"),
        )
        val names = aliases.values.flatten()
        val links = (names + listOf("http", "https")).joinToString("\n") { "$it://ignored.example" }
        val remote = parseSubscriptionReport("$links\n$tls")
        assertEquals(Vless.parse(tls), remote.profiles)
        assertEquals(aliases.mapValues { it.value.size } + (ImportReason.UNSUPPORTED_PROTOCOL to 3), remote.counts)
        assertFalse("private-marker" in remote.toString())

        val services = mapOf(
            ImportReason.HTTP_PROXY to listOf("http", "https"),
            ImportReason.DIRECT_OUTBOUND to listOf("direct", "freedom"),
            ImportReason.BLOCK_OUTBOUND to listOf("block", "blackhole"),
            ImportReason.DNS_OUTBOUND to listOf("dns"),
            ImportReason.SELECTOR to listOf("selector", "urltest"),
            ImportReason.LOOPBACK to listOf("loopback"),
        )
        val all = aliases + services
        for (field in listOf("protocol", "type")) {
            val entries = all.values.flatten().joinToString(",") { """{"$field":"$it"}""" }
            val report = parseSubscriptionReport("""{"outbounds":[$entries]}""")
            assertTrue(report.profiles.isEmpty())
            assertEquals(all.mapValues { it.value.size }, report.counts)
            assertFalse("private-marker" in report.toString())
        }
    }

    @Test fun summaryCoversAllRejectionsEvenAfterDetailLimit() {
        val source = "other://ignored\n".repeat(10_000) + "x".repeat(100_000) + "\n$tls\n$tls"
        val report = readSubscriptionReport(source.byteInputStream(), -1)
        assertEquals(10_003, report.total)
        assertEquals(1, report.accepted)
        assertEquals(256, report.skipped.size)
        assertEquals(256, report.skipped.last().line)
        assertEquals(mapOf(
            ImportReason.UNSUPPORTED_PROTOCOL to 10_000,
            ImportReason.TOO_LONG to 1,
            ImportReason.DUPLICATE to 1,
        ), report.counts)
        assertFalse(report.truncated)
    }

    @Test fun profileLimitStopsBothCountsAndDetails() {
        val links = (1..256).joinToString("\n") { tls.replace(":443", ":$it") }
        val source = "other://ignored\n$links\nother://not-read\n$tls"
        for (text in listOf(source, Base64.Default.encode(source.encodeToByteArray()))) {
            val report = parseSubscriptionReport(text)
            assertTrue(report.truncated)
            assertEquals(257, report.total)
            assertEquals((1..256).toList(), report.profiles.map { it.port })
            assertEquals(listOf(SkippedLine(1, ImportReason.UNSUPPORTED_PROTOCOL)), report.skipped)
            assertEquals(mapOf(ImportReason.UNSUPPORTED_PROTOCOL to 1), report.counts)
        }
    }

    @Test fun completeRefreshDistinguishesCapacityFromActualOverflow() {
        for (unique in 255..257) {
            val text = buildString {
                for (port in 1..minOf(unique, 256)) appendLine(tls.replace(":443", ":$port"))
                appendLine(tls.replace(":443", ":1") + "#duplicate")
                appendLine("other://unsupported.example")
                if (unique == 257) appendLine(tls.replace(":443", ":257"))
                appendLine("#subscription-userinfo: expire=1234")
            }
            val safe = Base64.UrlSafe.encode(text.encodeToByteArray()).trimEnd('=')
            for (body in listOf(text, Base64.Default.encode(text.encodeToByteArray()), safe)) {
                val report = readSubscriptionReport(body.byteInputStream(), -1, verifyRemainder = true)
                assertEquals("truncation for $unique profiles", unique > 256, report.truncated)
                assertEquals((1..minOf(unique, 256)).toList(), report.profiles.map { it.port })
                assertEquals(if (unique == 257) 1 else null, report.counts[ImportReason.LIMIT])
                assertEquals(1234L, report.expiresAtSeconds)
            }
        }
    }

    @Test fun diagnosticsKeepCountsWithoutLinkData() {
        val report = parseSubscriptionReport("$tls#private-label\n$tls&unknown=private-option\n$tls")
        val summary = report.copy(profiles = emptyList())
        assertEquals(1, summary.accepted)
        assertEquals(3, summary.total)
        assertEquals(report.toString(), summary.toString())
        val diagnostic = "$report ${report.skipped} ${report.counts}"
        for (marker in listOf(id, "edge.example", "private-label", "private-option", "vless://")) {
            assertFalse(diagnostic.contains(marker))
        }
    }

    @Test fun failuresNeverYieldPartialReports() {
        val valid = "$tls\n".encodeToByteArray()
        assertThrows(IOException::class.java) { readSubscriptionReport(valid.inputStream(), valid.size + 1L) }
        assertThrows(IOException::class.java) { readSubscriptionReport((valid + 0xff.toByte()).inputStream(), -1) }
        assertThrows(IOException::class.java) { readSubscriptionReport(valid.inputStream(), 64L * 1024 * 1024 + 1) }
        assertThrows(IOException::class.java) { parseSubscriptionReport("$tls\n" + "ю".repeat(Vless.MAX_BYTES / 2)) }
    }
}
