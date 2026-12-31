package app.velamirel.xraylab

import java.io.ByteArrayInputStream
import java.io.IOException
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ClashImportTest {
    private val id = "00000000-0000-4000-8000-000000000001"
    private val fields = "name: example, type: vless, server: edge.example, port: 443, uuid: $id, tls: true"
    private val expected = Vless.parse("vless://$id@edge.example:443?security=tls")
    private val yaml = "proxies:\n  - {$fields}"

    @Test fun jsonAndYamlExposeOnlyTheSameValidatedVlessEndpoints() {
        val json = """{"proxies":[{"type":"vless","server":"edge.example","port":443,"tls":true,"uuid":"$id"}]}"""
        val block = "\uFEFF# comment\r\nmixed-port: 7890\r\nproxies:\r\n  - " + fields.replace(", ", "\r\n    ")
        for (text in listOf(json, yaml, block)) {
            val local = readProfileDocument(text.byteInputStream())
            assertEquals(expected, local.batch.profiles)
            assertTrue(local.batch.sources.isEmpty())
            val input = object : ByteArrayInputStream(text.encodeToByteArray()) {
                override fun read(b: ByteArray, off: Int, len: Int) = super.read(b, off, minOf(1, len))
            }
            val report = readSubscriptionReport(input, -1, verifyRemainder = true)
            assertEquals(expected, report.profiles)
            assertEquals(1, report.total)
            assertFalse(report.toString().contains("edge.example"))
            assertEquals(expected, Vless.parse(Vless.compact(report.profiles)))
        }
    }

    @Test fun ignoreProviderUrlsAndRulesButRejectUnsafeOrUnsupportedEntriesIndividually() {
        val text = "proxy-providers:\n  remote:\n    url: https://feed.example/list\n" +
            "$yaml\n  - {$fields, skip-cert-verify: true}\n  - {$fields, dialer-proxy: relay}\n" +
            "  - {type: ss}\n  - {$fields, packet-encoding: xudp}\n  - {$fields}\n" +
            "rules: [MATCH, DIRECT]\n"
        val doc = readProfileDocument(text.byteInputStream(), "yaml")
        assertEquals(expected, doc.batch.profiles)
        assertTrue(doc.batch.sources.isEmpty())
        assertEquals(1, doc.batch.duplicates)
        assertEquals(4, doc.batch.skipped)
        val report = readSubscriptionReport(text.byteInputStream(), -1)
        assertEquals(1, report.counts[ImportReason.UNSAFE])
        assertEquals(1, report.counts[ImportReason.SHADOWSOCKS])
        assertEquals(1, report.counts[ImportReason.UNSUPPORTED_OPTION])
        assertEquals(1, report.counts[ImportReason.PACKET_ENCODING])
    }

    @Test fun missingTypeIsMalformedAndNotAnUnsupportedProtocol() {
        for (text in listOf(
            """{"proxies":[{},{"type":" "},{"type":"ss"}]}""",
            "proxies:\n  - {}\n  - {type: ' '}\n  - {type: ss}",
        )) {
            val report = readSubscriptionReport(text.byteInputStream(), -1)
            assertEquals(mapOf(ImportReason.MALFORMED to 2, ImportReason.SHADOWSOCKS to 1), report.counts)
        }
    }

    @Test fun oneMalformedEntryDoesNotHideTheNextCompatibleTransport() {
        val text = "proxies:\n  - {type: vless, tls: false}\n" +
            "  - {$fields, network: ws, ws-opts: {path: /path, headers: {Host: cdn.example}}}\n" +
            "  - {$fields, network: grpc, grpc-opts: {grpc-service-name: service}}"
        val report = readSubscriptionReport(text.byteInputStream(), -1)
        assertEquals(listOf("ws", "grpc"), report.profiles.map { it.network })
        assertEquals(1, report.skipped.size)
        assertEquals(report.profiles, Vless.parse(Vless.compact(report.profiles)))
    }

    @Test fun rejectAmbiguousOrExecutableYamlEvenInsideIgnoredValues() {
        for (suffix in listOf(
            "\nproxies: []", "\nextra: &a [1]\nnext: *a", "\nextra: !custom sensitive-marker",
            "\nextra: !!str plain", "\nextra: {<<: {key: value}}", "\nextra: {key: 1, key: 2}",
            "\n---\nproxies: []", "\nextra: [", "\nextra: " + "[".repeat(40) + "]".repeat(40),
        )) {
            val data = yaml + suffix
            val error = assertThrows(IOException::class.java) { readProfileDocument(data.byteInputStream(), "yml") }
            assertFalse(error.toString().contains("sensitive-marker"))
            assertTrue(error.cause == null)
            assertThrows(IOException::class.java) { readSubscriptionReport(data.byteInputStream(), -1) }
        }
    }

    @Test fun aYamlFileCannotBeReinterpretedAsAListOfHttpsSources() {
        val text = "proxy-providers:\n  another: |\n    https://feed.example/list\n"
        val doc = readProfileDocument(text.byteInputStream(), "yaml")
        assertTrue(doc.batch.sources.isEmpty())
        assertTrue(doc.batch.profiles.isEmpty())
        assertThrows(IOException::class.java) {
            readProfileDocument("https://feed.example/list".byteInputStream(), "yaml")
        }
    }

    @Test fun wrappedYamlPreservesExpiryAndCannotBecomeAnUnlimitedLocalList() {
        val source = "$yaml\n#subscription-userinfo: expire=1900000000"
        val encoded = Base64.UrlSafe.encode(source.encodeToByteArray())
        for (text in listOf(source, encoded)) {
            val local = readProfileDocument(text.byteInputStream())
            assertEquals(DocumentKind.CLASH, local.kind)
            assertEquals(1900000000L, local.batch.notices.expiresAtSeconds)
            assertTrue(local.batch.profiles.isEmpty())
            val remote = readSubscriptionReport(text.byteInputStream(), -1, verifyRemainder = true)
            assertEquals(1900000000L, remote.expiresAtSeconds)
            assertEquals(expected, remote.profiles)
        }
    }

    @Test fun anOversizedYamlDownloadStopsAtTheYamlLimit() {
        val limit = 2 * 1024 * 1024
        val bytes = (yaml + "\n#" + "x".repeat(limit + 100_000)).encodeToByteArray()
        val stream = ByteArrayInputStream(bytes)
        assertThrows(IOException::class.java) { readSubscriptionReport(stream, -1) }
        assertEquals(limit + 1, bytes.size - stream.available())
    }
}
