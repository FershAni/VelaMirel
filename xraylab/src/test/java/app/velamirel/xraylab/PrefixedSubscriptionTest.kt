package app.velamirel.xraylab

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.zip.GZIPOutputStream
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class PrefixedSubscriptionTest {
    private val id = "00000000-0000-4000-8000-000000000193"
    private val link = "vless://$id@node.example:443?security=tls&sni=front.example"
    private val group = """
        {"remarks":"Тест","outbounds":[{"protocol":"vless","settings":{"vnext":[
        {"address":"node.example","port":443,"users":[{"id":"$id","encryption":"none"}]}]},
        "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"front.example"}}}]}
    """.trimIndent().replace("\n", "")
    private val array = "[$group]"
    private val prefix = listOf(
        "#profile-title: Пример 🌊",
        "#profile-update-interval: 12",
        "#profile-web-page-url: https://page.example/info",
        "#support-url: https://support.example/help",
        "#announce: Обновление каталога",
    ).joinToString("\r\n", postfix = "\r\n")

    private fun encode(text: String) = Base64.Default.encode(text.encodeToByteArray())

    private fun fragmented(bytes: ByteArray, block: Int = 1) = object : ByteArrayInputStream(bytes) {
        override fun read(b: ByteArray, off: Int, len: Int) = super.read(b, off, minOf(block, len))
    }

    private fun remote(bytes: ByteArray) = SubscriptionHttp.readResponse(fragmented(bytes), -1L)

    private fun assertSingle(bytes: ByteArray, extension: String = "") {
        val expected = Vless.parse(link)
        val local = readProfileDocument(fragmented(bytes), extension)
        assertEquals(DocumentKind.XRAY_JSON, local.kind)
        assertEquals(expected, local.batch.profiles)
        assertTrue(local.batch.sources.isEmpty())
        assertEquals(0, local.batch.skipped)
        val report = remote(bytes)
        assertTrue(report.json)
        assertEquals(1, report.total)
        assertEquals(expected, report.profiles)
        assertEquals(report, SubscriptionHttp.readResponse(fragmented(bytes, 7), bytes.size.toLong()))
    }

    @Test fun fragmentedUnicodeMetadataBeforeGroupArrayIsNotPartOfTheCatalog() {
        assertSingle((prefix + array).encodeToByteArray(), "auto")
        assertSingle(("\uFEFF" + prefix + "\r\n  " + array).encodeToByteArray(), ".json")
    }

    @Test fun gzipContainsTheSamePrefixedDocument() {
        val bytes = ByteArrayOutputStream()
        GZIPOutputStream(bytes).use { it.write((prefix + array).encodeToByteArray()) }
        assertSingle(bytes.toByteArray())
    }

    @Test fun base64CanHaveMetadataInsideOrOutsideTheEnvelope() {
        assertSingle(encode(prefix + array).encodeToByteArray())
        assertSingle((prefix + encode(array).chunked(17).joinToString("\r\n")).encodeToByteArray())
    }

    @Test fun fullwidthHashDoesNotConsumeTheFollowingLinkAsPartOfABom() {
        val text = "\uFF03 Подпись\n$link"
        val expected = Vless.parse(link)
        for (body in listOf(text, encode(text))) {
            val bytes = body.encodeToByteArray()
            assertEquals(expected, readProfileDocument(fragmented(bytes)).batch.profiles)
            assertEquals(expected, remote(bytes).profiles)
        }
    }

    @Test fun fragmentedWrappedYamlCanStartAfterLongOuterOrInnerComment() {
        val fields = "name: example, type: vless, server: edge.example, port: 443, uuid: $id, tls: true"
        val yaml = "proxies:\n  - {$fields}"
        val expected = Vless.parse("vless://$id@edge.example:443?security=tls")
        for (body in listOf(
            "#" + "x".repeat(4090) + "\n" + encode(yaml),
            encode("#" + "x".repeat(3300) + "\n" + yaml),
        )) {
            val bytes = body.encodeToByteArray()
            val local = readProfileDocument(fragmented(bytes))
            assertEquals(DocumentKind.CLASH, local.kind)
            assertEquals(expected, local.batch.profiles)
            val report = remote(bytes)
            assertTrue(report.clash)
            assertEquals(expected, report.profiles)
        }
    }

    @Test fun brokenArrayCannotFallBackToLineScanningOrKeepAPartialResult() {
        for (invalid in listOf("[$group,", "$array trailing", "[$group,\r\n$link\r\n]")) {
            for (text in listOf(prefix + invalid, encode(prefix + invalid), prefix + encode(invalid))) {
                val bytes = text.encodeToByteArray()
                assertThrows(IOException::class.java) { readProfileDocument(fragmented(bytes)) }
                assertEquals(400, assertThrows(RefreshRefused::class.java) { remote(bytes) }.status)
            }
        }
    }

    @Test fun metadataAndNestedLinksNeverAddSourcesOrExtraProfiles() {
        val other = link.replace("node.example", "other.example")
        val nested = """{"links":["https://feed.example/sub","$other"]}"""
        val data = group.replace("\"Тест\"", nested)
        assertSingle((prefix + "[$data]").encodeToByteArray())
    }

    @Test fun earliestExpirySurvivesWrappingAndBlocksLocalExtraction() {
        val early = "#subscription-userinfo: upload=1; total=1000; expire=1234\r\n"
        val late = "#subscription-userinfo: expire=4200000000\r\n"
        for (text in listOf(
            prefix + early + array,
            encode(prefix + early + array),
            prefix + early + encode(late + array),
            late + encode(prefix + early + array),
        )) {
            val bytes = text.encodeToByteArray()
            val report = remote(bytes)
            assertEquals(1234L, report.expiresAtSeconds)
            assertEquals(Vless.parse(link), report.profiles)
            val local = readProfileDocument(fragmented(bytes))
            assertEquals(1234L, local.batch.notices.expiresAtSeconds)
            assertTrue(local.batch.profiles.isEmpty())
            assertTrue(local.batch.sources.isEmpty())
        }
    }

    @Test fun differentGroupLabelsDoNotHideDuplicates() {
        val alias = group.replace("Тест", "Копия")
        val bytes = (prefix + "[$group,$alias]").encodeToByteArray()
        val report = remote(bytes)
        assertEquals(2, report.total)
        assertEquals(listOf(SkippedLine(2, ImportReason.DUPLICATE)), report.skipped)
        assertEquals(Vless.parse(link), report.profiles)
        val local = readProfileDocument(fragmented(bytes))
        assertEquals(1, local.batch.duplicates)
        assertEquals(report.profiles, local.batch.profiles)
    }
}
