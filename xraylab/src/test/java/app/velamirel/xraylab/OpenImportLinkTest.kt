package app.velamirel.xraylab

import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.URLEncoder
import kotlin.io.encoding.Base64
import org.junit.Assert.*
import org.junit.Test

class OpenImportLinkTest {
    private val source = "https://Feed.example:443/a?tag=%23x+%2F&tag=2"
    private val node = "vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls"
    private fun encode(text: String) = URLEncoder.encode(text, "UTF-8")
    private fun preview(text: String) = readProfileDocument(text.byteInputStream())

    @Test fun openLinkSchemesUnwrapOnceAndPreserveInnerQueryForConfirmation() {
        val links = listOf(
            "hiddify://import/$source#Label",
            "V2RayTun://IMPORT/$source",
            "sing-box://import-remote-profile?url=${encode(source)}#Label",
            "clash://install-config?name=Two+words&url=${encode(source)}",
            "clashmeta://install-config?url=${encode(source)}",
            "v2ray://install-config?url=${encode(source)}&name=Title",
            "v2rayNG://install-config?url=${encode(source)}",
            "v2rayN://install-config?url=${encode(source)}",
            "hiddify://install-sub?url=${encode(source)}",
            "hiddify://install-config?url=${encode(source)}",
        )
        val text = links.joinToString("\r\n")
        for (input in listOf(text, Base64.UrlSafe.encode(text.encodeToByteArray()).trimEnd('='))) {
            val document = preview(input)
            assertEquals(listOf(source), document.batch.sources)
            assertEquals(links.size - 1, document.batch.duplicates)
            assertEquals(0, document.batch.skipped)
            assertFalse(document.toString().contains("tag"))
            assertTrue(readSubscriptionReport(input.byteInputStream(), -1, true).profiles.isEmpty())
        }
    }

    @Test fun wrappedProfileMatchesPlainAndRemoteSourcesAreNeverFollowed() {
        val text = listOf(
            "hiddify://import/$node#Label", "v2raytun://import/$node",
            "hiddify://install-proxy?url=${encode(node)}", "happ://add/$node",
            "hiddify://import/$source", "hiddify://import/happ://add/$node",
        ).joinToString("\n")
        val expected = Vless.parse(node)
        val local = preview(text).batch
        assertEquals(expected, local.profiles)
        assertEquals(3, local.duplicates)
        assertEquals(listOf(source), local.sources)
        assertEquals(1, local.skipped)
        for (variant in listOf(text, Base64.Default.encode(text.encodeToByteArray()))) {
            val input = object : ByteArrayInputStream(variant.encodeToByteArray()) {
                override fun read(b: ByteArray, off: Int, len: Int) = super.read(b, off, minOf(1, len))
            }
            val remote = readSubscriptionReport(input, -1, verifyRemainder = true)
            assertEquals(expected, remote.profiles)
            assertEquals(3, remote.counts[ImportReason.DUPLICATE])
            assertEquals(listOf(2, 3, 4, 5, 6), remote.skipped.map { it.line })
        }
    }

    @Test fun unsupportedCommandsAndAmbiguousOrRestrictedLinksAreNeverPromoted() {
        val query = "clash://install-config?url="
        val links = listOf(
            "hiddify:///settings/routing-options?url=${encode(source)}",
            "hiddify://import/happ://crypt5/example",
            "hiddify://import/https://127.0.0.1/list",
            "v2raytun://import/https://feed.example/list?hwid=fixture",
            query + encode("https://feed.example/list?%69nstallid=fixture"),
            query + encode(source) + "#Label?hwid=fixture",
            query + encode("https://user@feed.example/list"),
            query + encode(encode(source)),
            query + encode("hiddify://import/$source"),
            query + encode(source) + "&url=" + encode(source),
            query + encode(source) + "&unknown=true",
            query + encode(source) + "%0a" + encode(node),
            query + encode(source) + "%FF",
            query + "%ZZ", query + encode("http://feed.example/list"),
            query + encode(node),
            "sing-box://import-remote-profile?url=${encode(node)}",
        )
        for ((index, link) in links.withIndex()) {
            val batch = preview(link).batch
            assertTrue("Source at $index", batch.sources.isEmpty())
            assertTrue("Profile at $index", batch.profiles.isEmpty())
            assertEquals(1, batch.skipped)
        }
    }

    @Test fun wrappersPreserveProviderExpiryBothLocallyAndDuringRefresh() {
        val text = "hiddify://import/$node\n#subscription-userinfo: expire=1234"
        assertTrue(preview(text).batch.profiles.isEmpty())
        assertEquals(1234L, readSubscriptionReport(text.byteInputStream(), -1, true).expiresAtSeconds)
    }

    @Test fun longWrappersHaveTheSameBoundsInFileAndStreamingImports() {
        val profile = "$node#".padEnd(4090, 'x')
        val encoded = "hiddify://install-proxy?url=" + encode("$node#" + "я".repeat(900))
        val links = listOf("hiddify://import/$profile", "v2raytun://import/$profile", "happ://add/$profile",
            encoded, encoded.padEnd(8192, 'x'))
        val expected = Vless.parse(node)
        val tooLong = "$node#".padEnd(4097, 'x')
        val text = (links + listOf(encoded.padEnd(8193, 'x'), tooLong, "hiddify://import/$tooLong"))
            .joinToString("\r\n")
        for (variant in listOf(text, Base64.Default.encode(text.encodeToByteArray()))) {
            val local = preview(variant)
            assertEquals(expected, local.batch.profiles)
            assertEquals(links.size - 1, local.batch.duplicates)
            assertEquals(3, local.textReasons[ImportReason.TOO_LONG])
            val remote = readSubscriptionReport(variant.byteInputStream(), -1, verifyRemainder = true)
            assertEquals(expected, remote.profiles)
            assertEquals(local.batch.duplicates, remote.counts[ImportReason.DUPLICATE])
            assertEquals(3, remote.counts[ImportReason.TOO_LONG])
        }
    }

    @Test fun longWrapperDoesNotExtendNextCommentOrExpiryLimit() {
        val prefix = "hiddify://import/" + "$node#".padEnd(4090, 'x') + "\n"
        val comment = "#".padEnd(4097, 'c')
        val expiry = "#subscription-userinfo: expire=1234".padEnd(4097, ' ')
        val report = readSubscriptionReport((prefix + comment).byteInputStream(), -1, true)
        assertEquals(1, report.counts[ImportReason.TOO_LONG])
        assertThrows(IOException::class.java) {
            readSubscriptionReport((prefix + expiry).byteInputStream(), -1, true)
        }
    }
}
