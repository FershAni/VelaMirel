package app.velamirel.xraylab

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.zip.GZIPOutputStream
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class HappImport138Test {
    private val source = "https://feed.example/list?label=%23test+value"
    private val node = "vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls"

    @Test fun limitedLinksNeverBecomeOrdinarySourcesWhenRemovingTheLabel() {
        val entries = listOf(
            "$source#Title?installid=fixture",
            "happ://add/$source#Label?color=blue&HWID=fixture",
            "HAPP://ADD/$source#Имя?%69nstallid=fixture",
        )
        val preview = readProfileDocument(entries.joinToString("\r\n").byteInputStream())
        assertTrue(preview.batch.sources.isEmpty())
        assertEquals(3, preview.batch.skipped)
        assertEquals(3, preview.batch.notices.limited)
        assertFalse(preview.toString().contains("fixture"))
    }

    @Test fun malformedAndUnknownHappLinksAreNotOrdinaryProtectedLinks() {
        val document = readProfileDocument(
            "happ://crypt5/\nhapp://crypt999/fixture\nhapp://add/\nhapp://crypt5/example\n$node".byteInputStream(),
        )
        assertEquals(1, document.batch.happ)
        assertEquals(3, document.batch.skipped)
        assertEquals(2, document.batch.notices.malformed)
        assertEquals(1, document.batch.notices.unknownVersion)
        assertEquals(1, document.batch.profiles.size)
        assertTrue(document.batch.sources.isEmpty())
    }

    @Test fun expiredProviderDocumentCannotBeSavedAsAnUnlimitedLocalProfile() {
        val text = "#subscription-userinfo: upload=1; total=1000; expire=1234\r\n$node\n$source"
        val doc = readProfileDocument(text.byteInputStream())
        assertTrue(doc.batch.sources.isEmpty())
        assertTrue(doc.batch.profiles.isEmpty())
        assertEquals(1234L, doc.batch.notices.expiresAtSeconds)
    }

    @Test fun remoteUserInfoRetainsEarliestExpiryWithoutPromotingMetadataUrlsToSources() {
        val text = "#subscription-userinfo: upload=1; total=1000; expire=4350000000\r\n" +
            "#subscription-userinfo: expire=0; Expire = 4200000000\n#fallback-url: $source\n$node"
        for (body in listOf(text, Base64.UrlSafe.encode(text.encodeToByteArray()).trimEnd('='))) {
            val report = readSubscriptionReport(body.byteInputStream(), -1)
            assertEquals(4200000000L, report.expiresAtSeconds)
            assertEquals(1, report.accepted)
            assertFalse(report.toString().contains("feed.example"))
            assertTrue(readProfileDocument(body.byteInputStream()).batch.profiles.isEmpty())
        }
    }

    @Test fun invalidExpirationCannotTurnIntoPermanentPermission() {
        for (value in listOf("invalid", "-1", "9223372036854775807")) {
            val text = "#subscription-userinfo: expire=$value\n$node"
            assertThrows(IOException::class.java) { readProfileDocument(text.byteInputStream()) }
            assertThrows(IOException::class.java) { readSubscriptionReport(text.byteInputStream(), -1) }
        }
    }

    @Test fun normalLabelsAndExplicitlyUnlimitedSubscriptionsStillImport() {
        val preview = readProfileDocument(
            "#subscription-userinfo: total=1; expire=0\nhapp://add/$source#100% ?color=blue\n$node".byteInputStream(),
        )
        assertEquals(listOf(source), preview.batch.sources)
        assertEquals(1, preview.batch.profiles.size)
        assertEquals(0, preview.batch.skipped)
    }

    @Test fun textPreviewExplainsUnsupportedAndBrokenProfilesWithoutRepeatingTheirContents() {
        val data = "vmess://demo-value\nvless://malformed\n$node\n$node#copy\n#comment\n"
        val document = readProfileDocument(data.byteInputStream())
        assertEquals(1, document.batch.profiles.size)
        assertEquals(1, document.batch.duplicates)
        assertEquals(2, document.batch.skipped)
        assertEquals(
            mapOf(ImportReason.VMESS to 1, ImportReason.MALFORMED to 1),
            document.textReasons,
        )
        assertFalse(document.toString().contains("demo-value"))
    }

    @Test fun executableDirectivesDoNotTurnIntoPlainOrEncodedRemoteProfiles() {
        for (marker in listOf("--script-security 2", "management file", "plugin external", "config other.ovpn")) {
            val data = "$node\n$marker"
            for (text in listOf(data, Base64.Default.encode(data.encodeToByteArray()))) {
                assertThrows(IOException::class.java) { readSubscriptionReport(text.byteInputStream(), -1) }
            }
        }
    }

    @Test fun refreshingScansForExpiryAndCorruptionAfterConfirmedOverflow() {
        val links = (1..257).joinToString("\n") { node.replace(":443", ":$it") }
        val text = "$links\n#subscription-userinfo: expire=1234"
        for (body in listOf(text, Base64.UrlSafe.encode(text.encodeToByteArray()))) {
            val report = readSubscriptionReport(body.byteInputStream(), -1, verifyRemainder = true)
            assertEquals(1234L, report.expiresAtSeconds)
            assertEquals(256, report.accepted)
            assertTrue(report.truncated)
            assertThrows(IOException::class.java) {
                readSubscriptionReport(body.byteInputStream(), body.length + 1L, verifyRemainder = true)
            }
        }
        val invalidUtf8 = "$links\n".encodeToByteArray() + 0xff.toByte()
        for (body in listOf(invalidUtf8, Base64.Default.encode(invalidUtf8).encodeToByteArray())) {
            assertThrows(IOException::class.java) {
                readSubscriptionReport(body.inputStream(), -1, verifyRemainder = true)
            }
        }
        val corrupt = Base64.Default.encode("$links\n".encodeToByteArray()) + "!\n$node"
        assertThrows(IOException::class.java) {
            readSubscriptionReport(corrupt.byteInputStream(), -1, verifyRemainder = true)
        }
        assertThrows(IOException::class.java) {
            readSubscriptionReport("$links\nplugin external".byteInputStream(), -1, verifyRemainder = true)
        }
    }

    @Test fun aDamagedSmallBase64BodyCannotSwitchToPlainProfilesInTheSameBuffer() {
        val text = Base64.Default.encode("$node\n".encodeToByteArray()) + "!\n" + node.replace("443", "444")
        for (limit in listOf(8192, 5)) {
            val input = object : ByteArrayInputStream(text.encodeToByteArray()) {
                override fun read(b: ByteArray, off: Int, len: Int) = super.read(b, off, minOf(limit, len))
            }
            assertThrows(IOException::class.java) {
                readSubscriptionReport(input, -1, verifyRemainder = true)
            }
        }
    }

    @Test fun gzipFilesAndStreamsPreserveBase64UrlAndNeverFollowRemoteNestedLinks() {
        val data = gzip(Base64.UrlSafe.encode("$node#🗺\n$source".encodeToByteArray()).trimEnd('='))
        val local = readProfileDocument(data.inputStream())
        assertEquals(1, local.batch.profiles.size)
        assertEquals(listOf(source), local.batch.sources)
        val remote = readSubscriptionReport(object : ByteArrayInputStream(data) {
            override fun read(b: ByteArray, off: Int, len: Int) = super.read(b, off, minOf(1, len))
        }, data.size.toLong())
        assertEquals(1, remote.accepted)
        assertEquals(1, remote.counts[ImportReason.UNSUPPORTED_PROTOCOL])
    }

    @Test fun gzipSizeAndIntegrityChecksRunBeforeAnyImport() {
        val data = gzip(node)
        val bad = data.copyOf(data.size - 1)
        assertThrows(IOException::class.java) { readProfileDocument(bad.inputStream()) }
        assertThrows(IOException::class.java) { readSubscriptionReport(bad.inputStream(), -1) }
        assertThrows(IOException::class.java) { readSubscriptionReport(data.inputStream(), data.size + 1L) }
        assertThrows(IOException::class.java) { readSubscriptionReport((data + data).inputStream(), -1) }
        val bomb = gzip("\n".repeat(8 * 1024 * 1024) + node)
        assertThrows(IOException::class.java) { readProfileDocument(bomb.inputStream()) }
    }

    private fun gzip(text: String): ByteArray {
        val output = ByteArrayOutputStream()
        GZIPOutputStream(output).use { it.write(text.encodeToByteArray()) }
        return output.toByteArray()
    }
}
