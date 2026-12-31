package app.velamirel.xraylab

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import kotlin.io.encoding.Base64

class SubscriptionStoreTest {
    @get:Rule val directory = TemporaryFolder()
    private val tls = "vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls"

    @Test fun largeRemoteListsRetainOnlyUniqueSupportedLinks() {
        val text = "\uFEFF" + "x".repeat(2 * 1024 * 1024) + "\r\n" +
            "$tls&allowInsecure=1\r\n${tls.replace("edge.example", "127.0.0.1")}\n" +
            "$tls#✈️\n$tls&type=tcp#duplicate"
        assertEquals(tls, Vless.compact(SubscriptionHttp.read(text.byteInputStream())))
        for (codec in listOf(Base64.Default, Base64.UrlSafe)) {
            val encoded = codec.encode(text.encodeToByteArray())
            val wrapped = "\uFEFF\n" + encoded.trimEnd('=').chunked(73).joinToString(" \r\n\t")
            assertEquals(tls, Vless.compact(SubscriptionHttp.read(wrapped.byteInputStream())))
        }
    }

    @Test fun clearRemovesInterruptedSaveEvenWithoutCommittedFile() {
        val saved = directory.newFile("subscription")
        val orphan = directory.newFile("subscription.new")
        clearSubscriptionFiles(saved)
        assertFalse(saved.exists())
        assertFalse(orphan.exists())
        assertTrue(orphan.createNewFile())
        clearSubscriptionFiles(saved)
        assertFalse(orphan.exists())
    }

    @Test fun httpsOnlyAndNoEmbeddedCredentialsOrIpLiterals() {
        assertEquals("subscriptions.example.org", SubscriptionHttp.url("https://subscriptions.example.org/list").host)
        listOf(
            "http://example.org", "https://user:pass@example.org", "https://example.org/#fragment",
            "https://localhost", "https://host.local.", "https://192.168.10.3", "https://[::1]",
            "https://127.1", "https://2130706433", "https://example.org\n/list",
        ).forEach { input ->
            assertThrows(IllegalArgumentException::class.java) { SubscriptionHttp.url(input) }
        }
    }

    @Test fun shareLabelsNeverEnterTheRefreshAddressOrChangeAnEncodedQuery() {
        val source = "https://subscriptions.example.org/dist/subscription.json?part=a%23b&name=a+b&part=%2523"
        for (label in listOf("", "#", "#PieProject", "#PieProjectFast", "#Список для ТВ 🌐", "#a#b?x=1")) {
            val saved = SubscriptionHttp.source(source + label)
            assertEquals(source, saved)
            val refresh = SubscriptionHttp.url(saved)
            assertEquals("part=a%23b&name=a+b&part=%2523", refresh.encodedQuery)
            assertNull(refresh.fragment)
        }
    }

    @Test fun aShareLabelCannotRelaxSubscriptionValidation() {
        for (input in listOf(
            "http://example.org/#name", "https://user:pass@example.org/#name",
            "https://127.0.0.1/#name", "https://test.local/#name", "https://[::1]/#name",
            "https://example.org/a b#name", "https://example.org/ #name", "https://example.org/\\a#name",
            "https://example.org/\t#name", "https://example.org/#name\nhttps://second.example.org",
            "https://example.org/#a\u0000b", "https://example.org/#a\u2028b", "https://example.org/#a\u2029b",
            "$tls#name",
        )) {
            assertThrows(IllegalArgumentException::class.java) { SubscriptionHttp.source(input) }
        }
    }

    @Test fun shareLabelCountsTowardsTheInputLimit() {
        val source = "https://subscriptions.example.org/list"
        val exact = "$source#".padEnd(8192, 'x')
        assertEquals(source, SubscriptionHttp.source(exact))
        assertThrows(IllegalArgumentException::class.java) { SubscriptionHttp.source(exact + "x") }
    }

    @Test fun nonPublicDnsAnswersAreRejected() {
        listOf(
            "0.0.0.0", "127.0.0.1", "10.1.1.1", "172.16.0.2", "192.168.0.1", "169.254.169.254",
            "100.64.0.10", "192.0.2.3", "198.18.1.1", "203.0.113.1", "239.255.255.250", "255.255.255.255",
            "::", "::1", "fd00::1", "fe80::1", "2001:db8::1", "2002:7f00:1::1", "::ffff:127.0.0.1",
        ).forEach { assertFalse(it, SubscriptionHttp.external(InetAddress.getByName(it))) }
        assertTrue(SubscriptionHttp.external(InetAddress.getByName("1.1.1.1")))
        assertTrue(SubscriptionHttp.external(InetAddress.getByName("2606:4700:4700::1111")))
    }

    @Test fun storedContentStillHasOneMiBByteLimit() {
        val content = "x".repeat(1_048_576)
        assertEquals(content, readStoredContent(content.byteInputStream()))
        assertThrows(IllegalArgumentException::class.java) {
            readStoredContent((content + "x").byteInputStream())
        }
    }

    @Test fun bothFormatsCloseAsSoonAs256DistinctConnectionsHaveArrived() {
        val links = (1..256).joinToString("\r\n", postfix = "\n") { tls.replace(":443", ":$it") }
        val text = "$tls&unknown=1\n" + links.substringBefore('\r') + "#duplicate\n" + links
        val bytes = text.encodeToByteArray()
        val body = bytes + ByteArray((3 - bytes.size % 3) % 3) { 10 }
        for (prefix in listOf(body, Base64.Default.encode(body).encodeToByteArray())) {
            val input = object : ByteArrayInputStream(prefix) {
                var closed = false
                override fun close() { closed = true }
                override fun read(b: ByteArray, off: Int, len: Int): Int {
                    if (available() == 0) throw AssertionError("Read past profile limit")
                    return super.read(b, off, len)
                }
            }
            val compact = Vless.compact(SubscriptionHttp.read(input, 61_439_164L))
            assertTrue(input.closed)
            assertTrue(compact.encodeToByteArray().size <= 1_048_576)
            assertEquals((1..256).toList(), Vless.parse(compact).map { it.port })
        }
    }

    @Test fun emptyBrokenOrTruncatedDownloadsDoNotYieldAReplacement() {
        val valid = "$tls\n".encodeToByteArray()
        for (body in listOf(
            "garbage".encodeToByteArray(), "$tls&allowInsecure=1".encodeToByteArray(),
            valid + 0xff.toByte(), Base64.Default.encode(valid + 0xff.toByte()).encodeToByteArray(),
            (Base64.Default.encode(valid) + "!").encodeToByteArray(),
        )) {
            assertThrows(IOException::class.java) { SubscriptionHttp.read(body.inputStream()) }
        }
        assertThrows(IOException::class.java) { SubscriptionHttp.read(valid.inputStream(), valid.size + 1L) }
        val broken = object : ByteArrayInputStream(valid) {
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (available() == 0) throw IOException()
                return super.read(b, off, len)
            }
        }
        assertThrows(IOException::class.java) { SubscriptionHttp.read(broken) }
    }

    @Test fun decompressedBodyIsBoundedEvenAfterOneValidLink() {
        val limit = 64 * 1024 * 1024
        var bytes = 0
        var exact = false
        val input = object : InputStream() {
            override fun read(): Int = throw AssertionError("Read in blocks")
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (exact && bytes == limit) return -1
                b.fill(120, off, off + len)
                if (bytes == 0) "$tls\n".encodeToByteArray().copyInto(b, off)
                bytes += len
                check(bytes <= limit + 1)
                return len
            }
        }
        assertThrows(IOException::class.java) { SubscriptionHttp.read(input) }
        assertEquals(limit + 1, bytes)
        assertThrows(IOException::class.java) { SubscriptionHttp.read(input, limit + 1L) }
        bytes = 0
        exact = true
        assertEquals("edge.example", SubscriptionHttp.read(input).single().host)
        assertEquals(limit, bytes)
    }

    @Test fun clearOrReplacementWinsOverAnOlderDownload() {
        val guard = SubscriptionUpdates()
        val stale = guard.beginRefresh()
        val edit = guard.beginEdit()
        assertThrows(IllegalStateException::class.java) { guard.beginRefresh() }
        val clear = guard.beginEdit()
        guard.endEdit(edit)
        assertThrows(IllegalStateException::class.java) { guard.beginRefresh() }
        guard.endEdit(clear)
        var saved = false
        for (ticket in listOf(stale, edit)) {
            assertThrows(IllegalStateException::class.java) { guard.commit(ticket) { saved = true } }
        }
        assertFalse(saved)
        guard.commit(guard.beginRefresh()) { saved = true }
        assertTrue(saved)
    }
}
