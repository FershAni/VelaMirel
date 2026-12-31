package app.velamirel.xraylab

import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import java.io.SequenceInputStream
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SubscriptionEnvelopeTest {
    private val id = "00000000-0000-4000-8000-000000000001"
    private val link = "vless://$id@node.example:443?security=tls"
    private val xray = """{"protocol":"vless","settings":{"vnext":[{"address":"node.example","port":443,
        "users":[{"id":"$id","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls"}}"""
    private val sing = """{"type":"vless","server":"node.example","server_port":443,"uuid":"$id",
        "tls":{"enabled":true}}"""

    private fun encode(text: String) = Base64.Default.encode(text.encodeToByteArray())

    private fun fragmented(text: String, block: Int = 7) = object : ByteArrayInputStream(text.encodeToByteArray()) {
        override fun read(b: ByteArray, off: Int, len: Int): Int = super.read(b, off, minOf(block, len))
    }

    @Test fun openVpnBlocksAndDirectivesNeverBecomeRemoteProfiles() {
        for (text in listOf(
            "<ca>\n$link\n</ca>",
            "\uFEFF# comment\r\n --client\rdev tun\nremote vpn.example 1194\n$link",
            "  <AUTH-USER-PASS>\n$link\n</AUTH-USER-PASS>",
            "<connection>\n$link\n</connection>",
            "$link\nproto udp",
            "$link\n--remote vpn.example",
        )) {
            for (body in listOf(text, encode(text))) {
                assertThrows(IOException::class.java) { readSubscriptionReport(fragmented(body), -1) }
            }
        }
    }

    @Test fun commentsAndLabelsMentioningOpenVpnAreStillPlainLists() {
        val text = "# client\n# <ca>\n$link#remote"
        for (body in listOf(text, encode(text))) {
            assertEquals(Vless.parse(link), readSubscription(fragmented(body), -1))
        }
    }

    @Test fun wrappedJsonUsesTheSameValidatorForBothFormatsAndArrays() {
        for (outbound in listOf(xray, sing)) {
            val group = """{"outbounds":[$outbound]}"""
            for (data in listOf(group, "[$group]")) {
                val expected = parseSubscriptionReport(data)
                assertEquals(1, expected.accepted)
                for (codec in listOf(Base64.Default, Base64.UrlSafe)) {
                    val content = "\uFEFF  \r\n$data"
                    val raw = codec.encode(content.encodeToByteArray()).trimEnd('=')
                    val envelope = "\uFEFF" + raw.chunked(13).joinToString(" \r\n")
                    val report = readSubscriptionReport(fragmented(envelope, 1), envelope.encodeToByteArray().size.toLong())
                    assertEquals(expected, report)
                    assertTrue(report.json)
                }
            }
        }
    }

    @Test fun malformedJsonAndCorruptEnvelopesCannotFallBackToPlainLinks() {
        val document = """{"outbounds":[$sing]}"""
        for (body in listOf(
            encode("{\n$link\n}"),
            encode("[$document] trailing"),
            encode(document.dropLast(1)),
            encode(document) + "!\n$link",
            encode(document) + "\n$link",
        )) {
            for (block in listOf(5, 8192)) {
                assertThrows(IOException::class.java) { readSubscriptionReport(fragmented(body, block), -1) }
            }
        }
        assertTrue(readSubscriptionReport(encode(encode(document)).byteInputStream(), -1).profiles.isEmpty())
    }

    @Test fun malformedSuffixAfterProfileLimitRejectsEntireWrappedJson() {
        val records = (1..256).joinToString(",") { sing.replace(":443", ":$it") }
        val document = """{"outbounds":[$records]}"""
        assertEquals(256, readSubscriptionReport(encode(document).byteInputStream(), -1).accepted)
        assertThrows(IOException::class.java) {
            readSubscriptionReport(encode("$document\n[").byteInputStream(), -1)
        }
    }

    @Test fun decodedPreambleCountsAtTheExactEightMiBLimit() {
        val group = """{"outbounds":[$xray]}"""
        fun stream(size: Int): InputStream {
            val spaces = size - group.length
            // Repeat complete Base64 quartets without creating multi-megabyte strings in the test.
            val quartet = encode("   ").encodeToByteArray()
            val prefix = object : InputStream() {
                private var remaining = spaces / 3 * 4
                override fun read(): Int = throw AssertionError("Read in blocks")
                override fun read(b: ByteArray, off: Int, len: Int): Int {
                    if (remaining == 0) return -1
                    val count = minOf(len, remaining)
                    for (i in 0 until count) b[off + i] = quartet[(i - remaining) and 3]
                    remaining -= count
                    return count
                }
            }
            return SequenceInputStream(prefix, encode(" ".repeat(spaces % 3) + group).byteInputStream())
        }
        val limit = 8 * 1024 * 1024
        assertEquals(1, readSubscriptionReport(stream(limit), -1).accepted)
        assertThrows(IOException::class.java) { readSubscriptionReport(stream(limit + 1), -1) }
    }
}
