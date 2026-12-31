package app.velamirel.xraylab

import java.io.ByteArrayInputStream
import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class TxtImportTest {
    private val tls = "vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls"
    private val signed = "https://Feed.Example:443/a?tag=%23x+%2F&tag=2"

    @Test fun splitBomMixedNewlinesAndQueriesKeepTheFirstOriginalAddress() {
        val text = "\uFEFF  # тест\r\n \t\r  $tls#узел\n$signed#версия 1\r" +
            "$tls&type=tcp#copy\r\nhttps://feed.example/a?tag=%23x+%2F&tag=2#new\n" +
            "$signed&another=3\nHAPP://Crypt5/ignored\nhapp://crypt/another\nwrong"
        val input = object : ByteArrayInputStream(text.encodeToByteArray()) {
            var closed = false
            override fun read(b: ByteArray, off: Int, len: Int) = super.read(b, off, minOf(1, len))
            override fun close() { closed = true }
        }
        val preview = readTxtImport(input)
        assertTrue(input.closed)
        assertEquals(listOf(Vless.parseLine(tls)), preview.profiles)
        assertEquals(listOf(signed, "$signed&another=3"), preview.sources)
        assertEquals(2, preview.duplicates)
        assertEquals(1, preview.skipped)
        assertEquals(2, preview.happ)
        assertEquals("TxtImport([redacted])", preview.toString())
    }

    @Test fun rejectsLocalUnsafeEmbeddedAndUnsupportedEntries() {
        val lines = listOf(
            "https://127.0.0.1/x", "https://[::1]/x", "https://localhost/a",
            "https://a.LOCAL./x", "https://a.lan/x", "https://home.arpa/x",
            "http://feed.example/x", "https://me:password@feed.example/a",
            "https://feed.example/one https://feed.example/two",
            "https://feed.example/a\u0000", "happ://other", "look $signed",
            """{"url":"$signed","link":"$tls"}""", """["$signed"]""",
            tls.replace("edge.example", "127.0.0.1"), tls.replace("edge.example", "box.local"),
            "$tls&allowInsecure=1", "$tls&unsupported=1",
        )
        val result = readTxtImport(lines.joinToString("\n").byteInputStream())
        assertEquals(TxtImport(emptyList(), emptyList(), 0, lines.size, 0), result)
    }

    @Test fun countsProfilesAndSourcesIndependentlyAndReadsPastLimits() {
        val text = buildString {
            for (i in 0..Vless.MAX_PROFILES) appendLine(tls.replace("edge.", "edge$i."))
            for (i in 0..MAX_SOURCES) appendLine("https://feed.example/$i")
            appendLine(tls.replace("edge.", "edge0."))
            appendLine("https://feed.example/0#same")
            appendLine("happ://crypt4/local")
        }
        val result = readTxtImport(text.byteInputStream())
        assertEquals(Vless.MAX_PROFILES, result.profiles.size)
        assertEquals(MAX_SOURCES, result.sources.size)
        assertEquals(2, result.duplicates)
        assertEquals(2, result.skipped)
        assertEquals(1, result.happ)
    }

    @Test fun exactByteLimitAcceptsNextLineAfterHugeLineAndOneExtraByteFailsClosed() {
        val size = 8 * 1024 * 1024
        val bytes = ByteArray(size + 1) { 'x'.code.toByte() }
        val last = "\n$signed#метка".encodeToByteArray()
        last.copyInto(bytes, size - last.size)
        val result = readTxtImport(ByteArrayInputStream(bytes, 0, size))
        assertEquals(listOf(signed), result.sources)
        assertEquals(1, result.skipped)
        assertThrows(IOException::class.java) { readTxtImport(bytes.inputStream()) }
    }

    @Test fun invalidUtf8EvenAfterValidEntriesInACommentRejectsTheEntireFileAndClosesIt() {
        for (invalid in listOf(byteArrayOf(-61, 40), byteArrayOf(-16, -97))) {
            val input = object : ByteArrayInputStream("$tls\n$signed\n# ".encodeToByteArray() + invalid) {
                var closed = false
                override fun close() { closed = true }
            }
            assertThrows(IOException::class.java) { readTxtImport(input) }
            assertTrue(input.closed)
        }
    }
}
