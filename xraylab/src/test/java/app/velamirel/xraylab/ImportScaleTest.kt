package app.velamirel.xraylab

import java.io.ByteArrayInputStream
import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Host-only measurements of the production streaming reader. No network or storage. */
class ImportScaleTest {
    private val id = "00000000-0000-4000-8000-000000000001"

    // Pairs have the same connection parameters but different display labels.
    private fun feed(rows: Int, json: Boolean) = buildString {
        if (json) append("""{"outbounds":[""")
        repeat(rows) { i ->
            val host = "n${i / 2}.example"
            if (json) {
                if (i > 0) append(',')
                append("""{"protocol":"vless","tag":"row$i","settings":""")
                append("""{"address":"$host","port":443,"id":"$id"},"streamSettings":{"security":"tls"}}""")
            } else {
                append("vless://$id@$host:443?security=tls#row$i\r\n")
            }
        }
        if (json) append("]}")
    }.encodeToByteArray()

    private class Chunked(data: ByteArray) : ByteArrayInputStream(data) {
        val consumed get() = pos
        var closed = false
            private set

        override fun read(b: ByteArray, off: Int, len: Int) = super.read(b, off, minOf(137, len))

        override fun close() {
            closed = true
            super.close()
        }
    }

    @Test fun plainStopsAtTheFirstFullSetOfUniqueProfilesWithoutReadingTheTail() {
        for (size in listOf(1_000, 10_000)) {
            val bytes = feed(size, json = false)
            val stream = Chunked(bytes)
            val report = readSubscriptionReport(stream, -1)
            assertTrue(stream.closed)
            assertTrue(stream.consumed < bytes.size)
            assertTrue(report.truncated)
            assertEquals(Vless.MAX_PROFILES, report.accepted)
            assertEquals(511, report.total)
            assertEquals(mapOf(ImportReason.DUPLICATE to 255), report.counts)
            assertEquals("n255.example", report.profiles.last().host)
        }
    }

    @Test fun jsonSeparatesDuplicatesFromLimitAndValidatesEvenTheDiscardedTail() {
        val bytes = feed(1_000, json = true)
        val stream = Chunked(bytes)
        val report = readSubscriptionReport(stream, bytes.size.toLong())
        assertTrue(stream.closed)
        assertEquals(bytes.size, stream.consumed)
        assertTrue(report.json && report.truncated)
        assertEquals(1_000, report.total)
        assertEquals(Vless.MAX_PROFILES, report.accepted)
        assertEquals(mapOf(ImportReason.DUPLICATE to 500, ImportReason.LIMIT to 244), report.counts)
        assertEquals(MAX_SKIPPED_DETAILS, report.skipped.size)
        assertEquals("n255.example", report.profiles.last().host)
        val truncated = Chunked(bytes.copyOf(bytes.size - 1))
        assertThrows(IOException::class.java) { readSubscriptionReport(truncated, -1) }
        assertTrue(truncated.closed)
    }

    @Test fun tenThousandJsonOutboundsAreValidatedWithoutIncreasingStorage() {
        val bytes = feed(10_000, json = true)
        for (length in listOf(-1L, bytes.size.toLong())) {
            val stream = Chunked(bytes)
            val report = readSubscriptionReport(stream, length, verifyRemainder = true)
            assertTrue(stream.closed)
            assertEquals(bytes.size, stream.consumed)
            assertTrue(report.json && report.confirmedOverflow)
            assertEquals(10_000, report.total)
            assertEquals(256, report.accepted)
            assertEquals(mapOf(ImportReason.DUPLICATE to 5_000, ImportReason.LIMIT to 4_744), report.counts)
            assertEquals("n255.example", report.profiles.last().host)
        }
    }

    @Test fun oversizedOrIncompleteJsonIsNeverPublishedAsAPartialList() {
        val complete = feed(10_000, json = true)
        val malformed = complete.copyOf(complete.size - 1)
        for (bytes in listOf(feed(10_001, json = true), malformed)) {
            val stream = Chunked(bytes)
            assertThrows(IOException::class.java) { readSubscriptionReport(stream, -1, verifyRemainder = true) }
            assertTrue(stream.closed)
        }
    }

    @Test fun yamlRecordBudgetDoesNotChangeWithTheJsonBudget() {
        val atLimit = "proxies:\n" + "  - malformed\n".repeat(8192)
        assertEquals(8192, readSubscriptionReport(atLimit.byteInputStream(), -1).total)
        assertThrows(IOException::class.java) {
            readSubscriptionReport((atLimit + "  - malformed\n").byteInputStream(), -1)
        }
    }

    @Test fun streamingImportMeasurementsDistinguishEarlyPreviewFromFullValidation() {
        for (json in listOf(false, true)) for (rows in listOf(1_000, 10_000)) {
            val bytes = feed(rows, json)
            fun parse() {
                val stream = Chunked(bytes)
                val result = readSubscriptionReport(stream, -1)
                assertTrue(result.truncated)
                assertEquals(Vless.MAX_PROFILES, result.accepted)
                if (json) {
                    assertEquals(rows, result.total)
                    assertEquals(bytes.size, stream.consumed)
                } else {
                    assertTrue(stream.consumed < bytes.size)
                }
            }
            repeat(2) { parse() }
            val ns = LongArray(25) {
                val start = System.nanoTime()
                parse()
                System.nanoTime() - start
            }
            ns.sort()
            fun percentile(p: Int) = ns[(p * ns.size + 99) / 100 - 1]
            val outcome = if (json) "fully-validated" else "early-preview"
            println(
                "ImportScaleBenchmark synthetic rows=$rows json=$json outcome=$outcome n=${ns.size} " +
                    "ns P50=${percentile(50)} P90=${percentile(90)} P95=${percentile(95)} P99=${percentile(99)}",
            )
        }
    }
}
