package app.velamirel.xraylab

import java.io.EOFException
import java.io.File
import java.io.IOException
import javax.crypto.AEADBadTagException
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ShadowCatalogFileTest {
    @get:Rule val folder = TemporaryFolder()

    // Fixed distinct test-only keys. Production Android Keystore is not used here.
    private val key = SecretKeySpec(ByteArray(16) { 0x11 }, "AES")
    private val otherKey = SecretKeySpec(ByteArray(16) { 0x22 }, "AES")
    private val file get() = File(folder.root, "catalog-shadow")
    private fun reopen() = ShadowCatalogFile(file, key)
    private fun row(index: Int) =
        "vless://00000000-0000-4000-8000-000000000001@fixture-$index.example:443?security=tls"

    @Test fun tenThousandRowsRoundTripInExactOrder() {
        val rows = List(10_000) { row(it) }
        val start = System.nanoTime()
        reopen().write(rows.asSequence(), rows.size)
        val written = System.nanoTime()
        val actual = reopen().read()
        val read = System.nanoTime()
        assertEquals(rows, actual)
        println("ShadowCatalogBenchmark host rows=${rows.size} fileBytes=${file.length()} " +
            "writeNs=${written - start} readNs=${read - written}")
        assertFalse(file.readBytes().toString(Charsets.ISO_8859_1).contains("fixture-"))
    }

    @Test fun invalidCountsAndOverlongUtf8RowsCannotReplacePriorData() {
        val prior = listOf(row(1))
        reopen().write(prior.asSequence(), prior.size)
        val before = file.readBytes()
        // 2049 two-byte characters exceed the byte limit but not the character limit.
        val overlong = "\u00e9".repeat(2049)
        for ((rows, count) in listOf(
            emptyList<String>() to 0,
            emptyList<String>() to -1,
            emptyList<String>() to 10_001,
            prior to 2,
            (prior + row(2)) to 1,
            listOf(overlong) to 1,
        )) {
            assertThrows(IllegalArgumentException::class.java) {
                reopen().write(rows.asSequence(), count)
            }
            assertArrayEquals(before, file.readBytes())
            assertEquals(prior, reopen().read())
        }
    }

    @Test fun truncatedOrWrongKeyNeverReturnsAnAuthenticatedPrefix() {
        val rows = List(250) { row(it) }
        reopen().write(rows.asSequence(), rows.size)
        val bytes = file.readBytes()
        assertThrows(AEADBadTagException::class.java) { ShadowCatalogFile(file, otherKey).read() }
        file.writeBytes(bytes.copyOf(bytes.size - 1))
        assertThrows(EOFException::class.java) { reopen().read() }
    }

    @Test fun failedPublishLeavesPreviousBytesUnchangedAndRemovesStagingFile() {
        val prior = listOf(row(1))
        val next = List(250) { row(it + 2) }
        reopen().write(prior.asSequence(), prior.size)
        val before = file.readBytes()
        var stagedFile: File? = null
        val failing = ShadowCatalogFile(file, key) { staged, destination ->
            stagedFile = staged
            assertEquals(file, destination)
            assertNotEquals(file, staged)
            assertEquals(file.parentFile, staged.parentFile)
            assertEquals(next, ShadowCatalogFile(staged, key).read())
            assertArrayEquals(before, destination.readBytes())
            throw IOException("Injected publish failure")
        }
        assertThrows(IOException::class.java) { failing.write(next.asSequence(), next.size) }
        assertNotNull(stagedFile)
        assertFalse(requireNotNull(stagedFile).exists())
        assertArrayEquals(before, file.readBytes())
        assertEquals(prior, reopen().read())
    }
}
