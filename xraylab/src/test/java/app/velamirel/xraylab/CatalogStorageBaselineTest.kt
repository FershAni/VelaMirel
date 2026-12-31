package app.velamirel.xraylab

import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Locale
import javax.crypto.KeyGenerator
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class CatalogStorageBaselineTest {
    @get:Rule val folder = TemporaryFolder()

    private val key = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()

    private fun open(file: File) = SubscriptionFile(file, { key }) { from, to ->
        Files.move(File(from).toPath(), File(to).toPath(), StandardCopyOption.REPLACE_EXISTING)
    }

    private fun catalog(sourceCount: Int, profilesPerSource: Int): SubscriptionCatalog {
        val entries = List(sourceCount) { source ->
            val profiles = List(profilesPerSource) { offset ->
                val number = source * profilesPerSource + offset + 1
                val id = number.toString().padStart(12, '0')
                requireNotNull(Vless.parseStoredLine(
                    "vless://00000000-0000-4000-8000-$id@server$number.example:443?security=tls",
                ))
            }
            SubscriptionState(
                source = "https://feeds.example/catalog/$source",
                profiles = profiles,
                timestamp = 10_000L + source,
                success = ConfirmedProfile(profiles.last(), 15_000L + source),
                id = "synthetic-$source",
                attempts = source % 4,
                retryAfter = 23_000L + source,
                metadata = FeedMetadata(
                    etag = "\"synthetic-$source\"",
                    lastModified = "Wed, 01 Jan 2025 00:00:00 GMT",
                    expiresAt = 50_000L + source,
                    intervalHours = 2 + source,
                    usedBytes = 512L + source,
                    limitBytes = 2_048L + source,
                    title = "Synthetic source $source",
                ),
                failure = SubscriptionFailure.RATE_LIMIT.takeIf { source % 2 == 1 },
                serverRetryAfter = 21_000L + source,
                enabled = source % 3 != 1,
            )
        }
        return SubscriptionCatalog(entries)
    }

    private fun p(samples: List<Long>, percentile: Int): Double =
        samples.sorted()[(samples.size * percentile - 1) / 100] / 1_000_000.0

    @Test fun snapshotWriteAndReadBaselineAtOneThousandAndCurrentMaximum() {
        for ((sources, perSource) in listOf(4 to 250, 8 to 256)) {
            val expected = catalog(sources, perSource)
            val file = folder.newFile("baseline-$sources")
            val writer = open(file)
            val reader = open(file)
            val writes = mutableListOf<Long>()
            val reads = mutableListOf<Long>()
            val warmups = 3
            val samples = 20

            repeat(warmups + samples) { sample ->
                val writeStart = System.nanoTime()
                writer.saveCatalog(expected)
                val readStart = System.nanoTime()
                val restored = reader.readCatalog()
                val readEnd = System.nanoTime()
                assertEquals(expected, restored)
                if (sample >= warmups) {
                    writes.add(readStart - writeStart)
                    reads.add(readEnd - readStart)
                }
            }

            println(String.format(
                Locale.ROOT,
                "CatalogStorageBaseline JVM v3 profiles=%d sources=%d bytes=%d samples=%d " +
                    "writeP50Ms=%.1f writeP95Ms=%.1f readP50Ms=%.1f readP95Ms=%.1f",
                sources * perSource, sources, file.length(), samples,
                p(writes, 50), p(writes, 95), p(reads, 50), p(reads, 95),
            ))
        }
    }

    @Test fun tenThousandProfilesCannotReplaceCommittedSnapshotAtEitherCeiling() {
        val file = folder.newFile("committed")
        val writer = open(file)
        val committed = catalog(4, 250)
        writer.saveCatalog(committed)
        val originalBytes = file.readBytes()

        for ((sources, perSource) in listOf(8 to 1_250, 40 to 250)) {
            val attempted = catalog(sources, perSource)
            assertEquals(10_000, attempted.entries.sumOf { it.profiles.size })
            assertThrows(IllegalArgumentException::class.java) { writer.saveCatalog(attempted) }
            assertArrayEquals(originalBytes, file.readBytes())
            assertFalse(File(file.parentFile, file.name + ".new").exists())
            assertEquals(committed, open(file).readCatalog())
        }
    }
}
