package app.velamirel.client.dpi

import app.velamirel.client.dpi.RemoteStrategyCatalog.BYEBYEDPI_JSDELIVR_URL
import app.velamirel.client.dpi.RemoteStrategyCatalog.BYEBYEDPI_RAW_GITHUB_URL
import app.velamirel.client.dpi.RemoteStrategyCatalog.CACHE_FILE_NAME
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class CatalogRecovery248Test {
    @get:Rule val folder = TemporaryFolder()
    private val a = "https://example.org/a"
    private val b = "https://example.org/b"
    private val primary get() = folder.root.resolve(CACHE_FILE_NAME)

    private fun store(failCommit: Boolean = false) = CatalogStore(folder.root) { temp, target ->
        if (failCommit && target == primary) throw IOException("disk full")
        Files.move(temp.toPath(), target.toPath(), ATOMIC_MOVE, REPLACE_EXISTING)
    }

    private fun snapshot(url: String, time: Long = 1L) = RemoteCatalogSnapshot(
        url, RemoteStrategyCatalog.sourceLabelForUrl(url), time,
        RemoteStrategyCatalog.parseCatalogText("-s1 -o1 -Ar -o1 -At -f-1 -r1+s -As -s1 -o1+s -s-1"),
    )

    @Test fun failedDownloadOrCommitKeepsSourceAndCatalogTogether() = runBlocking {
        store().refresh(a) { Result.success(snapshot(a)) }.getOrThrow()
        val before = primary.readBytes()
        val offline = store().refresh(b) { Result.failure(IOException("offline")) }
        assertTrue(offline.isFailure)
        assertEquals(a, store().load("").selectedUrl)
        val failed = store(failCommit = true).refresh(b) { Result.success(snapshot(b)) }
        assertTrue(failed.exceptionOrNull() is CatalogSaveException)
        assertTrue(before.contentEquals(primary.readBytes()))
        assertEquals(a, store().load(b).snapshot?.sourceUrl)
        assertEquals(a, store().load(b).selectedUrl)
    }

    @Test fun corruptPrimaryRecoversPreviousSourceWithoutRelabellingIt() = runBlocking {
        store().refresh(a) { Result.success(snapshot(a)) }.getOrThrow()
        store().refresh(b) { Result.success(snapshot(b, 2)) }.getOrThrow()
        assertEquals(b, store().load(a).selectedUrl)
        primary.writeText("{")
        val recovered = store().load(b)
        assertTrue(recovered.recovered)
        assertEquals(a, recovered.selectedUrl)
        assertEquals(a, recovered.snapshot?.sourceUrl)
        store().refresh(b) { Result.success(snapshot(b, 3)) }.getOrThrow()
        primary.writeText(primary.readText().replaceFirst(b, a))
        assertEquals(a, store().load(b).selectedUrl)
        assertTrue(store().load(b).recovered)
    }

    @Test fun automaticMirrorsAreNotInterchangeableWithCustomSources() = runBlocking {
        for (mirror in listOf(BYEBYEDPI_JSDELIVR_URL, BYEBYEDPI_RAW_GITHUB_URL)) {
            store().refresh("") { Result.success(snapshot(mirror)) }.getOrThrow()
            val saved = store().load(a)
            assertEquals("", saved.selectedUrl)
            assertTrue(saved.matches(""))
            assertFalse(saved.matches(a))
        }
        assertTrue(store().refresh("") { Result.success(snapshot(a)) }.isFailure)
        assertTrue(store().refresh(a) { Result.success(snapshot(b)) }.isFailure)
        assertTrue(store().refresh(a) { Result.success(snapshot(a).copy(entries = emptyList())) }.isFailure)
        assertEquals(BYEBYEDPI_RAW_GITHUB_URL, store().load("").snapshot?.sourceUrl)
    }

    @Test fun legacyMismatchIsExplicitAndUntrustedLabelIsIgnored() {
        primary.writeText(
            """{"sourceUrl":"$a","sourceLabel":"wrong","fetchedAtMs":1,"entries":[{"args":"${snapshot(a).entries.single().args}"}]}""",
        )
        val saved = store().load(b)
        assertEquals(b, saved.selectedUrl)
        assertFalse(saved.matches(b))
        assertTrue(saved.matches(a))
        assertEquals("HTTPS", saved.snapshot?.sourceLabel)
        primary.writeText(primary.readText().replace(a, "http://example.org"))
        assertNull(store().load(b).snapshot)
    }
}
