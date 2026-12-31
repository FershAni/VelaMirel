package app.velamirel.client.update

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class AppFileCacheTest {
    @get:Rule val folder = TemporaryFolder()

    @Test
    fun automaticCleanupOnlyRemovesExpiredPartialDownloads() {
        val cache = folder.newFolder("cache")
        val updates = File(cache, "updates").apply { mkdir() }
        val now = 1_790_000_000_000L
        val old = File(updates, "velamirel-1.0.0.apk.part").apply {
            writeBytes(ByteArray(20))
            assertTrue(setLastModified(now - 25 * 60 * 60 * 1000L))
        }
        val fresh = File(updates, "velamirel-1.0.1.apk.part").apply {
            writeBytes(ByteArray(30))
            assertTrue(setLastModified(now - 60_000))
        }
        val complete = File(updates, "velamirel-1.0.1.apk").apply { writeBytes(ByteArray(50)) }
        val otherCache = File(cache, "other.part").apply { writeBytes(ByteArray(10)) }
        val updateFiles = AppFileCache.temporaryUpdates(cache, updates)
        assertEquals(110L, AppFileCache.diskUsageBytes(cache))
        assertEquals(
            UpdateCacheCleanup(removedBytes = 20),
            AppFileCache.cleanTemporaryUpdates(updateFiles, CacheMaintenance.REMOVE_EXPIRED, now),
        )
        assertFalse(old.exists())
        assertTrue(fresh.exists())
        assertTrue(complete.exists())
        assertTrue(otherCache.exists())
        assertEquals(90L, AppFileCache.diskUsageBytes(cache))
        assertEquals(
            UpdateCacheCleanup(removedBytes = 30),
            AppFileCache.cleanTemporaryUpdates(
                AppFileCache.temporaryUpdates(cache, updates),
                CacheMaintenance.REMOVE_TEMPORARY,
                now,
            ),
        )
        assertEquals(60L, AppFileCache.diskUsageBytes(cache))
        assertTrue(complete.exists())
    }
}
