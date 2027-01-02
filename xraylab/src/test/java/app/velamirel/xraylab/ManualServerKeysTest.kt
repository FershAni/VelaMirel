package app.velamirel.xraylab

import java.io.File
import java.io.IOException
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ManualServerKeysTest {
    @get:Rule val folder = TemporaryFolder()

    private fun store(file: File, cancel: () -> Unit = {}) = SubscriptionStore(
        file = SubscriptionFile(file),
        ensure = { false },
        cancel = cancel,
        now = { 1L },
        pause = {},
    )

    @Test fun explicitClearForgetsOnlyTheManualKeyAfterDeletingTheCatalog() {
        val catalog = folder.newFile("catalog")
        val prefs = mutableMapOf("automatic" to "false", "manual_key" to "A")
        store(catalog).clearHomeCatalog(prefs::get) { key ->
            assertFalse(catalog.exists())
            prefs.remove(key)
        }
        assertEquals(mapOf("automatic" to "false"), prefs)
    }

    @Test fun failedClearPreservesTheManualKey() {
        val catalog = folder.newFile("catalog")
        File(folder.newFolder("catalog.new"), "block").createNewFile()
        val prefs = mutableMapOf("manual_key" to "A")
        assertThrows(IOException::class.java) {
            store(catalog).clearHomeCatalog(prefs::get) { prefs.remove(it) }
        }
        assertTrue(catalog.exists())
        assertEquals("A", prefs["manual_key"])
    }

    @Test fun schedulerFailureAfterDeletionStillForgetsTheManualKey() {
        val catalog = folder.newFile("catalog")
        val prefs = mutableMapOf("manual_key" to "A")
        var attempted = false
        val store = store(catalog) {
            attempted = true
            error("cancel")
        }
        store.clearHomeCatalog(prefs::get) { prefs.remove(it) }
        assertTrue(attempted)
        assertFalse(catalog.exists())
        assertFalse(prefs.containsKey("manual_key"))
    }

    @Test fun clearDoesNotEraseANewerManualChoice() {
        for (failCancel in listOf(false, true)) {
            val prefs = mutableMapOf("manual_key" to "A")
            val store = store(folder.newFile()) {
                prefs["manual_key"] = "B"
                if (failCancel) error("cancel")
            }
            store.clearHomeCatalog(prefs::get) { prefs.remove(it) }
            assertEquals("B", prefs["manual_key"])
        }
    }

    @Test fun reorderAndRemovalKeepOpaqueDistinctKeysForSurvivors() {
        val keys = ManualServerKeys<String>()
        val first = "Aa"
        val second = "BB"
        assertEquals(first.hashCode(), second.hashCode())
        keys.replace(listOf(first, second))
        val firstId = keys[first]
        val secondId = keys[second]
        assertNotEquals(firstId, secondId)
        keys.replace(listOf(second, first, "new"))
        assertEquals(firstId, keys[first])
        assertEquals(secondId, keys[second])
        keys.replace(listOf(second))
        keys.replace(listOf(first, second))
        assertEquals(secondId, keys[second])
        assertNotEquals(firstId, keys[first])
    }
}
