package app.velamirel.xraylab

import java.io.File
import java.io.IOException
import javax.crypto.KeyGenerator
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ConfirmationTest {
    @get:Rule val folder = TemporaryFolder()

    private val source = "https://example.test/one"
    private val a = fakeProfile("one.example")
    private val b = fakeProfile("two.example")
    private val state = SubscriptionState(source, listOf(a, b), 50)
    private val success = ConfirmedProfile(b, 61)

    private fun fakeProfile(name: String) = Vless.parse(
        "vless://00000000-0000-4000-8000-000000000001@$name:443?security=tls",
    ).single()

    @Test fun delayedSuccessCannotCrossReplacementOrRevocation() {
        assertNull(state.verified(a, 61, 1, 2))
        assertNull(state.copy(profiles = listOf(b)).verified(a, 61, 1, 1))
        assertNull(state.verified(a, 0, 1, 1))
        val checked = state.verified(b, 61, 3, 3)!!
        assertEquals(50L, checked.timestamp)
        assertEquals(success, checked.success)
        assertEquals(success, checked.retained(listOf(b, a), source, true))
        assertNull(checked.retained(listOf(a), source, true))
        assertNull(checked.retained(listOf(a, b), source, false))
        assertNull(checked.retained(listOf(b), "https://example.test/two", true))
    }

    @Test fun preConfirmationSnapshotAndConfirmedSnapshotSurviveRestartAndClear() {
        val key = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()
        val path = File(folder.root, "list")
        fun reopen() = SubscriptionFile(path, { key }) { from, to ->
            java.nio.file.Files.move(
                File(from).toPath(), File(to).toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING,
            )
        }
        reopen().saveCatalog(SubscriptionCatalog(listOf(state)))
        assertEquals(state, reopen().readCatalog().entries.single())
        val confirmed = state.copy(success = success)
        reopen().saveCatalog(SubscriptionCatalog(listOf(confirmed)))
        assertEquals(confirmed, reopen().readCatalog().entries.single())
        assertFalse(path.readBytes().toString(Charsets.ISO_8859_1).contains("example"))
        assertFalse(confirmed.toString().contains("example"))
        reopen().clear()
        assertEquals(SubscriptionCatalog(), reopen().readCatalog())
    }

    @Test fun failedReplaceLeavesConfirmedSnapshotIntact() {
        val key = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()
        val path = File(folder.root, "list")
        val store = SubscriptionFile(path, { key }) { from, to -> check(File(from).renameTo(File(to))) }
        val checked = state.copy(success = success)
        store.saveCatalog(SubscriptionCatalog(listOf(checked)))
        val fault = SubscriptionFile(path, { key }) { _, _ -> throw IOException() }
        assertThrows(IOException::class.java) { fault.saveCatalog(SubscriptionCatalog(listOf(state))) }
        assertEquals(checked, store.readCatalog().entries.single())
        assertFalse(File(folder.root, "list.new").exists())
    }
}
