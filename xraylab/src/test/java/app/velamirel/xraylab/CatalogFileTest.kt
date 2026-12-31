package app.velamirel.xraylab

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class CatalogFileTest {
    @get:Rule val folder = TemporaryFolder()
    private val key = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()
    private val file get() = File(folder.root, "list")
    private val url = "https://example.test/one?value=%23"
    private val a = "vless://00000000-0000-4000-8000-000000000001@one.example:443?security=tls"
    private val b = a.replace("one.example", "two.example")
    private val profiles = Vless.parse("$a\n$b")
    private val state = SubscriptionState(url, profiles, 123)
    private val confirmed = ConfirmedProfile(profiles.last(), 456)

    private fun reopen() = SubscriptionFile(file, { key }) { from, to ->
        Files.move(File(from).toPath(), File(to).toPath(), StandardCopyOption.REPLACE_EXISTING)
    }

    // Independent wire fixtures. No production writer is used to simulate previous releases.
    private fun fixture(write: DataOutputStream.() -> Unit) {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use(write)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        file.writeBytes(cipher.iv + cipher.doFinal(out.toByteArray()))
    }

    private fun legacy(body: String) = fixture {
        writeLong(123)
        writeUTF(url)
        writeBytes(body)
    }

    @Test fun v1WithAndWithoutConfirmationIsReadOnlyUntilFirstEdit() {
        for (verified in listOf(false, true)) {
            legacy((if (verified) "#verified-v1:1:456\n" else "") + "$a\n$b")
            val before = file.readBytes()
            val original = reopen().readCatalog()
            assertEquals(state.copy(success = if (verified) confirmed else null), original.entries.single())
            assertArrayEquals(before, file.readBytes())
            val after = SubscriptionCatalog(original.entries + state.copy(source = "", id = "local"))
            reopen().saveCatalog(after)
            assertEquals(after, reopen().readCatalog())
        }
    }

    @Test fun v1RejectedLineDoesNotShiftConfirmationToNeighbour() {
        val retired = a.replace("security=tls", "security=none")
        legacy("#verified-v1:0:456\n$retired\n$b")
        assertNull(reopen().readCatalog().entries.single().success)
        legacy("#verified-v1:1:456\n$retired\n$b")
        assertEquals(confirmed, reopen().readCatalog().entries.single().success)
    }

    @Test fun independentRetryCountersAndConfirmationsSurviveRestartAndClear() {
        val catalog = SubscriptionCatalog(listOf(
            state.copy(id = "one", attempts = 2, retryAfter = 600, success = confirmed),
            state.copy(id = "two", source = "https://example.test/two", attempts = 3, retryAfter = 900),
            state.copy(id = "local", source = ""),
        ))
        reopen().saveCatalog(catalog)
        assertEquals(catalog, reopen().readCatalog())
        assertFalse(catalog.toString().contains("example"))
        assertFalse(file.readBytes().toString(Charsets.ISO_8859_1).contains("example"))
        reopen().saveCatalog(SubscriptionCatalog())
        assertFalse(file.exists())
        assertTrue(reopen().readCatalog().entries.isEmpty())
    }

    @Test fun duplicateIdentityOrInvalidLimitsCannotOverwriteCatalog() {
        val good = SubscriptionCatalog(listOf(state))
        reopen().saveCatalog(good)
        val local = state.copy(source = "", id = "local")
        val other = state.copy(source = "https://example.test/two", id = "two")
        val full = List(MAX_SOURCES) { other.copy(id = "id$it", source = "https://example.test/$it") }
        for (invalid in listOf(
            listOf(state, other.copy(id = state.id)),
            listOf(state, other.copy(source = "https://EXAMPLE.test:443/one?value=%23")),
            listOf(local, local.copy(id = "duplicate")),
            listOf(state.copy(source = "$url#label")),
            listOf(state.copy(source = "http://example.test")),
            listOf(state.copy(attempts = 4)),
            listOf(state.copy(retryAfter = -1)),
            listOf(state.copy(profiles = profiles.take(1), success = confirmed)),
            listOf(state.copy(profiles = listOf(profiles.first(), profiles.first()))),
            full + local,
        )) {
            assertThrows(IllegalArgumentException::class.java) { reopen().saveCatalog(SubscriptionCatalog(invalid)) }
            assertEquals(good, reopen().readCatalog())
        }
        reopen().saveCatalog(SubscriptionCatalog(full))
        assertEquals(full, reopen().readCatalog().entries)
    }

    @Test fun profileLimitIsPerSourceAndCannotBeSilentlyTruncated() {
        val links = List(Vless.MAX_PROFILES + 1) { a.replace("one.example", "s$it.example") }
        val all = links.map { requireNotNull(Vless.parseLine(it)) }
        val full = state.copy(profiles = all.dropLast(1))
        val combined = SubscriptionCatalog(listOf(full, state.copy(source = "", id = "local")))
        reopen().saveCatalog(combined)
        assertEquals(combined, reopen().readCatalog())
        assertThrows(IllegalArgumentException::class.java) {
            reopen().saveCatalog(SubscriptionCatalog(listOf(state.copy(profiles = all))))
        }
        assertEquals(combined, reopen().readCatalog())
        legacy(links.joinToString("\n"))
        assertThrows(IllegalArgumentException::class.java) { reopen().readCatalog() }
    }

    @Test fun unauthenticatedOrTruncatedFilesNeverReturnPartialData() {
        reopen().saveCatalog(SubscriptionCatalog(listOf(state)))
        val bytes = file.readBytes()
        file.writeBytes(bytes.copyOf(bytes.size - 1))
        assertThrows(java.security.GeneralSecurityException::class.java) { reopen().readCatalog() }
        bytes[bytes.lastIndex] = (bytes.last().toInt() xor 1).toByte()
        file.writeBytes(bytes)
        assertThrows(java.security.GeneralSecurityException::class.java) { reopen().readCatalog() }
    }

    @Test fun authenticatedFilesStillRequireValidCountsLengthsAndUniqueSources() {
        fun DataOutputStream.row(id: String, size: Int = a.length) {
            writeUTF(id)
            writeByte(0)
            writeLong(0)
            writeLong(123)
            writeUTF(url)
            writeInt(-1)
            writeLong(0)
            writeInt(size)
            writeBytes(a)
        }
        fun reject(count: Int, entries: DataOutputStream.() -> Unit) {
            fixture {
                writeLong(-2)
                writeByte(count)
                entries()
            }
            assertThrows(IllegalArgumentException::class.java) { reopen().readCatalog() }
        }
        reject(MAX_SOURCES + 1) {}
        reject(1) { row("id", Int.MAX_VALUE) }
        reject(1) { row("id", a.length - 1) }
        reject(2) {
            row("one")
            row("two")
        }
    }
}
