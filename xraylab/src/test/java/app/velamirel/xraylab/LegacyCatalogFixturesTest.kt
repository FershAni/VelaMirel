package app.velamirel.xraylab


import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.IOException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class LegacyCatalogFixturesTest {
    @get:Rule val folder = TemporaryFolder()

    private val file get() = File(folder.root, "synthetic-catalog")
    private val key = newKey()
    private val first = "vless://00000000-0000-4000-8000-000000000001@first.example:443?security=tls"
    private val last = "vless://00000000-0000-4000-8000-000000000002@last.example:443?security=tls"
    private val retired = "vless://00000000-0000-4000-8000-000000000003@retired.example:443?security=none"
    private val feed = "https://feeds.example/primary"

    private fun newKey() = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()

    private fun open(key: SecretKey = this.key) = SubscriptionFile(file, { key }) { _, _ ->
        error("Reading a legacy fixture must not replace the file")
    }

    /** Serialize the fixture's historical fields directly, not via a production catalog writer. */
    private fun fixture(write: DataOutputStream.() -> Unit): ByteArray {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use(write)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        return (cipher.iv + cipher.doFinal(bytes.toByteArray())).also { file.writeBytes(it) }
    }

    private fun DataOutputStream.prefix(
        id: String,
        source: String,
        profiles: String,
        index: Int = -1,
        at: Long = 0L,
    ) {
        writeUTF(id)
        writeByte(2)
        writeLong(30_000L)
        writeLong(10_000L)
        writeUTF(source)
        writeInt(index)
        writeLong(at)
        val bytes = profiles.toByteArray(Charsets.UTF_8)
        writeInt(bytes.size)
        write(bytes)
    }

    private fun assertShadowRoundTrip(before: ByteArray, expected: SubscriptionCatalog) {
        val shadow = File(folder.root, "candidate-shadow")
        val stable = ShadowCatalogFile(shadow, key)
        val candidate = ShadowCatalogRows.encode(expected)
        stable.write(candidate.asSequence(), candidate.size)
        assertEquals(expected, ShadowCatalogRows.decode(stable.read()))
        val shadowBefore = shadow.readBytes()

        val rejected = ShadowCatalogFile(shadow, key) { staged, _ ->
            assertEquals(expected, ShadowCatalogRows.decode(ShadowCatalogFile(staged, key).read()))
            throw IOException("Injected shadow failure")
        }
        assertThrows(IOException::class.java) { rejected.write(candidate.asSequence(), candidate.size) }
        assertArrayEquals(shadowBefore, shadow.readBytes())
        assertArrayEquals(before, file.readBytes())
        assertEquals(expected, open().readCatalog())
    }

    @Test fun v1ConfirmationUsesOriginalLineIndexAfterSkippingRetiredProfile() {
        val before = fixture {
            writeLong(10_000L)
            writeUTF(feed)
            write("#verified-v1:2:12000\n$first\n$retired\n$last".toByteArray(Charsets.UTF_8))
        }

        val legacy = open().readCatalog()
        val row = legacy.entries.single()
        assertEquals("legacy", row.id)
        assertEquals(feed, row.source)
        assertEquals(listOf("first.example", "last.example"), row.profiles.map { it.host })
        assertEquals(ConfirmedProfile(row.profiles.last(), 12_000L), row.success)
        assertEquals(FeedMetadata(), row.metadata)
        assertShadowRoundTrip(before, legacy)
    }

    @Test fun v2PreservesGroupOrderAndRetryStateWithoutInventingV3Metadata() {
        val before = fixture {
            writeLong(-2L)
            writeByte(2)
            prefix("remote", feed, "$first\n$last", index = 0, at = 12_000L)
            prefix("local", "", last)
        }

        val legacy = open().readCatalog()
        val (remote, local) = legacy.entries
        assertEquals("remote", remote.id)
        assertEquals(feed, remote.source)
        assertEquals(2, remote.attempts)
        assertEquals(30_000L, remote.retryAfter)
        assertEquals(10_000L, remote.timestamp)
        assertEquals(ConfirmedProfile(remote.profiles.first(), 12_000L), remote.success)
        assertEquals(FeedMetadata(), remote.metadata)
        assertNull(remote.failure)
        assertEquals(0L, remote.serverRetryAfter)
        assertTrue(remote.enabled)
        assertEquals("local", local.id)
        assertEquals("", local.source)
        assertEquals("last.example", local.profiles.single().host)
        assertNull(local.success)
        assertShadowRoundTrip(before, legacy)
    }

    @Test fun v3ReadsIndependentMetadataTailsWithoutReorderingSourceProfiles() {
        val before = fixture {
            writeLong(-3L)
            writeByte(2)
            prefix("remote", feed, "$last\n$retired\n$first", index = 2, at = 12_000L)
            writeUTF("\"demo-etag\"")
            writeUTF("Wed, 01 Jan 2025 00:00:00 GMT")
            writeLong(40_000L)
            writeInt(14)
            writeLong(81L)
            writeLong(900L)
            writeUTF("Synthetic provider")
            writeByte(5) // RATE_LIMIT in the historical wire format
            writeLong(24_000L)
            writeBoolean(false)

            prefix("local", "", last)
            writeUTF("")
            writeUTF("")
            writeLong(0L)
            writeInt(0)
            writeLong(-1L)
            writeLong(-1L)
            writeUTF("")
            writeByte(0)
            writeLong(0L)
            writeBoolean(true)
        }

        val legacy = open().readCatalog()
        val (remote, local) = legacy.entries
        assertEquals(listOf("last.example", "first.example"), remote.profiles.map { it.host })
        assertEquals(ConfirmedProfile(remote.profiles.last(), 12_000L), remote.success)
        assertEquals(
            FeedMetadata("\"demo-etag\"", "Wed, 01 Jan 2025 00:00:00 GMT", 40_000L, 14, 81L, 900L, "Synthetic provider"),
            remote.metadata,
        )
        assertEquals(SubscriptionFailure.RATE_LIMIT, remote.failure)
        assertEquals(24_000L, remote.serverRetryAfter)
        assertFalse(remote.enabled)
        assertFalse(remote.active(20_000L))
        assertEquals("local", local.id)
        assertEquals(FeedMetadata(), local.metadata)
        assertTrue(local.active(20_000L))
        assertShadowRoundTrip(before, legacy)
    }

    @Test fun wrongKeyAndTamperedCiphertextAreRejectedWithoutRewritingFixture() {
        val before = fixture {
            writeLong(-2L)
            writeByte(1)
            prefix("remote", feed, first)
        }

        assertThrows(AEADBadTagException::class.java) { open(newKey()).readCatalog() }
        assertArrayEquals(before, file.readBytes())
        val damaged = before.clone()
        damaged[damaged.lastIndex] = (damaged.last().toInt() xor 1).toByte()
        file.writeBytes(damaged)
        assertThrows(AEADBadTagException::class.java) { open().readCatalog() }
        assertArrayEquals(damaged, file.readBytes())
    }

    @Test fun authenticatedV2WithUnexpectedTailIsNotAcceptedAsAnOlderSnapshot() {
        val before = fixture {
            writeLong(-2L)
            writeByte(1)
            prefix("remote", feed, first)
            writeByte(1)
        }

        assertThrows(IllegalArgumentException::class.java) { open().readCatalog() }
        assertArrayEquals(before, file.readBytes())
    }
}
