package app.velamirel.xraylab

import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import javax.crypto.KeyGenerator
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class SsLabelRefreshTest {
    @get:Rule val folder = TemporaryFolder()

    @Test fun threeLabelOnlyResponsesCountSixEntriesOnceAndKeepLastGoodCatalog() {
        val key = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()
        val user = Base64.UrlSafe.encode("aes-128-gcm:fixture".encodeToByteArray())
        var response = "ss://$user@edge.example:443"
        var requests = 0
        var now = 1_800_000_000_000L
        fun reopen() = SubscriptionStore(
            file = SubscriptionFile(File(folder.root, "catalog"), { key }) { from, to ->
                Files.move(File(from).toPath(), File(to).toPath(), StandardCopyOption.REPLACE_EXISTING)
            },
            ensure = { false }, cancel = {}, now = { now }, pause = {},
            fetch = {
                requests++
                val bytes = response.encodeToByteArray()
                SubscriptionHttp.readResponse(bytes.inputStream(), bytes.size.toLong())
            },
        )

        val store = reopen()
        val document = readProfileDocument("https://feed.example/list".byteInputStream())
        assertEquals(1, store.importTxt(document.batch).added)
        val original = store.activeSnapshot()
        val selected = original.groups.single().single()
        assertTrue(store.confirm(selected, original.revision))
        val previous = store.overview().sources.single()

        now += 60_000
        requests = 0
        val labels = (1..6).joinToString("\n") { "ss://$user@1:443#private-label-$it" }
        response = Base64.encode(labels.encodeToByteArray())
        val notice = store.refresh()
        assertEquals(3, requests)
        assertEquals(1, notice.failed)
        assertEquals(0, notice.refreshed)
        assertEquals(SubscriptionFailure.INVALID, notice.failure)
        assertEquals(0, notice.duplicates)
        assertEquals(6, notice.skipped)
        val expected = mapOf(ImportReason.SS_LABEL_ONLY to 6)
        assertEquals(expected, notice.reasons)
        assertEquals(expected, store.reportFlow.value?.counts)
        assertFalse("private-label" in "$notice ${store.reportFlow.value}")

        val restored = reopen()
        val source = restored.overview().sources.single()
        assertEquals(previous.id, source.id)
        assertEquals(previous.updated, source.updated)
        assertEquals(3, source.attempts)
        val current = restored.activeSnapshot()
        assertEquals(original.groups, current.groups)
        assertEquals(selected, current.verified.single().profile)
    }
}
