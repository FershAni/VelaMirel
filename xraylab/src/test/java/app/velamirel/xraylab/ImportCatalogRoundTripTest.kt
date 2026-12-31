package app.velamirel.xraylab

import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import javax.crypto.KeyGenerator
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ImportCatalogRoundTripTest {
    @get:Rule val folder = TemporaryFolder()
    private val secret = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()
    private val id = "00000000-0000-4000-8000-000000000001"
    private val feeds = mutableMapOf<String, String>()
    private var now = 1_800_000_000_000L

    private fun link(name: String) = "vless://$id@$name.example:443?security=tls"

    private fun reopen() = SubscriptionStore(
        file = SubscriptionFile(File(folder.root, "catalog"), { secret }) { from, to ->
            Files.move(File(from).toPath(), File(to).toPath(), StandardCopyOption.REPLACE_EXISTING)
        },
        ensure = { false }, cancel = {}, now = { now }, pause = {},
        fetch = { source ->
            val bytes = feeds.getValue(source).encodeToByteArray()
            SubscriptionHttp.readResponse(bytes.inputStream(), bytes.size.toLong())
        },
    )

    private fun SubscriptionStore.accept(text: String): ManagerNotice {
        val document = readProfileDocument(text.byteInputStream())
        return importTxt(document.batch, document.report, overview().plan(document.batch), document.textReasons)
    }

    @Test fun compatibleDocumentsPersistAndReachTheSameConnectionConfigAfterReopen() {
        val ws = link("wrapped") + "&type=ws&path=%2Fmedia&host=front.example"
        val documents = listOf(
            link("plain"),
            Base64.encode(ws.encodeToByteArray()),
            """{"outbounds":[{"protocol":"vless","settings":{"address":"xray.example","port":443,"id":"$id"},
                "streamSettings":{"security":"tls"}}]}""",
            """{"outbounds":[{"type":"vless","server":"sing.example","server_port":443,"uuid":"$id",
                "tls":{"enabled":true}}]}""",
            "proxies:\n  - {name: test, type: vless, server: clash.example, port: 443, uuid: $id, tls: true}",
        )
        val expected = listOf(link("plain"), ws, link("xray"), link("sing"), link("clash"))
            .map { Vless.parse(it).single() }
        documents.forEach { assertEquals(1, reopen().accept(it).added) }
        val store = reopen()
        val snapshot = store.activeSnapshot()
        assertEquals(expected, snapshot.groups.single())
        val search = CandidateSearch(snapshot.groups, generation = 1, restricted = false)
        for (profile in expected) {
            val selected = checkNotNull(search.next())
            assertEquals(profile, selected)
            assertEquals(profile.config("192.0.2.1"), selected.config("192.0.2.1"))
        }
        assertNull(search.next())
        assertTrue(store.confirm(expected[1], snapshot.revision))
        assertEquals(expected[1], reopen().activeSnapshot().verified.single().profile)
    }

    @Test fun maskReasonReachesMainNoticeEvenIfAllProfilesAreRejectedOnRefresh() {
        val source = "https://first.example/list"
        val rejected = link("mask") + "&fm=%7B%22tcp%22%3A%5B%7B%7D%5D%7D"
        feeds[source] = link("valid") + "\n" + rejected
        val store = reopen()
        val notice = store.accept(source)
        assertEquals(mapOf(ImportReason.FINAL_MASK to 1), notice.reasons)
        assertEquals(1, notice.unsupportedMasks)
        assertEquals(1, notice.skipped)
        assertEquals(1, notice.added)
        feeds[source] = rejected
        val failure = store.refresh()
        assertEquals(1, failure.failed)
        assertEquals(notice.reasons, failure.reasons)
        assertEquals(1, failure.unsupportedMasks)
        assertEquals(1, failure.skipped)
        assertEquals(Vless.parse(link("valid")), reopen().overview().profiles)
    }

    @Test fun localTextBase64AndJsonListsKeepReasonsSeparateFromDuplicates() {
        val store = reopen()
        for (format in listOf("text", "base64", "json")) {
            val node = link(format)
            val lines = listOf(node, "$node#copy", "$node&type=unknown", "$node&allowInsecure=1")
            val text = lines.joinToString("\n")
            val notice = store.accept(when (format) {
                "json" -> lines.joinToString(prefix = "[", postfix = "]") { "\"$it\"" }
                "base64" -> Base64.encode(text.encodeToByteArray())
                else -> text
            })
            assertEquals(1, notice.added)
            assertEquals(1, notice.duplicates)
            assertEquals(2, notice.skipped)
            assertEquals(mapOf(ImportReason.UNSUPPORTED_TRANSPORT to 1, ImportReason.UNSAFE to 1), notice.reasons)
            assertFalse(notice.toString().contains(id))
        }
    }

    @Test fun structuredReportCountsEachRejectedOutboundOnce() {
        val node = """{"protocol":"vless","settings":{"address":"xray.example","port":443,"id":"$id"},
            "streamSettings":{"security":"tls"}}"""
        val notice = reopen().accept("""{"outbounds":[$node,$node,{"protocol":"unsupported"}]}""")
        assertEquals(1, notice.added)
        assertEquals(1, notice.duplicates)
        assertEquals(1, notice.skipped)
        assertEquals(mapOf(ImportReason.UNSUPPORTED_PROTOCOL to 1), notice.reasons)
    }

    @Test fun happNoticesDoNotCountRecognizedProtectedLinksAsRejected() {
        val notice = reopen().accept(listOf(
            link("valid"), "happ://crypt5/", "happ://crypt999/fixture", "happ://add/",
            "happ://crypt5/fixture", "https://feed.example/list#Title?installid=fixture",
        ).joinToString("\n"))
        assertEquals(1, notice.added)
        assertEquals(1, notice.happ)
        assertEquals(4, notice.skipped)
        assertEquals(mapOf(
            ImportReason.HAPP_MALFORMED to 2,
            ImportReason.HAPP_VERSION to 1,
            ImportReason.HAPP_LIMITED to 1,
        ), notice.reasons)
        assertFalse(notice.toString().contains("fixture"))
    }

    @Test fun refreshCombinesReasonsFromSuccessfulAndFailedFeedsAndResetsThemOnRecovery() {
        val first = "https://first.example/list"
        val second = "https://second.example/list"
        val third = "https://third.example/list"
        val a = link("a")
        val b = link("b")
        val c = link("c")
        feeds.putAll(mapOf(first to a, second to b, third to c))
        val store = reopen()
        assertEquals(3, store.accept("$first\n$second\n$third").added)
        val before = store.overview().sources.single { it.host == "third.example" }
        now += 1_000
        feeds[first] = "# comment\n$a\n$a#copy\n" + "$a&type=unknown\n".repeat(6)
        feeds[second] = "$b\n$b&allowInsecure=1\n" + "$b&type=unknown\n".repeat(5)
        feeds[third] = "$c&fm=%7B%22tcp%22%3A%5B%7B%7D%5D%7D"
        val notice = store.refresh()
        assertEquals(2, notice.refreshed)
        assertEquals(1, notice.failed)
        assertEquals(1, notice.duplicates)
        assertEquals(13, notice.skipped)
        assertEquals(mapOf(
            ImportReason.UNSUPPORTED_TRANSPORT to 11,
            ImportReason.UNSAFE to 1,
            ImportReason.FINAL_MASK to 1,
        ), notice.reasons)
        assertNull(store.reportFlow.value)
        val restored = reopen()
        assertEquals(before.updated, restored.overview().sources.single { it.id == before.id }.updated)
        assertEquals(Vless.parse("$a\n$b\n$c").toSet(), restored.overview().profiles.toSet())
        feeds[third] = c
        val recovered = restored.refresh(before.id)
        assertEquals(1, recovered.refreshed)
        assertEquals(0, recovered.skipped)
        assertTrue(recovered.reasons.isEmpty())
    }

    @Test fun mixedFeedsCountRejectedRowsBeyondTheSampleAndRetainLastGoodOnFailure() {
        val first = "https://first.example/list"
        val second = "https://second.example/list"
        val a = link("a")
        val b = link("b")
        val rejected = MAX_SKIPPED_DETAILS + 1
        feeds[first] = "# comment\n$a\n$a\n" + "unsupported://example\n".repeat(rejected)
        feeds[second] = "$b\n$b&unknown=true"
        val store = reopen()
        val result = store.accept("happ://add/$first\n$second\nother://invalid")
        assertEquals(2, result.added)
        assertEquals(1, result.duplicates)
        assertEquals(rejected + 2, result.skipped)
        assertEquals(mapOf(
            ImportReason.UNSUPPORTED_PROTOCOL to rejected + 1,
            ImportReason.UNSUPPORTED_OPTION to 1,
        ), result.reasons)
        assertNull(store.reportFlow.value)
        val original = store.activeSnapshot()
        val retained = Vless.parse(a).single()
        assertTrue(store.confirm(retained, original.revision))
        val before = store.overview().sources.single { it.host == "first.example" }

        now += 1_000
        feeds[first] = """{"outbounds":["""
        feeds[second] = link("new") + "\nunsupported://invalid"
        val updated = store.refresh()
        assertEquals(1, updated.failed)
        assertEquals(1, updated.skipped)
        assertEquals(mapOf(ImportReason.UNSUPPORTED_PROTOCOL to 1), updated.reasons)
        assertEquals(1, updated.added)
        assertFalse(store.confirm(retained, original.revision))
        val current = reopen()
        assertEquals(before.updated, current.overview().sources.single { it.id == before.id }.updated)
        val restored = current.activeSnapshot()
        assertEquals(retained, restored.verified.single().profile)
        val search = CandidateSearch(restored.groups, generation = 2, restricted = false)
        assertEquals(retained, search.next())
        assertEquals(Vless.parse(link("new")).single(), search.next())
        assertNull(search.next())
    }
}
