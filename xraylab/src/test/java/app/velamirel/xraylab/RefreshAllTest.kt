package app.velamirel.xraylab

import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.KeyGenerator
import okhttp3.OkHttpClient
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class RefreshAllTest {
    @get:Rule val folder = TemporaryFolder()
    private val secret = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()
    private var now = 1_800_000_000_000L
    private val slow = "https://slow.example/feed"
    private val fast = "https://fast.example/feed"
    private val data = "vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls"
    private val original = parseSubscriptionReport(data)
    private val fresh = parseSubscriptionReport(data.replace("edge", "fresh"))
    private var response: (String) -> ImportReport = { original }
    private val jobs = mutableListOf<Long>()
    private fun open() = SubscriptionStore(
        file = SubscriptionFile(File(folder.root, "catalog"), { secret }) { from, to ->
            Files.move(File(from).toPath(), File(to).toPath(), StandardCopyOption.REPLACE_EXISTING)
        },
        ensure = { false }, cancel = {}, now = { now }, pause = {}, fetch = { response(it) },
        queueRecovery = { jobs.add(it) },
    )

    @Test fun jsonListsOnlyFollowExplicitlyConfirmedLocalSubscriptions() {
        val list = """["$slow#source","$slow#duplicate","$data","hiddify://import/$data"]"""
        val local = readProfileDocument(list.byteInputStream())
        assertEquals(DocumentKind.JSON_LINKS, local.kind)
        assertEquals(1, local.batch.sources.size)
        assertEquals(2, local.batch.duplicates)
        assertEquals(original.profiles, local.batch.profiles)
        val store = open()
        val calls = mutableListOf<String>()
        response = {
            calls.add(it)
            parseSubscriptionReport("""["$fast","$data","$data"]""")
        }
        val plan = store.overview().plan(local.batch)
        assertTrue(calls.isEmpty())
        store.importTxt(local.batch, local.report, plan)
        assertEquals(listOf(slow), calls)
        assertEquals(2, open().overview().sources.size)
        assertEquals(1, store.refresh().refreshed)
        assertEquals(listOf(slow, slow), calls)
        assertEquals(original.profiles, open().overview().profiles)
    }

    @Test fun jsonStringListsRespectDocumentBoundariesAndExpiry() {
        val expired = """["$data","#subscription-userinfo: expire=123"]"""
        assertEquals(123L, parseSubscriptionReport(expired).expiresAtSeconds)
        assertTrue(readProfileDocument(expired.byteInputStream()).batch.profiles.isEmpty())
        for (invalid in listOf(
            """["$data",{}]""", """["$data"]false""", """["$slow\n$fast"]""",
            """["$slow",null]""", """["$data","""",
        )) {
            assertThrows(IOException::class.java) { readProfileDocument(invalid.byteInputStream()) }
            assertThrows(IOException::class.java) { parseSubscriptionReport(invalid) }
        }
    }

    @Test fun independentHostsProgressTogetherAndRecoveryTargetsOnlyFailedFeed() {
        val store = open()
        store.importTxt(readTxtImport("$slow\n$fast".byteInputStream()))
        val lastGood = now
        now += 1_000
        val completed = CountDownLatch(1)
        val attempts = AtomicInteger()
        response = {
            if (it == slow) {
                assertTrue(completed.await(3, TimeUnit.SECONDS))
                attempts.incrementAndGet()
                throw IOException()
            }
            completed.countDown()
            fresh
        }
        val result = store.refresh()
        assertEquals(1, result.refreshed)
        assertEquals(1, result.failed)
        assertTrue(result.recoveryQueued)
        assertSame(result, result.forCatalog(store.catalogChanges.value))
        assertEquals(3, attempts.get())
        val saved = open().overview()
        assertEquals(listOf(lastGood, now), saved.sources.map { it.updated })
        assertEquals(original.profiles + fresh.profiles, saved.profiles)
        now += 900_000
        response = { assertEquals(slow, it); fresh }
        assertEquals(1, store.recoverNetworkFailures(jobs.single()).refreshed)
        assertNull(result.forCatalog(store.catalogChanges.value))
        assertEquals(fresh.profiles, open().overview().profiles)
        assertEquals(0, open().recoverNetworkFailures(jobs.single()).refreshed)
    }

    @Test fun disabledAndRateLimitedSourcesAreNotRetriedAndNoJobLoop() {
        val store = open()
        store.importTxt(readTxtImport("$slow\n$fast".byteInputStream()))
        response = { if (it == fast) throw RefreshRefused(429, now + 3_600_000) else throw IOException() }
        assertEquals(2, store.refresh().failed)
        val snapshot = open().overview()
        assertEquals(now + 3_600_000, snapshot.sources.last().serverRetryAfter)
        now += 900_000
        response = { assertEquals(slow, it); throw IOException() }
        assertEquals(1, open().recoverNetworkFailures(jobs.single()).failed)
        assertEquals(1, jobs.size)
        now += 1_000
        assertTrue(store.refresh().recoveryQueued)
        store.setEnabled(snapshot.sources.first().id, false)
        response = { error("Disabled and rate-limited feeds must be skipped") }
        assertEquals(0, store.recoverNetworkFailures(jobs.last()).refreshed)
        assertFalse(store.refresh().recoveryQueued)
        assertEquals(2, jobs.size)
    }

    @Test fun editCancelsEveryInflightRequestButNotNewOnes() {
        val updates = SubscriptionUpdates()
        val client = OkHttpClient()
        val first = updates.beginRefresh()
        val calls = listOf(slow, fast).map { client.newCall(SubscriptionHttp.request(it, null, now)) }
        calls.forEach { updates.register(first, it) }
        val edit = updates.beginEdit()
        assertThrows(CatalogBusy::class.java) { updates.beginRefresh() }
        val other = client.newCall(SubscriptionHttp.request(fast, null, now))
        updates.register(edit, other)
        calls.forEach { updates.finished(it) }
        assertTrue(calls.all { it.isCanceled() })
        assertFalse(other.isCanceled())
        updates.beginEdit()
        assertTrue(other.isCanceled())
    }
}
