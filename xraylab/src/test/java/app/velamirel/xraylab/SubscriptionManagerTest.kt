package app.velamirel.xraylab

import java.io.File
import java.io.IOException
import java.io.InterruptedIOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.crypto.KeyGenerator
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Real parser and encrypted files. Only the clock, scheduler and transport are substituted. */
class SubscriptionManagerTest {
    private fun SubscriptionStore.update(input: String): ManagerNotice {
        val preview = readProfileDocument(input.byteInputStream())
        return importTxt(preview.batch, preview.report)
    }

    @get:Rule val folder = TemporaryFolder()
    private val key = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()
    private val path get() = File(folder.root, "catalog")
    private val first = "https://first.example/list?part=%23"
    private val second = "https://second.example/list"
    private val a = "vless://00000000-0000-4000-8000-000000000001@one.example:443?security=tls"
    private val b = a.replace("one.example", "two.example")
    private val c = a.replace("one.example", "three.example")
    private val cooldown = TimeUnit.HOURS.toMillis(6)
    private var now = 1_800_000_000_000L
    private var scheduled = false
    private val calls = java.util.concurrent.CopyOnWriteArrayList<String>()
    private val delays = java.util.concurrent.CopyOnWriteArrayList<Long>()
    private var respond: (String) -> ImportReport = { parseSubscriptionReport(a) }

    private fun open(failReplace: Boolean = false) = SubscriptionStore(
        file = SubscriptionFile(path, { key }) { from, to ->
            if (failReplace) throw IOException()
            Files.move(File(from).toPath(), File(to).toPath(), StandardCopyOption.REPLACE_EXISTING)
        },
        ensure = {
            val created = !scheduled
            scheduled = true
            created
        },
        cancel = { scheduled = false },
        now = { now },
        pause = { delays.add(it) },
        fetch = {
            calls.add(it)
            respond(it)
        },
    )

    @Test fun txtOverlapKeepsBothOwnersAndRemovesOnlyUnreferencedProfiles() {
        respond = { parseSubscriptionReport(if (it == first) "$a\n$b" else "$b\n$c") }
        val txt = "$first#one\n$first#two\n$second\nother://invalid\nhapp://crypt/test"
        val result = open().importTxt(readTxtImport(txt.byteInputStream()))
        assertEquals(3, result.added)
        assertEquals(2, result.duplicates)
        assertEquals(1, result.skipped)
        assertEquals(1, result.happ)
        assertEquals(0, result.failed)
        assertEquals(listOf(first, second), calls)
        val store = open()
        val overview = store.overview()
        assertEquals(2, overview.sources.size)
        assertTrue(overview.sources.all { it.count == 2 && it.updated == now })
        assertEquals(1, overview.duplicates)
        assertEquals(Vless.parse("$a\n$b\n$c").toSet(), overview.profiles.toSet())
        val one = overview.sources.single { it.host == "first.example" }
        val two = overview.sources.single { it.host == "second.example" }
        assertEquals(Vless.parse("$a\n$b"), overview.profilesFor(one.id))
        assertEquals(Vless.parse("$b\n$c"), overview.profilesFor(two.id))
        store.remove(one.id)
        assertTrue(scheduled)
        assertEquals(Vless.parse("$b\n$c"), open().overview().profiles)
        assertTrue(open().overview().profilesFor(one.id).isEmpty())
        assertEquals(0, open().overview().duplicates)
        store.remove(two.id)
        assertFalse(scheduled)
        assertTrue(open().overview().sources.isEmpty())
    }

    @Test fun multiSourceNoticesCountOnlyConfirmedAndCommittedOverflow() {
        var overflow = true
        respond = { source ->
            val limit = if (source == first && overflow) 257 else 256
            val link = if (source == first) a else b
            val body = (1..limit).joinToString("\n") { link.replace(":443", ":$it") }
            readSubscriptionReport(body.byteInputStream(), -1, verifyRemainder = true)
        }
        val store = open()
        assertEquals(1, store.update("$first\n$second").cappedSources)
        assertEquals(listOf(256, 256), store.overview().sources.map { it.count })
        assertEquals(1, store.refresh().cappedSources)
        overflow = false
        assertEquals(0, store.refresh().cappedSources)
        assertEquals(listOf(256, 256), store.overview().sources.map { it.count })
    }

    @Test fun largeJsonRefreshPreservesLastGoodCatalogWhenNextDocumentIsRejected() {
        fun feed(rows: Int, prefix: String) = (0 until rows).joinToString(
            separator = ",", prefix = """{"outbounds":[""", postfix = "]}",
        ) { i ->
            """{"protocol":"vless","settings":{"address":"$prefix$i.example","port":443,"id":"00000000-0000-4000-8000-000000000001"},"streamSettings":{"security":"tls"}}"""
        }.encodeToByteArray()

        var response = feed(10_000, "good")
        respond = { readSubscriptionReport(response.inputStream(), response.size.toLong(), verifyRemainder = true) }
        val store = open()
        val added = store.update(first)
        assertEquals(1, added.cappedSources)
        val saved = open().overview().profiles
        assertEquals(256, saved.size)
        assertEquals("good255.example", saved.last().host)

        for (invalid in listOf(feed(10_001, "other"), feed(10_000, "other").let { it.copyOf(it.size - 1) })) {
            response = invalid
            val refreshed = store.refresh()
            assertEquals(1, refreshed.failed)
            assertEquals(0, refreshed.cappedSources)
            assertEquals(saved, open().overview().profiles)
            assertTrue(scheduled)
        }
    }

    @Test fun thirdAttemptCanAddOneSourceWithoutPersistingFailedNewSources() {
        respond = {
            if (calls.size < 3 || it == second) throw IOException()
            parseSubscriptionReport(a)
        }
        val store = open()
        assertEquals(1, store.update("$first#display").added)
        assertEquals(List(3) { first }, calls)
        assertEquals(listOf(1_000L, 2_000L), delays)
        val saved = store.overview().sources.single()
        assertTrue(scheduled)
        assertEquals(1, store.update(second).failed)
        assertEquals(List(3) { second }, calls.drop(3))
        assertEquals(saved, open().overview().sources.single())
        assertTrue(scheduled)
    }

    @Test fun failureDoesNotAuthorizeAnExtraFeedBeyondTheConfirmedSlots() {
        val store = open()
        repeat(MAX_SOURCES - 1) { store.update("https://old.example/list?i=$it") }
        val batch = readTxtImport("$first\n$second".byteInputStream())
        val plan = store.overview().plan(batch)
        assertEquals(listOf(0), plan.sourceIndices)
        calls.clear()
        respond = { throw RefreshRefused(403) }
        val result = store.importTxt(batch, approved = plan)
        assertEquals(1, result.failed)
        assertEquals(1, result.skipped)
        assertEquals(listOf(first), calls)
        store.clear()
        calls.clear()
        assertThrows(IOException::class.java) { store.importTxt(batch, approved = plan) }
        assertTrue(calls.isEmpty())
    }

    @Test fun refreshFailurePreservesSuccessAndManualRetryOverridesCooldown() {
        val store = open()
        store.update(first)
        val initial = store.overview().sources.single()
        val verified = Vless.parse(a).single()
        assertTrue(store.confirm(verified, store.changes.value))
        val success = ConfirmedProfile(verified, now)
        now += cooldown
        respond = { throw IOException() }
        calls.clear()
        assertEquals(1, store.refresh(initial.id).failed)
        assertEquals(List(3) { first }, calls)
        val reopened = open()
        val row = reopened.overview().sources.single()
        assertEquals(initial.id, row.id)
        assertEquals(initial.updated, row.updated)
        assertEquals(3, row.attempts)
        assertEquals(now + cooldown, row.retryAfter)
        assertEquals(success, reopened.overview().success)
        assertEquals(listOf(verified), reopened.overview().profiles)
        respond = { parseSubscriptionReport("$b\n$a") }
        now = row.retryAfter - 1
        calls.clear()
        reopened.refresh(background = true)
        assertTrue(calls.isEmpty())
        assertEquals(1, reopened.refresh(row.id).added)
        assertEquals(listOf(first), calls)
        val fresh = open().overview().sources.single()
        assertEquals(1, fresh.attempts)
        assertEquals(0L, fresh.retryAfter)
        assertEquals(now, fresh.updated)
        assertEquals(success, open().overview().success)
        respond = { parseSubscriptionReport(b) }
        reopened.refresh(row.id)
        assertNull(open().overview().success)
    }

    @Test fun cooldownAppliesOnlyToFailedSourceAndExpiresExactlyAtDeadline() {
        val store = open()
        store.update(first)
        store.update(second)
        val id = store.overview().sources.single { it.host == "first.example" }.id
        respond = { throw IOException() }
        store.refresh(id)
        val deadline = store.overview().sources.single { it.id == id }.retryAfter
        calls.clear()
        respond = { parseSubscriptionReport(if (it == first) a else b) }
        now = deadline - 1
        open().refresh(background = true)
        assertEquals(listOf(second), calls)
        calls.clear()
        now = deadline
        open().refresh(background = true)
        assertEquals(listOf(first, second).sorted(), calls.sorted())
        assertTrue(open().overview().sources.all { it.retryAfter == 0L && it.attempts == 1 })
    }

    @Test fun localImportsMergeInOneSlotAndNeverRequireBackgroundWork() {
        val store = open()
        assertEquals(1, store.update(a).added)
        val local = store.overview().sources.single()
        assertNull(local.host)
        val merged = store.importTxt(readTxtImport("$a#again\n$b".byteInputStream()))
        assertEquals(1, merged.added)
        assertEquals(1, merged.duplicates)
        val row = open().overview().sources.single()
        assertEquals(local.id, row.id)
        assertEquals(2, row.count)
        assertFalse(scheduled)
        assertTrue(calls.isEmpty())
        val urls = List(MAX_SOURCES) { "https://feed$it.example/list" }
        respond = { parseSubscriptionReport(c) }
        val batch = store.importTxt(readTxtImport(urls.joinToString("\n").byteInputStream()))
        assertEquals(1, batch.skipped)
        assertEquals(MAX_SOURCES, open().overview().sources.size)
        assertEquals(MAX_SOURCES - 1, calls.size)
        assertTrue(scheduled)
        val accepted = calls.toList()
        calls.clear()
        open().refresh(background = true)
        assertEquals(accepted.sorted(), calls.sorted())
        for (remote in store.overview().sources.filter { it.host != null }) store.remove(remote.id)
        assertFalse(scheduled)
        assertEquals(row, open().overview().sources.single())
        assertEquals(Vless.parse("$a\n$b"), open().overview().profiles)
    }

    @Test fun failedCommitRollsBackOnlyANewJobAndKeepsThePreviousCatalog() {
        val broken = open(failReplace = true)
        assertThrows(IOException::class.java) { broken.update(first) }
        assertFalse(scheduled)
        assertFalse(path.exists())
        open().update(first)
        val original = open().overview().sources.single()
        assertTrue(scheduled)
        assertThrows(IOException::class.java) { broken.update(second) }
        assertTrue(scheduled)
        assertEquals(original, open().overview().sources.single())
    }

    @Test fun interruptedRefreshIsNotAProviderFailureAndDoesNotStartCooldown() {
        val store = open()
        store.update(first)
        val original = store.overview().sources.single()
        val revision = store.changes.value
        calls.clear()
        respond = { throw InterruptedIOException() }
        assertThrows(IOException::class.java) { store.refresh(original.id) }
        assertEquals(listOf(first), calls)
        assertTrue(delays.isEmpty())
        assertEquals(revision, store.changes.value)
        assertEquals(original, open().overview().sources.single())
        assertTrue(scheduled)
    }

    @Test fun localProfileOverflowDoesNotEvictPreviouslySavedProfiles() {
        val input = List(Vless.MAX_PROFILES) { a.replace("one.example", "entry$it.example") }
        val store = open()
        assertEquals(Vless.MAX_PROFILES, store.importTxt(readTxtImport(input.joinToString("\n").byteInputStream())).added)
        val expected = store.overview().profiles
        val result = store.importTxt(readTxtImport("$b\n${input.first()}".byteInputStream()))
        assertEquals(0, result.added)
        assertEquals(1, result.skipped)
        assertEquals(1, result.duplicates)
        assertEquals(expected, open().overview().profiles)
        assertTrue(calls.isEmpty())
        assertFalse(scheduled)
    }

    @Test fun equivalentUrlAfterRestartDoesNotDownloadOrCreateASecondOwner() {
        open().update("$first#old")
        val store = open()
        val before = store.overview().sources.single()
        val result = store.update("https://FIRST.example:443/list?part=%23#new")
        assertEquals(1, result.duplicates)
        assertEquals(0, result.added)
        assertEquals(listOf(first), calls)
        assertEquals(before, store.overview().sources.single())
    }

    @Test fun successfulProbeDuringDownloadIsRetainedButStaleProbeIsRejectedAfterEdit() {
        val store = open()
        store.update(first)
        val old = store.changes.value
        val profile = store.overview().profiles.single()
        respond = {
            assertTrue(store.confirm(profile, old))
            parseSubscriptionReport(b)
        }
        store.update(second)
        assertEquals(ConfirmedProfile(profile, now), open().overview().success)
        now++
        assertFalse(store.confirm(profile, old))
        assertEquals(ConfirmedProfile(profile, now - 1), store.overview().success)
        store.remove(store.overview().sources.single { it.host == "first.example" }.id)
        assertNull(open().overview().success)
    }

    @Test fun retryMetadataDoesNotInvalidateAnActiveTunnelButReplacingTheProfileDoes() {
        val store = open()
        store.update(first)
        val ticket = store.changes.value
        val catalog = store.catalogChanges.value
        val profile = store.overview().profiles.single()
        respond = { throw IOException() }
        assertEquals(1, store.refresh(background = true).failed)
        assertTrue(store.catalogChanges.value > catalog)
        assertEquals(ticket, store.changes.value)
        assertTrue(store.confirm(profile, ticket))
        respond = { parseSubscriptionReport(a) }
        store.refresh()
        assertEquals(ticket, store.changes.value)
        respond = { parseSubscriptionReport(b) }
        store.refresh()
        assertFalse(store.confirm(profile, ticket))
        assertNull(store.overview().success)
    }

    @Test fun refreshDoesNotCountOverlapsBetweenUnrelatedSources() {
        val store = open()
        store.update(first)
        store.update(second)
        val third = "https://third.example/list"
        respond = { parseSubscriptionReport(b) }
        store.update(third)
        val row = store.overview().sources.last()
        assertEquals(1, store.overview().duplicates)
        assertEquals(0, store.refresh(row.id).duplicates)
        respond = { throw IOException() }
        assertEquals(0, store.refresh(row.id).duplicates)
        respond = { parseSubscriptionReport(a) }
        assertEquals(1, store.refresh(row.id).duplicates)
        assertEquals(2, store.refresh().duplicates)
    }

    @Test fun filterShowsLastVerificationForThatSourceAfterRestart() {
        val store = open()
        store.update(first)
        respond = { parseSubscriptionReport(b) }
        store.update(second)
        val ticket = store.changes.value
        val (one, two) = store.overview().profiles
        assertTrue(store.confirm(one, ticket))
        now++
        assertTrue(store.confirm(two, ticket))
        val data = open().overview()
        assertEquals(two, data.successFor(null)?.profile)
        assertEquals(one, data.successFor(data.sources.first().id)?.profile)
        assertEquals(two, data.successFor(data.sources.last().id)?.profile)
        assertNull(data.successFor("deleted"))
    }

    @Test fun clearInvalidatesAnInFlightBackgroundDownload() {
        val store = open()
        store.update(first)
        val revision = store.changes.value
        val profile = store.overview().profiles.single()
        val entered = CountDownLatch(1)
        val resume = CountDownLatch(1)
        respond = {
            entered.countDown()
            assertTrue(resume.await(10, TimeUnit.SECONDS))
            parseSubscriptionReport(b)
        }
        val executor = Executors.newSingleThreadExecutor()
        try {
            val task = executor.submit<Throwable?> {
                runCatching { store.refresh(background = true) }.exceptionOrNull()
            }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            store.clear()
            resume.countDown()
            assertTrue(task.get(5, TimeUnit.SECONDS) is IOException)
            assertFalse(store.confirm(profile, revision))
            assertFalse(path.exists())
            assertFalse(scheduled)
            assertTrue(store.overview().profiles.isEmpty())
            assertEquals(listOf(first, first), calls)
        } finally {
            resume.countDown()
            executor.shutdownNow()
        }
    }
}
