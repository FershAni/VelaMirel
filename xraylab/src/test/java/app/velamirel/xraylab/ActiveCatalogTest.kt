package app.velamirel.xraylab

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import kotlin.io.encoding.Base64
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ActiveCatalogTest {
    @get:Rule val folder = TemporaryFolder()
    private val secret = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()
    private val disk get() = File(folder.root, "catalog")
    private val source = "https://example.test/first?label=example"
    private val line = "vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls"
    private val second = line.replace("edge.example", "other.example")
    private val profile = Vless.parse(line).single()
    @Volatile private var now = 1_800_000_000_000L
    private val original = SubscriptionState(source, listOf(profile), now)
    private val calls = java.util.concurrent.CopyOnWriteArrayList<String>()
    private var fetch: (String) -> ImportReport = { parseSubscriptionReport(line) }
    private fun file() = SubscriptionFile(disk, { secret }) { from, to ->
        Files.move(File(from).toPath(), File(to).toPath(), StandardCopyOption.REPLACE_EXISTING)
    }

    private fun openStore() = SubscriptionStore(
        file(), { false }, {}, { now }, {}, { url -> calls += url; fetch(url) },
    )

    private fun response(code: Int, state: SubscriptionState? = null, body: String = line): Response.Builder =
        Response.Builder().request(SubscriptionHttp.request(source, state, now))
            .code(code).protocol(Protocol.HTTP_1_1).message("test").body(body.toResponseBody())

    @Test fun activeGroupsKeepOwnershipAndFilterExpiredProfilesAndVerifications() {
        val saved = original.copy(success = ConfirmedProfile(profile, now), metadata = FeedMetadata(expiresAt = now + 50))
        val local = SubscriptionState("", Vless.parse(second), now, id = "local")
        val duplicate = saved.copy(id = "shared", source = "https://two.example/rss")
        file().saveCatalog(SubscriptionCatalog(listOf(saved, local, duplicate)))
        val store = openStore()
        val first = store.activeSnapshot()
        assertEquals(listOf(saved.profiles, local.profiles, saved.profiles), first.groups)
        assertEquals(1, first.verified.size)
        assertEquals(now + 50, first.nextExpiry)
        assertFalse(first.toString().contains("example"))
        now += 50
        assertFalse(store.confirm(profile, first.revision))
        assertEquals(listOf(local.profiles), store.activeSnapshot().groups)
        assertTrue(store.activeSnapshot().verified.isEmpty())
        assertNull(store.activeSnapshot().nextExpiry)
        assertEquals(SubscriptionFailure.EXPIRED, store.overview().sources.first().failure)
        assertNull(store.overview().success)
        assertEquals(local.profiles, store.overview().profiles)
    }

    @Test fun disabledRemoteRetainsItsSnapshotButNeitherRefreshesNorParticipates() {
        var scheduled = false
        val store = SubscriptionStore(file(), { scheduled = true; true }, { scheduled = false }, { now }, {}, {
            calls += it
            parseSubscriptionReport(line)
        })
        store.importTxt(readTxtImport(source.byteInputStream()))
        val before = store.activeSnapshot()
        val id = store.overview().sources.single().id
        assertTrue(scheduled)
        store.setEnabled(id, false)
        assertFalse(scheduled)
        assertFalse(openStore().overview().sources.single().enabled)
        assertTrue(store.activeSnapshot().groups.isEmpty())
        assertNotEquals(before.revision, store.changes.value)
        assertFalse(store.confirm(profile, before.revision))
        store.refresh(id)
        store.refreshDue()
        assertEquals(listOf(source), calls)
        store.setEnabled(id, true)
        assertTrue(scheduled)
        assertEquals(before.groups, openStore().activeSnapshot().groups)
    }

    @Test fun evenUnchangedServersNotifyIfTheirAccessDeadlineChanges() {
        val store = openStore()
        store.importTxt(readTxtImport(source.byteInputStream()))
        val old = store.activeSnapshot()
        fetch = { parseSubscriptionReport(line).copy(expiresAtSeconds = now / 1000 + 5) }
        store.refresh()
        val next = store.activeSnapshot()
        assertEquals(old.groups, next.groups)
        assertNotEquals(old.revision, next.revision)
        assertEquals(now + 5000L, next.nextExpiry)
    }

    @Test fun lateFailuresPreserveAccessUnlessTheProviderReportsGone() {
        val store = openStore()
        store.importTxt(readTxtImport(source.byteInputStream()))
        val ticket = store.activeSnapshot().revision
        assertTrue(store.confirm(profile, ticket))
        fetch = { throw RefreshRefused(403) }
        assertEquals(SubscriptionFailure.AUTH, store.refresh().failure)
        assertEquals(listOf(listOf(profile)), store.activeSnapshot().groups)
        assertEquals(ticket, store.changes.value)
        fetch = { throw RefreshRefused(410) }
        assertEquals(SubscriptionFailure.GONE, store.refresh().failure)
        assertFalse(store.confirm(profile, ticket))
        assertTrue(store.activeSnapshot().groups.isEmpty())
        fetch = { throw IOException() }
        store.refresh()
        assertTrue(openStore().activeSnapshot().groups.isEmpty())
        fetch = { parseSubscriptionReport(second) }
        store.refresh()
        assertEquals(Vless.parse(second), openStore().overview().profiles)
        assertNull(store.overview().success)
    }

    @Test fun expiredResponsesNeverReplaceGoodProfilesOrCountAsNew() {
        val store = openStore()
        store.importTxt(readTxtImport(source.byteInputStream()))
        fetch = { parseSubscriptionReport(second).copy(expiresAtSeconds = now / 1000L) }
        assertEquals(SubscriptionFailure.EXPIRED, store.refresh().failure)
        assertTrue(store.activeSnapshot().groups.isEmpty())
        assertEquals(original.profiles, file().readCatalog().entries.single().profiles)
        val notice = store.importTxt(readTxtImport("https://unused.example/feed".byteInputStream()))
        assertEquals(SubscriptionFailure.EXPIRED, notice.failure)
        assertEquals(0, notice.added)
        assertEquals(1, store.overview().sources.size)
    }

    @Test fun importExcludesFeedWhichExpiresWhileWaitingForAnotherFeed() {
        val other = "https://second.example/test"
        val store = openStore()
        fetch = {
            if (it == source) parseSubscriptionReport("$line\n$second").copy(expiresAtSeconds = now / 1000 + 1)
            else {
                now += 1_000
                parseSubscriptionReport(second)
            }
        }
        val notice = store.importTxt(readTxtImport("$source\n$other".byteInputStream()))
        assertEquals(1, notice.failed)
        assertEquals(SubscriptionFailure.EXPIRED, notice.failure)
        assertEquals(1, notice.added)
        assertEquals(0, notice.duplicates)
        assertEquals(other, file().readCatalog().entries.single().source)
        assertEquals(Vless.parse(second), openStore().overview().profiles)
    }

    @Test fun scheduledRefreshKeepsOldSnapshotWhenReplacementExpiresBeforeBatchCommit() {
        val saved = original.copy(success = ConfirmedProfile(profile, now), metadata = FeedMetadata(etag = "old"))
        val other = original.copy(id = "other", source = "https://second.example/test")
        file().saveCatalog(SubscriptionCatalog(listOf(saved, other)))
        val store = openStore()
        val ticket = store.activeSnapshot().revision
        now += TimeUnit.HOURS.toMillis(6)
        val expiry = now / 1000 + 1
        fetch = {
            if (it == source) parseSubscriptionReport(second).copy(expiresAtSeconds = expiry)
            else {
                now += 1_000
                parseSubscriptionReport(second)
            }
        }
        val notice = store.refreshDue()
        assertEquals(1, notice.failed)
        assertEquals(SubscriptionFailure.EXPIRED, notice.failure)
        assertEquals(1, notice.added)
        val (expired, updated) = file().readCatalog().entries
        assertEquals(saved.profiles, expired.profiles)
        assertEquals(saved.timestamp, expired.timestamp)
        assertEquals(saved.metadata.copy(expiresAt = now), expired.metadata)
        assertEquals(SubscriptionFailure.EXPIRED, expired.failure)
        assertNull(expired.success)
        assertEquals(Vless.parse(second), updated.profiles)
        assertEquals(listOf(updated.profiles), openStore().activeSnapshot().groups)
        assertNotEquals(ticket, store.changes.value)
    }

    @Test fun explicitExpiryTakesPrecedenceOverDamagedResponseAndIsNotRetried() {
        val store = openStore()
        store.importTxt(readTxtImport(source.byteInputStream()))
        fetch = {
            response(200, body = "{").header("Content-Type", "text/html")
                .header("Subscription-Userinfo", "expire=${now / 1000L}")
                .build().use { SubscriptionHttp.accept(it, original, now).report }
        }
        assertEquals(SubscriptionFailure.EXPIRED, store.refresh().failure)
        assertEquals(2, calls.size)
        assertEquals(now, openStore().overview().sources.single().expiresAt)
        assertTrue(store.activeSnapshot().groups.isEmpty())
    }

    @Test fun retryAfterAppliesToManualRequestsAndSurvivesProcessRestart() {
        val store = openStore()
        store.importTxt(readTxtImport(source.byteInputStream()))
        fetch = { throw RefreshRefused(429, now + 40_000L) }
        assertEquals(SubscriptionFailure.RATE_LIMIT, store.refresh().failure)
        val reopened = openStore()
        now += 39_999
        fetch = { parseSubscriptionReport(second) }
        assertEquals(1, reopened.refresh().failed)
        assertEquals(2, calls.size)
        now++
        assertEquals(0, reopened.refresh().failed)
        assertEquals(3, calls.size)
    }

    @Test fun rateLimitWithoutDeadlineStillBlocksManualRetryForUnavailableFeeds() {
        for (reason in listOf(SubscriptionFailure.GONE, SubscriptionFailure.EXPIRED)) {
            file().saveCatalog(SubscriptionCatalog(listOf(original.copy(failure = reason))))
            calls.clear()
            fetch = { throw RefreshRefused(429) }
            assertEquals(SubscriptionFailure.RATE_LIMIT, openStore().refresh().failure)
            val reopened = openStore()
            assertEquals(reason, reopened.overview().sources.single().failure)
            assertTrue(reopened.activeSnapshot().groups.isEmpty())
            fetch = { parseSubscriptionReport(second) }
            now += TimeUnit.HOURS.toMillis(6) - 1
            assertEquals(1, reopened.refresh().failed)
            assertEquals(listOf(source), calls)
            assertTrue(reopened.activeSnapshot().groups.isEmpty())
            now++
            assertEquals(0, reopened.refresh().failed)
            assertEquals(listOf(source, source), calls)
            assertEquals(Vless.parse(second), reopened.overview().profiles)
        }
    }

    @Test fun customIntervalsDoNotRefreshOtherSourcesPrematurely() {
        val saved = original.copy(metadata = FeedMetadata(intervalHours = 2))
        val other = saved.copy(id = "other", source = "https://second.example/test", metadata = FeedMetadata(intervalHours = 12))
        file().saveCatalog(SubscriptionCatalog(listOf(saved, other)))
        now += 2 * 3600_000
        openStore().refresh(background = true)
        assertEquals(listOf(source), calls)
    }

    @Test fun scheduledRefreshHonoursDefaultAndNonDivisibleIntervals() {
        val short = original.copy(metadata = FeedMetadata(intervalHours = 4))
        val default = original.copy(id = "default", source = "https://second.example/test")
        val feeds = SubscriptionCatalog(listOf(short, default))
        assertEquals(2, feeds.syncIntervalHours())
        file().saveCatalog(feeds)
        val store = openStore()
        store.refreshDue()
        assertTrue(calls.isEmpty())
        now += 4 * 3600_000
        store.refreshDue()
        assertEquals(listOf(source), calls)
        now += 2 * 3600_000
        store.refreshDue()
        assertEquals(listOf(source, default.source), calls)
    }

    @Test fun duplicateConcurrentRefreshHasOneNetworkOwner() {
        val store = openStore()
        store.importTxt(readTxtImport(source.byteInputStream()))
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val worker = Executors.newSingleThreadExecutor()
        fetch = {
            started.countDown()
            check(release.await(5, TimeUnit.SECONDS))
            parseSubscriptionReport(second)
        }
        try {
            val first = worker.submit<ManagerNotice> { store.refresh() }
            assertTrue(started.await(5, TimeUnit.SECONDS))
            val other = java.util.concurrent.FutureTask<ManagerNotice> { store.refresh() }
            val waiter = Thread(other)
            waiter.start()
            val limit = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
            while (waiter.state != Thread.State.WAITING && System.nanoTime() < limit) Thread.sleep(5)
            assertEquals(Thread.State.WAITING, waiter.state)
            release.countDown()
            assertEquals(first.get(5, TimeUnit.SECONDS), other.get(5, TimeUnit.SECONDS))
            assertEquals(2, calls.size)
        } finally {
            release.countDown()
            worker.shutdownNow()
        }
    }

    @Test fun independentHttpErrorsAndInvalidMetadataStayBounded() {
        val statuses = mapOf(
            302 to SubscriptionFailure.REDIRECT, 400 to SubscriptionFailure.INVALID,
            401 to SubscriptionFailure.AUTH, 403 to SubscriptionFailure.AUTH,
            404 to SubscriptionFailure.MISSING, 408 to SubscriptionFailure.SERVER,
            410 to SubscriptionFailure.GONE, 429 to SubscriptionFailure.RATE_LIMIT,
            500 to SubscriptionFailure.SERVER, 502 to SubscriptionFailure.SERVER,
            503 to SubscriptionFailure.SERVER, 504 to SubscriptionFailure.SERVER,
        )
        for ((status, failure) in statuses) {
            val refused = assertThrows(RefreshRefused::class.java) {
                response(status).build().use { SubscriptionHttp.accept(it, null, now) }
            }
            assertEquals(failure, refused.failure)
            assertEquals(status == 408 || status >= 500, refused.retryable)
        }
        val bounds = response(200).header("Subscription-Userinfo",
            "upload=${Long.MAX_VALUE}; download=33; total=0; expire=${Long.MAX_VALUE}; expire=1800000050")
            .header("Profile-Update-Interval", "999999").header("ETag", "x".repeat(1600))
            .build().use { SubscriptionHttp.accept(it, null, now).metadata }
        assertEquals("", bounds.etag)
        assertEquals(0, bounds.intervalHours)
        assertEquals(now + 50_000, bounds.expiresAt)
        assertNull(bounds.limitBytes)
        assertNull(bounds.usedBytes)
    }

    @Test fun newEditCancelsOnlyTheRequestOfTheOldRevision() {
        val updates = SubscriptionUpdates()
        val client = okhttp3.OkHttpClient()
        val first = client.newCall(SubscriptionHttp.request(source, null, now))
        val old = updates.beginRefresh()
        updates.register(old, first)
        val next = updates.beginEdit()
        assertTrue(first.isCanceled())
        val secondCall = client.newCall(SubscriptionHttp.request(source, null, now))
        updates.register(next, secondCall)
        updates.finished(first)
        assertFalse(secondCall.isCanceled())
        updates.beginEdit()
        assertTrue(secondCall.isCanceled())
    }

    @Test fun encryptedMetadataRoundTripAndConditionalRequestsRetainProfiles() {
        val report = response(200)
            .header("Profile-Title", "base64:" + Base64.encode("Профиль 1".encodeToByteArray()))
            .header("Content-Type", "application/json")
            .header("ETag", "\"demo-tag\"")
            .header("Last-Modified", "Tue, 24 Dec 2024 00:00:00 GMT")
            .header("Profile-Update-Interval", "12")
            .header("Subscription-Userinfo", "upload=5; download=4; total=100; expire=1800000100")
            .build().use { SubscriptionHttp.accept(it, null, now) }
        val saved = original.copy(metadata = report.metadata)
        file().saveCatalog(SubscriptionCatalog(listOf(saved)))
        val reopened = file().readCatalog().entries.single()
        assertEquals(saved, reopened)
        assertFalse(disk.readBytes().toString(Charsets.ISO_8859_1).contains("demo-tag"))
        assertFalse(saved.metadata.toString().contains("demo-tag"))
        val view = openStore().overview().sources.single()
        assertEquals("Профиль 1", view.title)
        assertEquals(12, view.intervalHours)
        assertEquals(now + 100_000, view.expiresAt)
        assertEquals(9L, view.usedBytes)
        assertEquals(100L, view.limitBytes)
        val fresh = response(304, reopened, "").build().use {
            assertEquals("\"demo-tag\"", it.request.header("If-None-Match"))
            assertEquals("Tue, 24 Dec 2024 00:00:00 GMT", it.request.header("If-Modified-Since"))
            SubscriptionHttp.accept(it, reopened, now)
        }
        assertEquals(saved.metadata, fresh.metadata)
        assertEquals(saved.profiles, fresh.report.profiles)
        now = view.expiresAt
        assertNull(SubscriptionHttp.request(source, reopened, now).header("If-None-Match"))
    }

    @Test fun userVisibleTitlesDoNotExposeLinksOrControlCharacters() {
        for (text in listOf(
            "https://example.test/secret", "a\nVersion", "<b>html</b>", "prefix\u202Esuffix",
            "a".repeat(45), "01234567-1234-4343-4343-012345678900", "email@domain.example",
        )) {
            val res = response(200).header("Profile-Title", "base64:" + Base64.encode(text.encodeToByteArray()))
            assertNull(res.build().use { SubscriptionHttp.accept(it, null, now).metadata.title })
        }
    }

    @Test fun refuseUnsolicited304AndHtmlEvenIfBodyContainsValidLinks() {
        for (res in listOf(response(304), response(200).header("Content-Type", "text/html; charset=UTF-8"))) {
            assertThrows(IOException::class.java) {
                res.build().use { SubscriptionHttp.accept(it, null, now) }
            }
        }
    }

    @Test fun unsolicitedRangesCannotReplaceAConfirmedCatalogEvenWithStatus200() {
        val saved = original.copy(success = ConfirmedProfile(profile, now))
        file().saveCatalog(SubscriptionCatalog(listOf(saved)))
        val store = openStore()
        val ticket = store.activeSnapshot().revision
        now += 5_000
        for (code in listOf(206, 200)) {
            fetch = {
                response(code, saved, second).header("Content-Range", "bytes 0-${second.length - 1}/1024")
                    .build().use { SubscriptionHttp.accept(it, saved, now).report }
            }
            assertEquals(SubscriptionFailure.INVALID, store.refresh().failure)
            val retained = file().readCatalog().entries.single()
            assertEquals(saved.profiles, retained.profiles)
            assertEquals(saved.timestamp, retained.timestamp)
            assertEquals(saved.success, retained.success)
            assertEquals(1, retained.attempts)
            assertEquals(ticket, store.changes.value)
        }
        fetch = { response(200, saved, second).build().use { SubscriptionHttp.accept(it, saved, now).report } }
        assertEquals(0, store.refresh().failed)
        assertEquals(Vless.parse(second), openStore().overview().profiles)
        assertNull(store.overview().success)
    }

    @Test fun malformedDocumentIsNotAConnectionFailureEvenWhenParserSanitizesExceptions() {
        val error = assertThrows(RefreshRefused::class.java) {
            response(200, body = "{").build().use { SubscriptionHttp.accept(it, null, now) }
        }
        assertEquals(SubscriptionFailure.INVALID, error.failure)
        assertFalse(error.retryable)
        val timeout = java.net.SocketTimeoutException()
        val broken = object : java.io.InputStream() {
            var first = true
            override fun read(): Int {
                if (!first) throw timeout
                first = false
                return '{'.code
            }
        }
        assertSame(timeout, assertThrows(IOException::class.java) { SubscriptionHttp.readResponse(broken, -1) })
        assertThrows(java.io.EOFException::class.java) {
            SubscriptionHttp.readResponse("{".byteInputStream(), 10)
        }
    }

    @Test fun retryAfterSupportsDatesAndDelaySeconds() {
        val retry = assertThrows(RefreshRefused::class.java) {
            response(503).header("Retry-After", "90").build().use { SubscriptionHttp.accept(it, null, now) }
        }
        assertEquals(now + 90_000, retry.until)
        val date = assertThrows(RefreshRefused::class.java) {
            response(429).header("Retry-After", "Wed, 01 Jan 2031 00:00:00 GMT").build()
                .use { SubscriptionHttp.accept(it, null, now) }
        }
        assertEquals(1_924_992_000_000L, date.until)
    }

    @Test fun legacyV2ReopensAndMigratesOnlyOnValidCommit() {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use {
            it.writeLong(-2L)
            it.writeByte(1)
            it.writeUTF("legacy")
            it.writeByte(0)
            it.writeLong(0L)
            it.writeLong(now)
            it.writeUTF(source)
            it.writeInt(0)
            it.writeLong(now)
            it.writeInt(line.length)
            it.writeBytes(line)
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secret)
        val before = cipher.iv + cipher.doFinal(bytes.toByteArray())
        disk.writeBytes(before)
        val store = openStore()
        assertEquals(profile, store.activeSnapshot().verified.single().profile)
        assertArrayEquals(before, disk.readBytes())
        store.refresh()
        assertFalse(before.contentEquals(disk.readBytes()))
        assertEquals(profile, openStore().activeSnapshot().verified.single().profile)
    }
}
