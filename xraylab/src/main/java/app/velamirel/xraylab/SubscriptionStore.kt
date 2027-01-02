package app.velamirel.xraylab

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import okhttp3.Call
import okhttp3.Dns
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import java.io.EOFException
import java.io.File
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.Proxy
import java.net.UnknownHostException
import java.util.UUID
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import kotlin.io.encoding.Base64
import kotlin.random.Random

internal class FeedResponse(val report: ImportReport, val metadata: FeedMetadata)

private fun MutableMap<ImportReason, Int>.record(reason: ImportReason, count: Int) {
    if (count > 0) this[reason] = (this[reason] ?: 0) + count
}

// Use full counters, not the bounded line sample. A remote LIMIT only signals
// overflow of a source and is shown separately, unlike local capacity skips.
private fun MutableMap<ImportReason, Int>.recordRemote(report: ImportReport): Int {
    var skipped = 0
    for ((reason, count) in report.counts) {
        if (reason == ImportReason.COMMENT || reason == ImportReason.DUPLICATE || reason == ImportReason.LIMIT) continue
        record(reason, count)
        skipped += count
    }
    return skipped
}

private class FeedUpdate(
    val result: RefreshResult,
    val metadata: FeedMetadata,
    private val failure: SubscriptionFailure?,
    val retryUntil: Long,
) {
    val report get() = result.report

    // A feed can expire while the rest of the batch is still downloading.
    fun failureAt(time: Long) = failure ?: SubscriptionFailure.EXPIRED.takeIf { metadata.expiresAt in 1L..time }
}

private fun Long?.asExpiryMillis(): Long? =
    this?.takeIf { it in 1..Long.MAX_VALUE / 1000 }?.times(1000)

internal object SubscriptionHttp {
    private const val MAX_URL = 8192

    /** A share label belongs neither in the request nor in the saved refresh address. */
    fun source(raw: String): String {
        require(raw.length <= MAX_URL && raw.none { it.isISOControl() || it == '\u2028' || it == '\u2029' })
        // Keep the original escaped query intact, including %23 in signed URLs.
        return raw.substringBefore('#').also { url(it) }
    }

    fun url(raw: String): HttpUrl {
        require(raw.length <= MAX_URL && raw.startsWith("https://", ignoreCase = true))
        require(raw.none { it.isWhitespace() || it.isISOControl() || it == '\\' })
        val url = requireNotNull(raw.toHttpUrlOrNull())
        require(url.isHttps && url.username.isEmpty() && url.password.isEmpty() && url.fragment == null)
        // Literal IPs can skip OkHttp's DNS callback. Require a public DNS name.
        val host = url.host.trimEnd('.')
        require('.' in host && ':' !in host && host.substringAfterLast('.').any { it in 'a'..'z' })
        require(listOf(".localhost", ".local", ".internal", ".home.arpa").none { host.endsWith(it) })
        return url
    }

    fun external(address: InetAddress): Boolean {
        if (address.isAnyLocalAddress || address.isLoopbackAddress || address.isSiteLocalAddress ||
            address.isLinkLocalAddress || address.isMulticastAddress) return false
        val b = address.address.map { it.toInt() and 255 }
        if (b.size == 16) {
            // Only global unicast. Reject transition, documentation and special protocol prefixes.
            return b[0] in 32..63 && !(b[0] == 32 && (b[1] == 2 ||
                b[1] == 1 && (b[2] <= 1 || b[2] == 13 && b[3] == 184))) &&
                !(b[0] == 63 && b[1] == 255 && b[2] < 16)
        }
        return b.size == 4 && b[0] in 1..223 &&
            !(b[0] == 100 && b[1] in 64..127) &&
            !(b[0] == 192 && (b[1] == 0 && b[2] in listOf(0, 2) || b[1] == 88 && b[2] == 99)) &&
            !(b[0] == 198 && (b[1] in 18..19 || b[1] == 51 && b[2] == 100)) &&
            !(b[0] == 203 && b[1] == 0 && b[2] == 113)
    }

    private val client by lazy {
        OkHttpClient.Builder()
            .proxy(Proxy.NO_PROXY)
            .dns(object : Dns {
                override fun lookup(hostname: String): List<InetAddress> {
                    // The connector uses these exact addresses without resolving the host again.
                    val addresses = Dns.SYSTEM.lookup(hostname)
                    if (addresses.isEmpty() || !addresses.all(::external)) throw UnknownHostException()
                    return addresses
                }
            })
            .followRedirects(false)
            .followSslRedirects(false)
            .connectTimeout(8, TimeUnit.SECONDS)
            .readTimeout(10, TimeUnit.SECONDS)
            .callTimeout(20, TimeUnit.SECONDS)
            .build()
    }

    fun read(stream: InputStream, contentLength: Long = -1): List<Profile> =
        readSubscription(stream, contentLength)

    internal fun request(source: String, previous: SubscriptionState?, at: Long): Request {
        val request = Request.Builder().url(url(source))
        if (previous != null && previous.source == source && previous.active(at)) {
            previous.metadata.etag.takeIf { it.isNotBlank() }?.let { request.header("If-None-Match", it) }
            previous.metadata.lastModified.takeIf { it.isNotBlank() }?.let { request.header("If-Modified-Since", it) }
        }
        return request.build()
    }

    private fun retryDeadline(response: Response, at: Long): Long {
        if (response.code != 429 && response.code != 503) return 0L
        val seconds = response.header("Retry-After")?.trim()?.toLongOrNull()
        val deadline = if (seconds != null) {
            if (seconds !in 1..(Long.MAX_VALUE - at) / 1000L) return 0L
            at + seconds * 1000L
        } else response.headers.getDate("Retry-After")?.time ?: 0L
        return deadline.takeIf { it > at } ?: 0L
    }

    private fun title(value: String?): String? {
        if (value == null || value.length > 512) {
            return null
        }
        val text = if (value.startsWith("base64:", ignoreCase = true)) {
            try {
                Base64.Default.withPadding(Base64.PaddingOption.ABSENT_OPTIONAL)
                    .decode(value.substringAfter(':')).decodeToString(throwOnInvalidSequence = true)
            } catch (_: IllegalArgumentException) {
                return null
            } catch (_: java.nio.charset.CharacterCodingException) {
                return null
            }
        } else value
        return text.trim(' ').takeIf { FeedMetadata.validTitle(it) }
    }

    private fun Response.metadata(cached: FeedMetadata?): FeedMetadata {
        fun header(name: String) = this.header(name)?.takeIf { FeedMetadata.validHeader(it) }
        val fields = headers("Subscription-Userinfo").flatMap { it.split(';') }.mapNotNull { item ->
            val n = item.substringAfter('=', "").trim().toLongOrNull()?.takeIf { it >= 0L }
            n?.let { item.substringBefore('=').trim().lowercase() to it }
        }
        fun value(key: String) = fields.firstOrNull { it.first == key }?.second
        val upload = value("upload")
        val download = value("download")
        val used = if (upload == null && download == null) cached?.usedBytes else {
            val up = upload ?: 0L
            val down = download ?: 0L
            if (up <= Long.MAX_VALUE - down) up + down else null
        }
        val headerExpires = fields.filter { it.first == "expire" && it.second > 0L }.minOfOrNull { it.second }
        val expiresAt = headerExpires.asExpiryMillis()
        return FeedMetadata(
            header("ETag") ?: cached?.etag.orEmpty(),
            header("Last-Modified") ?: cached?.lastModified.orEmpty(),
            // A 304 cannot reset or extend an existing limit set inside the original document.
            listOfNotNull(expiresAt, cached?.expiresAt?.takeIf { it > 0 }).minOrNull() ?: 0L,
            header("Profile-Update-Interval")?.trim()?.toIntOrNull()?.takeIf { it in 1..168 }
                ?: cached?.intervalHours ?: 0,
            used, value("total")?.takeIf { it > 0L } ?: cached?.limitBytes,
            title(header("Profile-Title")) ?: cached?.title,
        )
    }

    internal fun accept(response: Response, previous: SubscriptionState?, at: Long): FeedResponse {
        if (response.code == 304) {
            // Only reuse the authenticated snapshot matching our conditional request.
            if (previous == null || !previous.active(at) || url(previous.source) != response.request.url ||
                response.request.header("If-None-Match") == null && response.request.header("If-Modified-Since") == null
            ) throw RefreshRefused(400)
            val report = ImportReport(previous.profiles, previous.profiles.size, emptyList(), emptyMap(), false)
            return FeedResponse(report, response.metadata(previous.metadata))
        }
        if (response.code != 200) throw RefreshRefused(response.code, retryDeadline(response, at))
        // A provider can return an expired notice as HTML. Do not lose that deadline
        // to an unsupported Content-Type, a malformed document or an interrupted body.
        val metadata = response.metadata(null)
        if (metadata.expiresAt in 1L..at) throw RefreshRefused(200, expiredAt = metadata.expiresAt)
        // We never request a range. Even a 200 can contain only a complete-looking prefix.
        if (response.header("Content-Range") != null) throw RefreshRefused(400)
        val media = response.header("Content-Type")?.substringBefore(';')?.trim()?.lowercase()
        if (media != null && media !in setOf(
                "text/plain", "text/json", "text/yaml", "text/x-yaml", "text/base64", "application/base64",
                "application/json", "application/yaml", "application/x-yaml", "application/octet-stream",
                "application/gzip", "application/x-gzip",
            ) && !media.endsWith("+json")
        ) throw RefreshRefused(415)
        val body = response.body ?: throw RefreshRefused(400)
        val report = readResponse(body.byteStream(), body.contentLength())
        val expires = report.expiresAtSeconds.asExpiryMillis()
        val combined = if (expires != null && (metadata.expiresAt == 0L || expires < metadata.expiresAt)) {
            metadata.copy(expiresAt = expires)
        } else metadata
        return FeedResponse(report, combined)
    }

    /** JSON decoding sanitizes exceptions. Preserve the transport cause separately so a
     * broken connection can retry, while a complete malformed response is rejected once. */
    internal fun readResponse(input: InputStream, size: Long): ImportReport {
        var networkError: IOException? = null
        val stream = object : FilterInputStream(input) {
            private var received = 0L
            private val single = ByteArray(1)

            override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
                try {
                    val count = input.read(buffer, offset, length)
                    if (count < 0 && received < size) throw EOFException()
                    if (count > 0) received += count
                    return count
                } catch (e: IOException) {
                    networkError = e
                    throw e
                }
            }

            override fun read(buffer: ByteArray) = read(buffer, 0, buffer.size)
            override fun read() = if (read(single) < 0) -1 else single[0].toInt() and 255
        }
        return try {
            readSubscriptionReport(stream, size, verifyRemainder = true)
        } catch (_: IOException) {
            throw networkError ?: RefreshRefused(400)
        }
    }

    fun download(
        source: String, previous: SubscriptionState?, now: () -> Long, updates: SubscriptionUpdates, ticket: Long,
    ): FeedResponse {
        val call = client.newCall(request(source, previous, now()))
        updates.register(ticket, call)
        try {
            return call.execute().use { accept(it, previous, now()) }
        } finally {
            updates.finished(call)
        }
    }
}

internal class CatalogBusy : IllegalStateException()

/** Network I/O is outside the lock. A clear or newer edit invalidates all older downloads. */
internal class SubscriptionUpdates {
    private var revision = 0L
    private var editing = false
    private val requests = mutableSetOf<Call>()

    @Synchronized fun register(ticket: Long, call: Call) {
        if (!current(ticket)) throw java.io.InterruptedIOException()
        requests.add(call)
    }

    @Synchronized fun finished(call: Call) {
        requests.remove(call)
    }

    @Synchronized fun abort(ticket: Long) {
        if (ticket != revision) return
        requests.forEach { it.cancel() }
        requests.clear()
    }

    @Synchronized fun beginEdit(): Long {
        abort(revision)
        editing = true
        return ++revision
    }

    @Synchronized fun endEdit(ticket: Long) {
        if (ticket == revision) editing = false
    }

    @Synchronized fun beginRefresh(): Long {
        if (editing) throw CatalogBusy()
        abort(revision)
        return ++revision
    }

    @Synchronized fun current(ticket: Long) = ticket == revision && !Thread.currentThread().isInterrupted

    @Synchronized fun commit(ticket: Long, write: () -> Unit) {
        check(ticket == revision && !Thread.currentThread().isInterrupted)
        write()
    }
}

internal data class ConfirmedProfile(val profile: Profile, val time: Long)

internal fun SubscriptionState.verified(
    profile: Profile,
    at: Long,
    expectedRevision: Long,
    currentRevision: Long,
): SubscriptionState? =
    if (expectedRevision != currentRevision || profile !in profiles || at <= 0L) null
    else copy(success = ConfirmedProfile(profile, at))

internal fun SubscriptionState?.retained(
    replacement: List<Profile>,
    source: String,
    refresh: Boolean,
): ConfirmedProfile? = this?.success?.takeIf {
    refresh && source.isNotEmpty() && source == this.source && it.profile in replacement
}

/** One process-wide revision for the activity, scheduler and VPN health checks. */
internal class SubscriptionStore(
    private val file: SubscriptionFile,
    private val ensure: () -> Boolean,
    private val cancel: () -> Unit,
    private val now: () -> Long,
    private val pause: (Long) -> Unit,
    private val fetch: ((String) -> ImportReport)? = null,
    private val adjustInterval: (Int) -> Unit = {},
    private val queueRecovery: (Long) -> Boolean = { false },
) {
    companion object {
        @Volatile private var instance: SubscriptionStore? = null

        operator fun invoke(context: Context): SubscriptionStore = instance ?: synchronized(this) {
            val app = context.applicationContext
            instance ?: SubscriptionStore(
                SubscriptionFile(File(app.noBackupFilesDir, "xray-subscription.v1")),
                { SyncJob.ensureScheduled(app) }, { SyncJob.cancel(app) },
                System::currentTimeMillis, { Thread.sleep(it + Random.nextLong(250L)) },
                adjustInterval = { SyncJob.adjustInterval(app, it) },
                queueRecovery = { SyncJob.queueRecovery(app, it) },
            ).also { instance = it }
        }
    }

    private val updates = SubscriptionUpdates()
    private val revision = MutableStateFlow(0L)
    private val catalogRevision = MutableStateFlow(0L)
    private val reports = MutableStateFlow<ImportReport?>(null)
    val changes = revision.asStateFlow()
    val catalogChanges = catalogRevision.asStateFlow()
    val reportFlow = reports.asStateFlow()

    fun overview() = synchronized(updates) { SubscriptionOverview(file.readCatalog(), now()) }

    fun activeSnapshot() = synchronized(updates) { overview().snapshot(revision.value) }

    fun confirm(profile: Profile, expectedRevision: Long): Boolean = synchronized(updates) {
        try {
            if (expectedRevision != revision.value || Thread.currentThread().isInterrupted) return false
            val catalog = file.readCatalog()
            val time = now()
            if (time <= 0L || catalog.entries.none { it.active(time) && profile in it.profiles }) return false
            file.saveCatalog(SubscriptionCatalog(catalog.entries.map {
                if (!it.active(time)) it else it.verified(profile, time, expectedRevision, revision.value) ?: it
            }))
            catalogRevision.value++
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun save(
        catalog: SubscriptionCatalog,
        profilesChanged: Boolean = true,
        explicitClear: Boolean = false,
    ) {
        val remote = catalog.entries.any { it.enabled && it.source.isNotEmpty() }
        val scheduled = remote && ensure()
        try {
            file.saveCatalog(catalog)
        } catch (e: Exception) {
            if (scheduled) cancel()
            throw e
        }
        // A retry or a new timestamp alone must not revoke the active VPN's profile ticket.
        if (profilesChanged) revision.value++
        catalogRevision.value++
        if (remote) {
            adjustInterval(catalog.syncIntervalHours())
        } else {
            try {
                cancel()
            } catch (e: RuntimeException) {
                // A surviving job rereads the empty catalog. Finish forgetting the manual choice.
                if (!explicitClear) throw e
            }
        }
    }

    private fun <T> edit(background: Boolean = false, block: (Long) -> T): T {
        val ticket = synchronized(updates) {
            if (background) updates.beginRefresh() else {
                reports.value = null
                updates.beginEdit()
            }
        }
        try {
            return block(ticket)
        } catch (_: Exception) {
            // Do not leak credentials in exceptions from a URL parser or a network library.
            throw IOException("Subscription change failed")
        } finally {
            if (!background) updates.endEdit(ticket)
        }
    }

    fun clear() = edit { ticket ->
        // Also works when the old file cannot be decrypted.
        updates.commit(ticket) { save(SubscriptionCatalog(), explicitClear = true) }
    }

    fun remove(id: String) = edit { ticket ->
        updates.commit(ticket) {
            val before = file.readCatalog()
            val remaining = before.entries.filterNot { it.id == id }
            if (remaining.size != before.entries.size) save(SubscriptionCatalog(remaining))
        }
    }

    fun setEnabled(id: String, enabled: Boolean) = edit { ticket ->
        updates.commit(ticket) {
            val catalog = file.readCatalog()
            val target = catalog.entries.single { it.id == id && it.source.isNotEmpty() }
            if (target.enabled != enabled) {
                save(SubscriptionCatalog(catalog.entries.map { if (it.id == id) it.copy(enabled = enabled) else it }))
            }
        }
    }

    private fun download(ticket: Long, source: String, previous: SubscriptionState? = null): FeedUpdate {
        var terminal: IOException? = null
        var metadata = FeedMetadata()
        val result = refreshAttempts({ updates.current(ticket) }, pause, { terminal = it }) {
            val payload = if (fetch == null) {
                SubscriptionHttp.download(source, previous, now, updates, ticket)
            } else {
                val imported = fetch.invoke(source)
                FeedResponse(imported, FeedMetadata(expiresAt = imported.expiresAtSeconds.asExpiryMillis() ?: 0L))
            }
            metadata = payload.metadata
            if (metadata.expiresAt in 1L..now()) throw RefreshRefused(200, expiredAt = metadata.expiresAt)
            payload.report
        }
        val refused = terminal as? RefreshRefused
        refused?.expiredAt?.let { metadata = metadata.copy(expiresAt = it) }
        val failure = when {
            refused != null -> refused.failure
            terminal != null -> SubscriptionFailure.NETWORK
            metadata.expiresAt > 0L && metadata.expiresAt <= now() -> SubscriptionFailure.EXPIRED
            result.report?.profiles.isNullOrEmpty() -> SubscriptionFailure.INVALID
            else -> null
        }
        return FeedUpdate(result, metadata, failure, refused?.until ?: 0L)
    }

    fun importTxt(
        batch: TxtImport,
        report: ImportReport? = null,
        approved: ImportCapacity? = null,
        textReasons: Map<ImportReason, Int> = emptyMap(),
    ) = edit { ticket ->
        if (batch.profiles.isEmpty() && batch.sources.isEmpty()) throw IOException()
        add(ticket, batch, report, approved, textReasons)
    }

    private fun add(
        ticket: Long, batch: TxtImport, manual: ImportReport?, approved: ImportCapacity?,
        textReasons: Map<ImportReason, Int>,
    ): ManagerNotice {
        val before = synchronized(updates) { file.readCatalog() }
        val plan = SubscriptionOverview(before, now()).plan(batch)
        if (approved != null && approved != plan) throw IOException()
        val entries = before.entries.toMutableList()
        val known = entries.filter { it.active(now()) }.flatMapTo(mutableSetOf()) { it.profiles }
        val initialSize = known.size
        var duplicates = batch.duplicates + plan.alreadyKnown
        val reasons = mutableMapOf<ImportReason, Int>()
        for ((reason, count) in manual?.counts ?: textReasons) {
            if (reason != ImportReason.DUPLICATE) reasons.record(reason, count)
        }
        reasons.record(ImportReason.HAPP_LIMITED, batch.notices.limited)
        reasons.record(ImportReason.HAPP_VERSION, batch.notices.unknownVersion)
        reasons.record(ImportReason.HAPP_MALFORMED, batch.notices.malformed)
        reasons.record(ImportReason.LIMIT, plan.full)
        var skipped = batch.skipped + plan.full
        var cappedSources = 0
        var failed = 0
        var issue: SubscriptionFailure? = null
        val local = entries.indexOfFirst { it.source.isEmpty() }
        if (batch.profiles.isNotEmpty()) {
            val previous = entries.getOrNull(local)
            val merged = previous?.profiles.orEmpty().toMutableSet()
            for (profile in batch.profiles) {
                if (merged.size >= previous?.profiles.orEmpty().size + plan.localAdd) break
                if (merged.add(profile) && !known.add(profile)) duplicates++
            }
            if (merged.size > previous?.profiles.orEmpty().size) {
                if (previous == null) {
                    entries.add(SubscriptionState("", merged.toList(), now(), id = UUID.randomUUID().toString()))
                } else {
                    entries[local] = previous.copy(profiles = merged.toList(), timestamp = now())
                }
            }
        }
        // A failed request never frees a slot for a URL excluded by the confirmation screen.
        val downloads = plan.sourceIndices.map { index ->
            val source = SubscriptionHttp.source(batch.sources[index])
            source to download(ticket, source)
        }

        updates.commit(ticket) {
            val time = now()
            var report = manual
            for ((source, result) in downloads) {
                val failure = result.failureAt(time)
                if (plan.newSources == 1) report = result.report?.takeUnless { failure == SubscriptionFailure.EXPIRED }
                if (failure != SubscriptionFailure.EXPIRED) result.report?.let {
                    skipped += reasons.recordRemote(it)
                }
                if (failure != null) {
                    failed++
                    if (issue == null) issue = failure
                    continue
                }
                val accepted = checkNotNull(result.report)
                if (accepted.confirmedOverflow) cappedSources++
                duplicates += accepted.counts[ImportReason.DUPLICATE] ?: 0
                duplicates += accepted.profiles.count { !known.add(it) }
                entries.add(SubscriptionState(
                    source, accepted.profiles, time, id = UUID.randomUUID().toString(),
                    attempts = result.result.attempts, metadata = result.metadata,
                ))
            }
            if (entries != before.entries) {
                // A health check may have finished while the subscription was downloading.
                val latest = file.readCatalog().entries.associateBy { it.id }
                save(SubscriptionCatalog(entries.map { it.copy(success = latest[it.id]?.success) }))
            }
            reports.value = report?.copy(profiles = emptyList())
        }
        return ManagerNotice(known.size - initialSize, duplicates, failed, skipped,
            batch.happ, issue, cappedSources, reasons.toMap())
    }

    private val pending = mutableMapOf<Pair<String?, Boolean>, FutureTask<ManagerNotice>>()

    fun refreshDue(): ManagerNotice = sharedRefresh(null, background = true, scheduled = true)

    fun refresh(id: String? = null, background: Boolean = false): ManagerNotice =
        sharedRefresh(id, background, scheduled = false)

    /** Identical concurrent refreshes share both their network request and their atomic commit. */
    private fun sharedRefresh(id: String?, background: Boolean, scheduled: Boolean): ManagerNotice {
        val key = id to background
        val work = synchronized(pending) {
            pending.getOrPut(key) { FutureTask { refreshOnce(id, background, scheduled) } }
        }
        try {
            work.run()
            return work.get()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw java.io.InterruptedIOException()
        } catch (_: ExecutionException) {
            throw IOException("Subscription change failed")
        } finally {
            synchronized(pending) { if (work.isDone && pending[key] === work) pending.remove(key) }
        }
    }

    /** A single deferred retry for a failed manual batch. A newer result invalidates the ticket on disk. */
    fun recoverNetworkFailures(retryAt: Long): ManagerNotice {
        require(retryAt > 0)
        return refreshOnce(null, background = true, scheduled = false, recovery = retryAt)
    }

    private fun downloadBatch(ticket: Long, feeds: List<SubscriptionState>): Map<String, FeedUpdate> {
        // Keep a single provider serial and bound memory even for compressed JSON documents.
        val groups = feeds.groupBy { SubscriptionHttp.url(it.source).host.trimEnd('.') }
        fun load(entries: List<SubscriptionState>) =
            entries.associate { it.id to download(ticket, it.source, it) }
        if (groups.size < 2) return load(feeds)
        val workers = Executors.newFixedThreadPool(2)
        return try {
            val tasks = groups.values.map { entries ->
                workers.submit<Map<String, FeedUpdate>> { load(entries) }
            }
            buildMap { tasks.forEach { putAll(it.get()) } }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw java.io.InterruptedIOException()
        } finally {
            workers.shutdownNow()
            updates.abort(ticket)
        }
    }

    private fun refreshOnce(
        id: String?, background: Boolean, scheduled: Boolean, recovery: Long? = null,
    ): ManagerNotice = edit(background) { ticket ->
        val before = synchronized(updates) { file.readCatalog() }
        val start = now()
        val targets = before.entries.filter {
            it.enabled && it.source.isNotEmpty() && (id == null || id == it.id) &&
                if (recovery == null) !background || it.due(start, scheduled)
                else it.failure == SubscriptionFailure.NETWORK && it.retryAfter == recovery && it.active(start)
        }
        val original = before.entries.filter { it.active(start) }.flatMapTo(mutableSetOf()) { it.profiles }
        var failed = 0
        var repeated = 0
        val reasons = mutableMapOf<ImportReason, Int>()
        var cappedSources = 0
        var issue: SubscriptionFailure? = null
        val (ready, waiting) = targets.partition { it.serverRetryAfter <= start }
        failed += waiting.size
        if (waiting.isNotEmpty()) issue = waiting.first().failure ?: SubscriptionFailure.RATE_LIMIT
        val results = downloadBatch(ticket, ready)
        if (results.isEmpty()) return@edit ManagerNotice(failed = failed, failure = issue, refreshed = 0,
            refreshVersion = catalogRevision.value)
        var notice = ManagerNotice()
        updates.commit(ticket) {
            val time = now()
            val next = SubscriptionCatalog(file.readCatalog().entries.map { entry ->
                val update = results[entry.id] ?: return@map entry
                val failure = update.failureAt(time)
                if (failure != SubscriptionFailure.EXPIRED) update.report?.let(reasons::recordRemote)
                if (failure != null) {
                    failed++
                    if (issue == null) issue = failure
                } else {
                    val accepted = checkNotNull(update.report)
                    if (accepted.confirmedOverflow) cappedSources++
                    repeated += accepted.counts[ImportReason.DUPLICATE] ?: 0
                }
                entry.refreshed(update.result, time, update.metadata, failure, update.retryUntil)
            })
            save(next, profilesChanged = next.entries.indices.any {
                val old = before.entries[it]
                val current = next.entries[it]
                current.profiles != old.profiles || current.active(time) != old.active(start) ||
                    current.metadata.expiresAt != old.metadata.expiresAt
            })
            reports.value = if (background) null else results.values.singleOrNull()
                ?.takeUnless { it.failureAt(time) == SubscriptionFailure.EXPIRED }?.report?.copy(profiles = emptyList())
            val (changed, others) = next.entries.filter { it.active(time) }.partition {
                it.id in results && it.failure == null
            }
            val seen = others.flatMapTo(mutableSetOf()) { it.profiles }
            for (entry in changed) repeated += entry.profiles.count { !seen.add(it) }
            val deferred = if (background || id != null) null else next.entries.firstOrNull {
                it.id in results && it.failure == SubscriptionFailure.NETWORK && it.active(time)
            }
            // An optional scheduler failure must not undo the committed catalogue.
            val queued = deferred != null && try {
                queueRecovery(deferred.retryAfter)
            } catch (_: RuntimeException) { false }
            notice = ManagerNotice(
                seen.count { it !in original }, repeated, failed, skipped = reasons.values.sum(),
                failure = issue, cappedSources = cappedSources, reasons = reasons.toMap(),
                refreshed = targets.size - failed, recoveryQueued = queued, refreshVersion = catalogRevision.value,
            )
        }
        notice
    }

    private fun SubscriptionState.due(at: Long, scheduled: Boolean): Boolean {
        if (retryAfter > at) return false
        // The persisted system job normally wakes every six hours. Respect shorter and longer
        // provider intervals independently; never use the time of a failed attempt as success.
        val hours = metadata.intervalHours.takeIf { it > 0 } ?: if (scheduled) 6 else 0
        return retryAfter > 0L || hours == 0 || timestamp > at || at - timestamp >= TimeUnit.HOURS.toMillis(hours.toLong())
    }
}
