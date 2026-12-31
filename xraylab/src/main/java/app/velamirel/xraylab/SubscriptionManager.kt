package app.velamirel.xraylab

import java.security.MessageDigest

internal enum class SubscriptionFailure(val wireCode: Int) {
    EXPIRED(1), GONE(2), AUTH(3), MISSING(4), RATE_LIMIT(5), REDIRECT(6), INVALID(7), SERVER(8), NETWORK(9),
}

/** Capabilities for a single selection round. No subscription addresses or HTTP credentials. */
internal class ActiveCatalogSnapshot(
    val revision: Long,
    val groups: List<List<Profile>>,
    val verified: List<ConfirmedProfile>,
    val nextExpiry: Long?,
) {
    override fun toString() = "ActiveCatalogSnapshot(revision=$revision, groups=${groups.size})"
}

internal data class SourceRow(
    val id: String,
    val host: String?,
    val count: Int,
    val updated: Long,
    val attempts: Int,
    val retryAfter: Long,
    val failure: SubscriptionFailure? = null,
    val expiresAt: Long = 0L,
    val intervalHours: Int = 0,
    val usedBytes: Long? = null,
    val limitBytes: Long? = null,
    val title: String? = null,
    val enabled: Boolean = true,
    val retainedCount: Int = count,
    val serverRetryAfter: Long = 0L,
) {
    override fun toString() = "SourceRow(count=$count, attempts=$attempts)"
}

internal data class ManagerNotice(
    val added: Int = 0,
    val duplicates: Int = 0,
    val failed: Int = 0,
    val skipped: Int = 0,
    val happ: Int = 0,
    val failure: SubscriptionFailure? = null,
    val cappedSources: Int = 0,
    val reasons: Map<ImportReason, Int> = emptyMap(),
    val refreshed: Int? = null,
    val recoveryQueued: Boolean = false,
    val refreshVersion: Long? = null,
) {
    val unsupportedMasks: Int get() = (reasons[ImportReason.FINAL_MASK] ?: 0) +
        (reasons[ImportReason.MASK_INVALID] ?: 0) + (reasons[ImportReason.MASK_UNKNOWN] ?: 0) +
        (reasons[ImportReason.MASK_HANDLER] ?: 0) + (reasons[ImportReason.MASK_SETTINGS] ?: 0) +
        (reasons[ImportReason.MASK_TRANSPORT] ?: 0) + (reasons[ImportReason.MASK_DELAY] ?: 0)

    fun forCatalog(version: Long) = takeIf { refreshVersion == null || refreshVersion == version }
}

internal data class ImportCapacity(
    val localAdd: Int,
    val sourceIndices: List<Int>,
    val full: Int,
    val alreadyKnown: Int,
) {
    val newSources get() = sourceIndices.size
}

/** Match the store's canonical URL without retaining paths or queries in the overview. */
private fun sourceFingerprint(source: String): List<Byte> {
    val canonical = SubscriptionHttp.url(source).toString()
    return MessageDigest.getInstance("SHA-256").digest(canonical.encodeToByteArray()).asList()
}

/** Keep ownership by source even when the all-servers list displays one common profile. */
internal class SubscriptionOverview(catalog: SubscriptionCatalog, now: Long = System.currentTimeMillis()) {
    val nextExpiry = catalog.entries.filter { it.active(now) }
        .map { it.metadata.expiresAt }.filter { it > now }.minOrNull()
    val sources = catalog.entries.map { entry ->
        SourceRow(
            entry.id, entry.source.takeIf { it.isNotEmpty() }?.let { SubscriptionHttp.url(it).host },
            if (entry.active(now)) entry.profiles.size else 0, entry.timestamp, entry.attempts, entry.retryAfter,
            entry.unavailable(now) ?: entry.failure, entry.metadata.expiresAt, entry.metadata.intervalHours,
            entry.metadata.usedBytes, entry.metadata.limitBytes,
            entry.metadata.title, entry.enabled, retainedCount = entry.profiles.size,
            serverRetryAfter = entry.serverRetryAfter,
        )
    }
    private val bySource = catalog.entries.filter { it.active(now) }.associate { it.id to it.profiles }
    private val remoteKeys = catalog.entries.filter { it.source.isNotEmpty() }
        .mapTo(mutableSetOf()) { sourceFingerprint(it.source) }
    val profiles = bySource.values.flatten().distinct()
    val duplicates = sources.sumOf { it.count } - profiles.size
    private val confirmations = catalog.entries.filter { it.active(now) }.associate { it.id to it.success }
    val success = confirmations.values.filterNotNull().maxByOrNull { it.time }
    fun successFor(id: String?) = if (id == null) success else confirmations[id]
    fun profilesFor(id: String?) = if (id == null) profiles else bySource[id].orEmpty()

    internal fun snapshot(revision: Long) = ActiveCatalogSnapshot(
        revision,
        bySource.values.toList(),
        confirmations.values.filterNotNull().sortedByDescending { it.time }.distinctBy { it.profile },
        nextExpiry,
    )

    internal fun newSourceIndices(links: List<String>): List<Int> {
        val known = remoteKeys.toMutableSet()
        return links.indices.filter { known.add(sourceFingerprint(SubscriptionHttp.source(links[it]))) }
    }
}

/** Plan in the same order as SubscriptionStore.add, before making any network requests. */
internal fun SubscriptionOverview.plan(batch: TxtImport): ImportCapacity {
    val local = sources.firstOrNull { it.host == null }
    val merged = local?.let { profilesFor(it.id) }.orEmpty().toMutableSet()
    var freeSlots = MAX_SOURCES - sources.size
    var alreadyKnown = 0
    var full = 0
    for (profile in batch.profiles) {
        when {
            profile in merged -> alreadyKnown++
            merged.size >= Vless.MAX_PROFILES || (local == null && freeSlots == 0) -> full++
            else -> merged.add(profile)
        }
    }
    val localAdd = merged.size - (local?.count ?: 0)
    if (local == null && localAdd > 0) freeSlots--
    val candidates = newSourceIndices(batch.sources)
    val newSources = candidates.take(freeSlots)
    alreadyKnown += batch.sources.size - candidates.size
    full += candidates.size - newSources.size
    return ImportCapacity(localAdd, newSources, full, alreadyKnown)
}

internal fun SubscriptionState.refreshed(
    result: RefreshResult,
    time: Long,
    updated: FeedMetadata = FeedMetadata(),
    failure: SubscriptionFailure? = null,
    serverWait: Long = 0L,
): SubscriptionState {
    val replacement = result.report?.profiles.orEmpty()
    if (failure != null || replacement.isEmpty()) {
        // A temporary failure must never reactivate a previously revoked or expired subscription.
        val reason = when (failure) {
            SubscriptionFailure.GONE, SubscriptionFailure.EXPIRED -> failure
            else -> unavailable(time) ?: failure ?: SubscriptionFailure.INVALID
        }
        val retry = serverWait.takeIf { it > time } ?: (time + 6 * 60 * 60 * 1000L)
        val unavailable = reason == SubscriptionFailure.GONE || reason == SubscriptionFailure.EXPIRED
        return copy(
            attempts = result.attempts, retryAfter = retry, failure = reason,
            // A 429 still limits manual retries when a prior expiry or revocation masks it.
            serverRetryAfter = if (failure == SubscriptionFailure.RATE_LIMIT) retry else serverWait,
            success = if (unavailable) null else success,
            metadata = if (failure == SubscriptionFailure.EXPIRED) metadata.copy(expiresAt = updated.expiresAt) else metadata,
        )
    }
    return copy(
        profiles = replacement, timestamp = time, attempts = result.attempts, retryAfter = 0,
        success = retained(replacement, source, refresh = true),
        metadata = updated, failure = null, serverRetryAfter = 0L,
    )
}
