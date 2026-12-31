package app.velamirel.xraylab

internal class TunnelRequest(val profile: Profile?, val extended: Boolean = false, rules: HybridRules = HybridRules()) {
    val routing = requireNotNull(rules.snapshot())
}

/** Snapshot changes must not interrupt a still-authorized tunnel for an unrelated source. */
internal class ActiveLease(initial: ActiveCatalogSnapshot) {
    @Volatile var current = initial
        private set
    private var pinned: Profile? = null

    @Synchronized fun pin(profile: Profile) { pinned = profile }
    @Synchronized fun release() { pinned = null }
    @Synchronized fun retain(replacement: ActiveCatalogSnapshot): Boolean {
        val profile = pinned ?: return false
        if (replacement.groups.none { profile in it }) return false
        current = replacement
        return true
    }

    fun valid(revision: Long, at: Long): Boolean {
        val snapshot = current
        return snapshot.revision == revision && (snapshot.nextExpiry == null || at < snapshot.nextExpiry)
    }
}

internal enum class AutoStage {
    IDLE, ANALYZING, WAITING, PORTAL, SEARCHING, VERIFYING, CONNECTED,
    DEGRADED, RECONNECTING, EXHAUSTED, ERROR,
}

internal data class AutoProgress(
    val stage: AutoStage,
    val attempt: Int = 0,
    val total: Int = 0,
    val profile: Profile? = null,
    val network: NetworkEnvironmentState? = null,
    val before: Int? = null,
    val after: Int? = null,
    val restored: Int = 0,
    val degraded: Int = 0,
    val elapsedMs: Long = 0,
    val holdingRoute: Boolean = false,
    val timedOut: Boolean = false,
) {
    override fun toString() = "AutoProgress(stage=$stage, attempt=$attempt, total=$total)"
}

internal enum class HealthDecision { STALE, REJECT, VERIFIED, DEGRADED, RETRY, REOPEN }

/** A working session survives a single failed observation, never a false green state. */
internal class TunnelHealth(private val generation: Long) {
    private var confirmed = false
    private var consecutiveLoss = 0

    fun accept(result: ConnectivityComparison): HealthDecision {
        if (result.networkGeneration != generation) return HealthDecision.STALE
        if (result.verified) {
            confirmed = true
            consecutiveLoss = 0
            return HealthDecision.VERIFIED
        }
        if (!confirmed) return HealthDecision.REJECT
        if (result.tunnelAvailableCount != 0) {
            consecutiveLoss = 0
            return HealthDecision.DEGRADED
        }
        return if (++consecutiveLoss < 2) HealthDecision.RETRY else HealthDecision.REOPEN
    }
}

/** Resume only the ordering cursor, never tunnel evidence, credentials or subscription links. */
internal class SearchContinuation(private val clock: () -> Long) {
    private class Cursor(val revision: Long, val path: CheckPath, val indices: Set<Int>, val at: Long, val nextExpiry: Long?)
    @Volatile private var cursor: Cursor? = null

    fun save(
        revision: Long, path: CheckPath, indices: Set<Int>, nextExpiry: Long? = null,
        deferred: Set<Int> = emptySet(),
    ) {
        cursor = Cursor(revision, path, indices - deferred, clock(), nextExpiry)
    }

    // Expiring a source changes the ordinal mapping without writing a new revision.
    // A matching empty cursor means every DNS attempt was deferred. Retry with the full budget.
    fun resumeIndices(revision: Long, path: CheckPath, extended: Boolean, nextExpiry: Long? = null): Set<Int>? =
        cursor?.takeIf { extended && it.revision == revision && it.path == path && it.nextExpiry == nextExpiry &&
            clock() - it.at in 0L until 600_000L }?.indices

    fun clear() { cursor = null }
}

internal suspend inline fun <T> withOwnedTunnel(
    open: () -> Int,
    close: () -> Unit,
    block: () -> T,
): T {
    check(open() > 0)
    return try { block() } finally { close() }
}
/** Own the native handle only after admission beside the actual open. */
internal suspend inline fun <T> withAdmittedTunnel(
    current: () -> Boolean,
    now: () -> Long,
    deadline: Long,
    stale: () -> T,
    timedOut: () -> T,
    open: () -> Int,
    close: () -> Unit,
    block: () -> T,
): T {
    if (!current()) return stale()
    if (now() >= deadline) return timedOut()
    return withOwnedTunnel(open, close, block)
}

