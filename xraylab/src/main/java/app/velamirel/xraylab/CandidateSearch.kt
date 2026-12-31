package app.velamirel.xraylab

import java.util.TreeSet

/** Percentage weights only order eligible profiles. They cannot waive a verification gate. */
internal class CandidateWeights(
    val success: Int = 0,
    val stability: Int = 0,
    val latency: Int = 0,
    val setup: Int = 0,
    val transfer: Int = 0,
    val freshness: Int = 0,
    val restoration: Int = 0,
) {
    init {
        val values = listOf(success, stability, latency, setup, transfer, freshness, restoration)
        require(values.all { it in 0..100 } && values.sum() == 100)
    }

    companion object {
        val NORMAL = CandidateWeights(35, 25, 15, 10, 10, 5)
        val RESTRICTED = CandidateWeights(10, 20, 10, 5, 0, 5, 50)
    }
}

/**
 * One pass over an immutable snapshot of the eligible sources for one physical route.
 * The owner checks cancellation and the route before committing a result, and starts a
 * fresh pass on handover. Historical successes affect ordering only.
 */
internal class CandidateSearch(
    sources: List<List<Profile>>,
    preferred: List<Profile> = emptyList(),
    private val generation: Long,
    private val restricted: Boolean,
    private val maxAttempts: Int = 24,
    private val weights: CandidateWeights = if (restricted) CandidateWeights.RESTRICTED else CandidateWeights.NORMAL,
    private val monotonicMs: () -> Long = { System.nanoTime() / 1_000_000L },
) {
    private class Attempt(val ordinal: Int, val issuedMs: Long, var evidence: Evidence? = null)

    private class Evidence(
        val profile: Profile,
        val ordinal: Int,
        val checkedMs: Long,
        val samples: Int,
        val latency: Double,
        val setup: Double,
        val restored: Int,
        val score: Double,
    )

    private val startedMs = monotonicMs()
    private val unseen = HashSet<Profile>()
    private val queue = ArrayDeque<Iterator<Profile>>()
    private val issued = HashMap<Profile, Attempt>()
    private val verified = TreeSet(
        compareByDescending<Evidence> { it.restored }.thenByDescending { it.score }.thenBy { it.ordinal },
    )
    private var cancelled = false
    val total: Int
    @Volatile var attempted = 0
        private set
    val remaining: Int get() = total - attempted

    init {
        // Preserve the preferred order inside each source, then rotate sources after
        // every unique issuance. A duplicate cannot consume another source's turn.
        val priority = preferred.distinct().withIndex().associate { it.value to it.index }
        sources.filter { it.isNotEmpty() }.map { group ->
            unseen.addAll(group)
            if (priority.isEmpty()) group.toList() else group.sortedBy { priority[it] ?: Int.MAX_VALUE }
        }.sortedBy { priority[it.first()] ?: Int.MAX_VALUE }.forEach { queue.addLast(it.iterator()) }
        total = unseen.size
    }

    @Synchronized fun reopen(profile: Profile) {
        val old = issued[profile] ?: return
        old.evidence?.let { verified.remove(it) }
        issued[profile] = Attempt(old.ordinal, monotonicMs())
    }

    @Synchronized fun next(): Profile? {
        if (cancelled || attempted >= maxAttempts) return null
        while (queue.isNotEmpty()) {
            val source = queue.removeFirst()
            while (source.hasNext()) {
                val profile = source.next()
                if (!unseen.remove(profile)) continue
                if (source.hasNext()) queue.addLast(source)
                issued[profile] = Attempt(++attempted, monotonicMs())
                return profile
            }
        }
        return null
    }

    /**
     * Success is a verified tunnel verdict from the service. A failed transfer,
     * even after a successful check, excludes this candidate for the entire pass.
     * Late callbacks cannot bring it back or spend the retry budget again.
     */
    @Synchronized fun record(
        profile: Profile,
        generation: Long,
        success: Boolean,
        restored: Boolean = false,
        latencyMs: Long = 0L,
        connectMs: Long = 0L,
        transferOk: Boolean = success,
        restoredCount: Int = if (restored) 1 else 0,
    ): Boolean {
        if (cancelled || generation != this.generation) return false
        val attempt = issued[profile] ?: return false
        val now = monotonicMs()
        val previous = attempt.evidence
        if (previous != null) verified.remove(previous)
        val current = now - (previous?.checkedMs ?: attempt.issuedMs) in 0L until VALID_MS
        if (!current || !success || !transferOk) {
            issued.remove(profile)
            return current
        }

        val count = (previous?.samples ?: 0) + 1
        val latency = quality(latencyMs, 150.0, previous?.latency)
        val setup = quality(connectMs, 1_000.0, previous?.setup)
        val recovered = if (restricted) restoredCount.coerceAtLeast(0) else 0
        // A single confirmation is not a perfect success rate or evidence of
        // sustained stability. Compare freshness at a common instant by leaving
        // out the identical -now term in 1 - (now - checkedMs) / VALID_MS.
        val rate = (count + 1.0) / (count + 2.0)
        val stability = count / (count + 1.0)
        val freshnessOffset = (now - startedMs).toDouble() / VALID_MS
        // The two control targets are evaluated independently. All eligible candidates
        // passed the required transfer, so that binary quality component is 1.0.
        val restoration = (recovered / 2.0).coerceAtMost(1.0)
        val score = weights.restoration * restoration + weights.stability * stability +
            weights.success * rate + weights.latency * latency + weights.setup * setup +
            weights.transfer + weights.freshness * freshnessOffset
        val evidence = Evidence(
            profile, attempt.ordinal, now, count, latency, setup, recovered, score,
        )
        attempt.evidence = evidence
        verified.add(evidence)
        return true
    }

    fun recordVerifiedTrial(profile: Profile, evidence: ConnectivityComparison, connectMs: Long, expectedPath: CheckPath): Boolean =
        evidence.verifiedOn(expectedPath) && record(profile, evidence.networkGeneration, success = true, latencyMs = evidence.elapsedMillis,
            connectMs = connectMs, restoredCount = evidence.restoredCount)

    @Synchronized fun best(): Profile? {
        val now = monotonicMs()
        while (verified.isNotEmpty()) {
            val candidate = verified.first()
            if (now - candidate.checkedMs in 0L until VALID_MS) return candidate.profile
            verified.remove(candidate)
            issued.remove(candidate.profile)
        }
        return null
    }

    @Synchronized fun cancel() {
        cancelled = true
        queue.clear()
        unseen.clear()
        issued.clear()
        verified.clear()
    }

    private companion object {
        const val VALID_MS = 120_000L

        fun quality(ms: Long, targetMs: Double, previous: Double?): Double {
            if (ms <= 0L) return previous ?: 0.5
            val measured = targetMs / (ms + targetMs)
            return if (previous == null) measured else 0.6 * measured + 0.4 * previous
        }
    }
}
