package app.velamirel.xraylab

import javax.crypto.KeyGenerator
import javax.crypto.Mac

/**
 * Process-local ordering hints. The owner supplies a monotonic millisecond clock and
 * records outcomes only while the physical route and catalog revision are current.
 * The cache holds neither CheckPath nor Profile. A new process starts with no history.
 */
internal class NetworkHistory(private val clock: () -> Long) {
    private class Fingerprint(private val bytes: ByteArray) {
        override fun equals(other: Any?) = other is Fingerprint && bytes.contentEquals(other.bytes)
        override fun hashCode() = bytes.contentHashCode()
    }

    private data class Key(val path: Fingerprint, val profile: Fingerprint)
    private class Sample(val at: Long, val verified: Boolean, val restored: Int, val elapsedMs: Long)

    private val records = LinkedHashMap<Key, ArrayDeque<Sample>>()
    private val mac by lazy {
        Mac.getInstance("HmacSHA256").apply {
            init(KeyGenerator.getInstance("HmacSHA256").apply { init(256) }.generateKey())
        }
    }

    // History changes the trial order only. It cannot confirm the current tunnel.
    fun orderForBaseline(
        path: CheckPath, groups: List<List<Profile>>, verified: List<Profile>,
        baseline: NetworkBaseline?, generation: Long, elapsedNow: Long,
    ): List<Profile> {
        val favorRestoration = baseline?.let {
            it.matches(generation, path, elapsedNow) &&
                it.classification == NetworkEnvironmentState.PARTIALLY_AVAILABLE &&
                ProofTarget.entries.any(it::unavailable)
        } == true
        return order(path, groups, verified, favorRestoration)
    }

    @Synchronized fun order(
        path: CheckPath, groups: List<List<Profile>>, verified: List<Profile>,
        favorRestoration: Boolean = false,
    ): List<Profile> {
        val now = clock()
        expire(now)
        val active = groups.flatten().toMutableSet()
        val cached = verified.filterTo(linkedSetOf()) { it in active }
        if (records.isEmpty() || active.isEmpty()) return cached.toList()
        val route = path.fingerprint()
        if (records.keys.none { it.path == route }) return cached.toList()

        val scored = mutableMapOf<Profile, Double>()
        val restored = mutableMapOf<Profile, Int>()
        val cooled = mutableSetOf<Profile>()
        for (profile in active) {
            val samples = records[Key(route, profile.fingerprint())] ?: continue
            if (samples.last().verified) {
                scored[profile] = samples.score(now)
                if (favorRestoration) restored[profile] = samples.last().restored
            } else {
                val failures = samples.size - 1 - samples.indexOfLast { it.verified }
                val cooldown = (15_000L shl (failures - 1)).coerceAtMost(300_000L)
                if (now - samples.last().at < cooldown) cooled.add(profile)
            }
        }
        val existingScore = compareByDescending<Profile> { scored.getValue(it) }
        val rank = if (favorRestoration) {
            compareByDescending<Profile> { restored.getValue(it) }.then(existingScore)
        } else existingScore
        // Stable sort preserves active catalog order on exact ties.
        val order = scored.keys.sortedWith(rank).toCollection(linkedSetOf())
        cached.filterTo(order) { it !in cooled }
        // A source with no ready profiles cannot provide its own higher-priority
        // hint. Promote ready profiles in the other sources so it cannot lead the
        // queue by insertion order alone. Keep cooled profiles as fallbacks.
        if (cooled.isNotEmpty()) {
            val sourceInCooldown = groups.any { group -> group.isNotEmpty() && group.all { it in cooled } }
            for (group in groups) {
                if (sourceInCooldown || group.any { it in cooled }) group.filterTo(order) { it !in cooled }
            }
        }
        return order.toList()
    }

    @Synchronized fun record(path: CheckPath, profile: Profile, verified: Boolean, restored: Int, elapsedMs: Long) {
        val now = clock()
        val key = Key(path.fingerprint(), profile.fingerprint())
        val samples = records.remove(key) ?: ArrayDeque()
        samples.trim(now)
        if (samples.size == SAMPLES) samples.removeFirst()
        val count = if (verified) restored.coerceIn(0, ProofTarget.entries.size) else 0
        samples.addLast(Sample(now, verified, count, elapsedMs.coerceIn(0L, 300_000L)))
        records[key] = samples
        if (records.size > MAX_RECORDS) records.remove(records.keys.first())
    }

    @Synchronized fun prune(groups: List<List<Profile>>) {
        expire(clock())
        if (records.isEmpty()) return
        val active = groups.asSequence().flatten().mapTo(hashSetOf()) { it.fingerprint() }
        records.keys.removeAll { it.profile !in active }
    }

    private fun expire(now: Long) {
        records.values.removeAll { it.trim(now); it.isEmpty() }
    }

    private fun ArrayDeque<Sample>.trim(now: Long) {
        if (isNotEmpty() && last().at > now) clear()
        while (isNotEmpty() && now - first().at >= TTL_MS) removeFirst()
    }

    private fun ArrayDeque<Sample>.score(now: Long): Double {
        val wins = filter { it.verified }
        val times = wins.mapNotNull { it.elapsedMs.takeIf { ms -> ms > 0 } }.sorted()
        val quality = if (times.isEmpty()) 0.5 else {
            val median = (times[(times.size - 1) / 2] + times[times.size / 2]) / 2.0
            300.0 / (300.0 + 0.65 * median + 0.35 * times.average())
        }
        val rate = (1.0 + wins.size) / (size + 2.0)
        val streak = size - 1 - indexOfLast { !it.verified }
        val stability = streak / (streak + 1.0)
        val restoration = (last().restored + wins.sumOf { it.restored }.toDouble() / wins.size) /
            (2 * ProofTarget.entries.size)
        val freshness = 1.0 - (now - last().at).toDouble() / TTL_MS
        return freshness * (0.50 * restoration + 0.20 * stability + 0.15 * rate + 0.15 * quality)
    }

    private fun CheckPath.fingerprint() = fingerprint(buildString {
        append("network:").append(handle).append(':')
        signature.sorted().forEach { append(it.length).append(':').append(it) }
    })

    private fun Profile.fingerprint() = fingerprint(subscriptionLink())

    // All uses of the shared Mac are inside the same monitor. doFinal resets the Mac.
    private fun fingerprint(value: String): Fingerprint {
        val bytes = value.encodeToByteArray()
        return try {
            Fingerprint(mac.doFinal(bytes))
        } finally {
            bytes.fill(0)
        }
    }

    private companion object {
        const val MAX_RECORDS = 256
        const val SAMPLES = 8
        const val TTL_MS = 30 * 60_000L
    }
}
