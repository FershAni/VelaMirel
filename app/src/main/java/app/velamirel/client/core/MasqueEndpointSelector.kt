package app.velamirel.client.core

import android.os.SystemClock

/**
 * In-memory observations of existing WARP probes and explicitly addressed sessions.
 * The native automatic picker does not report its IP. Never infer one from endpointFamily.
 */
internal class MasqueEndpointSelector(
    private val nowMs: () -> Long = { SystemClock.elapsedRealtime() },
) {
    companion object {
        val H2_HOSTS = listOf("162.159.199.50", "162.159.198.2")
        val H3_HOSTS = listOf("162.159.198.1", "162.159.198.2")
        private val histories = Histories()
        val shared = histories.shared

        fun forSni(sni: String): MasqueEndpointSelector = histories.forSni(sni)
        fun clearAll() = histories.clearAll()

        private const val PROBE_TTL_MS = 5 * 60_000L
        private const val TRAFFIC_TTL_MS = 30 * 60_000L
        private const val MISSED_PROBE_DELAY_MS = 30_000L
        private const val RETRY_DELAY_MS = 2 * 60_000L
        private const val MAX_ENTRIES = 64
    }

    /** Keep automatic history and at most one manual name. Retire pending work on replacement. */
    class Histories(val shared: MasqueEndpointSelector = MasqueEndpointSelector()) {
        private var manual: Pair<String, MasqueEndpointSelector>? = null

        @Synchronized
        fun forSni(sni: String): MasqueEndpointSelector {
            val name = sni.trim().lowercase()
            if (name.isEmpty()) return shared
            manual?.let { (previous, selector) ->
                if (previous == name) return selector
                selector.clear()
            }
            val next = MasqueEndpointSelector(shared.nowMs)
            manual = name to next
            return next
        }

        @Synchronized
        fun clearAll() {
            shared.clear()
            manual?.second?.clear()
            manual = null
        }
    }

    private data class Key(val network: String, val transport: String, val host: String)

    private class Observation {
        var probeAt: Long? = null
        var trafficAt: Long? = null
        var failedAt: Long? = null
        var missedAt: Long? = null
        var rttMs: Int? = null

        fun expire(now: Long) {
            if (probeAt?.let { now - it in 0 until PROBE_TTL_MS } != true) {
                probeAt = null
                rttMs = null
            }
            trafficAt = trafficAt?.takeIf { now - it in 0 until TRAFFIC_TTL_MS }
            failedAt = failedAt?.takeIf { now - it in 0 until RETRY_DELAY_MS }
            missedAt = missedAt?.takeIf { now - it in 0 until MISSED_PROBE_DELAY_MS }
        }
    }

    private val observations = LinkedHashMap<Key, Observation>()

    @Volatile
    var epoch: Long = 0L
        private set

    @Synchronized
    fun clear() {
        observations.clear()
        epoch++
    }

    private fun hosts(transport: String): List<String> = when (transport) {
        "http3" -> H3_HOSTS
        "http2" -> H2_HOSTS
        else -> emptyList()
    }

    private fun identifiable(networkKey: String): Boolean =
        (networkKey.startsWith("wifi_") || networkKey.startsWith("cell_")) &&
            (networkKey.substringAfter('_').toLongOrNull() ?: 0L) > 0L

    /**
     * At most one extra candidate. null always means "use the original native config",
     * preserving the manual endpoint or the complete native fallback for this transport.
     */
    @Synchronized
    fun plan(
        networkKey: String,
        transport: String,
        autoEndpoint: Boolean,
        ipv4Available: Boolean,
    ): List<String?> {
        if (!autoEndpoint || !ipv4Available || !identifiable(networkKey)) return listOf(null)
        val now = nowMs()
        val best = hosts(transport).mapNotNull { host ->
            val observation = observations[Key(networkKey, transport, host)] ?: return@mapNotNull null
            observation.expire(now)
            if (observation.failedAt != null) return@mapNotNull null
            // Only H3 can use traffic by itself. H2 needs a fresh authenticated WARP DNS reply.
            val trafficEnough = transport == "http3" && observation.trafficAt != null
            if (observation.probeAt == null && !trafficEnough) return@mapNotNull null
            host to observation
        }.minWithOrNull(
            compareBy<Pair<String, Observation>> { it.second.trafficAt == null }
                .thenBy { it.second.rttMs ?: Int.MAX_VALUE },
        )
        return if (best == null) listOf(null) else listOf(best.first, null)
    }

    /** A probe is independent of the native tunnel. Preserve every built-in fallback. */
    @Synchronized
    fun h2ProbeOrder(networkKey: String): List<String> {
        val verified = plan(networkKey, "http2", autoEndpoint = true, ipv4Available = true)
            .first() ?: return H2_HOSTS
        return listOf(verified) + H2_HOSTS.filterNot { it == verified }
    }

    /** Cold probes are limited to QUIC. TCP reachability does not verify WARP over H2. */
    @Synchronized
    fun coldCandidates(networkKey: String, transport: String): List<String> {
        if (transport != "http3" || !identifiable(networkKey)) return emptyList()
        if (plan(networkKey, transport, autoEndpoint = true, ipv4Available = true).first() != null) {
            return emptyList()
        }
        // plan() expired stale observations for this same network and transport.
        return hosts(transport).filter { host ->
            val observation = observations[Key(networkKey, transport, host)]
            observation?.failedAt == null && observation?.missedAt == null
        }
    }

    @Synchronized
    private fun update(
        networkKey: String,
        transport: String,
        host: String,
        expectedEpoch: Long,
        change: Observation.(Long) -> Unit,
    ) {
        if (epoch != expectedEpoch || !identifiable(networkKey) || host !in hosts(transport)) return
        val now = nowMs()
        val key = Key(networkKey, transport, host)
        val observation = observations.remove(key) ?: Observation()
        observation.expire(now)
        observation.change(now)
        observations[key] = observation
        if (observations.size > MAX_ENTRIES) observations.remove(observations.keys.first())
    }

    /** A later authenticated test supersedes the earlier hint, including on failure. */
    @Synchronized
    fun recordH2Result(networkKey: String, verifiedHost: String?, rttMs: Int, expectedEpoch: Long) {
        if (epoch != expectedEpoch || !identifiable(networkKey)) return
        for (host in H2_HOSTS) {
            if (host == verifiedHost) {
                recordProbe(networkKey, "http2", host, rttMs, true, expectedEpoch)
            } else {
                observations[Key(networkKey, "http2", host)]?.apply {
                    probeAt = null
                    this.rttMs = null
                }
            }
        }
    }

    fun recordProbe(
        networkKey: String,
        transport: String,
        host: String,
        rttMs: Int,
        success: Boolean,
        expectedEpoch: Long,
    ) = update(networkKey, transport, host, expectedEpoch) { now ->
        // A missed probe invalidates H2 eligibility even when the tunnel counters advanced.
        if (!success) {
            probeAt = null
            this.rttMs = null
            missedAt = now
        } else {
            missedAt = null
            probeAt = now
            if (rttMs > 0) {
                this.rttMs = this.rttMs?.let { ((it.toLong() * 3 + rttMs) / 4).toInt() } ?: rttMs
            }
        }
    }

    fun recordTraffic(
        networkKey: String,
        transport: String,
        host: String,
        expectedEpoch: Long,
    ) = update(networkKey, transport, host, expectedEpoch) { now ->
        trafficAt = now
        failedAt = null
        missedAt = null
    }

    /** Renew a live H3 hint without recreating expired, evicted or failed observations. */
    @Synchronized
    fun refreshH3Traffic(networkKey: String, host: String, expectedEpoch: Long) {
        if (epoch != expectedEpoch) return
        val observation = observations[Key(networkKey, "http3", host)] ?: return
        val previous = observation.trafficAt ?: return
        val now = nowMs()
        if (observation.failedAt != null || previous < 0L || now < previous) return
        if (now - previous in TRAFFIC_TTL_MS / 2 until TRAFFIC_TTL_MS) observation.trafficAt = now
    }

    fun recordFailure(
        networkKey: String,
        transport: String,
        host: String,
        expectedEpoch: Long,
    ) = update(networkKey, transport, host, expectedEpoch) { now ->
        // A real tunnel failure invalidates both kinds of evidence. A responding
        // QUIC endpoint can still fail authentication or carry no data.
        trafficAt = null
        probeAt = null
        rttMs = null
        failedAt = now
    }
}
