package app.velamirel.xraylab

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.SystemClock
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.PriorityQueue
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withTimeoutOrNull

/** Only a profile change or expiry interrupts a route. Metadata-only writes do not rotate a tunnel. */
internal suspend fun observeActiveCatalog(
    store: SubscriptionStore,
    use: suspend (ActiveCatalogSnapshot) -> Unit,
) {
    while (currentCoroutineContext().isActive) {
        val catalog = store.activeSnapshot()
        if (catalog.revision != store.changes.value) continue
        use(catalog)
        val wait = catalog.nextExpiry?.let { (it - System.currentTimeMillis()).coerceAtLeast(1L) }
        if (wait == null) store.changes.first { it != catalog.revision }
        else withTimeoutOrNull(wait) { store.changes.first { it != catalog.revision } }
    }
}

private val continuation = SearchContinuation(SystemClock::elapsedRealtime)
private val history = NetworkHistory(SystemClock::elapsedRealtime)

private enum class AttemptOutcome { NEXT, DEFER, REOPEN, STALE, PATH_BLOCKED }
private class SearchFinished(val retryMark: Long? = null) : Exception()

/** The tunnel owner alone consumes hints. Complete TCP failures stay in the reserve. */
internal class AutoPriority(private val search: CandidateSearch, private val preferred: Profile?) {
    // Use CandidateSearch's deduplication and source rotation for the sweep and all ties.
    val profiles = generateSequence { search.next() }.toList()
    private val pending = profiles.withIndex().associate { it.value to it.index }.toMutableMap()
    private val reachable = PriorityQueue(compareBy<Pair<Int, Int>> { it.first }.thenBy { it.second })
    private val reserve = PriorityQueue<Int>()
    private val results = Channel<Pair<Profile, QuickPing>>(Channel.UNLIMITED)
    var remaining = profiles.size
        private set

    fun report(profile: Profile, ping: QuickPing) {
        results.trySend(profile to ping)
    }

    fun finish() {
        results.close()
    }

    private fun accept(result: Pair<Profile, QuickPing>) {
        val index = pending.remove(result.first) ?: return
        val ms = result.second.ms
        if (ms == null) reserve.add(index) else reachable.add(ms to index)
    }

    suspend fun next(): Profile? {
        if (remaining == 0) return null
        val first = if (remaining == profiles.size) preferred?.let { pending.remove(it) } else null
        val index = first ?: run {
            while (true) accept(results.tryReceive().getOrNull() ?: break)
            // Never wait for the slow tail of the sweep before trying a reachable peer.
            if (reachable.isEmpty() && pending.isNotEmpty()) withTimeoutOrNull(1_000L) {
                while (reachable.isEmpty() && pending.isNotEmpty()) {
                    accept(results.receiveCatching().getOrNull() ?: break)
                }
            }
            reachable.poll()?.second ?: pending.keys.firstOrNull()?.let { pending.remove(it) } ?: reserve.remove()
        }
        remaining--
        // CandidateSearch timestamps issuance. Start its evidence window at the real trial.
        return profiles[index].also(search::reopen)
    }
}

/** One service owns the TUN. Candidate changes close the native duplicate, never the TUN itself. */
internal class AutoTunnel(
    private val service: VpnService,
    private val cm: ConnectivityManager,
    private val id: Long,
    private val extended: Boolean,
    private val store: SubscriptionStore,
    private val routing: HybridRules,
    private val pumpLost: () -> Unit,
) {
    private var generation = 1L
    private var initial: NetworkBaseline? = null
    private var sameInitialLink: (() -> Boolean)? = null
    private var running = false
    private var lastWorking: Profile? = null

    suspend fun prepare(routes: TunnelNetworks<Network>): Boolean {
        if (!extended) continuation.clear()
        val network = cm.activeNetwork ?: return true
        sameInitialLink = routes.pinInitial(network)
        val baseline = captureBaseline(service, cm, generation)
        if (baseline.link.captivePortal && cm.activeNetwork == network) {
            publish(AutoProgress(AutoStage.PORTAL, network = NetworkEnvironmentState.CAPTIVE_PORTAL))
            return false
        }
        if (sameInitialLink?.invoke() == true) initial = baseline
        return true
    }

    private fun publish(value: AutoProgress) {
        if (!XrayEngine.sessions.publish(id, value)) throw CancellationException("Session ended")
    }

    suspend fun run(routes: TunnelNetworks<Network>, fd: Int) {
        try {
            routes.follow { network, routeCurrent ->
                XrayEngine.markLive(LiveState.RECONNECTING)
                if (network == null) {
                    publish(AutoProgress(AutoStage.WAITING, network = NetworkEnvironmentState.NO_NETWORK))
                    return@follow
                }
                val gen = generation++
                val baseline = initial?.takeIf { sameInitialLink?.invoke() == true &&
                    it.networkGeneration == gen && it.link.path == cm.checkLink(network).path }
                initial = null
                sameInitialLink = null
                if (cm.checkLink(network).captivePortal) {
                    publish(AutoProgress(AutoStage.PORTAL, network = NetworkEnvironmentState.CAPTIVE_PORTAL))
                    return@follow
                }
                coroutineScope {
                    var worker: Job? = null
                    var lease: ActiveLease? = null
                    observeActiveCatalog(store) { catalog ->
                        if (!routeCurrent()) return@observeActiveCatalog
                        history.prune(catalog.groups)
                        XrayEngine.sessions.acceptRevision(id, catalog.revision)
                        if (worker?.isActive == true && lease?.retain(catalog) == true) return@observeActiveCatalog
                        worker?.cancelAndJoin()
                        val active = ActiveLease(catalog)
                        lease = active
                        worker = launch {
                            val owner = currentCoroutineContext()
                            var resume = extended && gen == 1L
                            while (owner.isActive && routeCurrent()) {
                                val snapshot = active.current
                                fun current() = owner.isActive && routeCurrent() &&
                                    active.valid(store.changes.value, System.currentTimeMillis())
                                if (current()) {
                                    try {
                                        select(network, gen, baseline, snapshot, fd, active, resume, ::current)
                                    } catch (end: SearchFinished) {
                                        if (!current()) {
                                            if (snapshot === active.current) break
                                            continue
                                        }
                                        if (!running && !routing.enabled) throw end
                                        if (!running) {
                                            if (!XrayEngine.sessions.running(id)) throw CancellationException("Stopped")
                                            running = true
                                        }
                                        // Keep both default routes on the TUN after loss. A manual retry,
                                        // route change or new catalog may now resume without a direct gap.
                                        val mark = end.retryMark ?: XrayEngine.rechecks.value
                                        if (!awaitHeldRouteRetry(::current, mark, XrayEngine.rechecks) {
                                            XrayEngine.markLive(LiveState.LIMITED)
                                        }) {
                                            if (snapshot === active.current) break
                                            continue
                                        }
                                        resume = true
                                        continue
                                    }
                                }
                                if (snapshot === active.current) break
                            }
                        }
                    }
                }
            }
        } catch (_: SearchFinished) {
            // Terminal result is retained in SessionGate for the UI, after the TUN closes.
        }
    }

    private suspend fun select(
        network: Network, gen: Long, baseline: NetworkBaseline?, catalog: ActiveCatalogSnapshot,
        fd: Int, lease: ActiveLease, resume: Boolean, current: () -> Boolean,
    ) = coroutineScope {
        fun pathBlocked(attempt: Int = 0) {
            if (!current()) return
            val mark = XrayEngine.rechecks.value
            publish(blockedPathProgress(lease.current.groups, attempt, running || routing.enabled))
            throw SearchFinished(mark)
        }
        val link = try { cm.checkLink(network) } catch (_: RuntimeException) { null }
        val path = link?.takeIf { it.hasRoute && !it.captivePortal }?.path
        if (path == null) {
            pathBlocked()
            return@coroutineScope
        }
        val now = System.currentTimeMillis()
        val known = listOfNotNull(lastWorking) + catalog.verified
            .filter { now - it.time in 0L..86_400_000L }.map { it.profile }
        val restricted = baseline?.let { ProofTarget.entries.any(it::unavailable) } == true
        val indices = catalog.groups.flatten().distinct().withIndex().associate { it.value to it.index }
        val previous = continuation.resumeIndices(catalog.revision, path, resume, catalog.nextExpiry)
        val seen = previous.orEmpty().toMutableSet()
        val deferred = mutableSetOf<Int>()
        continuation.clear()
        val groups = catalog.groups.map { group -> group.filter { indices.getValue(it) !in seen } }
        val preferred = history.orderForBaseline(path, groups, known, baseline, gen, SystemClock.elapsedRealtime())
        val search = CandidateSearch(groups, preferred, gen, restricted, Int.MAX_VALUE)
        val priority = AutoPriority(search, preferred.firstOrNull()?.takeIf { it in known })
        // A continuation from another physical link is a new search, not a slow retry.
        val continuing = previous != null
        val fastPass = !continuing && priority.profiles.size > 16
        val sweepDeadline = SystemClock.elapsedRealtime() + if (continuing) 180_000 else 60_000
        var deadline = sweepDeadline
        val sweep = launch {
            try {
                val mobile = cm.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
                withTimeoutOrNull(sweepDeadline - SystemClock.elapsedRealtime()) {
                    quickPings(network, mobile, priority.profiles, service::protect, cm.translationPrefix(network), priority::report)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                XrayEngine.diagnostic("auto session=$id stage=PING_UNAVAILABLE")
            } finally {
                priority.finish()
            }
        }
        try {
            while (current() && SystemClock.elapsedRealtime() < deadline) {
                val profile = priority.next() ?: break
                if (!current()) return@coroutineScope
                val started = SystemClock.elapsedRealtime()
                if (started >= deadline) break
                seen.add(indices.getValue(profile))
                val origin = baseline?.takeIf { it.matches(gen, path, SystemClock.elapsedRealtime()) }
                XrayEngine.markLive(LiveState.RECONNECTING)
                val progress = AutoProgress(AutoStage.SEARCHING, seen.size, indices.size, profile,
                    origin?.classification ?: NetworkEnvironmentState.UNKNOWN, origin?.successfulChecks)
                publish(progress)
                val addresses = withTimeoutOrNull(deadline - SystemClock.elapsedRealtime()) {
                    resolve(network, profile)
                } ?: break
                if (!current()) return@coroutineScope
                if (addresses.isEmpty()) XrayEngine.diagnostic("auto session=$id attempt=${seen.size} stage=DNS")
                var retry = false
                do {
                    val retrying = retry
                    retry = false
                    for (server in addresses) {
                        if (!current()) return@coroutineScope
                        if (SystemClock.elapsedRealtime() >= deadline) break
                        val outcome = attempt(network, server, profile, gen, origin, fd, current,
                            search, progress, lease, deadline, path, sweep,
                            fastDns = fastPass && !retrying && profile !in known)
                        // Path loss is not a profile failure. A still-current retained lease
                        // (including after confirmation metadata) must reach the retry boundary.
                        if (outcome == AttemptOutcome.PATH_BLOCKED) {
                            pathBlocked(seen.size)
                            return@coroutineScope
                        }
                        if (lease.current !== catalog) return@coroutineScope
                        when (outcome) {
                            AttemptOutcome.STALE, AttemptOutcome.PATH_BLOCKED -> return@coroutineScope
                            AttemptOutcome.DEFER -> deferred.add(indices.getValue(profile))
                            AttemptOutcome.REOPEN -> {
                                deferred.remove(indices.getValue(profile))
                                // A healthy tunnel may have outlived its original quick-search budget.
                                // Rebuild it once before rotating to another subscription.
                                deadline = SystemClock.elapsedRealtime() + 60_000
                                retry = !retrying
                                if (retry) {
                                    search.reopen(profile)
                                    publish(progress.copy(stage = AutoStage.RECONNECTING))
                                    delay(1_500)
                                }
                                break
                            }
                            AttemptOutcome.NEXT -> Unit
                        }
                    }
                } while (retry && current())
                if (current() && indices.getValue(profile) !in deferred) {
                    history.record(path, profile, false, 0, SystemClock.elapsedRealtime() - started)
                }
                search.record(profile, gen, success = false)
                if (priority.remaining > 0) delay(200)
            }
            if (!current()) return@coroutineScope
            val completed = seen.size - deferred.size
            val remaining = indices.size - completed
            if (remaining > 0) continuation.save(catalog.revision, path, seen, catalog.nextExpiry, deferred)
            publish(AutoProgress(AutoStage.EXHAUSTED, completed, indices.size, network = baseline?.classification
                ?.takeIf { baseline.matches(gen, path, SystemClock.elapsedRealtime()) },
                holdingRoute = running || routing.enabled, timedOut = SystemClock.elapsedRealtime() >= deadline))
            XrayEngine.diagnostic("auto session=$id stage=EXHAUSTED attempts=${seen.size} left=$remaining deferred=${deferred.size}")
            throw SearchFinished()
        } finally {
            sweep.cancel()
            search.cancel()
        }
    }

    private suspend fun resolve(network: Network, profile: Profile): List<String> {
        val addresses = try {
            withTimeoutOrNull(4_000L) { network.lookup(profile.host) }
        } catch (_: UnknownHostException) {
            null
        }
        val prefix = cm.translationPrefix(network)
        if (addresses.isNullOrEmpty() || !addresses.all { diagnosticAddress(it, prefix) }) return emptyList()
        // Keep platform family preference and one distinct-family fallback, without a second TUN.
        return addresses.distinctBy { it.address.size }.mapNotNull(InetAddress::getHostAddress)
    }

    private suspend fun attempt(
        network: Network, server: String, profile: Profile, gen: Long, baseline: NetworkBaseline?,
        fd: Int, current: () -> Boolean, search: CandidateSearch, progress: AutoProgress,
        lease: ActiveLease, deadline: Long, path: CheckPath, sweep: Job, fastDns: Boolean,
    ): AttemptOutcome {
        val guard = SocketGuard(cm, network, service, current) {
            if (current()) pumpLost()
        }
        val start = SystemClock.elapsedRealtime()
        val bytes = try { profile.config(server).encodeToByteArray() } catch (_: IllegalArgumentException) {
            return AttemptOutcome.NEXT
        }
        fun open(): Int {
            return try { NativeBridge.open(bytes, fd, guard) } finally { bytes.fill(0) }
        }
        var opened = false
        var sampling: Job? = null
        try {
            return guard.withRoutes(routing, service, cm, network) {
                withAdmittedTunnel(
                    current, SystemClock::elapsedRealtime, deadline,
                    stale = { AttemptOutcome.STALE }, timedOut = { AttemptOutcome.NEXT },
                    open = ::open, close = NativeBridge::close,
                ) {
                    opened = true
                    val setup = SystemClock.elapsedRealtime() - start
                    var health = TunnelHealth(gen)
                    var confirmed = false
                    while (current()) {
                        val mark = XrayEngine.rechecks.value
                        XrayEngine.markLive(LiveState.CHECKING)
                        publish(progress.copy(stage = AutoStage.VERIFYING, before = null))
                        val result = if (confirmed) {
                            verifyTunnel(cm, network, gen, baseline, current)
                        } else withTimeoutOrNull(deadline - SystemClock.elapsedRealtime()) {
                            // Fail fast on non-responsive resolvers, never shorten the data proof.
                            verifyTunnel(cm, network, gen, baseline, current,
                                dnsBudgetMs = if (fastDns) 1_600L else null)
                        } ?: return@withAdmittedTunnel AttemptOutcome.NEXT
                        if (!current()) return@withAdmittedTunnel AttemptOutcome.STALE
                        if (mark != XrayEngine.rechecks.value) {
                            delay(500)
                            continue
                        }
                        val publication = if (result.verified) VerifiedPublicationGuard(
                            gen, path, current,
                            {
                                try {
                                    cm.checkLink(network).takeIf { it.hasRoute && !it.captivePortal }?.path
                                } catch (_: RuntimeException) {
                                    null
                                }
                            },
                            { mark == XrayEngine.rechecks.value },
                        ) else null
                        when (publication?.evaluate(result)) {
                            VerifiedPublicationDecision.STALE -> return@withAdmittedTunnel AttemptOutcome.STALE
                            VerifiedPublicationDecision.PATH_BLOCKED -> return@withAdmittedTunnel AttemptOutcome.PATH_BLOCKED
                            VerifiedPublicationDecision.REJECT -> return@withAdmittedTunnel AttemptOutcome.NEXT
                            VerifiedPublicationDecision.RECHECK -> continue
                            else -> Unit
                        }
                        val decision = health.accept(result)
                        XrayEngine.diagnostic("auto session=$id attempt=${progress.attempt} engine=xray " + result.diagnostic())
                        val measured = progress.copy(
                            network = progress.network.takeIf { result.baselineTimestamp != null },
                            before = result.baselineAvailableCount.takeIf { result.baselineTimestamp != null },
                            after = result.tunnelAvailableCount.takeIf { result.routeVerified },
                            restored = result.restoredCount, degraded = result.degradedCount,
                            elapsedMs = result.elapsedMillis,
                        )
                        when (decision) {
                            HealthDecision.STALE -> return@withAdmittedTunnel AttemptOutcome.STALE
                            HealthDecision.REJECT -> return@withAdmittedTunnel if (
                                fastDns && !confirmed && result.dnsTimedOut
                            ) AttemptOutcome.DEFER else AttemptOutcome.NEXT
                            HealthDecision.REOPEN -> return@withAdmittedTunnel AttemptOutcome.REOPEN
                            HealthDecision.VERIFIED -> {
                                if (!confirmed) {
                                    if (!search.recordVerifiedTrial(profile, result, setup, path) || search.best() != profile) {
                                        return@withAdmittedTunnel AttemptOutcome.NEXT
                                    }
                                    when (checkNotNull(publication).evaluate(result)) {
                                        VerifiedPublicationDecision.STALE -> return@withAdmittedTunnel AttemptOutcome.STALE
                                        VerifiedPublicationDecision.PATH_BLOCKED -> return@withAdmittedTunnel AttemptOutcome.PATH_BLOCKED
                                        VerifiedPublicationDecision.REJECT -> return@withAdmittedTunnel AttemptOutcome.NEXT
                                        VerifiedPublicationDecision.RECHECK -> {
                                            // No live confirmation yet; do not carry the provisional
                                            // verified health decision into the replacement observation.
                                            health = TunnelHealth(gen)
                                            continue
                                        }
                                        VerifiedPublicationDecision.ACCEPT -> Unit
                                    }
                                    val expectedRevision = lease.current.revision
                                    if (!running) {
                                        if (!XrayEngine.sessions.running(id)) throw CancellationException("Stopped")
                                        running = true
                                    }
                                    lastWorking = profile
                                    lease.pin(profile)
                                    if (!store.confirm(profile, expectedRevision = expectedRevision)) {
                                        XrayEngine.diagnostic("auto session=$id stage=CONFIRM_NOT_SAVED")
                                    }
                                    confirmed = true
                                }
                                when (checkNotNull(publication).evaluate(result)) {
                                    VerifiedPublicationDecision.STALE -> return@withAdmittedTunnel AttemptOutcome.STALE
                                    VerifiedPublicationDecision.PATH_BLOCKED -> return@withAdmittedTunnel AttemptOutcome.PATH_BLOCKED
                                    VerifiedPublicationDecision.REJECT -> return@withAdmittedTunnel AttemptOutcome.NEXT
                                    VerifiedPublicationDecision.RECHECK -> continue
                                    VerifiedPublicationDecision.ACCEPT -> Unit
                                }
                                history.record(path, profile, true, result.restoredCount, result.elapsedMillis)
                                sweep.cancel()
                                XrayEngine.markLive(LiveState.VERIFIED)
                                publish(measured.copy(stage = AutoStage.CONNECTED))
                                if (sampling == null) {
                                    sampling = kotlinx.coroutines.CoroutineScope(currentCoroutineContext()).launch {
                                        sampleVerifiedRoute(service, cm, network, profile, current)
                                    }
                                }
                            }
                            HealthDecision.RETRY, HealthDecision.DEGRADED -> {
                                XrayEngine.markLive(LiveState.LIMITED)
                                publish(measured.copy(stage = AutoStage.DEGRADED))
                            }
                        }
                        val wait = when (decision) {
                            HealthDecision.RETRY -> 3_000L
                            HealthDecision.DEGRADED -> 30_000L
                            else -> monitorIntervalMs(service, cm, network)
                        }
                        withTimeoutOrNull(wait) { XrayEngine.rechecks.first { it != mark } }
                    }
                    AttemptOutcome.STALE
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: IllegalStateException) {
            if (opened) throw e
            XrayEngine.diagnostic("auto session=$id attempt=${progress.attempt} stage=OPEN_FAILED")
            return AttemptOutcome.NEXT
        } finally {
            sampling?.cancel()
            bytes.fill(0)
            lease.release()
            XrayEngine.markLive(LiveState.RECONNECTING)
            if (XrayEngine.auto.value.stage == AutoStage.CONNECTED) {
                XrayEngine.sessions.publish(id, AutoProgress(AutoStage.RECONNECTING))
            }
        }
    }
}
