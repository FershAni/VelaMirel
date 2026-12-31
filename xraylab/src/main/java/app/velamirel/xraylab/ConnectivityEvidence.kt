package app.velamirel.xraylab

/** Observable reachability only. None of these states identifies an operator policy. */
internal enum class NetworkEnvironmentState {
    NO_NETWORK, CONNECTING_NETWORK, CAPTIVE_PORTAL, NORMAL, PARTIALLY_AVAILABLE,
    LIMITED_CONNECTIVITY, SEVERE_RESTRICTIONS, DNS_FAILURE, UNSTABLE, UNKNOWN,
}

internal enum class CheckFailure { NONE, DNS, TIMEOUT, TLS, NETWORK, HTTP, CONTENT, CACHED, ROUTE }

internal enum class ProofTimeoutPhase { DNS, HTTPS }

internal enum class EvidenceConfidence { UNKNOWN, LOW, MODERATE, HIGH }

internal data class TransferSample(
    val status: Int,
    val bytes: Int,
    val failure: CheckFailure = CheckFailure.NONE,
    val timeoutPhase: ProofTimeoutPhase? = null, // Diagnostic only; never used as proof.
) {
    val dnsResolved get() = status > 0 || failure == CheckFailure.TLS
    val unavailable get() = when (failure) {
        CheckFailure.DNS, CheckFailure.TIMEOUT, CheckFailure.NETWORK, CheckFailure.TLS -> true
        else -> false
    }
}

internal const val CHECK_BYTES = 32 * 1024

internal enum class ProofTarget(val url: String, val expected: TransferSample) {
    CONTROL("https://connectivitycheck.gstatic.com/generate_204", TransferSample(204, 0)),
    DOWNLOAD("https://httpbin.org/range/$CHECK_BYTES", TransferSample(200, CHECK_BYTES)),
}

internal data class EndpointResults(val control: TransferSample, val download: TransferSample) {
    operator fun get(target: ProofTarget) = when (target) {
        ProofTarget.CONTROL -> control
        ProofTarget.DOWNLOAD -> download
    }

    fun available(target: ProofTarget): Boolean = get(target) == target.expected
    val successes get() = ProofTarget.entries.count(::available)
    fun failures(reason: CheckFailure) = ProofTarget.entries.count { get(it).failure == reason }
}

/** Volatile in-memory comparison key only. Never log addresses, resolvers or interface names. */
internal data class CheckPath(val handle: Long, val signature: Set<String>) {
    override fun toString() = "CheckPath(redacted)"
}

internal data class BaselineLink(
    val path: CheckPath?,
    val ipv4Available: Boolean = false,
    val ipv6Available: Boolean = false,
    val nat64: Boolean = false,
    val validated: Boolean = false,
    val captivePortal: Boolean = false,
    val vpn: Boolean = false,
    val lockdown: Boolean? = false,
    val category: TunnelNetworks.Transport = TunnelNetworks.Transport.OTHER,
    val metered: Boolean = true,
    val roaming: Boolean? = null,
) {
    val hasRoute get() = path != null && !captivePortal && (ipv4Available || ipv6Available)
    val mayProbe get() = hasRoute && !vpn && lockdown == false
}

internal class NetworkBaseline(
    val networkGeneration: Long,
    val link: BaselineLink,
    val timestamp: Long,
    val endpointResults: EndpointResults? = null,
    private val repeat: EndpointResults? = null,
) {
    val expiresAt = timestamp + 120_000L
    val successfulChecks = endpointResults?.successes ?: 0
    val failedChecks = if (endpointResults == null) 0 else ProofTarget.entries.size - successfulChecks
    val timeoutCount = endpointResults?.failures(CheckFailure.TIMEOUT) ?: 0
    val dnsAvailable: Boolean? = when {
        endpointResults == null -> null
        ProofTarget.entries.any { endpointResults[it].dnsResolved } -> true
        endpointResults.failures(CheckFailure.DNS) == ProofTarget.entries.size -> false
        else -> null
    }

    // A redirect, cached response, captive sign-in page or one timeout never contributes
    // to the denominator. A repeated network failure is evidence for this endpoint only.
    fun unavailable(target: ProofTarget): Boolean {
        val first = endpointResults?.get(target) ?: return false
        return first.unavailable && first.failure == repeat?.get(target)?.failure
    }

    val classification = when {
        link.vpn || link.lockdown != false -> NetworkEnvironmentState.UNKNOWN
        link.path == null -> NetworkEnvironmentState.NO_NETWORK
        link.captivePortal -> NetworkEnvironmentState.CAPTIVE_PORTAL
        !link.mayProbe -> NetworkEnvironmentState.CONNECTING_NETWORK
        endpointResults == null -> NetworkEnvironmentState.UNKNOWN
        failedChecks == 0 -> NetworkEnvironmentState.NORMAL
        repeat != null && repeat.successes != successfulChecks -> NetworkEnvironmentState.UNSTABLE
        successfulChecks > 0 -> NetworkEnvironmentState.PARTIALLY_AVAILABLE
        endpointResults.failures(CheckFailure.DNS) == failedChecks -> NetworkEnvironmentState.DNS_FAILURE
        !link.validated && ProofTarget.entries.all(::unavailable) -> NetworkEnvironmentState.SEVERE_RESTRICTIONS
        else -> NetworkEnvironmentState.LIMITED_CONNECTIVITY
    }

    val confidence = when (classification) {
        NetworkEnvironmentState.UNKNOWN -> EvidenceConfidence.UNKNOWN
        NetworkEnvironmentState.NORMAL, NetworkEnvironmentState.CAPTIVE_PORTAL,
        NetworkEnvironmentState.NO_NETWORK -> EvidenceConfidence.HIGH
        NetworkEnvironmentState.CONNECTING_NETWORK, NetworkEnvironmentState.UNSTABLE -> EvidenceConfidence.LOW
        else -> EvidenceConfidence.MODERATE
    }

    fun matches(generation: Long, path: CheckPath?, now: Long) =
        link.mayProbe && endpointResults != null && networkGeneration == generation &&
            link.path == path && now in timestamp until expiresAt

    fun diagnostic() = "baseline stage=$classification network=${link.category} v4=${link.ipv4Available}" +
        " v6=${link.ipv6Available} nat64=${link.nat64} metered=${link.metered} roaming=${link.roaming}" +
        " validated=${link.validated} success=$successfulChecks failed=$failedChecks timeout=$timeoutCount" +
        " dns=${dnsAvailable ?: "unknown"} confidence=$confidence" +
        " control=${endpointResults?.control?.failure ?: "unknown"} body=${endpointResults?.download?.failure ?: "unknown"}"
}

internal enum class ConnectivityStatus {
    ACCESS_PRESERVED, ACCESS_RESTORED, ACCESS_DEGRADED, ACCESS_UNCHANGED, VPN_VERIFIED_BASELINE_UNKNOWN,
    PARTIAL_CONNECTIVITY, INTERNET_UNAVAILABLE, ROUTE_UNVERIFIED,
}

internal class ConnectivityComparison(
    val networkGeneration: Long,
    val validationTimestamp: Long,
    val elapsedMillis: Long,
    val routeVerified: Boolean,
    private val proofPath: CheckPath?,
    val baselineTimestamp: Long?,
    val baselineAvailableCount: Int,
    val restoredCount: Int,
    val preservedCount: Int,
    val degradedCount: Int,
    val unchangedCount: Int,
    private val samples: EndpointResults,
) {
    val tunnelAvailableCount = if (routeVerified) samples.successes else 0
    val dnsTimedOut = routeVerified && ProofTarget.entries.any {
        samples[it].failure == CheckFailure.TIMEOUT && samples[it].timeoutPhase == ProofTimeoutPhase.DNS
    }
    val dnsVerified = routeVerified && ProofTarget.entries.all { samples[it].dnsResolved }
    val verified = dnsVerified && tunnelVerdict(samples.control, samples.download, routeVerified) == LiveState.VERIFIED
    internal fun verifiedOn(expectedPath: CheckPath): Boolean = verified && proofPath == expectedPath

    val validationConfidence = when {
        !routeVerified -> EvidenceConfidence.UNKNOWN
        verified -> EvidenceConfidence.HIGH
        tunnelAvailableCount > 0 -> EvidenceConfidence.MODERATE
        else -> EvidenceConfidence.LOW
    }
    val restorationRatio: Double? = (restoredCount + unchangedCount).takeIf { it > 0 }?.let {
        restoredCount.toDouble() / it
    }
    val connectionStatus = when {
        !routeVerified -> ConnectivityStatus.ROUTE_UNVERIFIED
        degradedCount > 0 -> ConnectivityStatus.ACCESS_DEGRADED
        verified && restoredCount > 0 -> ConnectivityStatus.ACCESS_RESTORED
        verified && preservedCount == ProofTarget.entries.size -> ConnectivityStatus.ACCESS_PRESERVED
        verified -> ConnectivityStatus.VPN_VERIFIED_BASELINE_UNKNOWN
        tunnelAvailableCount > 0 -> ConnectivityStatus.PARTIAL_CONNECTIVITY
        unchangedCount > 0 -> ConnectivityStatus.ACCESS_UNCHANGED
        else -> ConnectivityStatus.INTERNET_UNAVAILABLE
    }

    // HTTPS starts only after successful address validation. Report that DNS
    // progress without making timeout metadata part of the proof or ranking.
    private val dnsCompleted get() = routeVerified && ProofTarget.entries.all { target ->
        val sample = samples[target]
        sample.dnsResolved || (sample.failure == CheckFailure.TIMEOUT && sample.timeoutPhase == ProofTimeoutPhase.HTTPS)
    }

    fun diagnostic() = "vpn stage=$connectionStatus route=$routeVerified dns=$dnsCompleted" +
        " confidence=$validationConfidence baseline=${baselineTimestamp != null}" +
        " control=${samples.control.status}/${samples.control.failure}" +
        " body=${samples.download.status}/${samples.download.failure} rx=${samples.download.bytes}" +
        " before=$baselineAvailableCount now=$tunnelAvailableCount restored=$restoredCount" +
        " preserved=$preservedCount degraded=$degradedCount unchanged=$unchangedCount total_ms=$elapsedMillis" +
        (samples.control.timeoutPhase?.let { " timeout_phase_control=$it" } ?: "") +
        (samples.download.timeoutPhase?.let { " timeout_phase_body=$it" } ?: "")
}

internal fun compareConnectivity(
    baseline: NetworkBaseline?, after: EndpointResults, generation: Long, path: CheckPath?,
    current: Boolean, now: Long, elapsedMillis: Long,
): ConnectivityComparison {
    val route = current && path != null
    val before = baseline?.takeIf { route && it.matches(generation, path, now) }
    var restored = 0
    var preserved = 0
    var degraded = 0
    var unchanged = 0
    if (before != null) {
        for (target in ProofTarget.entries) {
            when {
                before.endpointResults?.available(target) == true ->
                    if (after.available(target)) preserved++ else degraded++
                before.unavailable(target) ->
                    if (after.available(target)) restored++ else unchanged++
            }
        }
    }
    return ConnectivityComparison(
        generation, now, elapsedMillis, route, path.takeIf { route }, before?.timestamp, before?.successfulChecks ?: 0,
        restored, preserved, degraded, unchanged, after,
    )
}
