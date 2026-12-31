package app.velamirel.xraylab

import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first

internal enum class VerifiedPublicationDecision { ACCEPT, STALE, RECHECK, PATH_BLOCKED, REJECT }

/** The proof is historical: re-read path and ownership at each external side effect. */
internal class VerifiedPublicationGuard(
    private val generation: Long,
    private val expectedPath: CheckPath,
    private val current: () -> Boolean,
    private val latestPath: () -> CheckPath?,
    private val sameRecheck: () -> Boolean,
) {
    fun evaluate(result: ConnectivityComparison): VerifiedPublicationDecision {
        if (!current() || result.networkGeneration != generation)
            return VerifiedPublicationDecision.STALE
        if (!result.verified) return VerifiedPublicationDecision.REJECT
        val path = latestPath()
        if (!current()) return VerifiedPublicationDecision.STALE
        if (path != expectedPath || !result.verifiedOn(expectedPath)) return VerifiedPublicationDecision.PATH_BLOCKED
        return if (sameRecheck()) VerifiedPublicationDecision.ACCEPT else VerifiedPublicationDecision.RECHECK
    }
}

/** One explicit retry per held failure; a released/replaced owner cannot resume. */
internal suspend fun awaitHeldRouteRetry(
    current: () -> Boolean,
    mark: Long,
    rechecks: StateFlow<Long>,
    onLimited: () -> Unit,
): Boolean {
    if (!current()) return false
    onLimited()
    rechecks.first { it != mark }
    return current()
}

internal fun blockedPathProgress(groups: List<List<Profile>>, attempt: Int, holdingRoute: Boolean) =
    AutoProgress(AutoStage.EXHAUSTED, attempt, groups.asSequence().flatten().distinct().count(),
        holdingRoute = holdingRoute)
