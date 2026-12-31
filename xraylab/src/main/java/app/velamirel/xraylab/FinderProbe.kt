package app.velamirel.xraylab

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/** Reuse the catalog lease and budget. Only the completed report leaves this batch. */
internal suspend fun checkFinderProfiles(
    gate: SessionGate,
    profiles: List<Profile>,
    stillCurrent: () -> Boolean,
    direct: suspend () -> FinderDirect,
    probe: suspend (Profile) -> ProbeResult,
    progress: (Int) -> Unit,
): FinderReport {
    currentCoroutineContext().ensureActive()
    val batch = profiles.asSequence().distinct().take(CATALOG_DIAGNOSTIC_LIMIT).toList()
    if (batch.isEmpty()) throw FinderException(FinderError.NO_PROFILES)
    val checks = linkedMapOf<Profile, FinderCheck>()
    var baseline = FinderDirect.UNKNOWN
    var report: FinderReport? = null
    val outcome = runCatalogDiagnostics(
        gate, batch, stillCurrent,
        probe = { profile ->
            // Run the control inside the first admitted attempt, never before taking the lease.
            if (checks.isEmpty()) {
                baseline = try {
                    direct()
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    FinderDirect.FAILED
                }
                currentCoroutineContext().ensureActive()
                if (!stillCurrent()) throw FinderException(FinderError.CHANGED)
            }
            val result = try {
                probe(profile)
            } catch (e: CancellationException) {
                throw e
            } catch (e: FinderException) {
                if (e.reason == FinderError.BUSY || e.reason == FinderError.CHANGED) throw e
                null
            } catch (_: Exception) {
                null
            }
            currentCoroutineContext().ensureActive()
            when (result?.stage) {
                ProbeStage.BUSY -> throw FinderException(FinderError.BUSY)
                ProbeStage.NO_NETWORK, ProbeStage.NETWORK_CHANGED -> throw FinderException(FinderError.CHANGED)
                else -> Unit
            }
            val check = FinderCheck(result?.confirmed == true, result?.elapsedMs ?: 0)
            checks[profile] = check
            check.passed
        },
        progress = { progress(it.attempted) },
        publish = { report = FinderReport(baseline, checks.toMap()) },
    )
    return when (outcome) {
        ProfileDiagnosticOutcome.BUSY -> throw FinderException(FinderError.BUSY)
        ProfileDiagnosticOutcome.STALE -> throw FinderException(FinderError.CHANGED)
        ProfileDiagnosticOutcome.COMPLETED -> checkNotNull(report)
    }
}
