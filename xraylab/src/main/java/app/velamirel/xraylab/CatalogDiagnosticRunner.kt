package app.velamirel.xraylab

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

internal const val CATALOG_DIAGNOSTIC_LIMIT = 16
internal const val CATALOG_DIAGNOSTIC_BUDGET_SECONDS = 60
internal enum class CatalogDiagnosticStage { RUNNING, STOPPING, COMPLETE, CANCELLED, UNAVAILABLE }
internal data class CatalogDiagnosticSummary(
    val total: Int,
    val attempted: Int = 0,
    val exchanges: Int = 0,
    val available: Int = total,
    val budgetReached: Boolean = false,
)
/** Immutable order and offset; advances only on a validated, published summary. */
internal class CatalogDiagnosticCursor<T> private constructor(
    private val snapshot: List<T>,
    val checked: Int,
) {
    val total get() = snapshot.size
    val remaining get() = snapshot.subList(checked, total)

    fun matches(current: List<T>): Boolean = snapshot == current

    fun advance(summary: CatalogDiagnosticSummary): CatalogDiagnosticCursor<T> {
        require(summary.available == total - checked)
        require(summary.attempted in 0..minOf(summary.available, CATALOG_DIAGNOSTIC_LIMIT))
        return CatalogDiagnosticCursor(snapshot, checked + summary.attempted)
    }

    companion object {
        fun <T> capture(profiles: List<T>) = CatalogDiagnosticCursor(profiles.toList(), 0)
    }
}

internal data class CatalogDiagnosticState(
    val stage: CatalogDiagnosticStage,
    val summary: CatalogDiagnosticSummary,
    val checked: Int = summary.attempted,
    val catalogTotal: Int = summary.available,
) {
    val canContinue get() = stage == CatalogDiagnosticStage.COMPLETE && checked < catalogTotal
    val active get() = stage == CatalogDiagnosticStage.RUNNING || stage == CatalogDiagnosticStage.STOPPING
}

/** Owns one diagnostic lease throughout the batch, without connecting or writing history. */
internal suspend fun <T> runCatalogDiagnostics(
    gate: SessionGate,
    candidates: List<T>,
    stillCurrent: () -> Boolean,
    probe: suspend (T) -> Boolean,
    progress: (CatalogDiagnosticSummary) -> Unit,
    publish: (CatalogDiagnosticSummary) -> Unit,
    clockMs: () -> Long = { System.nanoTime() / 1_000_000L },
): ProfileDiagnosticOutcome {
    val batch = candidates.take(CATALOG_DIAGNOSTIC_LIMIT)
    if (batch.isEmpty()) return ProfileDiagnosticOutcome.STALE
    var stale = false
    fun valid(): Boolean {
        stale = stale || !stillCurrent()
        return !stale
    }
    return runProfileDiagnostic(
        gate, ::valid,
        probe = {
            val started = clockMs()
            var summary = CatalogDiagnosticSummary(batch.size, available = candidates.size)
            for (candidate in batch) {
                currentCoroutineContext().ensureActive()
                if (!valid()) break
                // Soft deadline: never start the next check at or after the budget,
                // but allow an admitted probe to finish without giving up the lease.
                if (clockMs() - started >= CATALOG_DIAGNOSTIC_BUDGET_SECONDS * 1_000L) {
                    summary = summary.copy(budgetReached = true)
                    break
                }
                val exchange = probe(candidate)
                currentCoroutineContext().ensureActive()
                if (!valid()) break
                summary = summary.copy(
                    attempted = summary.attempted + 1,
                    exchanges = summary.exchanges + if (exchange) 1 else 0,
                )
                progress(summary)
            }
            summary
        },
        publish = { publish(it) },
    )
}
