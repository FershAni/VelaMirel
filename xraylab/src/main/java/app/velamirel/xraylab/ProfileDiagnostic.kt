package app.velamirel.xraylab

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

internal enum class ProfileDiagnosticOutcome { BUSY, STALE, COMPLETED }

/** The existing single-profile check owns admission through result and persistence. */
internal suspend fun <T> runProfileDiagnostic(
    gate: SessionGate,
    stillCurrent: () -> Boolean,
    probe: suspend () -> T,
    publish: suspend (T) -> Unit,
): ProfileDiagnosticOutcome {
    currentCoroutineContext().ensureActive()
    val lease = gate.beginDiagnostics() ?: return ProfileDiagnosticOutcome.BUSY
    try {
        if (!stillCurrent()) return ProfileDiagnosticOutcome.STALE
        currentCoroutineContext().ensureActive()
        val result = probe()
        currentCoroutineContext().ensureActive()
        if (!gate.diagnosticsCurrent(lease) || !stillCurrent()) return ProfileDiagnosticOutcome.STALE
        currentCoroutineContext().ensureActive()
        publish(result)
        return ProfileDiagnosticOutcome.COMPLETED
    } finally {
        // This is reached after a blocking JNI call or an already-started write returns,
        // not at the moment cancellation is requested.
        gate.finishDiagnostics(lease)
    }
}
