package app.velamirel.xraylab

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/** Synthetic ownership model only. No engine, history, connection, or Android dependency. */
internal class DiagnosticsRunFixture {
    data class Summary(val attempted: Int, val exchange: Int, val noExchange: Int)

    private class Run(var cancelled: Boolean = false)
    private var active: Run? = null
    private val lock = Any()

    val stopping: Boolean get() = synchronized(lock) { active?.cancelled == true }

    fun cancel(): Boolean = synchronized(lock) {
        val run = active ?: return@synchronized false
        if (run.cancelled) return@synchronized false
        run.cancelled = true
        true
    }

    suspend fun <T> run(
        candidates: Sequence<T>,
        stillCurrent: () -> Boolean,
        probe: suspend (T) -> Boolean,
    ): Summary? {
        currentCoroutineContext().ensureActive()
        val lease = synchronized(lock) {
            if (active != null || !stillCurrent()) return null
            Run().also { active = it }
        }
        try {
            var attempted = 0
            var exchange = 0
            for (candidate in candidates.take(16)) {
                currentCoroutineContext().ensureActive()
                // Admission to the next probe is ordered with cancel. A probe that was
                // already admitted may finish, but it no longer has publication rights.
                synchronized(lock) {
                    if (lease.cancelled || !stillCurrent()) return null
                }
                val received = probe(candidate)
                currentCoroutineContext().ensureActive()
                synchronized(lock) {
                    if (lease.cancelled || !stillCurrent()) return null
                    attempted++
                    if (received) exchange++
                }
            }
            return synchronized(lock) {
                if (lease.cancelled || !stillCurrent()) return null
                active = null
                Summary(attempted, exchange, attempted - exchange)
            }
        } finally {
            synchronized(lock) { if (active === lease) active = null }
        }
    }
}
