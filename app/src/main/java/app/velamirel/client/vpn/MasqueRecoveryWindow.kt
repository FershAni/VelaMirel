package app.velamirel.client.vpn

/** Keep backoff across short-lived automatic reconnects on the same physical network. */
internal class MasqueRecoveryWindow {
    data class Snapshot(val attempts: Int = 0, val lastMs: Long = 0L)

    private var state = Snapshot()
    private var connectedSince: Long? = null

    @Synchronized fun snapshot() = state

    @Synchronized fun record(nowMs: Long) {
        connectedSince = null
        state = Snapshot((state.attempts + 1).coerceAtMost(3), nowMs)
    }

    @Synchronized fun interrupted() {
        connectedSince = null
    }

    @Synchronized fun connected(nowMs: Long) {
        if (state.attempts == 0) return
        val since = connectedSince
        if (since == null) connectedSince = nowMs
        else if (nowMs - since >= STABLE_MS) reset()
    }

    @Synchronized fun reset() {
        connectedSince = null
        state = Snapshot()
    }

    private companion object {
        const val STABLE_MS = 20_000L
    }
}
