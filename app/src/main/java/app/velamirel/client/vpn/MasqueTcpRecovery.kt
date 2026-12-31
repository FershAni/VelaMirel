package app.velamirel.client.vpn

import app.velamirel.client.core.MasqueStatusSnapshot

/** Only the Rust packet bridge can attest continued TCP demand. */
internal class MasqueTcpRecovery {
    enum class Action { NONE, RECOVER, FALLBACK }

    private var previous: MasqueStatusSnapshot? = null
    private var lastPoll = 0L
    private var recoveryAt: Long? = null
    private var previousRecoveryAt: Long? = null

    private fun clearAttempts() {
        recoveryAt = null
        previousRecoveryAt = null
    }

    fun clear() {
        previous = null
        lastPoll = 0
        clearAttempts()
    }

    fun observe(
        now: Long,
        status: MasqueStatusSnapshot,
        bridge: MasqueDnsBridge,
        allowFallback: Boolean = true,
    ): Action {
        val old = previous
        val gap = now - lastPoll
        previous = status
        lastPoll = now
        val continuous = old != null && gap in 0L..6_000L
        if (continuous && bridge.active && status.transport != "http2" &&
            (status.phase == "connecting" || status.phase == "reconnecting")
        ) {
            // Same session: discard packet evidence but retain the recovery attempts.
            if (old.phase == "connected") bridge.resetStall()
            return Action.NONE
        }
        if (!bridge.active || status.transport != "http3" || status.phase != "connected") {
            if (old != null) bridge.resetStall()
            clear()
            return Action.NONE
        }
        if (!continuous || old.phase != "connected" || old.endpointFamily != status.endpointFamily ||
            old.reconnectCount != status.reconnectCount || old.txBytes > status.txBytes ||
            old.rxBytes > status.rxBytes
        ) {
            // Samples collected before a reconnection, handover or screen-off gap cannot
            // trigger a switch. A quick recovery may itself change reconnectCount.
            if (!continuous) clearAttempts()
            bridge.resetStall()
            return Action.NONE
        }
        if (!bridge.takeStall()) return Action.NONE
        val elapsed = recoveryAt?.let { now - it }
        if (elapsed != null && elapsed in 0L..60_000L) {
            // Taking a signal consumes its packet window. A fresh dense series takes
            // at least six seconds to qualify, even when DNS still receives replies.
            if (elapsed < 6_000L) return Action.NONE
            if (allowFallback) return Action.FALLBACK
            // A manually selected H3 session may recover twice in any rolling minute,
            // without switching transports or repeatedly interrupting active sessions.
            if (previousRecoveryAt?.let { now - it in 0L..60_000L } == true) return Action.NONE
        }
        previousRecoveryAt = recoveryAt
        recoveryAt = now
        return Action.RECOVER
    }
}
