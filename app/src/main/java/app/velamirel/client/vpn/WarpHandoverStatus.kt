package app.velamirel.client.vpn

import app.velamirel.client.core.AwgObservation
import app.velamirel.client.core.AwgTrafficState
import app.velamirel.client.core.DiagnosticSession
import app.velamirel.client.core.MasqueStatusSnapshot
import app.velamirel.client.core.ProbeLink
import app.velamirel.client.core.TunTelemetrySnapshot
import app.velamirel.client.core.TunnelRoutingMode

internal data class AwgStatus(
    val connected: Boolean = false,
    val traffic: AwgTrafficState = AwgTrafficState.NO_DATA,
    val pendingHandshakes: Long? = null,
)

/** The native handover is asynchronous. A new route can reuse the same Android Network handle. */
internal fun awgStatus(
    link: ProbeLink?,
    appliedGeneration: Long,
    session: DiagnosticSession,
    live: TunTelemetrySnapshot?,
    previousHandshakes: Long? = null,
): AwgStatus {
    if (link == null || link.generation != appliedGeneration || link.handle <= 0 ||
        !session.usesAwg || session.mode != TunnelRoutingMode.FULL_WARP_AWG ||
        live == null || !live.running || live.warpMode != "full_tunnel" ||
        (live.awgSampleNetwork.isNotEmpty() && live.awgSampleNetwork != link.networkKey)
    ) return AwgStatus(pendingHandshakes = previousHandshakes)

    // Replacing the native handle restarts its counter. A fresh positive total can be
    // smaller than the old one, or equal to it after observing the intervening zero.
    if (previousHandshakes != null && (live.awgHandshakes <= 0 || live.awgHandshakes == previousHandshakes)) {
        return AwgStatus(pendingHandshakes = live.awgHandshakes.coerceAtLeast(0))
    }

    // A handshake can precede the first sample. Only a matching sample can prove TCP traffic.
    return AwgStatus(live.awgConnected, AwgObservation.read(link, session, live).state)
}

/** UI only, under tunnelMutex. Native recovery is asynchronous and does not report its generation. */
internal class MasqueHandoverStatus {
    private var waiting = false
    private var baseline: MasqueStatusSnapshot? = null

    fun begin(before: MasqueStatusSnapshot?) {
        waiting = before == null || before.phase == "connected"
        baseline = before?.takeIf { waiting }
    }

    fun clear() {
        waiting = false
        baseline = null
    }

    fun visible(
        currentGeneration: Long?,
        appliedGeneration: Long,
        live: MasqueStatusSnapshot?,
    ): MasqueStatusSnapshot? {
        if (currentGeneration != appliedGeneration || live == null) return null
        if (!waiting) return live
        if (live.phase == "connected") {
            val before = baseline
            if (live.reconnectCount < 0 || live.txBytes < 0 || live.rxBytes < 0) return null
            if (before == null || live.reconnectCount < before.reconnectCount ||
                (live.reconnectCount == before.reconnectCount &&
                    (live.txBytes < before.txBytes || live.rxBytes < before.rxBytes))
            ) {
                baseline = live
                return null
            }
            if (live.reconnectCount == before.reconnectCount &&
                (live.txBytes == before.txBytes || live.rxBytes == before.rxBytes)
            ) return null
        }
        clear()
        return live
    }
}
