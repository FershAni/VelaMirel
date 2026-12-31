package app.velamirel.client.core

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/** A reachability hint is never proof of a WARP session. Every attempt still goes through native auth. */
internal data class MasqueEndpointAttempt(
    val host: String? = null,
    val source: String = "native",
    val epoch: Long = -1L,
) {
    fun payload(base: MasqueStartConfigPayload, transport: String): MasqueStartConfigPayload =
        base.copy(transport = transport, customEndpointV4 = host ?: base.customEndpointV4)
}

internal suspend fun masqueEndpointPlan(
    networkKey: String,
    transport: String,
    autoEndpoint: Boolean,
    ipv4Available: Boolean,
    allowColdProbe: Boolean,
    selector: MasqueEndpointSelector = MasqueEndpointSelector.shared,
    reachable: suspend (String) -> Boolean,
): List<MasqueEndpointAttempt> {
    val native = MasqueEndpointAttempt()
    // Even an authenticated H2 DNS reply cannot bound a later native start (45 s on POCO).
    // Keep H2 history for diagnostic ordering. The production session starts exactly once.
    if (transport != "http3" || !autoEndpoint || !ipv4Available) return listOf(native)
    val epoch = selector.epoch
    val recent = selector.plan(networkKey, transport, autoEndpoint, ipv4Available).first()
    if (selector.epoch != epoch) return listOf(native)
    if (recent != null) return listOf(MasqueEndpointAttempt(recent, "history", epoch), native)
    if (!allowColdProbe) return listOf(native)
    val candidates = selector.coldCandidates(networkKey, transport)
    if (candidates.isEmpty()) return listOf(native)
    // One deadline for both addresses. Stop the other socket as soon as one answers.
    val winner = withTimeoutOrNull(350L) {
        coroutineScope {
            val replies = Channel<String?>(candidates.size)
            val jobs = candidates.map { host ->
                launch(Dispatchers.IO) {
                    val ok = try {
                        reachable(host)
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        false
                    }
                    replies.trySend(host.takeIf { ok })
                }
            }
            try {
                repeat(candidates.size) {
                    replies.receive()?.let { return@coroutineScope it }
                }
                null
            } finally {
                jobs.forEach { it.cancel() }
            }
        }
    }
    if (winner == null || selector.epoch != epoch) return listOf(native)
    return listOf(MasqueEndpointAttempt(winner, "quic", epoch), native)
}
