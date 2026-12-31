package app.velamirel.xraylab

internal enum class ProbeStage {
    SUCCESS, NO_NETWORK, BUSY, DNS, ADDRESS, CONFIG, BIND, TCP_TIMEOUT, REFUSED,
    UNREACHABLE, TCP_OTHER, NO_REPLY, RESET, TUNNEL, TLS_CERT, TLS, HTTPS_TIMEOUT,
    HTTP, NATIVE, NETWORK_CHANGED, REALITY, PROFILE_TLS,
    EARLY_EOF, NO_SEND, TLS_TIMEOUT, NO_REPLY_TIMEOUT, WRITE_CLOSED,
}

internal data class ProbeResult(
    val stage: ProbeStage,
    val dnsMs: Int = -1,
    val tcpMs: Int = -1,
    val elapsedMs: Int = 0,
    val sent: Int = 0,
    val received: Int = 0,
    val httpStatus: Int = 0,
    val attempts: Int = 0,
    val ipVersion: Int = 0,
) {
    // All fields originate in this type, never in the subscription or an error message.
    fun diagnostic() = "check stage=" + stage.name + " ip=" + ipVersion + " dns_ms=" + dnsMs +
        " tcp_ms=" + tcpMs + " total_ms=" + elapsedMs + " attempts=" + attempts +
        " tx=" + sent + " rx=" + received + " http=" + httpStatus

    companion object {
        const val FIELD_COUNT = 5

        /** Native codes and output order are shared with diagnostics.go. */
        fun decode(rc: Int, metrics: IntArray, version: Int): ProbeResult {
            if (metrics.size != FIELD_COUNT) return ProbeResult(ProbeStage.NATIVE)
            val (tcp, sent, received, http, attempts) = metrics
            val stage = when (rc) {
                -2 -> ProbeStage.CONFIG
                -3 -> ProbeStage.BIND
                -4 -> ProbeStage.TCP_TIMEOUT
                -5 -> ProbeStage.REFUSED
                -6 -> ProbeStage.UNREACHABLE
                -7 -> ProbeStage.TCP_OTHER
                -8 -> ProbeStage.NO_REPLY
                -9 -> ProbeStage.RESET
                -10 -> ProbeStage.TUNNEL
                -11 -> ProbeStage.TLS_CERT
                -12 -> ProbeStage.TLS
                -13 -> ProbeStage.HTTPS_TIMEOUT
                -14 -> ProbeStage.HTTP
                -15 -> ProbeStage.REALITY
                -16 -> ProbeStage.PROFILE_TLS
                -17 -> ProbeStage.EARLY_EOF
                -18 -> ProbeStage.NO_SEND
                -19 -> ProbeStage.TLS_TIMEOUT
                -20 -> ProbeStage.NO_REPLY_TIMEOUT
                -21 -> ProbeStage.WRITE_CLOSED
                else -> if (rc > 0 && http == 204) ProbeStage.SUCCESS else ProbeStage.NATIVE
            }
            return ProbeResult(stage, tcpMs = tcp, sent = sent, received = received,
                httpStatus = http, attempts = attempts, ipVersion = version)
        }
    }
}
