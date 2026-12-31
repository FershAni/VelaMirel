package app.velamirel.client.core

/**
 * One explicitly addressed session, never the native picker or a manual override.
 * The native status has no endpoint IP, so a reconnect ends attribution permanently.
 */
internal class MasqueSessionEvidence(
    private val networkKey: String,
    private val generation: Long,
    private val transport: String,
    private val host: String,
    private val expectedEpoch: Long,
    initial: MasqueStatusSnapshot,
    private val selector: MasqueEndpointSelector = MasqueEndpointSelector.shared,
) {
    private val initialTx = initial.txBytes
    private val initialRx = initial.rxBytes
    private val reconnects = initial.reconnectCount
    private var lastTx = initialTx
    private var lastRx = initialRx
    private var recorded = false
    private var valid = (networkKey.startsWith("wifi_") || networkKey.startsWith("cell_")) &&
        (networkKey.substringAfter('_').toLongOrNull() ?: 0L) > 0L &&
        initialTx >= 0 && initialRx >= 0 && reconnects >= 0 &&
        sameSession(initial) && when (transport) {
            "http2" -> host in MasqueEndpointSelector.H2_HOSTS
            "http3" -> host in MasqueEndpointSelector.H3_HOSTS
            else -> false
        }

    private fun sameSession(status: MasqueStatusSnapshot, allowError: Boolean = false): Boolean =
        (status.phase == "connected" || (allowError && status.phase == "error")) &&
            status.transport == transport &&
            when (status.endpointFamily.lowercase()) {
                "ipv4", "v4", "4" -> true
                else -> false
            } && status.reconnectCount == reconnects &&
            status.txBytes >= lastTx && status.rxBytes >= lastRx

    private fun current(key: String, gen: Long) =
        valid && networkKey == key && generation == gen && expectedEpoch == selector.epoch

    @Synchronized
    fun observe(networkKey: String, generation: Long, status: MasqueStatusSnapshot): Boolean {
        valid = current(networkKey, generation) && sameSession(status)
        if (!valid) return false
        val bothAdvanced = status.txBytes > lastTx && status.rxBytes > lastRx
        lastTx = status.txBytes
        lastRx = status.rxBytes
        if (recorded) {
            if (transport == "http3" && bothAdvanced) selector.refreshH3Traffic(networkKey, host, expectedEpoch)
            return false
        }
        if (lastTx == initialTx || lastRx == initialRx) return false
        selector.recordTraffic(networkKey, transport, host, expectedEpoch)
        recorded = expectedEpoch == selector.epoch
        return recorded
    }

    /** A later confirmed data stall must still be able to demote a previously good session. */
    @Synchronized
    fun fail(networkKey: String, generation: Long, status: MasqueStatusSnapshot) {
        if (current(networkKey, generation) && sameSession(status, allowError = true) &&
            !status.errorCode.orEmpty().startsWith("TUN_")
        ) {
            selector.recordFailure(networkKey, transport, host, expectedEpoch)
        }
        valid = false
    }
}
