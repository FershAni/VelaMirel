package app.velamirel.xraylab

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import java.net.InetAddress
import java.net.UnknownHostException

/** Network callbacks are serialized by Android. The collector runs on the VPN's IO scope. */
internal class TunnelNetworks<T : Any>(private val validationChanged: () -> Unit = {}) {
    enum class Transport { ETHERNET, WIFI, CELLULAR, OTHER }

    data class Link(val transport: Transport, val validated: Boolean, val path: Set<String>)

    // Identity matters. Losing and regaining even the same path between two reads must
    // invalidate its old sockets, cached DNS answer and monitoring job.
    private class Selection<T>(val network: T, val path: Set<String>)

    private val available = mutableMapOf<T, Link>()
    private val selected = MutableStateFlow<Selection<T>?>(null)

    /** A link can disappear and return with the same handle during the direct probes. */
    suspend fun pinInitial(network: T): (() -> Boolean)? {
        val initial = withTimeoutOrNull(1_500L) { selected.first { it?.network == network } } ?: return null
        return { selected.value === initial }
    }

    fun update(network: T, link: Link?) {
        val previous = if (link == null) available.remove(network) else available.put(network, link)
        val current = selected.value
        val best = available.entries.minWithOrNull(
            compareBy({ !it.value.validated }, { it.value.transport }, { it.key != current?.network }),
        )
        if (best?.key == current?.network && best?.value?.path == current?.path) {
            // Recheck the tunnel while keeping the current sockets alive.
            if (network == current?.network && previous?.validated != link?.validated) validationChanged()
            return
        }
        selected.value = best?.let { Selection(it.key, it.value.path) }
    }

    suspend fun follow(useNetwork: suspend (network: T?, isCurrent: () -> Boolean) -> Unit) {
        // collectLatest cancels AND joins the previous owner before entering the next one.
        selected.collectLatest { choice ->
            yield()
            val context = currentCoroutineContext()
            fun isCurrent() = context.isActive && choice === selected.value
            if (isCurrent()) useNetwork(choice?.network, ::isCurrent)
        }
    }
}

internal fun publicServer(addresses: List<InetAddress>, nat64: InetAddress? = null): String {
    require(addresses.isNotEmpty() && addresses.all { diagnosticAddress(it, nat64) })
    return checkNotNull(addresses.first().hostAddress)
}

/** A new physical link can arrive before its DNS server is ready. Keep the TUN in place. */
internal suspend fun awaitPublicServer(
    timeoutMs: Long = 8_000,
    retryMs: Long = 1_000,
    nat64: InetAddress? = null,
    lookup: suspend () -> List<InetAddress>,
): String {
    var backoff = retryMs
    while (true) {
        val addresses = try {
            withTimeoutOrNull(timeoutMs) { lookup() }
        } catch (_: UnknownHostException) {
            null
        }
        if (!addresses.isNullOrEmpty()) {
            try {
                return publicServer(addresses, nat64)
            } catch (_: IllegalArgumentException) {
                // A captive portal can return local addresses. Never dial them or drop the TUN.
            }
        }
        delay(backoff)
        backoff = (backoff * 2).coerceAtMost(30_000)
    }
}
