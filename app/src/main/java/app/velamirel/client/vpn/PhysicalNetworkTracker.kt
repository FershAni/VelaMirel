package app.velamirel.client.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import com.mirrly.tgproxy.service.masque.MasqueServiceCallback
import java.net.Inet4Address
import java.net.Inet6Address
import java.util.concurrent.atomic.AtomicLong

data class PhysicalNetworkSnapshot(
    val network: Network?,
    val generation: Long,
    val isMobile: Boolean,
    val ipv6Only: Boolean,
    val familyMask: Int,
    val networkKey: String = "default",
)

/**
 * Tracks the active validated physical (`NET_CAPABILITY_NOT_VPN`) network without pinning
 * `VpnService.Builder.setUnderlyingNetworks`, preserving Android 13-16 connectivity validation.
 */
class PhysicalNetworkTracker(
    context: Context,
    private val onHandover: (PhysicalNetworkSnapshot) -> Unit,
    private val onOffline: () -> Unit,
) {
    private val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val stateLock = Any()

    @Volatile
    private var lastNetworkHandle: Long = -1L

    @Volatile
    private var wasOffline: Boolean = false

    @Volatile
    var currentSnapshot: PhysicalNetworkSnapshot = queryBestPhysicalSnapshot(bumpGeneration = false)
        private set

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            refreshAndNotify(lostNetwork = null)
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            refreshAndNotify(lostNetwork = null)
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            refreshAndNotify(lostNetwork = null)
        }

        override fun onLost(network: Network) {
            refreshAndNotify(lostNetwork = network)
        }
    }

    private var registered = false

    fun start() {
        synchronized(stateLock) {
            if (registered) return
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            runCatching {
                cm.registerNetworkCallback(req, callback)
                registered = true
            }
            val initial = queryBestPhysicalSnapshot(bumpGeneration = false)
            currentSnapshot = initial
            wasOffline = initial.network == null
        }
    }

    fun stop() {
        synchronized(stateLock) {
            if (!registered) return
            runCatching { cm.unregisterNetworkCallback(callback) }
            registered = false
        }
    }

    private fun refreshAndNotify(lostNetwork: Network?) {
        var handoverSnap: PhysicalNetworkSnapshot? = null
        var notifyOffline = false
        synchronized(stateLock) {
            val prevHandle = lastNetworkHandle
            val next = queryBestPhysicalSnapshot(bumpGeneration = false, excludedNetwork = lostNetwork)
            val nextHandle = next.network?.networkHandle ?: -1L
            if (next.network == null) {
                lastNetworkHandle = -1L
                currentSnapshot = next
                if (!wasOffline) {
                    wasOffline = true
                    notifyOffline = true
                }
            } else if (nextHandle != prevHandle) {
                wasOffline = false
                lastNetworkHandle = nextHandle
                val bumped = next.copy(generation = sharedGenerationCounter.incrementAndGet())
                currentSnapshot = bumped
                handoverSnap = bumped
            } else {
                wasOffline = false
                currentSnapshot = next.copy(generation = currentSnapshot.generation)
            }
        }
        if (notifyOffline) {
            onOffline()
        } else if (handoverSnap != null) {
            onHandover(handoverSnap)
        }
    }

    private fun queryBestPhysicalSnapshot(
        bumpGeneration: Boolean,
        excludedNetwork: Network? = null,
    ): PhysicalNetworkSnapshot {
        val chosen = findBestPhysicalNetwork(cm, excludedNetwork = excludedNetwork)
        val caps = chosen?.let { cm.getNetworkCapabilities(it) }
        val lp = chosen?.let { cm.getLinkProperties(it) }

        val isMobile = caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
        var hasV4 = false
        var hasV6 = false
        lp?.linkAddresses?.forEach { la ->
            val addr = la.address
            if (addr is Inet4Address && !addr.isLoopbackAddress) hasV4 = true
            if (addr is Inet6Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) hasV6 = true
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && lp?.nat64Prefix != null) {
            hasV4 = true
        }

        val mask = when {
            hasV4 && hasV6 -> MasqueServiceCallback.FAMILY_MASK_IPV4 or
                MasqueServiceCallback.FAMILY_MASK_IPV6 or
                MasqueServiceCallback.FAMILY_MASK_AUTHORITATIVE
            hasV6 -> MasqueServiceCallback.FAMILY_MASK_IPV6 or MasqueServiceCallback.FAMILY_MASK_AUTHORITATIVE
            hasV4 -> MasqueServiceCallback.FAMILY_MASK_IPV4 or MasqueServiceCallback.FAMILY_MASK_AUTHORITATIVE
            else -> MasqueServiceCallback.FAMILY_MASK_IPV4
        }

        val gen = if (bumpGeneration) {
            sharedGenerationCounter.incrementAndGet()
        } else {
            sharedGenerationCounter.get()
        }
        lastNetworkHandle = chosen?.networkHandle ?: -1L
        val netKey = "${if (isMobile) "cell" else "wifi"}_${chosen?.networkHandle ?: 0L}"
        return PhysicalNetworkSnapshot(
            network = chosen,
            generation = gen,
            isMobile = isMobile,
            ipv6Only = hasV6 && !hasV4,
            familyMask = mask,
            networkKey = netKey,
        )
    }

    companion object {
        private val sharedGenerationCounter = AtomicLong(1L)

        fun nextGeneration(): Long = sharedGenerationCounter.incrementAndGet()

        fun currentGeneration(): Long = sharedGenerationCounter.get()

        /**
         * Selects the active physical (`NET_CAPABILITY_NOT_VPN`) network, preferring validated
         * Wi-Fi/Ethernet over validated Cellular so `tun0` never shadows physical link queries.
         */
        fun findBestPhysicalNetwork(
            cm: ConnectivityManager,
            excludedNetwork: Network? = null,
        ): Network? {
            var bestValidatedWifi: Network? = null
            var bestValidatedCellular: Network? = null
            var bestFallback: Network? = null

            @Suppress("DEPRECATION")
            for (net in cm.allNetworks) {
                if (excludedNetwork != null && net == excludedNetwork) continue
                val caps = cm.getNetworkCapabilities(net) ?: continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
                val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                when {
                    validated && (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) -> {
                        if (bestValidatedWifi == null) bestValidatedWifi = net
                    }
                    validated && caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> {
                        if (bestValidatedCellular == null) bestValidatedCellular = net
                    }
                    bestFallback == null -> bestFallback = net
                }
            }
            return bestValidatedWifi ?: bestValidatedCellular ?: bestFallback
        }

        /** Returns `(isMobile, ipv6Only)` for the active non-VPN physical network. */
        fun detectActivePhysicalLinkFlags(context: Context): Pair<Boolean, Boolean> {
            val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return false to false
            val net = findBestPhysicalNetwork(cm) ?: return false to false
            val caps = cm.getNetworkCapabilities(net)
            val lp = cm.getLinkProperties(net)
            val isMobile = caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
            var hasV4 = false
            var hasV6 = false
            lp?.linkAddresses?.forEach { la ->
                val addr = la.address
                if (addr is Inet4Address && !addr.isLoopbackAddress) hasV4 = true
                if (addr is Inet6Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) hasV6 = true
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && lp?.nat64Prefix != null) {
                hasV4 = true
            }
            return isMobile to (hasV6 && !hasV4)
        }
    }
}
