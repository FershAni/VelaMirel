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
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.updateAndGet

private const val WAITING_FOR_LAN_ROUTE = "lan:waiting"

data class PhysicalNetworkSnapshot(
    val network: Network?,
    val generation: Long,
    val isMobile: Boolean,
    val ipv6Only: Boolean,
    val familyMask: Int,
    val networkKey: String = "default",
    val addressSignature: String = "",
) {
    internal val waitingForLanRoute: Boolean get() = addressSignature == WAITING_FOR_LAN_ROUTE
}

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
    private var lastAddressSignature: String = ""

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
    private var started = false
    private var defaultRegistered = false
    private val defaultCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = refreshAndNotify(null)
        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) =
            refreshAndNotify(null)

        // Losing default status does not mean that this physical network is offline.
        override fun onLost(network: Network) = refreshAndNotify(null)
    }

    fun start() {
        synchronized(stateLock) {
            if (registered) return
            started = true
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            runCatching {
                cm.registerNetworkCallback(req, callback)
                registered = true
            }
            if (registered) {
                defaultRegistered = runCatching { cm.registerDefaultNetworkCallback(defaultCallback) }.isSuccess
            }
            val initial = queryBestPhysicalSnapshot(bumpGeneration = false)
            currentSnapshot = initial
            lastAddressSignature = initial.addressSignature
            wasOffline = initial.network == null
        }
    }

    fun stop() {
        synchronized(stateLock) {
            started = false
            if (!registered) return
            if (defaultRegistered) runCatching { cm.unregisterNetworkCallback(defaultCallback) }
            defaultRegistered = false
            runCatching { cm.unregisterNetworkCallback(callback) }
            registered = false
        }
    }

    /** A TV can resume with the same network handle and no fresh connectivity callback. */
    fun refreshAfterWake() = refreshAndNotify(null)

    private fun refreshAndNotify(lostNetwork: Network?) {
        var handoverSnap: PhysicalNetworkSnapshot? = null
        var notifyOffline = false
        synchronized(stateLock) {
            if (!started) return
            // start() already records the physical network. Its first matching callback is not a handover.
            val prevHandle = currentSnapshot.network?.networkHandle ?: -1L
            val prevAddrSig = lastAddressSignature
            val next = queryBestPhysicalSnapshot(bumpGeneration = false, excludedNetwork = lostNetwork)
            val nextHandle = next.network?.networkHandle ?: -1L
            if (next.network == null) {
                lastAddressSignature = ""
                currentSnapshot = next
                if (!wasOffline) {
                    wasOffline = true
                    notifyOffline = true
                }
            } else if (shouldTriggerPhysicalHandover(prevHandle, nextHandle, prevAddrSig, next.addressSignature)) {
                wasOffline = false
                lastAddressSignature = next.addressSignature
                val bumped = next.copy(generation = nextGeneration())
                currentSnapshot = bumped
                handoverSnap = bumped
            } else {
                wasOffline = false
                if (next.addressSignature.isNotEmpty()) {
                    lastAddressSignature = next.addressSignature
                }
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
        val rawAddresses = mutableListOf<String>()
        lp?.linkAddresses?.forEach { la ->
            val addr = la.address
            if (addr is Inet4Address && !addr.isLoopbackAddress) {
                hasV4 = true
                addr.hostAddress?.let(rawAddresses::add)
            }
            if (addr is Inet6Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                hasV6 = true
                addr.hostAddress?.let(rawAddresses::add)
            }
        }
        val nat64PrefixStr = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            lp?.nat64Prefix?.toString()?.takeIf { it.isNotBlank() }
        } else {
            null
        }
        if (nat64PrefixStr != null) {
            hasV4 = true
        }
        val addresses = buildAddressSignature(isMobile, rawAddresses, nat64PrefixStr)
        val addressSignature = if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true) {
            // Only default routes affect the WAN path. Ignore connected subnets, route order
            // and duplicate entries. This fingerprint never leaves the tracker.
            val routes = lp?.routes?.filter { it.isDefaultRoute }?.map {
                "${it.destination}:${it.gateway?.hostAddress.orEmpty()}:${it.`interface`.orEmpty()}"
            }
            ethernetSignature(addresses, routes)
        } else addresses

        val mask = when {
            hasV4 && hasV6 -> MasqueServiceCallback.FAMILY_MASK_IPV4 or
                MasqueServiceCallback.FAMILY_MASK_IPV6 or
                MasqueServiceCallback.FAMILY_MASK_AUTHORITATIVE
            hasV6 -> MasqueServiceCallback.FAMILY_MASK_IPV6 or MasqueServiceCallback.FAMILY_MASK_AUTHORITATIVE
            hasV4 -> MasqueServiceCallback.FAMILY_MASK_IPV4 or MasqueServiceCallback.FAMILY_MASK_AUTHORITATIVE
            else -> MasqueServiceCallback.FAMILY_MASK_IPV4
        }

        val gen = if (bumpGeneration) {
            nextGeneration()
        } else {
            sharedGenerationCounter.value
        }
        val netKey = "${if (isMobile) "cell" else "wifi"}_${chosen?.networkHandle ?: 0L}"
        return PhysicalNetworkSnapshot(
            network = chosen,
            generation = gen,
            isMobile = isMobile,
            ipv6Only = hasV6 && !hasV4,
            familyMask = mask,
            networkKey = netKey,
            addressSignature = addressSignature,
        )
    }

    companion object {
        private val sharedGenerationCounter = MutableStateFlow(1L)
        internal val generationChanges = sharedGenerationCounter.asStateFlow()

        internal fun ethernetSignature(addresses: String, defaultRoutes: List<String>?): String =
            if (defaultRoutes.isNullOrEmpty()) WAITING_FOR_LAN_ROUTE
            else if (addresses.isEmpty()) ""
            else addresses + "|lan=" + defaultRoutes.distinct().sorted().joinToString(",")

        internal fun buildAddressSignature(
            isMobile: Boolean,
            rawAddresses: List<String>,
            nat64Prefix: String?,
        ): String {
            val sorted = rawAddresses.map { it.trim() }.filter { it.isNotEmpty() }.distinct().sorted()
            val nat64 = nat64Prefix?.trim().orEmpty()
            if (sorted.isEmpty() && nat64.isEmpty()) return ""
            return "mob=$isMobile|addrs=${sorted.joinToString(",")}|nat64=$nat64"
        }

        internal fun shouldTriggerPhysicalHandover(
            prevHandle: Long,
            nextHandle: Long,
            prevAddrSig: String,
            nextAddrSig: String,
        ): Boolean =
            nextHandle != prevHandle ||
                (prevHandle != -1L && nextAddrSig.isNotEmpty() &&
                    nextAddrSig != WAITING_FOR_LAN_ROUTE && nextAddrSig != prevAddrSig)

        fun nextGeneration(): Long = sharedGenerationCounter.updateAndGet { it + 1L }

        fun currentGeneration(): Long = sharedGenerationCounter.value

        /**
         * Selects the active physical (`NET_CAPABILITY_NOT_VPN`) network, preferring validated
         * Wi-Fi/Ethernet over validated Cellular so `tun0` never shadows physical link queries.
         */
        fun findBestPhysicalNetwork(
            cm: ConnectivityManager,
            excludedNetwork: Network? = null,
        ): Network? {
            val active = cm.activeNetwork
            val vpn = active?.let { cm.getNetworkCapabilities(it) }
                ?.takeIf { it.hasTransport(NetworkCapabilities.TRANSPORT_VPN) }
            val hint = PhysicalTransport.entries.filter { it != PhysicalTransport.OTHER && vpn?.hasTransport(it.kind) == true }
                .singleOrNull()
            @Suppress("DEPRECATION")
            return cm.allNetworks.mapNotNull { net ->
                if (net == excludedNetwork) return@mapNotNull null
                val caps = cm.getNetworkCapabilities(net) ?: return@mapNotNull null
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                    !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                ) return@mapNotNull null
                val transport = PhysicalTransport.entries.first { it == PhysicalTransport.OTHER || caps.hasTransport(it.kind) }
                val choice = PhysicalChoice(
                    net.networkHandle, transport, caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                    net == active, transport == hint,
                    // A cable may retain INTERNET and even stale VALIDATED while DHCP resumes.
                    // Keep it as a last resort if no alternative is visible.
                    missingLanRoute = transport == PhysicalTransport.LAN &&
                        cm.getLinkProperties(net)?.routes?.any { it.isDefaultRoute } != true,
                )
                net to choice
            }.minByOrNull { it.second }?.first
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

/** A VPN can advertise more than one transport. A hint breaks ties only between validated LAN/Wi-Fi. */
internal enum class PhysicalTransport(val kind: Int) {
    LAN(NetworkCapabilities.TRANSPORT_ETHERNET), WIFI(NetworkCapabilities.TRANSPORT_WIFI),
    CELL(NetworkCapabilities.TRANSPORT_CELLULAR), OTHER(-1),
}

internal data class PhysicalChoice(
    val handle: Long,
    val transport: PhysicalTransport,
    val validated: Boolean,
    val isDefault: Boolean,
    val soleVpnTransport: Boolean,
    val missingLanRoute: Boolean = false,
) : Comparable<PhysicalChoice> {
    private val priority = when {
        transport == PhysicalTransport.LAN && missingLanRoute -> 7
        !validated -> if (isDefault) 5 else 6
        isDefault -> 0
        transport == PhysicalTransport.CELL -> 3
        transport == PhysicalTransport.OTHER -> 4
        soleVpnTransport -> 1
        else -> 2
    }

    override fun compareTo(other: PhysicalChoice) =
        compareValuesBy(this, other, { it.priority }, { it.transport }, { it.handle })
}
