package app.velamirel.xraylab

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.RouteInfo
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import java.net.InetAddress
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext

internal fun ConnectivityManager.translationPrefix(network: Network): InetAddress? =
    if (Build.VERSION.SDK_INT >= 30 && physical(network)) {
        getLinkProperties(network)?.nat64Prefix?.takeIf { it.prefixLength == 96 }?.address
    } else null

internal fun LinkProperties.hasDefaultRoute(addressBytes: Int) = routes.any {
    it.isDefaultRoute && it.destination.address.address.size == addressBytes &&
        (Build.VERSION.SDK_INT < 33 || it.type == RouteInfo.RTN_UNICAST)
}

/** Match both the Network handle and its actual path. DHCP, DNS and NAT64 can
 * change on the same Android Network. Never store this signature on disk. */
internal fun ConnectivityManager.checkLink(network: Network): BaselineLink {
    val caps = getNetworkCapabilities(network) ?: return BaselineLink(null)
    if (!physical(network)) return BaselineLink(null)
    val properties = getLinkProperties(network)
    val category = when {
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> TunnelNetworks.Transport.WIFI
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> TunnelNetworks.Transport.CELLULAR
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> TunnelNetworks.Transport.ETHERNET
        else -> TunnelNetworks.Transport.OTHER
    }
    val nat64 = if (Build.VERSION.SDK_INT >= 30) properties?.nat64Prefix else null
    val path = CheckPath(network.networkHandle, buildSet {
        add(category.name)
        properties?.interfaceName?.let(::add)
        properties?.linkAddresses?.forEach { add(it.toString()) }
        properties?.routes?.filter { it.isDefaultRoute }?.forEach { add(it.toString()) }
        properties?.dnsServers?.forEach { add("dns=" + it.hostAddress) }
        if (Build.VERSION.SDK_INT >= 28) {
            add("privateDns=" + properties?.isPrivateDnsActive)
            properties?.privateDnsServerName?.let { add("dot=$it") }
        }
        nat64?.let { add("nat64=$it") }
    })
    val suspended = Build.VERSION.SDK_INT >= 28 &&
        !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED)
    return BaselineLink(
        path,
        ipv4Available = !suspended && properties?.hasDefaultRoute(4) == true,
        ipv6Available = !suspended && properties?.hasDefaultRoute(16) == true,
        nat64 = nat64 != null,
        validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
        captivePortal = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL),
        category = category,
        metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
        roaming = if (Build.VERSION.SDK_INT >= 28)
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING) else null,
    )
}

// Before establish() only. Always-on or unknown lockdown policy means no direct traffic.
// Check even VPNs which exclude our UID from their default route.
@Suppress("DEPRECATION")
private fun ConnectivityManager.directLink(service: VpnService, network: Network): BaselineLink {
    val vpn = XrayEngine.sessions.primaryState.value || allNetworks.any {
        getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    }
    val lockdown = if (Build.VERSION.SDK_INT >= 29) service.isLockdownEnabled || service.isAlwaysOn else null
    if (network != activeNetwork) return BaselineLink(null, lockdown = null)
    return checkLink(network).copy(vpn = vpn, lockdown = lockdown)
}

internal suspend fun captureBaseline(
    service: VpnService, cm: ConnectivityManager, generation: Long,
): NetworkBaseline = withContext(Dispatchers.IO) {
    fun snapshot(link: BaselineLink, first: EndpointResults? = null, retry: EndpointResults? = null) =
        NetworkBaseline(generation, link, SystemClock.elapsedRealtime(), first, retry)
    // Lack of route or policy information must not be interpreted as a failed HTTPS check.
    fun unknown() = snapshot(BaselineLink(null, lockdown = null))
    val result = try {
        val physical = cm.activeNetwork
        if (physical == null) {
            snapshot(BaselineLink(null))
        } else {
            val link = cm.directLink(service, physical)
            if (!link.mayProbe) {
                snapshot(link)
            } else {
                val context = coroutineContext
                fun current(): Boolean {
                    if (!context.isActive) return false
                    return try {
                        val actual = cm.directLink(service, physical)
                        actual.mayProbe && actual.path == link.path
                    } catch (_: RuntimeException) {
                        false
                    }
                }
                val prefix = cm.translationPrefix(physical)
                val first = probeEndpoints(physical, 4_000L, nat64 = prefix, isCurrent = ::current)
                val retry = if (first.successes < ProofTarget.entries.size && current()) {
                    probeEndpoints(physical, 4_000L, first, prefix, ::current)
                } else null
                ensureActive()
                if (current()) snapshot(link, first, retry) else unknown()
            }
        }
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        unknown()
    }
    XrayEngine.diagnostic(result.diagnostic())
    result
}
