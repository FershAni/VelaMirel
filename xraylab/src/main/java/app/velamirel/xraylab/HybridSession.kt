package app.velamirel.xraylab

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Process
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicIntegerArray
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

/** A new counter set belongs to one network and one candidate only. */
internal class HybridTraffic(private val report: (String) -> Unit) {
    private val counts = AtomicIntegerArray(10)
    operator fun get(i: Int) = counts.get(i)
    fun event(code: Int) {
        val label = when (code) {
            1 -> "route=xray selected"
            2 -> "route=dpi selected"
            3 -> "route=dpi failed"
            4 -> "route=dpi received"
            5 -> "route=xray received"
            6 -> "route=dpi reason=application"
            7 -> "route=dpi reason=site"
            8 -> "route=xray reason=site"
            9 -> "route=xray reason=udp_or_dns"
            else -> return
        }
        if (counts.incrementAndGet(code) == 1) report("hybrid $label")
    }
}

internal val hybridTraffic = MutableStateFlow<HybridTraffic?>(null)
internal class HybridUnavailable : Exception()
internal enum class HybridFault { BUSY, LOST }

/** The original TUN stays open even when its native worker disappears mid-handover.
 * The parent represents Android revocation or a user stop. Never suppress either. */
internal suspend fun keepHybridTun(
    enabled: Boolean, hold: (HybridFault) -> Unit, worker: suspend CoroutineScope.() -> Unit,
) {
    val reason = try {
        coroutineScope(worker)
        if (!enabled) return
        HybridFault.LOST
    } catch (failure: Throwable) {
        currentCoroutineContext().ensureActive()
        if (!enabled || (failure !is Exception && failure !is LinkageError)) throw failure
        if (failure is HybridUnavailable) HybridFault.BUSY else HybridFault.LOST
    }
    hold(reason)
    awaitCancellation()
}

/** Always retire the Go client (including the TUN duplicate) before the Rust listener. */
internal suspend fun <T> withDpiLease(
    enabled: Boolean,
    acquire: suspend () -> HybridDpiLease?,
    block: suspend (HybridDpiLease?) -> T,
): T {
    val lease = if (enabled) acquire() ?: throw HybridUnavailable() else null
    try {
        currentCoroutineContext().ensureActive()
        return block(lease)
    } finally {
        if (lease != null) withContext(NonCancellable) { lease.release() }
    }
}

internal fun appRouteDecision(owner: Int, self: Int, packages: Set<String>, selected: Set<String>): Int = when {
    owner == self -> 1
    owner < 0 || packages.isEmpty() -> 0
    // Android can assign the same UID to several packages. Never broaden a single opt-in.
    packages.all { it in selected } -> 2
    else -> 0
}

internal class HybridSession(
    private val cm: ConnectivityManager,
    network: Network,
    private val vpn: VpnService,
    private val rules: HybridRules,
    lease: HybridDpiLease,
) {
    val traffic = HybridTraffic(XrayEngine::diagnostic)
    private val nat64 = cm.translationPrefix(network)
    val config: String = JSONObject()
        .put("socket", lease.socketPath)
        .put("sites", JSONArray(rules.sites))
        .put("forceXray", JSONArray(rules.pinnedSites()))
        .toString()

    fun route(protocol: Int, src: ByteArray, srcPort: Int, dst: ByteArray, dstPort: Int): Int {
        if (protocol != 6 || dstPort == 53) return 1
        val remote = InetAddress.getByAddress(dst)
        if (!diagnosticAddress(remote, nat64)) return 1
        if (Build.VERSION.SDK_INT < 29 || rules.apps.isEmpty()) return 0
        val owner = runCatching {
            cm.getConnectionOwnerUid(protocol, InetSocketAddress(InetAddress.getByAddress(src), srcPort),
                InetSocketAddress(remote, dstPort))
        }.getOrDefault(-1)
        if (owner == Process.myUid()) return 1
        if (owner < 0) return 0
        val packages = vpn.packageManager.getPackagesForUid(owner)?.toSet().orEmpty()
        return appRouteDecision(owner, Process.myUid(), packages, rules.apps)
    }
}

internal suspend fun <T> SocketGuard.withRoutes(
    rules: HybridRules, service: VpnService, manager: ConnectivityManager, link: Network,
    block: suspend () -> T,
): T {
    if (!rules.enabled) return block()
    val onMobile = manager.getNetworkCapabilities(link)?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
    return withDpiLease(true, {
        val host = service.applicationContext as? HybridDpiHost
        host?.acquireHybridDpi(onMobile, ::bind)
    }) { lease ->
        val session = HybridSession(manager, link, service, rules, checkNotNull(lease))
        routes = session
        hybridTraffic.value = session.traffic
        try {
            XrayEngine.diagnostic("hybrid start mobile=$onMobile apps=${rules.apps.size} sites=${rules.sites.size} required=${rules.forceXray.size}")
            block()
        } finally {
            routes = null
            hybridTraffic.compareAndSet(session.traffic, null)
            val t = session.traffic
            XrayEngine.diagnostic("hybrid end xray=${t[1]} dpi=${t[2]} dpiFailed=${t[3]} dpiRx=${t[4]} xrayRx=${t[5]}")
        }
    }
}
