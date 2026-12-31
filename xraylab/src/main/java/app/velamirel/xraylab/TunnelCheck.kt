package app.velamirel.xraylab

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Process
import android.os.SystemClock
import java.io.IOException
import java.io.InputStream
import java.io.InterruptedIOException
import java.net.InetAddress
import java.net.Proxy
import java.net.UnknownHostException
import java.util.UUID
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLException
import kotlin.coroutines.resume
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.Call
import okhttp3.Callback
import okhttp3.ConnectionPool
import okhttp3.Dns
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response

enum class LiveState { IDLE, RECONNECTING, CHECKING, VERIFIED, LIMITED }

internal fun tunnelVerdict(control: TransferSample, body: TransferSample, current: Boolean): LiveState? =
    when {
        !current -> null
        control == ProofTarget.CONTROL.expected && body == ProofTarget.DOWNLOAD.expected -> LiveState.VERIFIED
        else -> LiveState.LIMITED
    }

// Read one extra byte at most. A content-length header alone is not evidence of delivery.
internal fun countTransfer(stream: InputStream, expected: Int, inspect: (ByteArray, Int) -> Unit = { _, _ -> }): Int {
    val buffer = ByteArray(4096)
    var total = 0
    while (total <= expected) {
        val n = stream.read(buffer, 0, minOf(buffer.size, expected + 1 - total))
        if (n < 0) break
        if (n == 0) throw IOException()
        inspect(buffer, n)
        total += n
    }
    return total
}

internal fun inspectTransfer(
    target: ProofTarget, status: Int, stream: InputStream, contentType: String?, cached: Boolean, tls: Boolean,
): TransferSample {
    val failure = when {
        !tls -> CheckFailure.TLS
        cached -> CheckFailure.CACHED
        status != target.expected.status -> CheckFailure.HTTP
        target == ProofTarget.DOWNLOAD &&
            !contentType?.substringBefore(';').equals("application/octet-stream", ignoreCase = true) -> CheckFailure.CONTENT
        else -> null
    }
    if (failure != null) return TransferSample(status, 0, failure)
    // /range/N repeats the lower-case ASCII alphabet. Keep the offset across
    // arbitrary read boundaries and reject any payload on the 204 control.
    var valid = true
    var offset = 0
    val size = countTransfer(stream, target.expected.bytes) { buffer, count ->
        for (i in 0 until count) {
            if (buffer[i].toInt() != 'a'.code + (offset + i) % 26) {
                valid = false
                break
            }
        }
        offset += count
    }
    return if (valid && size == target.expected.bytes) target.expected
        else TransferSample(status, size, CheckFailure.CONTENT)
}

// Only the app's active VPN interface can carry these probes. A physical Network is never a fallback.
internal fun ConnectivityManager.velaTunnel(): Network? {
    val active = activeNetwork ?: return null
    val caps = getNetworkCapabilities(active) ?: return null
    if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
        Build.VERSION.SDK_INT >= 30 && caps.ownerUid != Process.myUid()
    ) return null
    val link = getLinkProperties(active) ?: return null
    if (link.interfaceName.isNullOrBlank() ||
        link.linkAddresses.none { it.address.hostAddress == XRAY_TUN_V4 } ||
        link.linkAddresses.none { it.address == tunnelV6 } ||
        !link.hasDefaultRoute(4) || !link.hasDefaultRoute(16) || !expectedTunnelDns(link.dnsServers)
    ) return null
    return active
}

internal const val XRAY_TUN_V4 = "10.131.0.1"
internal const val XRAY_TUN_V6 = "fd00:132::1"
internal const val XRAY_DNS_V4 = "1.1.1.1"
internal const val XRAY_DNS_V6 = "2606:4700:4700::1111"
private val tunnelV6 by lazy { InetAddress.getByName(XRAY_TUN_V6) }
private val tunnelDns by lazy { setOf(InetAddress.getByName(XRAY_DNS_V4), InetAddress.getByName(XRAY_DNS_V6)) }

internal fun expectedTunnelDns(servers: List<InetAddress>) =
    servers.isNotEmpty() && servers.all { it in tunnelDns }

private fun IOException.asCheckFailure(): CheckFailure = when (this) {
    is UnknownHostException -> CheckFailure.DNS
    is InterruptedIOException -> CheckFailure.TIMEOUT
    is SSLException -> CheckFailure.TLS
    else -> CheckFailure.NETWORK
}

private suspend fun OkHttpClient.sample(target: ProofTarget): TransferSample =
    suspendCancellableCoroutine { continuation ->
        val url = target.url.toHttpUrl().newBuilder()
            .addQueryParameter("v", UUID.randomUUID().toString()).build()
        val call = newCall(Request.Builder().url(url)
            .header("Accept-Encoding", "identity")
            .header("Cache-Control", "no-store, no-cache")
            .build())
        continuation.invokeOnCancellation { call.cancel() }
        call.enqueue(object : Callback {
            override fun onFailure(call: Call, e: IOException) {
                continuation.resume(TransferSample(0, 0, e.asCheckFailure()))
            }

            override fun onResponse(call: Call, response: Response) {
                val result = try {
                    response.use {
                        val cached = it.cacheResponse != null || it.networkResponse == null ||
                            it.header("Age")?.toLongOrNull()?.let { age -> age > 0 } == true ||
                            it.header("CF-Cache-Status").equals("HIT", ignoreCase = true)
                        val body = it.body ?: return@use TransferSample(it.code, -1, CheckFailure.CONTENT)
                        inspectTransfer(target, it.code, body.byteStream(), it.header("Content-Type"),
                            cached, it.handshake != null)
                    }
                } catch (e: IOException) {
                    TransferSample(response.code, -1, e.asCheckFailure())
                }
                continuation.resume(result)
            }
        })
    }

// Shared dispatcher only. Each attempt gets its own socket factory, resolved addresses and pool.
private val probeClient by lazy {
    OkHttpClient.Builder().proxy(Proxy.NO_PROXY)
        .followRedirects(false).followSslRedirects(false)
        .retryOnConnectionFailure(false).build()
}

// Only a physical network can supply an Android-reported /96. Check the real
// destination inside the mapping rather than accepting a translated local address.
internal fun diagnosticAddress(address: InetAddress, nat64: InetAddress?): Boolean {
    val bytes = address.address
    val prefix = nat64?.address
    if (bytes.size == 16 && prefix?.size == 16 && (0 until 12).all { bytes[it] == prefix[it] }) {
        return SubscriptionHttp.external(InetAddress.getByAddress(bytes.copyOfRange(12, 16)))
    }
    return SubscriptionHttp.external(address)
}

internal suspend fun probeEndpointWithinBudget(
    timeout: Long, isCurrent: () -> Boolean,
    resolve: suspend () -> List<InetAddress>, acceptsAddress: (InetAddress) -> Boolean,
    dnsBudgetMs: Long? = null,
    transfer: suspend (List<InetAddress>) -> TransferSample,
): TransferSample {
    val stale = TransferSample(0, 0, CheckFailure.ROUTE)
    var phase = ProofTimeoutPhase.DNS
    return withTimeoutOrNull(timeout) {
        if (!isCurrent()) return@withTimeoutOrNull stale
        try {
            val addresses = if (dnsBudgetMs == null) resolve() else {
                withTimeoutOrNull(dnsBudgetMs) { resolve() }
                    ?: return@withTimeoutOrNull TransferSample(0, 0, CheckFailure.TIMEOUT, ProofTimeoutPhase.DNS)
            }
            if (!isCurrent()) return@withTimeoutOrNull stale
            if (addresses.isEmpty() || !addresses.all(acceptsAddress)) {
                return@withTimeoutOrNull TransferSample(0, 0, CheckFailure.DNS)
            }
            phase = ProofTimeoutPhase.HTTPS
            transfer(addresses)
        } catch (e: IOException) {
            TransferSample(0, 0, e.asCheckFailure())
        }
    }.let { sample ->
        when {
            sample == null -> TransferSample(0, 0, CheckFailure.TIMEOUT, phase)
            sample.failure == CheckFailure.TIMEOUT -> sample.copy(timeoutPhase = phase)
            else -> sample
        }
    }
}

internal suspend fun probeEndpoints(
    network: Network, timeout: Long, prior: EndpointResults? = null, nat64: InetAddress? = null,
    isCurrent: () -> Boolean, dnsBudgetMs: Long? = null,
): EndpointResults = coroutineScope {
    suspend fun one(target: ProofTarget): TransferSample {
        if (prior?.available(target) == true) return prior[target]
        val host = target.url.toHttpUrl().host
        // Use the same Android Network for cancellable DNS and every destination socket.
        // Do not protect() a verification request: it must stay inside the VPN.
        return probeEndpointWithinBudget(timeout, isCurrent,
            resolve = { network.lookup(host, fresh = true) },
            acceptsAddress = { diagnosticAddress(it, nat64) }, dnsBudgetMs = dnsBudgetMs,
        ) { addresses ->
            probeClient.newBuilder()
                .socketFactory(network.socketFactory)
                .dns(object : Dns {
                    override fun lookup(hostname: String): List<InetAddress> {
                        // Do not leak binder/security exceptions out of the OkHttp worker.
                        val current = try { isCurrent() } catch (_: RuntimeException) { false }
                        if (hostname != host || !current) throw UnknownHostException()
                        return addresses
                    }
                })
                .connectionPool(ConnectionPool(0, 1, TimeUnit.SECONDS))
                .callTimeout(timeout, TimeUnit.MILLISECONDS)
                .build().sample(target)
        }
    }
    val control = async { one(ProofTarget.CONTROL) }
    val body = async { one(ProofTarget.DOWNLOAD) }
    EndpointResults(control.await(), body.await())
}

internal suspend fun verifyTunnel(
    cm: ConnectivityManager, physical: Network, generation: Long, baseline: NetworkBaseline?,
    isCurrent: () -> Boolean, dnsBudgetMs: Long? = null,
): ConnectivityComparison = withContext(Dispatchers.IO) {
    val start = SystemClock.elapsedRealtime()
    val invalid = TransferSample(0, 0, CheckFailure.ROUTE)
    var samples = EndpointResults(invalid, invalid)
    var path: CheckPath? = null
    try {
        val original = cm.checkLink(physical)
        if (original.hasRoute && isCurrent()) {
            // ConnectivityManager can publish the VPN after establish() returns.
            var tun = cm.velaTunnel()
            for (step in 1..25) {
                if (tun != null || !isCurrent()) break
                delay(160)
                tun = cm.velaTunnel()
            }
            if (tun != null) {
                fun bound() = isCurrent() && cm.velaTunnel() == tun && cm.physical(physical)
                samples = probeEndpoints(tun, if (baseline == null) 12_000L else 4_000L,
                    isCurrent = ::bound, dnsBudgetMs = dnsBudgetMs)
                ensureActive()
                val latest = cm.checkLink(physical)
                if (bound() && latest.hasRoute && original.path == latest.path) path = latest.path
            }
        }
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        // Missing network information never permits falling back to an unbound client.
        path = null
    }
    ensureActive()
    val now = SystemClock.elapsedRealtime()
    compareConnectivity(baseline, samples, generation, path, isCurrent(), now, now - start)
}

/** A new physical generation starts a new window. A cancelled check cannot end one. */
internal class ConfirmationWindow {
    private var confirmed = false

    fun record(verified: Boolean, current: Boolean): Boolean {
        if (!current) return false
        val first = verified && !confirmed
        confirmed = verified
        return first
    }
}

internal suspend fun awaitTunnelRecheck(requests: StateFlow<Long>, observed: Long, intervalMs: Long) {
    withTimeoutOrNull(intervalMs) { requests.first { it != observed } }
}

internal suspend fun XrayEngine.monitorTunnel(
    context: Context,
    profile: Profile,
    physical: Network,
    isCurrent: () -> Boolean,
) {
    withContext(Dispatchers.IO) {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return@withContext
        val store = SubscriptionStore(context)
        val revision = sessions.sourceRevision
        val confirmations = ConfirmationWindow()
        while (true) {
            ensureActive()
            if (!isCurrent()) return@withContext
            markLive(LiveState.CHECKING)
            val generation = rechecks.value
            val start = SystemClock.elapsedRealtime()
            fun current() = isCurrent() && generation == rechecks.value && state.value == LabState.RUNNING
            val result = verifyTunnel(cm, physical, generation, null, ::current)
            diagnostic(result.diagnostic())
            if (confirmations.record(result.verified, current())) {
                try {
                    if (!store.confirm(profile, revision)) diagnostic("vpn stage=CONFIRM_NOT_SAVED")
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    diagnostic("vpn stage=CONFIRM_NOT_SAVED")
                }
            }
            ensureActive()
            if (!isCurrent()) return@withContext
            if (current()) markLive(if (result.verified) LiveState.VERIFIED else LiveState.LIMITED)
            // Conflate validation changes, including changes while a previous call was pending.
            awaitTunnelRecheck(rechecks, generation, monitorIntervalMs(context, cm, physical))
            ensureActive()
            if (!isCurrent()) return@withContext
            markLive(LiveState.CHECKING)
            val wait = 5000L - (SystemClock.elapsedRealtime() - start)
            if (wait > 0) delay(wait)
        }
    }
}
