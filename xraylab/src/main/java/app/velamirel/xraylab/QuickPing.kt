package app.velamirel.xraylab

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicInteger
import kotlin.math.roundToInt
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull

/** One optional RTT sample per verified route. Never supplies tunnel health evidence. */
internal class ServerSample(val profile: Profile, val ping: QuickPing)
private val liveSample = MutableStateFlow<ServerSample?>(null)
internal val currentServerSample = liveSample.asStateFlow()

internal suspend fun sampleVerifiedRoute(
    service: VpnService, cm: ConnectivityManager, link: Network, profile: Profile, current: () -> Boolean,
) {
    var published: ServerSample? = null
    try {
        XrayEngine.health.first { it == LiveState.VERIFIED }
        if (!current() || profile.network == "quic") return
        val mobile = cm.getNetworkCapabilities(link)?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
        quickPings(link, mobile, listOf(profile), { current() && service.protect(it) }, cm.translationPrefix(link)) { _, ping ->
            if (current() && ping.ms != null) {
                published = ServerSample(profile, ping)
                liveSample.value = published
            }
        }
        if (published != null) kotlinx.coroutines.awaitCancellation()
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        // Missing timing must not take down a verified tunnel.
    } finally {
        published?.let { liveSample.compareAndSet(it, null) }
    }
}

/** TCP handshake only. A positive result says nothing about proxy credentials or routing. */
internal data class QuickPing(val ms: Int? = null, val timeout: Boolean = false)

internal suspend fun quickPings(
    network: Network,
    mobile: Boolean,
    profiles: List<Profile>,
    protect: ((Socket) -> Boolean)?,
    nat64: InetAddress? = null,
    onResult: (Profile, QuickPing) -> Unit,
) = runQuickPings(
    mobile, profiles, nat64,
    lookup = { network.lookup(it) },
    connect = { address, port, timeout ->
        suspendCancellableCoroutine { continuation ->
            val socket = Socket(Proxy.NO_PROXY)
            continuation.invokeOnCancellation { runCatching { socket.close() } }
            continuation.resumeWith(runCatching {
                socket.use {
                    if (protect != null) check(protect(socket))
                    network.bindSocket(socket)
                    continuation.context.ensureActive()
                    val destination = InetSocketAddress(address, port)
                    val started = System.nanoTime()
                    socket.connect(destination, timeout)
                    ((System.nanoTime() - started) / 1_000_000.0).roundToInt().coerceAtLeast(1)
                }
            })
        }
    },
    onResult = onResult,
)

internal suspend fun runQuickPings(
    mobile: Boolean,
    profiles: List<Profile>,
    nat64: InetAddress?,
    lookup: suspend (String) -> List<InetAddress>,
    connect: suspend (InetAddress, Int, Int) -> Int,
    onResult: (Profile, QuickPing) -> Unit,
) = coroutineScope {
    val groups = profiles.distinct().groupBy { it.host.lowercase() to it.port }.values.toList()
    val workers = minOf(groups.size, if (mobile) 16 else 32)
    val next = AtomicInteger()
    val results = Channel<Pair<List<Profile>, QuickPing>>(workers)
    val timeout = if (mobile) 2_000 else 1_500

    suspend fun measure(profile: Profile, attempt: Int): QuickPing = try {
        withTimeoutOrNull(timeout.toLong()) {
            val addresses = lookup(profile.host)
            if (addresses.isEmpty() || !addresses.all { diagnosticAddress(it, nat64) }) {
                return@withTimeoutOrNull QuickPing()
            }
            val address = addresses.getOrNull(attempt) ?: addresses.first()
            QuickPing(connect(address, profile.port, timeout))
        } ?: QuickPing(timeout = true)
    } catch (_: CancellationException) {
        // Distinguish an independently cancelled resolver from cancellation of the whole batch.
        currentCoroutineContext().ensureActive()
        QuickPing()
    } catch (_: SocketTimeoutException) {
        QuickPing(timeout = true)
    } catch (_: Exception) {
        QuickPing()
    }

    repeat(workers) {
        launch(Dispatchers.IO) {
            while (true) {
                ensureActive()
                val group = groups.getOrNull(next.getAndIncrement()) ?: break
                val first = measure(group.first(), 0)
                val result = if (first.timeout) measure(group.first(), 1) else first
                results.send(group to result)
            }
        }
    }
    // Keep all mutations in the caller's context, including on multi-thread dispatchers.
    repeat(groups.size) {
        val (group, result) = results.receive()
        for (profile in group) {
            ensureActive()
            onResult(profile, result)
        }
    }
}
