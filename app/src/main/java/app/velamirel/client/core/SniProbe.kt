package app.velamirel.client.core

import android.content.Context
import android.net.Network
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import app.velamirel.client.warp.WarpCredentialStore
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONException
import org.json.JSONObject

internal class SniIdentityMissing : Exception()

/** Separate authenticated H2 exchange. Never starts a VPN or changes endpoint history. */
internal object SniProbe {
    fun confirmedMs(response: String): Int? {
        val fields = response.split(' ')
        if (fields.first() != "connected") return null
        if (fields.singleOrNull { it.startsWith("dns=") } != "dns=reply") return null
        val ms = fields.singleOrNull { it.startsWith("dns_ms=") }?.substringAfter('=') ?: return null
        if (ms.any { it !in '0'..'9' }) return null
        // Rust reports whole milliseconds, so an explicit zero can mean a sub-ms reply.
        return ms.toIntOrNull()?.coerceAtLeast(1)
    }

    suspend fun measure(context: Context, link: ProbeLink, domain: String): Int? = withContext(Dispatchers.IO) {
        val name = MasqueSni.normalizeCustom(domain) ?: return@withContext null
        val app = context.applicationContext
        fun current(): Network {
            val physical = try {
                NetworkModeProbe.physical(app)
            } catch (_: RuntimeException) {
                null
            }
            if (physical == null || physical.second != link) throw SniChanged()
            return physical.first
        }

        current()
        val identity = WarpCredentialStore.loadMasqueIdentityJson(app) ?: throw SniIdentityMissing()
        val fields = try {
            JSONObject(identity)
        } catch (_: JSONException) {
            throw SniIdentityMissing()
        }
        fun field(key: String) = (fields.opt(key) as? String).orEmpty().trim()
        val key = field("private_key")
        val pin = field("endpoint_pub_key")
        val address = field("ipv4").substringBefore('/').trim()
        if (key.length !in 1..1024 || pin.length !in 1..4096 || address.isEmpty()) throw SniIdentityMissing()
        val keyBytes = key.encodeToByteArray()
        val pinBytes = pin.encodeToByteArray()
        try {
            val elapsed = withTimeoutOrNull(21_000L) {
                val attempts = H2ProbeAttempts()
                val hosts = MasqueEndpointSelector.H2_HOSTS.take(2)
                val start = SystemClock.elapsedRealtime()
                suspend fun tryHost(host: String): String {
                    currentCoroutineContext().ensureActive()
                    val network = current()
                    val result = endpoint(network, host) { fd ->
                        current()
                        VelaNative.probeWarpH2(fd, keyBytes, pinBytes, name, address)
                    }
                    currentCoroutineContext().ensureActive()
                    current()
                    if (result == "invalid_identity") throw SniIdentityMissing()
                    return result
                }
                for (host in hosts) {
                    val response = tryHost(host)
                    val stop = attempts.observe(response)
                    confirmedMs(response)?.let { return@withTimeoutOrNull it }
                    if (stop && !response.startsWith("connected ")) return@withTimeoutOrNull null
                }
                // LOCK-53 permits one fresh socket after two quick pin mismatches.
                if (!attempts.canRecheck(SystemClock.elapsedRealtime() - start)) return@withTimeoutOrNull null
                delay(1_000L)
                confirmedMs(tryHost(hosts.first()))
            }
            currentCoroutineContext().ensureActive()
            current()
            elapsed
        } finally {
            keyBytes.fill(0)
            pinBytes.fill(0)
        }
    }

    private suspend fun endpoint(network: Network, host: String, probe: (Int) -> String): String = try {
        Socket().use { socket ->
            suspendCancellableCoroutine { waiting ->
                // JNI duplicates the descriptor. Shutdown also interrupts reads on that duplicate.
                waiting.invokeOnCancellation {
                    runCatching { socket.shutdownInput() }
                    runCatching { socket.shutdownOutput() }
                    runCatching { socket.close() }
                }
                waiting.resumeWith(runCatching {
                    waiting.context.ensureActive()
                    if (!NetworkModeProbe.prepareTcpProbe(socket, network)) return@runCatching "socket_bind_failed"
                    socket.connect(InetSocketAddress(host, 443), 3_000)
                    ParcelFileDescriptor.fromSocket(socket).use { fd ->
                        waiting.context.ensureActive()
                        probe(fd.fd)
                    }
                })
            }
        }
    } catch (_: IOException) {
        "tcp_connect_failed"
    }
}
