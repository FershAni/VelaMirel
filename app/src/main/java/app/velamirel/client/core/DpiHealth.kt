package app.velamirel.client.core

import android.content.Context
import android.net.DnsResolver
import android.net.Network
import android.os.Build
import android.os.CancellationSignal
import android.os.SystemClock
import androidx.annotation.RequiresApi
import app.velamirel.client.vpn.PhysicalNetworkTracker
import app.velamirel.client.vpn.VelaVpnService
import app.velamirel.xraylab.checkHealthEch
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.coroutines.resume
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

internal enum class HealthTarget(val host: String, val path: String, val status: Int) {
    GSTATIC("connectivitycheck.gstatic.com", "/generate_204", 204),
    CLOUDFLARE("www.cloudflare.com", "/cdn-cgi/trace", 200),
    DEFO("test.defo.ie", "/", 200),
}

internal enum class HealthStage { DNS, TCP, TLS, HTTP, UNAVAILABLE }
internal enum class EchResult { ACCEPTED, REJECTED, TLS_ERROR, UNAVAILABLE, TIMEOUT, NO_CONFIG, DNS_ERROR, TCP_ERROR }

internal data class HealthRow(val target: HealthTarget, val failure: HealthStage?, val ms: Int, val tls13: Boolean)

internal data class HealthReport(
    val link: ProbeLink,
    val session: DiagnosticSession,
    val rows: List<HealthRow>,
    val ech: EchResult,
) {
    fun isFresh(current: ProbeLink?, currentSession: DiagnosticSession): Boolean =
        session.isDirectDpi() && link == current && session == currentSession

    // Whitelist fields. Never serialize the session, network handle, DNS reply or a server's response.
    fun safeText(traffic: TunTelemetrySnapshot? = null): String = buildString {
        appendLine("Vela Mirel / DPI / physical HTTPS / ${link.transport.name}")
        if (traffic?.running == true) {
            appendLine("DPI session flows=${traffic.dpiFlows} closedWithoutReply=${traffic.dpiZeroEof} dnsQueries=${traffic.dnsQueries}")
        }
        for (row in rows) {
            appendLine("${row.target.name} ${row.failure?.name ?: "OK"} ${row.ms}ms TLS13=${row.tls13}")
        }
        append("DEFO ECH=${ech.name}")
    }
}

private fun DiagnosticSession.isDirectDpi(): Boolean =
    running && mode == TunnelRoutingMode.DPI_ONLY && modeGeneration == appliedGeneration

/** A manual physical-network baseline. The app is excluded from its own TUN. */
internal object DpiHealth {
    private val inFlight = Mutex()

    suspend fun run(context: Context): HealthReport {
        if (!inFlight.tryLock()) throw ProbeUnavailable(changed = false)
        return try {
            sample(context)
        } finally {
            inFlight.unlock()
        }
    }

    private suspend fun sample(context: Context): HealthReport =
        withContext(Dispatchers.IO) {
            val session = VelaVpnService.diagnosticSession()
            if (!session.isDirectDpi()) throw ProbeUnavailable(changed = false)
            val (network, link) = NetworkModeProbe.physical(context) ?: throw ProbeUnavailable(changed = false)
            fun checkCurrent() {
                val snapshot = VelaVpnService.autopilotSnapshot()
                if (snapshot?.network != network || session != VelaVpnService.diagnosticSession() ||
                    PhysicalNetworkTracker.currentGeneration() != link.generation
                ) throw ProbeUnavailable(changed = true)
            }
            checkCurrent()
            // Three lookups and at most four sockets. ECH has its own connection, but reuses DEFO's address.
            val started = SystemClock.elapsedRealtime()
            val addresses = HealthTarget.entries.associateWith { async { resolve(network, it.host) } }
            val rows = HealthTarget.entries.map { target ->
                async { https(target, started, network, addresses.getValue(target), ::checkCurrent) }
            }
            val ech = async { ech(network, addresses.getValue(HealthTarget.DEFO), ::checkCurrent) }
            val report = HealthReport(link, session, rows.awaitAll(), ech.await())
            NetworkModeProbe.requireSameLink(link, NetworkModeProbe.physical(context)?.second)
            checkCurrent()
            report
        }

    // Android 7–9 have no cancellable per-network DNS API. Never queue old queries on repeated taps.
    private val legacyDns by lazy {
        ThreadPoolExecutor(0, 3, 5, TimeUnit.SECONDS, SynchronousQueue())
    }

    private suspend fun resolve(network: Network, host: String): InetAddress? = try {
        withTimeoutOrNull(2_500L) {
            if (Build.VERSION.SDK_INT >= 29) {
                query(network, host)
            } else {
                suspendCancellableCoroutine { waiting ->
                    legacyDns.execute {
                        if (waiting.isActive) waiting.resumeWith(runCatching { network.getByName(host) })
                    }
                }
            }
        }
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        null
    }

    @RequiresApi(29)
    private suspend fun query(network: Network, host: String): InetAddress? = suspendCancellableCoroutine { waiting ->
        val cancel = CancellationSignal()
        waiting.invokeOnCancellation { cancel.cancel() }
        DnsResolver.getInstance().query(
            network, host, DnsResolver.FLAG_EMPTY, Dispatchers.IO.asExecutor(), cancel,
            object : DnsResolver.Callback<List<InetAddress>> {
                override fun onAnswer(answer: List<InetAddress>, rcode: Int) {
                    waiting.resume(if (rcode == 0) answer.firstOrNull() else null)
                }

                override fun onError(error: DnsResolver.DnsException) = waiting.resume(null)
            },
        )
    }

    private suspend fun <T> connected(
        network: Network,
        address: InetAddress,
        checkCurrent: () -> Unit,
        exchange: (Socket) -> T,
    ): T? {
        currentCoroutineContext().ensureActive()
        checkCurrent()
        return Socket(Proxy.NO_PROXY).use { raw ->
            if (!NetworkModeProbe.prepareTcpProbe(raw, network)) return null
            suspendCancellableCoroutine { waiting ->
                waiting.invokeOnCancellation { runCatching { raw.close() } }
                waiting.resumeWith(runCatching {
                    waiting.context.ensureActive()
                    checkCurrent()
                    raw.connect(InetSocketAddress(address, 443), 2_200)
                    raw.soTimeout = 2_500
                    waiting.context.ensureActive()
                    checkCurrent()
                    exchange(raw)
                })
            }
        }
    }

    private suspend fun https(
        target: HealthTarget,
        started: Long,
        network: Network,
        address: Deferred<InetAddress?>,
        checkCurrent: () -> Unit,
    ): HealthRow {
        var stage = HealthStage.DNS
        var tls13 = false
        fun row(failure: HealthStage?) =
            HealthRow(target, failure, (SystemClock.elapsedRealtime() - started).toInt().coerceAtLeast(1), tls13)
        return try {
            val ip = address.await() ?: return row(HealthStage.DNS)
            stage = HealthStage.TCP
            withTimeoutOrNull(6_000L) {
                connected(network, ip, checkCurrent) { raw ->
                    stage = HealthStage.TLS
                    val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                    (factory.createSocket(raw, target.host, 443, true) as SSLSocket).use { tls ->
                        tls.soTimeout = 2_500
                        tls.sslParameters = tls.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                        if (tls.sslParameters.endpointIdentificationAlgorithm != "HTTPS") return@use row(HealthStage.TLS)
                        tls.startHandshake()
                        if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(target.host, tls.session)) {
                            return@use row(HealthStage.TLS)
                        }
                        tls13 = tls.session.protocol == "TLSv1.3"
                        stage = HealthStage.HTTP
                        val request = "GET ${target.path} HTTP/1.1\r\nHost: ${target.host}\r\nConnection: close\r\n\r\n"
                        tls.outputStream.write(request.toByteArray(Charsets.US_ASCII))
                        tls.outputStream.flush()
                        row(if (matchesStatus(tls.inputStream, target.status)) null else HealthStage.HTTP)
                    }
                } ?: row(HealthStage.UNAVAILABLE)
            } ?: row(stage)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (changed: ProbeUnavailable) {
            throw changed
        } catch (_: Exception) {
            row(stage)
        }
    }

    // No redirects, headers or body in the report. In particular /cdn-cgi/trace may contain the user's IP.
    internal fun matchesStatus(input: InputStream, expected: Int): Boolean {
        val line = ByteArray(512)
        for (i in line.indices) {
            val next = input.read()
            if (next < 0) return false
            if (next == 13) {
                if (input.read() != 10) return false
                val status = String(line, 0, i, Charsets.US_ASCII)
                return status.startsWith("HTTP/1.1 $expected ") || status.startsWith("HTTP/1.0 $expected ")
            }
            if (next !in 32..126) return false
            line[i] = next.toByte()
        }
        return false
    }

    private suspend fun ech(
        network: Network,
        address: Deferred<InetAddress?>,
        checkCurrent: () -> Unit,
    ): EchResult {
        val config = try {
            HealthDns.echConfig(network) ?: return EchResult.NO_CONFIG
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: UnsupportedOperationException) {
            return EchResult.UNAVAILABLE
        } catch (_: SocketTimeoutException) {
            return EchResult.TIMEOUT
        } catch (_: Exception) {
            return EchResult.DNS_ERROR
        }
        val ip = address.await() ?: return EchResult.DNS_ERROR
        var failure = EchResult.TCP_ERROR
        return try {
            withTimeoutOrNull(6_000L) {
                connected(network, ip, checkCurrent) { raw ->
                    failure = EchResult.TLS_ERROR
                    echResult(checkHealthEch(raw, config))
                } ?: EchResult.UNAVAILABLE
            } ?: EchResult.TIMEOUT
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (changed: ProbeUnavailable) {
            throw changed
        } catch (_: SocketTimeoutException) {
            EchResult.TIMEOUT
        } catch (_: Exception) {
            failure
        }
    }

    internal fun echResult(code: Int): EchResult = when (code) {
        1 -> EchResult.ACCEPTED
        2 -> EchResult.REJECTED
        3 -> EchResult.TLS_ERROR
        5 -> EchResult.TIMEOUT
        else -> EchResult.UNAVAILABLE
    }
}
