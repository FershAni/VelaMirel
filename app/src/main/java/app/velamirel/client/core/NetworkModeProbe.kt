package app.velamirel.client.core

import android.content.Context
import app.velamirel.client.autopilot.VelaAutopilotController
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.vpn.VelaVpnService
import app.velamirel.client.warp.VelaWarpController
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class ProbeChannelStatus(
    val ok: Boolean,
    val rttMs: Int,
    val detail: String = "",
)

data class NetworkTestReport(
    val isMobile: Boolean,
    val dpi: ProbeChannelStatus,
    val awg: ProbeChannelStatus,
    val masque: ProbeChannelStatus,
    val recommendedMode: TunnelRoutingMode?,
    val reasonKey: String,
)

/**
 * 1-tap parallel network probe across DPI (YouTube), WARP AWG (Noise IKpsk2 UDP),
 * and WARP MASQUE (protected TLS 443 endpoint reachability).
 */
object NetworkModeProbe {
    private const val DEFAULT_FAST_DPI_ARGS =
        "-d 1 -s 1+s -s 3+s -s 0+sm -s 0+se -At,r,s -r 1+s -s 0+sm -s 0+se"
    private val MASQUE_H3_ENDPOINTS = listOf(
        "162.159.198.1" to 443,
        "162.159.198.2" to 443,
    )
    private val MASQUE_H2_ENDPOINTS = listOf(
        "162.159.198.1" to 443,
        "162.159.198.1" to 8443,
    )

    internal fun isValidQuicVersionNegotiationReply(buf: ByteArray, len: Int): Boolean {
        if (len < 7) return false
        val longHeader = (buf[0].toInt() and 0x80) != 0
        val zeroVersion = buf[1] == 0.toByte() &&
            buf[2] == 0.toByte() &&
            buf[3] == 0.toByte() &&
            buf[4] == 0.toByte()
        return longHeader && zeroVersion
    }

    fun recommend(
        dpiOk: Boolean,
        dpiRttMs: Int,
        awgOk: Boolean,
        awgRttMs: Int,
        masqueOk: Boolean,
        masqueRttMs: Int,
        runetOk: Boolean = false,
    ): Pair<TunnelRoutingMode?, String> = when {
        dpiOk && awgOk -> TunnelRoutingMode.HYBRID_WARP_SPLIT to "dpi_and_awg"
        dpiOk && !awgOk && masqueOk -> TunnelRoutingMode.DPI_ONLY to "dpi_fast_masque_backup"
        dpiOk && !awgOk && !masqueOk -> TunnelRoutingMode.DPI_ONLY to "dpi_only"
        !dpiOk && awgOk -> TunnelRoutingMode.FULL_WARP_AWG to "awg_only"
        !dpiOk && !awgOk && masqueOk -> TunnelRoutingMode.FULL_WARP_MASQUE to "masque_only"
        runetOk -> null to "regional_whitelist"
        else -> null to "all_blocked"
    }

    suspend fun runParallelTest(
        context: Context,
        tuning: VelaTuningSettings,
    ): NetworkTestReport = withContext(Dispatchers.IO) {
        val appCtx = context.applicationContext
        val vpnRunning = VelaVpnService.isRunning.value
        val isMobile = if (vpnRunning) {
            VelaVpnService.currentNetworkContext().first
        } else {
            VelaDpiProxyController.isCellularActive(appCtx)
        }
        coroutineScope {
            val dpiJob = async { probeDpiYouTube(tuning, isMobile) }
            val awgJob = async { probeAwgUdp(appCtx, tuning) }
            val masqueJob = async { probeMasque(tuning) }

            val dpi = dpiJob.await()
            val awg = awgJob.await()
            val masque = masqueJob.await()
            val runetOk = if (!dpi.ok && !awg.ok && !masque.ok) probeRunetControl() else false
            val (recommended, reason) = recommend(
                dpiOk = dpi.ok,
                dpiRttMs = dpi.rttMs,
                awgOk = awg.ok,
                awgRttMs = awg.rttMs,
                masqueOk = masque.ok,
                masqueRttMs = masque.rttMs,
                runetOk = runetOk,
            )
            NetworkTestReport(
                isMobile = isMobile,
                dpi = dpi,
                awg = awg,
                masque = masque,
                recommendedMode = recommended,
                reasonKey = reason,
            )
        }
    }

    private fun probeRunetControl(): Boolean {
        for ((host, port) in listOf("ya.ru" to 443, "vk.com" to 443)) {
            val raw = Socket()
            try {
                VelaVpnService.protectSocketIfRunning(raw)
                raw.connect(InetSocketAddress(host, port), 1_600)
                return true
            } catch (_: Exception) {
                // Try secondary RuNet control host.
            } finally {
                runCatching { raw.close() }
            }
        }
        return false
    }

    internal fun resolveDpiProbeArgs(
        manualActive: Boolean,
        manualArgs: String,
        autopilotArgs: String,
    ): String = when {
        manualActive && manualArgs.isNotBlank() -> manualArgs.trim()
        autopilotArgs.isNotBlank() -> autopilotArgs.trim()
        else -> DEFAULT_FAST_DPI_ARGS
    }

    internal fun selectBestDpiRttMs(res: CustomStrategyProbeResult): Int {
        val domainMin = res.domains
            .filter { it.ok && it.rttMs > 0 }
            .minOfOrNull { it.rttMs }
        return domainMin
            ?: res.handshakeMs.takeIf { it > 0 }
            ?: res.totalMs.toInt().coerceAtLeast(0)
    }

    private fun probeDpiYouTube(tuning: VelaTuningSettings, isMobile: Boolean): ProbeChannelStatus {
        val manualActive = VelaDpiProxyController.isManualCustomStrategyActive(tuning, isMobile)
        val autopilotArgs = VelaAutopilotController.state.value.snapshot?.synthesizedArgs.orEmpty()
        val args = resolveDpiProbeArgs(
            manualActive = manualActive,
            manualArgs = VelaDpiProxyController.effectiveCustomArgs(tuning, isMobile),
            autopilotArgs = autopilotArgs,
        )
        val res = runCatching {
            VelaNative.probeCustomDpiStrategy(
                args = args,
                isMobile = isMobile,
                timeoutMs = 4_800,
                domains = listOf("www.youtube.com", "i.ytimg.com"),
            )
        }.getOrNull() ?: return ProbeChannelStatus(ok = false, rttMs = 0, detail = "probe_error")

        val ok = res.ok || res.domainsPassed > 0
        val rtt = selectBestDpiRttMs(res)
        val detail = if (ok) {
            "${res.domainsPassed}/${res.domainsTotal.coerceAtLeast(1)}"
        } else {
            res.error.ifBlank { "blocked" }
        }
        return ProbeChannelStatus(ok = ok, rttMs = rtt, detail = detail)
    }

    private suspend fun probeAwgUdp(
        appCtx: Context,
        tuning: VelaTuningSettings,
    ): ProbeChannelStatus {
        val activeCustomAwg = if (tuning.customAwgConfigEnabled) {
            VelaWarpController.loadCustomAwgProfile(appCtx)
        } else {
            null
        }
        val identity = if (activeCustomAwg != null) {
            null
        } else {
            VelaWarpController.ensureAwgIdentity(appCtx)
                ?: return ProbeChannelStatus(ok = false, rttMs = 0, detail = "no_identity")
        }
        val endpoint = when {
            tuning.warpEndpointPreset == "custom" && tuning.customWarpEndpoint.isNotBlank() ->
                tuning.customWarpEndpoint
            tuning.warpEndpointPreset != "auto" && tuning.warpEndpointPreset != "custom" ->
                tuning.warpEndpointPreset
            else -> ""
        }
        val payload = VelaWarpController.buildTunWarpPayload(
            mode = TunnelRoutingMode.FULL_WARP_AWG,
            identity = identity,
            networkKey = "net_test",
            screenOn = true,
            customEndpoint = endpoint,
            awgJunkPreset = tuning.awgJunkPreset,
            awgI1Preset = tuning.awgI1Preset,
            disableI1Decoy = tuning.awgI1Preset == "off",
            ipv4Only = tuning.warpIpv4Only || tuning.ipStackMode == "ipv4_only",
            customProfile = activeCustomAwg,
            customFallbackCfEndpoints = tuning.customAwgFallbackCfEndpoints,
        )
        val res = VelaNative.probeAwgHandshake(payload, timeoutMs = 4_200)
        return ProbeChannelStatus(
            ok = res.ok,
            rttMs = res.rttMs,
            detail = if (res.ok) res.endpoint else res.error.ifBlank { "udp_blocked" },
        )
    }

    private suspend fun probeMasque(
        tuning: VelaTuningSettings,
    ): ProbeChannelStatus = coroutineScope {
        val sniHost = tuning.masqueSni.ifBlank { "consumer-masque.cloudflareclient.com" }
        val results = Channel<ProbeChannelStatus>(capacity = 4)
        val jobs = buildList {
            for ((host, port) in MASQUE_H3_ENDPOINTS) {
                add(launch(Dispatchers.IO) { results.trySend(probeMasqueQuicH3(host, port)) })
            }
            for ((host, port) in MASQUE_H2_ENDPOINTS) {
                add(launch(Dispatchers.IO) { results.trySend(probeMasqueTlsH2(host, port, sniHost)) })
            }
        }
        var lastErr = "timeout"
        repeat(jobs.size) {
            val res = results.receive()
            if (res.ok) {
                jobs.forEach { it.cancel() }
                return@coroutineScope res
            }
            if (res.detail.isNotBlank()) {
                lastErr = res.detail
            }
        }
        ProbeChannelStatus(ok = false, rttMs = 0, detail = lastErr)
    }

    private fun probeMasqueQuicH3(host: String, port: Int): ProbeChannelStatus {
        var sock: DatagramSocket? = null
        return try {
            val udp = DatagramSocket()
            sock = udp
            VelaVpnService.protectDatagramIfRunning(udp)
            udp.soTimeout = 2_200
            val addr = InetAddress.getByName(host)
            val pkt = ByteArray(1200)
            pkt[0] = 0xC0.toByte()
            pkt[1] = 0x0A
            pkt[2] = 0x0A
            pkt[3] = 0x0A
            pkt[4] = 0x0A
            pkt[5] = 8
            pkt[14] = 8
            val startedMs = System.nanoTime() / 1_000_000L
            udp.send(DatagramPacket(pkt, pkt.size, addr, port))
            val rxBuf = ByteArray(2048)
            val rx = DatagramPacket(rxBuf, rxBuf.size)
            udp.receive(rx)
            if (isValidQuicVersionNegotiationReply(rxBuf, rx.length)) {
                val elapsed = ((System.nanoTime() / 1_000_000L) - startedMs).coerceAtLeast(1L).toInt()
                ProbeChannelStatus(ok = true, rttMs = elapsed, detail = "H3")
            } else {
                ProbeChannelStatus(ok = false, rttMs = 0, detail = "blocked")
            }
        } catch (_: SocketTimeoutException) {
            ProbeChannelStatus(ok = false, rttMs = 0, detail = "timeout")
        } catch (_: Exception) {
            ProbeChannelStatus(ok = false, rttMs = 0, detail = "unreachable")
        } finally {
            runCatching { sock?.close() }
        }
    }

    private fun probeMasqueTlsH2(host: String, port: Int, sniHost: String): ProbeChannelStatus {
        val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val startedMs = System.nanoTime() / 1_000_000L
        val raw = Socket()
        return try {
            VelaVpnService.protectSocketIfRunning(raw)
            raw.connect(InetSocketAddress(host, port), 2_200)
            raw.soTimeout = 2_400
            val ssl = sslFactory.createSocket(raw, host, port, true) as SSLSocket
            ssl.use { sock ->
                val params = sock.sslParameters
                params.serverNames = listOf(SNIHostName(sniHost))
                sock.sslParameters = params
                sock.startHandshake()
            }
            val elapsed = ((System.nanoTime() / 1_000_000L) - startedMs).coerceAtLeast(1L).toInt()
            ProbeChannelStatus(ok = true, rttMs = elapsed, detail = "H2")
        } catch (_: SocketTimeoutException) {
            runCatching { raw.close() }
            ProbeChannelStatus(ok = false, rttMs = 0, detail = "timeout")
        } catch (_: Exception) {
            runCatching { raw.close() }
            ProbeChannelStatus(ok = false, rttMs = 0, detail = "unreachable")
        }
    }
}
