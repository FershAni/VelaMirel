package app.velamirel.client.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.SystemClock
import app.velamirel.client.vpn.PhysicalNetworkTracker
import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.autopilot.VelaAutopilotController
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.vpn.VelaVpnService
import app.velamirel.client.vpn.usesAwgProfileInMode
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
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext

data class YoutubeCdnChecks(val passed: Int, val total: Int)

/** Only completed service checks are evidence. No host names are passed to history. */
data class YoutubeProbeOutcomes(val site: Boolean?, val previews: Boolean?, val video: Boolean?)

data class ProbeChannelStatus(
    val ok: Boolean,
    val rttMs: Int,
    val detail: String = "",
    val handshakeOnly: Boolean = false,
    val domainsPassed: Int? = null,
    val youtubeCdn: YoutubeCdnChecks? = null,
    val h2Attempts: Int = 0,
    val rejectedPins: Int = 0,
    val youtubeOutcomes: YoutubeProbeOutcomes? = null,
) {
    // Only the AWG channel uses this outcome. Local configuration and bridge errors
    // do not measure a network failure and must not penalize this provider.
    internal val awgHandshakeResult: Boolean?
        get() = when {
            ok -> true
            detail == "udp_timeout" || detail == "udp_no_reply" || detail == "udp_blocked" ||
                detail == "timeout" || detail.isEmpty() -> false
            else -> null
        }

    val partialDomainResponse: Boolean
        get() = !ok && ((domainsPassed ?: 0) > 0 || (youtubeCdn?.passed ?: 0) > 0)
}

internal fun awgProbeStatus(result: VelaNative.AwgHandshakeProbeResult): ProbeChannelStatus =
    ProbeChannelStatus(
        ok = result.ok,
        rttMs = result.rttMs,
        detail = if (result.ok) result.endpoint else result.error.ifBlank { "udp_blocked" },
        handshakeOnly = true,
    )

enum class ProbeTransport { WIFI, MOBILE, ETHERNET, OTHER }
data class ProbeLink(val handle: Long, val generation: Long, val transport: ProbeTransport) {
    val networkKey: String?
        get() = when (transport) {
            // PhysicalNetworkTracker uses this legacy non-cellular key for both transports.
            // The handle still distinguishes simultaneously connected Wi-Fi and Ethernet.
            ProbeTransport.WIFI, ProbeTransport.ETHERNET -> "wifi_$handle"
            ProbeTransport.MOBILE -> "cell_$handle"
            ProbeTransport.OTHER -> null
        }

    // The probe samples the global clock. An individual VPN tracker may have received
    // the same transition before the standalone SOCKS tracker incremented that clock.
    internal fun matchesVpnNetwork(vpnHandle: Long?, vpnKey: String, sharedGeneration: Long): Boolean =
        handle > 0 && handle == vpnHandle && networkKey == vpnKey && generation == sharedGeneration
}

// The store scopes live keys by boot and owner. Never match wifi_1 against wifi_10.
private val storeSuffix = Regex("_b[0-9]+_(vpn|standalone)")

internal fun AutopilotUiState.forNetwork(key: String?): AutopilotUiState {
    val savedKey = snapshot.networkKey
    val matches = !key.isNullOrBlank() && key != "default" && savedKey.startsWith(key) &&
        (savedKey == key || storeSuffix.matches(savedKey.substring(key.length)))
    return if (matches) this else copy(snapshot = AutopilotStatusSnapshot())
}

internal fun AutopilotUiState.liveProbeArgs(link: ProbeLink, vpn: Boolean, socks: Boolean): String {
    if (!enabled || snapshot.state != "active" || !(vpn || socks)) return ""
    val current = forNetwork(link.networkKey).snapshot
    val owner = if (vpn) "_vpn" else "_standalone"
    return if (current.networkKey == link.networkKey || current.networkKey.endsWith(owner)) {
        current.synthesizedArgs
    } else ""
}

internal data class DpiProbeSettings(val link: ProbeLink, val args: String)
class ProbeUnavailable(val changed: Boolean) : Exception()

data class NetworkTestReport(
    val link: ProbeLink,
    val dpi: ProbeChannelStatus,
    val awg: ProbeChannelStatus,
    val quic: ProbeChannelStatus,
    val http2: ProbeChannelStatus,
    val recommendedMode: TunnelRoutingMode?,
    val reasonKey: String,
    val diagnostics: ProtocolDiagnostics? = null,
    val diagnosticStamp: DiagnosticStamp? = null,
    val telegram: TelegramDiagnostics? = null,
    val awgTraffic: AwgTrafficState = AwgTrafficState.NOT_ACTIVE,
)

/**
 * 1-tap parallel network probe across DPI (YouTube), WARP AWG (Noise IKpsk2 UDP),
 * and WARP MASQUE (protected TLS 443 endpoint reachability).
 */
object NetworkModeProbe {
    private val YOUTUBE_DOMAINS = listOf("www.youtube.com", "i.ytimg.com")
    private const val QUIC_REPLY_TIMEOUT_MS = 2_200L
    private const val DEFAULT_FAST_DPI_ARGS =
        "-r1+s -r1+sm -s0+s -s0+sm -s0+se -At,r,s -r1+sm -d1 -s0+sm -s3+s -At,r,s -r1+s -r1+sm --mss 216 -d1 -s0+sm"
    internal val MASQUE_H3_ENDPOINTS = MasqueEndpointSelector.H3_HOSTS.map { it to 443 }
    internal val MASQUE_H2_ENDPOINTS = listOf(
        "162.159.198.1" to 443,
        "162.159.198.1" to 8443,
    )

    internal fun isValidQuicVersionNegotiationReply(buf: ByteArray, len: Int, request: ByteArray? = null): Boolean {
        if (len !in 11..buf.size || buf[0].toInt() and 0x80 == 0 || (1..4).any { buf[it].toInt() != 0 }) return false
        val dcid = buf[5].toInt() and 255
        if (6 + dcid >= len) return false
        val scid = buf[6 + dcid].toInt() and 255
        val versions = 7 + dcid + scid
        if (versions >= len || (len - versions) % 4 != 0) return false
        if (request != null) {
            // The server must echo our two eight-byte identifiers in reverse order.
            if (request.size < 23 || dcid != 8 || scid != 8) return false
            if ((0..7).any { buf[6 + it] != request[15 + it] || buf[15 + it] != request[6 + it] }) return false
        }
        for (i in versions until len step 4) {
            if ((0..3).all { buf[i + it].toInt() == 0 } || (0..3).all { buf[i + it].toInt() == 10 }) return false
        }
        return true
    }

    internal fun physical(context: Context): Pair<Network, ProbeLink>? {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return null
        val net = PhysicalNetworkTracker.findBestPhysicalNetwork(cm) ?: return null
        val caps = cm.getNetworkCapabilities(net) ?: return null
        return net to ProbeLink(net.networkHandle, PhysicalNetworkTracker.currentGeneration(), transportOf(caps))
    }

    internal fun transportOf(caps: NetworkCapabilities): ProbeTransport = when {
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> ProbeTransport.MOBILE
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> ProbeTransport.ETHERNET
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> ProbeTransport.WIFI
        else -> ProbeTransport.OTHER
    }

    // Only the built-in server can be checked by the isolated H2 probe.
    internal fun effectiveSni(context: Context, tuning: VelaTuningSettings, transport: ProbeTransport): String {
        if (tuning.masqueSni.isNotEmpty() || tuning.masqueEndpoint.isNotEmpty()) return tuning.masqueSni
        if (transport != ProbeTransport.WIFI && transport != ProbeTransport.MOBILE) return ""
        return SniStore.read(context).effective(tuning.masqueSni, transport == ProbeTransport.MOBILE)
    }

    internal suspend fun currentLink(context: Context): ProbeLink? = withContext(Dispatchers.IO) {
        physical(context)?.second
    }

    internal fun requireSameLink(before: ProbeLink, after: ProbeLink?) {
        if (before != after) throw ProbeUnavailable(changed = true)
    }

    private fun validate(context: Context, link: ProbeLink, stamp: DiagnosticStamp) {
        val (network, current) = physical(context) ?: throw ProbeUnavailable(changed = false)
        requireSameLink(link, current)
        if (stamp.provider.key != DiagnosticProvider.resolve(context, network, current).key ||
            stamp.session != VelaVpnService.diagnosticSession() || stamp.epoch != ProtocolHistory.epoch
        ) throw ProbeUnavailable(changed = true)
        // The autopilot can replace its active profile without a physical handover.
        val tuning = VelaSettingsStore.state.value
        stamp.requireOptions(tuning, prepareDpiProbe(tuning, current).args)
    }

    internal suspend fun requireFreshDiagnostics(context: Context, report: NetworkTestReport) {
        val stamp = report.diagnosticStamp ?: return
        withContext(Dispatchers.IO) { validate(context, report.link, stamp) }
    }

    internal fun http2Status(tls: ProbeChannelStatus, auth: String?): ProbeChannelStatus {
        val fields = auth?.trim()?.split(' ') ?: return tls
        val status = classifyH2(tls, fields)
        fun count(prefix: String) = fields.firstOrNull { it.startsWith(prefix) }
            ?.removePrefix(prefix)?.toIntOrNull()?.coerceIn(0, 100) ?: 0
        val tries = count("attempts=")
        return status.copy(h2Attempts = tries, rejectedPins = count("pins_rejected=").coerceAtMost(tries))
    }

    private fun classifyH2(tls: ProbeChannelStatus, fields: List<String>): ProbeChannelStatus {
        // A separate TLS socket cannot turn a failed WARP probe into a successful login.
        when (val status = fields.first()) {
            "network_changed" -> throw ProbeUnavailable(changed = true)
            "probe_unavailable" -> return tls
            "server_pin_mismatch" -> return ProbeChannelStatus(false, 0, "warp_pin_mismatch")
            "identity_missing", "invalid_identity", "client_auth_missing", "connect_access_denied",
            "server_cert_rejected", "access_denied" -> return ProbeChannelStatus(false, 0, "warp_auth_failed")
            "tcp_connect_failed" -> return ProbeChannelStatus(false, 0, "unreachable")
            "connected" -> Unit
            else -> {
                val timedOut = "timeout" in status || "timed_out" in status
                return ProbeChannelStatus(false, 0, if (timedOut) "timeout" else "probe_error")
            }
        }
        // The native probe and the platform TLS check use different connections.
        if ("dns=reply" !in fields) return ProbeChannelStatus(true, 0, "warp_connected")
        val dnsMs = fields.firstOrNull { it.startsWith("dns_ms=") }
            ?.substringAfter('=')?.toIntOrNull()?.takeIf { it > 0 } ?: 0
        return ProbeChannelStatus(true, dnsMs, "warp_dns_reply")
    }

    private fun rejectedIdentity(http2: ProbeChannelStatus): Boolean =
        http2.detail == "warp_pin_mismatch" || http2.detail == "warp_auth_failed"

    // A QUIC version reply neither verifies WARP credentials nor overrides a rejected identity.
    internal fun masqueTransport(quic: ProbeChannelStatus, http2: ProbeChannelStatus): String? = when {
        rejectedIdentity(http2) -> null
        http2.ok && (http2.detail == "warp_connected" || http2.detail == "warp_dns_reply") -> "http2"
        quic.ok -> "auto"
        http2.ok -> "http2"
        else -> null
    }

    internal fun setupFailure(awg: ProbeChannelStatus, http2: ProbeChannelStatus): String? = when {
        rejectedIdentity(http2) -> http2.detail
        awg.detail == "no_profile" || awg.detail == "no_identity" -> awg.detail
        else -> null
    }

    internal suspend fun channelResult(probe: suspend () -> ProbeChannelStatus): ProbeChannelStatus = try {
        probe()
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        ProbeChannelStatus(false, 0, "probe_error")
    }

    // A handshake cannot override unanswered traffic on this exact network and profile.
    internal fun routeEvidence(
        dpi: ProbeChannelStatus, awg: ProbeChannelStatus, h2: ProbeChannelStatus, traffic: AwgTrafficState,
    ): RouteEvidence {
        val stalled = traffic == AwgTrafficState.NO_RX || traffic == AwgTrafficState.STALLED
        val received = traffic == AwgTrafficState.TCP_DATA || traffic == AwgTrafficState.DATA_AFTER_STALL
        // A separate handshake can time out while this same profile is still delivering TCP.
        val holdReason = if (received && awg.awgHandshakeResult == false) {
            setupFailure(awg, h2) ?: "live_awg"
        } else null
        val verifiedH2 = h2.ok && h2.detail == "warp_dns_reply"
        val preferH2 = holdReason == null && verifiedH2 && !(awg.ok && received) &&
            (stalled || !dpi.ok || (dpi.youtubeCdn?.passed ?: 0) == 0)
        return RouteEvidence(awg.ok && !stalled && !preferH2, stalled, preferH2, holdReason)
    }

    internal data class RouteEvidence(
        val allowAwg: Boolean, val stalled: Boolean, val preferH2: Boolean, val holdReason: String?,
    )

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

    internal fun networkRecommendation(
        dpi: ProbeChannelStatus,
        awg: ProbeChannelStatus,
        http2: ProbeChannelStatus,
        masque: ProbeChannelStatus?,
        traffic: AwgTrafficState,
        runetOk: Boolean,
    ): Pair<TunnelRoutingMode?, String> {
        val evidence = routeEvidence(dpi, awg, http2, traffic)
        evidence.holdReason?.let { return null to it }
        val (recommended, reason) = recommend(
            dpiOk = dpi.ok && !evidence.preferH2,
            dpiRttMs = dpi.rttMs,
            awgOk = evidence.allowAwg,
            awgRttMs = awg.rttMs,
            masqueOk = masque != null,
            masqueRttMs = masque?.rttMs ?: 0,
            runetOk = runetOk,
        )
        val failure = setupFailure(awg, http2)
        return recommended to when {
            recommended != null -> reason
            failure != null -> failure
            evidence.stalled -> "awg_stalled"
            dpi.partialDomainResponse -> "partial"
            else -> reason
        }
    }

    internal suspend fun runParallelTest(
        context: Context,
        tuning: VelaTuningSettings,
        prepared: DpiProbeSettings? = null,
    ): NetworkTestReport = withContext(Dispatchers.IO) {
        val appCtx = context.applicationContext
        val (network, link) = physical(appCtx) ?: throw ProbeUnavailable(changed = false)
        val dpiSettings = prepared ?: prepareDpiProbe(tuning, link)
        requireSameLink(dpiSettings.link, link)
        // Auto-setup has its own lifecycle. Only explicit tests contribute to the displayed history.
        val stamp = DiagnosticStamp(
            DiagnosticProvider.resolve(appCtx, network, link), VelaVpnService.diagnosticSession(),
            ProtocolHistory.epoch, ProtocolHistory.options(tuning, dpiSettings.args),
        )
        val vpnRunning = stamp.session.running
        val selected = effectiveSni(appCtx, tuning, link.transport)
        val sni = selected.ifBlank { "consumer-masque.cloudflareclient.com" }
        val selector = MasqueEndpointSelector.forSni(selected)
        val epoch = selector.epoch
        coroutineScope {
            val telegramStart = TelegramDiagnostics.sample(stamp.session)
            val dpiJob = async { channelResult { probeDpiYouTube(dpiSettings) } }
            val awgJob = async { channelResult { probeAwgUdp(appCtx, tuning, link) } }
            val manual = tuning.masqueEndpoint.takeIf { it.isNotEmpty() }?.let { listOf(it to 443) }
            val quicJob = async {
                measureEndpoints(manual ?: MASQUE_H3_ENDPOINTS) { host, port -> probeMasqueQuicH3(host, port, network) }
            }
            val tlsJob = async {
                bestEndpoint(measureEndpoints(manual ?: MASQUE_H2_ENDPOINTS) { host, port ->
                    probeMasqueTlsH2(host, port, sni, network)
                })
            }
            var verifiedHost: String? = null
            val warpIdentityJob = if (vpnRunning && link.networkKey != null) async {
                val result = try {
                    VelaVpnService.probeWarpH2OnNetwork(link) { verifiedHost = it }
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: SocketTimeoutException) {
                    "timeout"
                } catch (_: Exception) {
                    "probe_error"
                }
                VelaNative.appendHostLog("warp_h2_auth", "result=$result")
                result
            } else null

            val dpi = dpiJob.await()
            val awg = awgJob.await()
            val quicResults = quicJob.await()
            val quic = bestEndpoint(quicResults)
            val auth = warpIdentityJob?.await()
            val http2 = http2Status(tlsJob.await(), auth)
            val masque = when (masqueTransport(quic, http2)) {
                "auto" -> quic
                "http2" -> http2
                else -> null
            }
            val partial = dpi.partialDomainResponse
            val failure = setupFailure(awg, http2)
            fun checkPhysicalLink() {
                val current = physical(appCtx)?.second ?: throw ProbeUnavailable(changed = false)
                requireSameLink(link, current)
            }
            checkPhysicalLink()
            val runetOk = failure == null && !partial && !dpi.ok && !awg.ok && masque == null && probeRunetControl(network)
            checkPhysicalLink()
            validate(appCtx, link, stamp)
            ensureActive()
            val key = link.networkKey
            if (key != null && tuning.masqueEndpoint.isEmpty()) {
                for ((host, status) in quicResults) {
                    selector.recordProbe(key, "http3", host, status.rttMs, status.ok, epoch)
                }
                // TLS alone, an authenticated session without DNS, or a different port is insufficient.
                if (warpIdentityJob != null) {
                    val authenticated = verifiedHost?.takeIf { http2.detail == "warp_dns_reply" }
                    selector.recordH2Result(key, authenticated, http2.rttMs, epoch)
                }
            }
            val session = stamp.session
            val applied = session.applied
            val observation = when {
                !session.usesAwg || session.mode == null ||
                    !usesAwgProfileInMode(session.mode, tuning.targetWarpSplitEnabled) ->
                    AwgObservation(AwgTrafficState.NOT_ACTIVE)
                applied == null || applied.scope != ProtocolHistory.awgScope(tuning) ->
                    AwgObservation(AwgTrafficState.NO_DATA)
                else -> {
                    val ageLimit = SystemClock.uptimeMillis() - applied.sinceUptimeMs
                    AwgObservation.read(link, session, VelaNative.getTunTelemetry(), ageLimit)
                }
            }
            val (recommended, reason) = networkRecommendation(dpi, awg, http2, masque, observation.state, runetOk)
            val telegram = TelegramDiagnostics.compare(
                telegramStart, TelegramDiagnostics.sample(stamp.session), stamp.session, link, tuning,
            )
            val report = NetworkTestReport(
                link = link,
                dpi = dpi,
                awg = awg,
                quic = quic,
                http2 = http2,
                diagnosticStamp = stamp,
                telegram = telegram,
                awgTraffic = observation.state,
                recommendedMode = recommended,
                reasonKey = reason,
            )
            validate(appCtx, link, stamp)
            ensureActive()
            VelaNative.appendHostLog("telegram_test", telegram.logSummary(link.transport))
            if (prepared != null) return@coroutineScope report
            val h2Dns = auth != null && auth.trim().substringBefore(' ') != "probe_unavailable"
            val summary = ProtocolHistory.record(appCtx, stamp, tuning, dpiSettings.args, report, h2Dns, observation, selected)
            VelaNative.appendHostLog(
                "net_test",
                "protocols scope=${if (summary.persistent) "provider" else "connection"} link=${link.transport}" +
                    " profile=${if (summary.customAwg) "custom" else "builtin"} dpi=${summary.dpi.score()}" +
                    " yt_site=${summary.youtubeSite.score()} yt_previews=${summary.youtubePreviews.score()}" +
                    " yt_video=${summary.youtubeVideo.score()}" +
                    " awg_handshake=${summary.awg.score()} awg_tcp=${summary.awgTraffic} issues=${summary.issueCount}" +
                    " quic=${summary.quic.score()} h2_dns=$h2Dns h2=${summary.http2.score()} advice=${summary.advice}",
            )
            report.copy(diagnostics = summary)
        }
    }

    // Socket() can defer creating its descriptor until first use. A wildcard local bind
    // creates it without sending a packet. Never connect if protection or routing fails.
    internal fun prepareTcpProbe(
        socket: Socket,
        protect: (Socket) -> Boolean,
        bindNetwork: (Socket) -> Unit,
    ): Boolean {
        require(!socket.isConnected && !socket.isClosed)
        if (!socket.isBound) socket.bind(null)
        if (!protect(socket)) return false
        bindNetwork(socket)
        return true
    }

    internal fun prepareTcpProbe(socket: Socket, network: Network): Boolean {
        return try {
            val ready = prepareTcpProbe(socket, { VelaVpnService.protectSocketIfRunning(it) }, network::bindSocket)
            if (!ready) VelaNative.appendHostLog("net_probe", "tcp_prepare=protect_failed")
            ready
        } catch (failure: Exception) {
            VelaNative.appendHostLog("net_probe", "tcp_prepare=failed reason=${failure.javaClass.simpleName}")
            false
        }
    }

    internal fun probeRunetControl(network: Network): Boolean {
        for ((host, port) in listOf("ya.ru" to 443, "vk.com" to 443)) {
            val raw = Socket()
            try {
                if (!prepareTcpProbe(raw, network)) continue
                val target = network.getByName(host)
                raw.connect(InetSocketAddress(target, port), 1_600)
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

    private fun bestDomainRtt(res: CustomStrategyProbeResult): Int? =
        res.domains.asSequence().filter { it.ok && it.rttMs > 0 }.minOfOrNull { it.rttMs }

    internal fun selectBestDpiRttMs(
        res: CustomStrategyProbeResult,
        domainMin: Int? = bestDomainRtt(res),
    ): Int = domainMin ?: res.handshakeMs.takeIf { it > 0 }
        ?: res.totalMs.coerceIn(0L, Int.MAX_VALUE.toLong()).toInt()

    internal fun prepareDpiProbe(tuning: VelaTuningSettings, link: ProbeLink): DpiProbeSettings {
        val isMobile = link.transport == ProbeTransport.MOBILE
        val manualActive = VelaDpiProxyController.isManualCustomStrategyActive(tuning, isMobile)
        val autopilotArgs = VelaAutopilotController.state.value.liveProbeArgs(
            link, VelaVpnService.isRunning.value, VelaDpiProxyController.state.value.running,
        )
        val args = resolveDpiProbeArgs(
            manualActive = manualActive,
            manualArgs = VelaDpiProxyController.effectiveCustomArgs(tuning, isMobile),
            autopilotArgs = autopilotArgs,
        )
        return DpiProbeSettings(link, args)
    }

    private fun probeDpiYouTube(settings: DpiProbeSettings): ProbeChannelStatus {
        val res = runCatching {
            VelaNative.probeCustomDpiStrategy(
                args = settings.args,
                isMobile = settings.link.transport == ProbeTransport.MOBILE,
                timeoutMs = 5_800,
                domains = YOUTUBE_DOMAINS,
            )
        }.getOrNull() ?: return ProbeChannelStatus(ok = false, rttMs = 0, detail = "probe_error")

        return youtubeDomainStatus(res)
    }

    // Rust can append two observed video hosts. Their TLS replies neither replace a
    // required host nor measure video playback. The aggregate handshake includes them.
    internal fun youtubeDomainStatus(res: CustomStrategyProbeResult?): ProbeChannelStatus {
        val error = ProbeChannelStatus(false, 0, "probe_error")
        if (res == null || res.domainsTotal !in 2..4 || res.domainsTotal != res.domains.size ||
            res.domainsPassed != res.domains.count { it.ok }
        ) return error
        val byHost = res.domains.associateBy { it.host.trim().trimEnd('.').lowercase() }
        if (byHost.size != res.domainsTotal) return error
        val required = YOUTUBE_DOMAINS.map { byHost[it] ?: return error }
        val extra = byHost.filterKeys { it !in YOUTUBE_DOMAINS }
        if (extra.keys.any { !it.endsWith(".googlevideo.com") }) return error
        val pair = res.copy(
            domains = required,
            domainsPassed = required.count { it.ok },
            domainsTotal = required.size,
            handshakeMs = if (extra.isEmpty()) res.handshakeMs else 0,
        )
        val primary = domainPairStatus(pair)
        val cdn = YoutubeCdnChecks(extra.values.count { it.ok }, extra.size)
        // Each run contributes at most one video observation regardless of server count.
        val video = when {
            cdn.passed > 0 -> true
            extra.isEmpty() || extra.values.any { it.serviceOutcome() == null } -> null
            else -> false
        }
        // A missing history is inconclusive. A failed check of every known video host is partial.
        return primary.copy(
            ok = primary.ok && (cdn.total == 0 || cdn.passed > 0),
            youtubeCdn = cdn,
            youtubeOutcomes = YoutubeProbeOutcomes(required[0].serviceOutcome(), required[1].serviceOutcome(), video),
        )
    }

    // Rust also returns "timeout" with zero elapsed time if no probe budget remained.
    // Missing DNS, local setup failures and unfamiliar native results are inconclusive.
    private fun DomainProbeItem.serviceOutcome(): Boolean? = when {
        ok -> true
        error == "timeout" -> if (rttMs > 0) false else null
        else -> when (error) {
            "tls_alert", "http_redirect", "unexpected_reply", "blackhole", "rst", "eof",
            "timeout_connect", "timeout_tls_hs", "timeout_http_hdr", "timeout_body_16kb",
            "blackhole_timeout", "conn_reset", "zero_eof", "tls_handshake_failed",
            "http_non_2xx", "short_body_truncated" -> false
            else -> null
        }
    }

    internal fun domainPairStatus(res: CustomStrategyProbeResult?): ProbeChannelStatus {
        if (res == null || res.domainsTotal != 2 || res.domainsPassed !in 0..2) return ProbeChannelStatus(false, 0, "probe_error")
        val passed = res.domainsPassed
        val domainMin = bestDomainRtt(res)
        val elapsed = if (passed > 0) selectBestDpiRttMs(res, domainMin) else 0
        return ProbeChannelStatus(
            ok = passed == 2,
            rttMs = elapsed,
            detail = when {
                elapsed == 0 || domainMin != null -> ""
                res.handshakeMs > 0 -> "dpi_handshake"
                else -> "dpi_total"
            },
            domainsPassed = passed,
        )
    }

    internal suspend fun probeAwgUdp(
        appCtx: Context,
        tuning: VelaTuningSettings,
        link: ProbeLink,
    ): ProbeChannelStatus {
        val activeCustomAwg = if (tuning.customAwgConfigEnabled) {
            VelaWarpController.loadCustomAwgProfile(appCtx)
                ?: return ProbeChannelStatus(false, 0, "no_profile", handshakeOnly = true)
        } else {
            null
        }
        val profile = if (activeCustomAwg != null) "custom" else "builtin"
        val identity = if (activeCustomAwg != null) {
            null
        } else {
            VelaWarpController.ensureAwgIdentity(appCtx)
                ?: run {
                    VelaNative.appendHostLog("net_test", "awg handshake=no_identity profile=$profile data=not_tested")
                    return awgProbeStatus(VelaNative.AwgHandshakeProbeResult(error = "no_identity"))
                }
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
            networkKey = link.networkKey ?: "default",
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
        VelaNative.appendHostLog(
            "net_test",
            "awg handshake=${if (res.ok) "ok" else "failed"} profile=$profile rtt_ms=${res.rttMs} data=not_tested",
        )
        return awgProbeStatus(res)
    }

    internal suspend fun measureEndpoints(
        endpoints: List<Pair<String, Int>>,
        probe: suspend (String, Int) -> ProbeChannelStatus,
    ): List<Pair<String, ProbeChannelStatus>> = coroutineScope {
        endpoints.map { (host, port) -> async { host to channelResult { probe(host, port) } } }.awaitAll()
    }

    private fun bestEndpoint(results: List<Pair<String, ProbeChannelStatus>>): ProbeChannelStatus =
        results.map { it.second }.filter { it.ok }.minByOrNull { it.rttMs } ?: results.first().second

    /** Only QUIC has a cold reachability check. H2 requires a verified DNS reply in the network test. */
    internal suspend fun reachableMasqueHost(host: String, transport: String, network: Network): Boolean =
        transport == "http3" && probeMasqueQuicH3(host, 443, network).ok

    internal fun awaitQuicReply(
        peer: InetSocketAddress,
        request: ByteArray,
        startedMs: Long,
        nowMs: () -> Long = { System.nanoTime() / 1_000_000L },
        receive: (DatagramPacket, Int) -> Unit,
    ): ProbeChannelStatus {
        val buffer = ByteArray(2048)
        val packet = DatagramPacket(buffer, buffer.size)
        while (true) {
            val remaining = QUIC_REPLY_TIMEOUT_MS - (nowMs() - startedMs)
            if (remaining <= 0) break
            // receive shortens the packet. A discarded datagram must not truncate the next one.
            packet.length = buffer.size
            receive(packet, remaining.toInt())
            val elapsed = nowMs() - startedMs
            if (elapsed > QUIC_REPLY_TIMEOUT_MS) break
            if (packet.socketAddress == peer && isValidQuicVersionNegotiationReply(buffer, packet.length, request)) {
                return ProbeChannelStatus(true, elapsed.coerceAtLeast(1L).toInt(), "H3")
            }
        }
        return ProbeChannelStatus(false, 0, "timeout")
    }

    internal suspend fun probeMasqueQuicH3(host: String, port: Int, network: Network? = null): ProbeChannelStatus {
        var sock: DatagramSocket? = null
        return try {
            val udp = DatagramSocket()
            sock = udp
            check(VelaVpnService.protectDatagramIfRunning(udp))
            network?.bindSocket(udp)
            val addr = InetAddress.getByName(host)
            val pkt = ByteArray(1200)
            pkt[0] = 0xC0.toByte()
            pkt[1] = 0x0A
            pkt[2] = 0x0A
            pkt[3] = 0x0A
            pkt[4] = 0x0A
            kotlin.random.Random.nextBytes(pkt, 6, 14)
            kotlin.random.Random.nextBytes(pkt, 15, 23)
            pkt[5] = 8
            pkt[14] = 8
            val peer = InetSocketAddress(addr, port)
            suspendCancellableCoroutine { waiting ->
                // Closing the socket interrupts receive immediately when the sheet goes away.
                waiting.invokeOnCancellation { udp.close() }
                waiting.resumeWith(runCatching {
                    val startedMs = System.nanoTime() / 1_000_000L
                    udp.send(DatagramPacket(pkt, pkt.size, peer))
                    awaitQuicReply(peer, pkt, startedMs) { packet, remaining ->
                        udp.soTimeout = remaining
                        udp.receive(packet)
                    }
                })
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: SocketTimeoutException) {
            ProbeChannelStatus(ok = false, rttMs = 0, detail = "timeout")
        } catch (_: Exception) {
            ProbeChannelStatus(ok = false, rttMs = 0, detail = "unreachable")
        } finally {
            runCatching { sock?.close() }
        }
    }

    internal fun probeMasqueTlsH2(host: String, port: Int, sniHost: String, network: Network): ProbeChannelStatus {
        val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val startedMs = System.nanoTime() / 1_000_000L
        val raw = Socket()
        return try {
            if (!prepareTcpProbe(raw, network)) return ProbeChannelStatus(false, 0, "probe_error")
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
            ProbeChannelStatus(ok = false, rttMs = 0, detail = "timeout")
        } catch (_: Exception) {
            ProbeChannelStatus(ok = false, rttMs = 0, detail = "unreachable")
        } finally {
            runCatching { raw.close() }
        }
    }
}

/** A later timeout cannot undo a failed identity check. Never retain endpoint or key material. */
internal class H2ProbeAttempts {
    var count = 0
        private set
    var stage = "tcp"
        private set
    private var rejected = 0
    private var result = "tcp_connect_failed"
    private var identityFailure: String? = null

    fun observe(response: String): Boolean {
        count++
        result = response
        val code = response.substringBefore(' ')
        stage = when (code) {
            "server_pin_mismatch" -> {
                rejected++
                identityFailure = code
                "server_key"
            }
            "server_cert_rejected", "client_auth_missing", "connect_access_denied", "access_denied" -> {
                if (identityFailure == null) identityFailure = code
                "auth"
            }
            "network_changed", "socket_bind_failed" -> "network"
            "invalid_identity", "invalid_sni" -> "config"
            "connected" -> "dns"
            "tcp_connect_failed" -> "tcp"
            else -> "tls_h2"
        }
        return code in setOf("connected", "network_changed", "socket_bind_failed", "invalid_identity", "invalid_sni",
            "native_probe_unavailable", "native_unavailable")
    }

    // Only one fresh socket after two fast rejections. Never change identity or trust policy.
    fun canRecheck(elapsedMs: Long): Boolean =
        count == 2 && rejected == 2 && elapsedMs in 0L..2_500L

    fun summary(): String {
        val outcome = when (result.substringBefore(' ')) {
            "connected", "network_changed" -> result
            else -> identityFailure ?: result
        }
        return "$outcome attempts=$count pins_rejected=$rejected"
    }
}
