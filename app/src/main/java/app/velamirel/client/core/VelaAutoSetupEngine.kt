package app.velamirel.client.core

import android.content.Context
import android.net.Network
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.vpn.VelaVpnService
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.settings.VelaTuningSettings
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext

data class AutoSetupProbePlan(
    val isMobile: Boolean,
    val youtubeDpi: ProbeChannelStatus,
    val discordDpi: ProbeChannelStatus,
    val awg: ProbeChannelStatus,
    val masqueH3: ProbeChannelStatus,
    val masqueH2: ProbeChannelStatus,
    val telegramDc: ProbeChannelStatus,
    val runetOk: Boolean,
    val recommendedMode: TunnelRoutingMode?,
    val recommendedMasqueTransport: String,
    val enableAutopilot: Boolean,
    val recommendStandaloneTgProxy: Boolean,
    val reasonKey: String,
    val strictPrivateDnsHost: String? = null,
    val batteryRestricted: Boolean = false,
    val whitelistTrapCount: Int = 0,
    val link: ProbeLink? = null,
    val keepManualDpi: Boolean = false,
    val awgTraffic: AwgTrafficState = AwgTrafficState.NOT_ACTIVE,
    val stamp: DiagnosticStamp? = null,
    val telegram: TelegramDiagnostics? = null,
) {
    val tentativeAwg: Boolean get() =
        (recommendedMode == TunnelRoutingMode.FULL_WARP_AWG || recommendedMode == TunnelRoutingMode.HYBRID_WARP_SPLIT) &&
            awgTraffic != AwgTrafficState.TCP_DATA && awgTraffic != AwgTrafficState.DATA_AFTER_STALL
}

data class AutoSetupBackupSnapshot(
    val previousTuning: VelaTuningSettings,
    val previousMode: TunnelRoutingMode,
    val previousAutopilotEnabled: Boolean,
    val previousTgRunning: Boolean,
    val previousVpnRunning: Boolean,
    val startedTgProxy: Boolean,
    val previousVpnRequested: Boolean = false,
)

/**
 * Beta one-tap Auto-Setup engine that probes YouTube DPI, Discord DPI, Cloudflare AWG UDP,
 * MASQUE HTTP/3 & HTTP/2, and Telegram DC connectivity in parallel and builds a reversible
 * per-network configuration plan (`Wi-Fi` / `Mobile` slot) without clearing user profiles.
 */
object VelaAutoSetupEngine {

    private val TELEGRAM_DC_PROBE_ENDPOINTS = listOf(
        "149.154.167.51" to 443,
        "149.154.167.91" to 443,
    )

    suspend fun runProbe(
        context: Context,
        tuning: VelaTuningSettings,
        strictPrivateDnsHost: String? = null,
        batteryRestricted: Boolean = false,
    ): AutoSetupProbePlan = withContext(Dispatchers.IO) {
        val appCtx = context.applicationContext
        val (network, link) = NetworkModeProbe.physical(appCtx) ?: throw ProbeUnavailable(changed = false)
        val isMobile = link.transport == ProbeTransport.MOBILE
        val dpiSettings = NetworkModeProbe.prepareDpiProbe(tuning, link)
        coroutineScope {
            // Share the actual tests, including the authenticated HTTP/2 result if available.
            val reportJob = async { NetworkModeProbe.runParallelTest(appCtx, tuning, dpiSettings) }
            val discordJob = async {
                NetworkModeProbe.channelResult {
                    val result = VelaNative.probeCustomDpiStrategy(
                        args = dpiSettings.args,
                        isMobile = isMobile,
                        timeoutMs = 5_000,
                        domains = listOf("discord.com", "gateway.discord.gg"),
                    )
                    // Both services require two distinct domain checks.
                    NetworkModeProbe.domainPairStatus(result)
                }
            }
            val tgJob = async { NetworkModeProbe.channelResult { probeTelegramDc(network) } }
            val report = reportJob.await()
            NetworkModeProbe.requireSameLink(link, report.link)
            val discord = discordJob.await()
            val tg = tgJob.await()
            NetworkModeProbe.requireSameLink(link, NetworkModeProbe.currentLink(appCtx))
            NetworkModeProbe.requireFreshDiagnostics(appCtx, report)
            val plan = computePlan(
                isMobile = isMobile,
                youtubeDpi = report.dpi,
                discordDpi = discord,
                awg = report.awg,
                masqueH3 = report.quic,
                masqueH2 = report.http2,
                telegramDc = tg,
                runetOk = report.reasonKey == "regional_whitelist",
                tuning = tuning,
                strictPrivateDnsHost = strictPrivateDnsHost,
                batteryRestricted = batteryRestricted,
                link = link,
                awgTraffic = report.awgTraffic,
            ).copy(stamp = report.diagnosticStamp, telegram = report.telegram)
            VelaNative.appendHostLog(
                "auto_setup",
                "link=${link.transport} awg_handshake=${report.awg.ok} awg_tcp=${plan.awgTraffic}" +
                    " yt_cdn=${report.dpi.youtubeCdn?.passed ?: 0}/${report.dpi.youtubeCdn?.total ?: 0}" +
                    " reason=${plan.reasonKey} tentative_awg=${plan.tentativeAwg}",
            )
            plan
        }
    }

    internal fun requireCurrent(plan: AutoSetupProbePlan, current: ProbeLink?, applied: Boolean = false) {
        val link = plan.link ?: throw ProbeUnavailable(changed = true)
        if (plan.isMobile != (link.transport == ProbeTransport.MOBILE)) throw ProbeUnavailable(changed = true)
        NetworkModeProbe.requireSameLink(link, current)
        // Applying intentionally changes the session and options. Keep the undo screen on the same link.
        if (applied) return
        plan.stamp?.let { stamp ->
            if (stamp.session != VelaVpnService.diagnosticSession() || stamp.epoch != ProtocolHistory.epoch) {
                throw ProbeUnavailable(changed = true)
            }
            val tuning = VelaSettingsStore.state.value
            stamp.requireOptions(tuning, NetworkModeProbe.prepareDpiProbe(tuning, link).args)
        }
    }

    internal fun computePlan(
        isMobile: Boolean,
        youtubeDpi: ProbeChannelStatus,
        discordDpi: ProbeChannelStatus,
        awg: ProbeChannelStatus,
        masqueH3: ProbeChannelStatus,
        masqueH2: ProbeChannelStatus,
        telegramDc: ProbeChannelStatus,
        runetOk: Boolean,
        tuning: VelaTuningSettings,
        strictPrivateDnsHost: String? = null,
        batteryRestricted: Boolean = false,
        link: ProbeLink? = null,
        awgTraffic: AwgTrafficState = AwgTrafficState.NOT_ACTIVE,
    ): AutoSetupProbePlan {
        val recommendedMode: TunnelRoutingMode?
        val recommendedMasqueTx: String
        val enableAutopilot: Boolean
        val reasonKey: String
        // An HTTP/3 reachability hint cannot replace a user's HTTP/2-only setting.
        val masqueTransport = if (tuning.masqueTransport == "http2") {
            NetworkModeProbe.masqueTransport(masqueH3.copy(ok = false), masqueH2)
        } else NetworkModeProbe.masqueTransport(masqueH3, masqueH2)

        val evidence = NetworkModeProbe.routeEvidence(youtubeDpi, awg, masqueH2, awgTraffic)
        when {
            evidence.holdReason != null ||
                (!youtubeDpi.ok && !discordDpi.ok && !evidence.allowAwg && masqueTransport == null) -> {
                recommendedMode = null
                recommendedMasqueTx = "auto"
                enableAutopilot = false
                reasonKey = evidence.holdReason ?: NetworkModeProbe.setupFailure(awg, masqueH2) ?: when {
                    evidence.stalled -> "awg_stalled"
                    youtubeDpi.partialDomainResponse || discordDpi.partialDomainResponse -> "partial"
                    telegramDc.ok -> "telegram_only"
                    runetOk -> "regional_whitelist"
                    else -> "all_blocked"
                }
            }
            youtubeDpi.ok && evidence.allowAwg -> {
                recommendedMode = TunnelRoutingMode.HYBRID_WARP_SPLIT
                recommendedMasqueTx = "auto"
                enableAutopilot = true
                reasonKey = "hybrid_all"
            }
            evidence.allowAwg -> {
                recommendedMode = TunnelRoutingMode.FULL_WARP_AWG
                recommendedMasqueTx = "auto"
                enableAutopilot = false
                reasonKey = "awg_all"
            }
            youtubeDpi.ok && discordDpi.ok && !evidence.preferH2 -> {
                recommendedMode = TunnelRoutingMode.DPI_ONLY
                recommendedMasqueTx = "auto"
                enableAutopilot = true
                reasonKey = "dpi_yt_discord"
            }
            masqueTransport != null -> {
                recommendedMode = TunnelRoutingMode.FULL_WARP_MASQUE
                recommendedMasqueTx = masqueTransport
                enableAutopilot = false
                reasonKey = if (masqueTransport == "http2") "masque_h2_all" else "masque_h3_all"
            }
            else -> {
                recommendedMode = TunnelRoutingMode.DPI_ONLY
                recommendedMasqueTx = "auto"
                enableAutopilot = true
                reasonKey = if (youtubeDpi.ok) "dpi_yt_tg" else "dpi_discord_only"
            }
        }

        val whitelistTrap = if (tuning.appListType == "whitelist") tuning.excludedPackages.size else 0
        val keepManual = enableAutopilot && VelaDpiProxyController.isManualCustomStrategyActive(tuning, isMobile)
        return AutoSetupProbePlan(
            isMobile = isMobile,
            youtubeDpi = youtubeDpi,
            discordDpi = discordDpi,
            awg = awg,
            masqueH3 = masqueH3,
            masqueH2 = masqueH2,
            telegramDc = telegramDc,
            runetOk = runetOk,
            recommendedMode = recommendedMode,
            recommendedMasqueTransport = recommendedMasqueTx,
            enableAutopilot = enableAutopilot && !keepManual,
            keepManualDpi = keepManual,
            awgTraffic = awgTraffic,
            link = link,
            recommendStandaloneTgProxy = recommendedMode != null,
            reasonKey = reasonKey,
            strictPrivateDnsHost = strictPrivateDnsHost?.takeIf { it.isNotBlank() },
            batteryRestricted = batteryRestricted,
            whitelistTrapCount = whitelistTrap,
        )
    }

    // The service reads both stores at start. If Android refuses the start request,
    // restore both before any autopilot or independent proxy command is issued.
    internal fun saveAndRequestVpn(
        previous: AutoSetupBackupSnapshot,
        next: VelaTuningSettings,
        mode: TunnelRoutingMode,
        persist: (VelaTuningSettings, TunnelRoutingMode) -> Unit,
        requestStart: () -> Boolean,
    ): Boolean {
        persist(next, mode)
        if (previous.previousVpnRunning || requestStart()) return true
        persist(previous.previousTuning, previous.previousMode)
        return false
    }

    internal fun buildAppliedTuning(
        current: VelaTuningSettings,
        currentMode: TunnelRoutingMode,
        plan: AutoSetupProbePlan,
    ): VelaTuningSettings {
        val targetMode = plan.recommendedMode ?: return current
        val nextOpMode = when (targetMode) {
            TunnelRoutingMode.DPI_ONLY -> "dpi_only"
            TunnelRoutingMode.HYBRID_WARP_SPLIT -> "auto_mixed"
            TunnelRoutingMode.FULL_WARP_AWG,
            TunnelRoutingMode.FULL_WARP_MASQUE,
            -> "warp_only"
        }
        val baseWifi = if (current.modeSplitByNetwork) current.wifiRoutingMode else currentMode.key
        val baseMobile = if (current.modeSplitByNetwork) current.mobileRoutingMode else currentMode.key
        val nextWifi = if (!plan.isMobile) targetMode.key else baseWifi
        val nextMobile = if (plan.isMobile) targetMode.key else baseMobile

        var next = current.copy(
            vpnMode = "vpn",
            modeSplitByNetwork = true,
            wifiRoutingMode = nextWifi,
            mobileRoutingMode = nextMobile,
            engineOperatingMode = nextOpMode,
            targetWarpSplitEnabled = targetMode == TunnelRoutingMode.HYBRID_WARP_SPLIT || current.targetWarpSplitEnabled,
        )
        // Only a plan that explicitly shows HTTP/2 may override the HTTP/3 preference.
        if (targetMode == TunnelRoutingMode.FULL_WARP_MASQUE &&
            (current.masqueTransport == "auto" || plan.recommendedMasqueTransport == "http2")
        ) {
            next = next.copy(masqueTransport = plan.recommendedMasqueTransport)
        }
        if (plan.enableAutopilot) {
            next = if (current.dpiSplitByNetwork && plan.isMobile) {
                next.copy(dpiMobileManualStrategyActive = false)
            } else {
                next.copy(dpiManualStrategyActive = false)
            }
        }
        return next
    }

    internal suspend fun telegramDirectResults(
        connect: (String, Int) -> ProbeChannelStatus,
    ): List<ProbeChannelStatus> =
        NetworkModeProbe.measureEndpoints(TELEGRAM_DC_PROBE_ENDPOINTS) { host, port ->
            connect(host, port)
        }.map { it.second }

    internal fun telegramDirectStatus(results: List<ProbeChannelStatus>): ProbeChannelStatus {
        results.filter { it.ok }.minByOrNull { it.rttMs }?.let { return it }
        val reason = when {
            results.size != TELEGRAM_DC_PROBE_ENDPOINTS.size || results.any { it.detail == "probe_error" } -> "probe_error"
            results.all { it.detail == "timeout" } -> "tg_direct_timeout"
            else -> "tg_direct_unreachable"
        }
        return ProbeChannelStatus(false, 0, reason)
    }

    private suspend fun probeTelegramDc(network: Network): ProbeChannelStatus {
        val started = System.nanoTime()
        val results = telegramDirectResults { host, port ->
            Socket().use { raw ->
                if (!NetworkModeProbe.prepareTcpProbe(raw, network)) return@use ProbeChannelStatus(false, 0, "probe_error")
                val begin = System.nanoTime()
                try {
                    raw.connect(InetSocketAddress(host, port), 2_000)
                    val elapsed = ((System.nanoTime() - begin) / 1_000_000L).coerceAtLeast(1L).toInt()
                    ProbeChannelStatus(true, elapsed, "tg_tcp")
                } catch (_: SocketTimeoutException) {
                    ProbeChannelStatus(false, 0, "timeout")
                } catch (_: java.io.IOException) {
                    ProbeChannelStatus(false, 0, "unreachable")
                }
            }
        }
        val status = telegramDirectStatus(results)
        VelaNative.appendHostLog(
            "auto_setup",
            "telegram route=direct tcp=${results.joinToString(",") { it.detail }} result=${status.detail}" +
                " elapsed_ms=${(System.nanoTime() - started) / 1_000_000L} proxy=not_tested",
        )
        return status
    }
}
