package app.velamirel.client.core

import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.dpi.DpiProxyUiState
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.tg.TelegramProxyState
import app.velamirel.client.warp.WarpUiState
import java.util.Locale

enum class ProblemSeverity {
    ERROR,
    WARNING,
    INFO,
    OK,
}

enum class ProblemAction {
    NONE,
    OPEN_PERMISSIONS_WIZARD,
    OPEN_PRIVATE_DNS,
    ENABLE_AUTOPILOT,
    OPEN_WARP_SETTINGS,
    OPEN_TG_SETTINGS,
    RUN_NETWORK_TEST,
    OPEN_APP_FILTER,
}

enum class ProblemCode {
    REGIONAL_WHITELIST,
    STRICT_PRIVATE_DNS,
    BATTERY_RESTRICTED,
    CUSTOM_AWG_FAIL,
    AWG_UNREACHABLE,
    MASQUE_TUNNEL_FAILED,
    MASQUE_H3_STALL,
    MASQUE_DNS_SLOW,
    AUTOPILOT_OFF_DPI_FAIL,
    TG_PORT_BUSY,
    TG_START_FAILED,
    TG_BYPASS_IN_WARP,
    YOUTUBE_GGC_THROTTLE,
    APP_WHITELIST_ACTIVE,
    RECENT_APP_CRASHES,
    ALL_HEALTHY,
}

data class ProblemFinding(
    val code: ProblemCode,
    val severity: ProblemSeverity,
    val action: ProblemAction,
    val detail: String = "",
)

data class LogSignals(
    val ytFails: Int = 0,
    val upstreamFails: Int = 0,
    val masqueH3Blackholes: Int = 0,
    val awgUnreachable: Int = 0,
    val regionalWhitelistLogs: Int = 0,
    val tgErrors: Int = 0,
    val dnsFailures: Int = 0,
    val tcpFailures: Int = 0,
    val tlsFailures: Int = 0,
    val http5xx: Int = 0,
    val unclassifiedFailures: Int = 0,
)

data class ProblemAnalysisReport(
    val findings: List<ProblemFinding>,
    val signals: LogSignals,
    val modeKey: String,
    val transport: String,
    val autopilotEnabled: Boolean,
    val strictPrivateDnsHost: String?,
    val batteryRestricted: Boolean,
    val batteryKnown: Boolean,
    val appListType: String,
    val tgRunning: Boolean,
    val tgHttp80Enabled: Boolean,
)

// The service mirrors MASQUE bytes into AWG fields for the home screen and notification.
// The two StateFlows can arrive in either order during a switch.
internal class DiagnosticTelemetry(vpnActive: Boolean, warp: WarpUiState, snapshot: TunTelemetrySnapshot?) {
    val mode = if (vpnActive) warp.runtimeMode ?: warp.mode else warp.mode
    val masqueActive = vpnActive && mode == TunnelRoutingMode.FULL_WARP_MASQUE
    val masque = warp.masqueStatus.takeIf { masqueActive }
    val tun = snapshot?.takeIf {
        vpnActive && it.running && when (mode) {
            TunnelRoutingMode.DPI_ONLY -> it.warpMode == "disabled"
            TunnelRoutingMode.HYBRID_WARP_SPLIT -> it.warpMode == "selective_split" || it.warpMode == "disabled"
            TunnelRoutingMode.FULL_WARP_AWG -> it.warpMode == "full_tunnel"
            TunnelRoutingMode.FULL_WARP_MASQUE -> false
        }
    }
    val awg = tun?.takeUnless { it.warpMode == "disabled" }
}

/**
 * Deterministic, offline diagnostic analyzer inspecting live engine state, settings, and recent
 * log lines to pinpoint the root cause of connection/media stalls without cloud or ML runtimes.
 */
object VelaProblemAnalyzer {
    private const val CRASH_WINDOW_MS = 24 * 60 * 60 * 1000L
    internal const val SIGNAL_WINDOW = 600
    private val crashExit = Regex(
        "\\[APP/lifecycle] previous_process_exit reason=(?:crash|native_crash) code=\\d+ timestamp_ms=(\\d+)",
    )
    private val awgEscalation = Regex("""\bawgescalatedh2"?\s*[:=]\s*true\b""")

    internal fun countRecentCrashes(logs: List<String>, nowMs: Long): Int =
        logs.asSequence()
            .mapNotNull { crashExit.find(it)?.groupValues?.get(1)?.toLongOrNull() }
            .filter { it in (nowMs - CRASH_WINDOW_MS)..nowMs }
            .distinct()
            .count()

    internal fun sliceCurrentSessionLogs(logs: List<String>): List<String> {
        for (i in logs.lastIndex downTo 0) {
            val line = logs[i].lowercase(Locale.US)
            if (line.contains("[app/vpn] tun0 established") ||
                line.contains("[app/vpn] physical handover") ||
                line.contains("[app/dpi_proxy] physical handover") ||
                line.contains("auto-mode handover") ||
                line.contains("native route change detected") ||
                line.contains("[app/auto_setup] applied") ||
                line.contains("[app/auto_setup] rolled back") ||
                line.contains("cleared runtime dns/dpi/warp/autopilot caches") ||
                line.contains("os restarted sticky vpn service")
            ) {
                return logs.subList(i, logs.size)
            }
        }
        return logs
    }

    private val independentProbe = Regex("""(?:^|[^a-z0-9])(?:direct|probe|probing|socks5)(?:[^a-z0-9]|$)""")
    private val proxyFailure = Regex("""\b(?:error|failed|failure|timeout|timed out|dead listener)\b(?!\s*=)""")

    private fun isTelegramProxyFailure(line: String): Boolean {
        val circuitFailure = "httpupgraderejected" in line || "openworkercircuit" in line || "requestglobalreset" in line
        if (!circuitFailure && "[app/tg_proxy]" !in line && "[mirrly]" !in line) return false
        // A direct DC probe and the VPN's separate SOCKS5 listener are not MTProto sessions.
        if (independentProbe.containsMatchIn(line)) return false
        return circuitFailure || "recovery exhausted" in line || proxyFailure.containsMatchIn(line)
    }

    // Count observed stages, not inferred causes. A probe failure is not a service outage.
    private enum class Stage { DNS, TCP, TLS, QUIC, HTTP_5XX, UNKNOWN }

    private fun observedFailure(line: String): Stage? {
        if ("h3 quic" in line && ("blackhole" in line || "mid-session stall" in line || "fatal error" in line)) {
            return Stage.QUIC
        }
        if ("autopilot: dns_failed" in line) return Stage.DNS
        if ("autopilot: cand=" in line || "autopilot: control host=" in line) {
            if (" ok=false " !in line) return null
            val status = line.substringAfter(" http=", "").substringBefore(' ').toIntOrNull() ?: 0
            if (status in 500..599) return Stage.HTTP_5XX
            return when (line.substringAfter(" err=", "").substringBefore(' ')) {
                "dns_failed", "dns_resolve_failed" -> Stage.DNS
                "timeout_connect", "connect_timeout", "tcp_connect", "conn_reset" -> Stage.TCP
                "timeout_tls_hs", "tls_handshake", "tls_handshake_failed", "tls_alert" -> Stage.TLS
                else -> Stage.UNKNOWN
            }
        }
        if ("[app/warp_h2_auth]" in line) {
            // The final summary repeats the last attempt. Only it includes the DNS result.
            if (" result=connected dns=" in line) return when (line.substringAfter(" dns=").substringBefore(' ')) {
                "reply" -> null
                "dns_error", "timeout", "no_reply" -> Stage.DNS
                else -> Stage.UNKNOWN
            }
            if (" attempt=" !in line) return null
            return when (line.substringAfter(" result=", "").substringBefore(' ')) {
                "tcp_connect_failed" -> Stage.TCP
                "tls_failed", "tls_timeout_before_write", "tls_timeout_after_client_hello_no_rx",
                "tls_timeout_after_rx", "server_pin_mismatch", "server_cert_rejected" -> Stage.TLS
                "connect_server_error" -> Stage.HTTP_5XX
                "h2_connect_failed", "timeout" -> Stage.UNKNOWN
                else -> null
            }
        }
        return if ("tunnel_closed" in line || "upstream fail" in line || "cascade exhausted" in line) Stage.UNKNOWN else null
    }

    fun scanLogSignals(logs: List<String>): LogSignals {
        var ytFails = 0
        var upstreamFails = 0
        val stages = IntArray(Stage.entries.size)
        var awgUnreachable = 0
        var regionalWhitelistLogs = 0
        var tgErrors = 0

        for (raw in logs) {
            val line = raw.lowercase(Locale.US)
            if (line.contains("regional_whitelist")) {
                regionalWhitelistLogs++
            }
            if (line.contains("upstream fail") || line.contains("cascade exhausted")) {
                upstreamFails++
                if (line.contains("googlevideo.com") ||
                    line.contains("youtubei.googleapis.com") ||
                    line.contains("youtube.com")
                ) {
                    ytFails++
                }
            }
            observedFailure(line)?.let { stages[it.ordinal]++ }
            if ("vela-awg: connected via " in line) {
                awgUnreachable = 0
            } else if (line.contains("all awg endpoints failed") ||
                ("awg" in line && ("endpoints unreachable" in line || "udp unreachable after" in line)) ||
                (line.contains("awgescalatedh2") && awgEscalation.containsMatchIn(line))
            ) {
                awgUnreachable++
            }
            // A restart replaces only the standalone listener. Keep the VPN's other signals.
            if ("[app/tg_port] mtproto listening " in line ||
                "[app/lifecycle] stop component=telegram_proxy " in line ||
                ("[app/lifecycle] recovery component=telegram_proxy " in line && "result=listener_started" in line)
            ) {
                tgErrors = 0
            } else if (isTelegramProxyFailure(line)) {
                tgErrors++
            }
        }

        return LogSignals(
            ytFails = ytFails,
            upstreamFails = upstreamFails,
            masqueH3Blackholes = stages[Stage.QUIC.ordinal],
            dnsFailures = stages[Stage.DNS.ordinal],
            tcpFailures = stages[Stage.TCP.ordinal],
            tlsFailures = stages[Stage.TLS.ordinal],
            http5xx = stages[Stage.HTTP_5XX.ordinal],
            unclassifiedFailures = stages[Stage.UNKNOWN.ordinal],
            awgUnreachable = awgUnreachable,
            regionalWhitelistLogs = regionalWhitelistLogs,
            tgErrors = tgErrors,
        )
    }

    fun analyze(
        vpnActive: Boolean,
        tuning: VelaTuningSettings,
        tunSnap: TunTelemetrySnapshot?,
        warpState: WarpUiState,
        autopilotState: AutopilotUiState,
        dpiState: DpiProxyUiState,
        tgState: TelegramProxyState,
        logs: List<String>,
        strictPrivateDnsHost: String? = null,
        batteryUnrestricted: Boolean? = true,
        oemAggressiveBgKiller: Boolean = false,
        crashLogs: List<String> = logs,
        batteryWarningAcknowledged: Boolean = false,
        physicalTransport: ProbeTransport? = null,
        physicalNetworkKey: String? = null,
    ): ProblemAnalysisReport {
        val scopedLogs = sliceCurrentSessionLogs(logs.takeLast(SIGNAL_WINDOW))
        val signals = scanLogSignals(scopedLogs)
        val findings = ArrayList<ProblemFinding>(6)
        val telemetry = DiagnosticTelemetry(vpnActive, warpState, tunSnap)
        val mode = telemetry.mode
        val mSnap = telemetry.masque
        val apSnap = autopilotState.snapshot
        val batteryRestricted = batteryUnrestricted == false
        val dpiRunning = vpnActive || dpiState.running
        val awgDisconnected = vpnActive && mode == TunnelRoutingMode.FULL_WARP_AWG &&
            !(telemetry.awg?.awgConnected ?: warpState.awgConnected)
        val isFullWarp = vpnActive &&
            (mode == TunnelRoutingMode.FULL_WARP_MASQUE || mode == TunnelRoutingMode.FULL_WARP_AWG)

        val crashCount = countRecentCrashes(crashLogs, System.currentTimeMillis())
        if (crashCount > 0) {
            findings.add(
                ProblemFinding(
                    code = ProblemCode.RECENT_APP_CRASHES,
                    severity = ProblemSeverity.WARNING,
                    action = ProblemAction.NONE,
                    detail = crashCount.toString(),
                )
            )
        }

        // Historical probe records are useful in the export, but cannot override a newer verdict.
        if (dpiRunning && !isFullWarp && apSnap.diagnosis == "regional_whitelist") {
            findings.add(
                ProblemFinding(
                    code = ProblemCode.REGIONAL_WHITELIST,
                    severity = ProblemSeverity.ERROR,
                    action = ProblemAction.NONE,
                )
            )
        }

        // 2. Strict Android Private DNS bypassing Smart-DNS
        if (!strictPrivateDnsHost.isNullOrBlank() &&
            (mode == TunnelRoutingMode.DPI_ONLY || mode == TunnelRoutingMode.HYBRID_WARP_SPLIT)
        ) {
            findings.add(
                ProblemFinding(
                    code = ProblemCode.STRICT_PRIVATE_DNS,
                    severity = ProblemSeverity.WARNING,
                    action = ProblemAction.OPEN_PRIVATE_DNS,
                    detail = strictPrivateDnsHost,
                )
            )
        }

        // 3. Android battery exemption, independent of the OEM settings.
        if (batteryRestricted && !batteryWarningAcknowledged &&
            (vpnActive || tgState.running || dpiState.running || oemAggressiveBgKiller)
        ) {
            findings.add(
                ProblemFinding(
                    code = ProblemCode.BATTERY_RESTRICTED,
                    severity = ProblemSeverity.WARNING,
                    action = ProblemAction.OPEN_PERMISSIONS_WIZARD,
                )
            )
        }

        // Endpoint rotation can carry a sticky escalation flag across a physical handover.
        val afterHandover = scopedLogs.firstOrNull()?.contains("handover", ignoreCase = true) == true
        val escalated = telemetry.awg?.let {
            it.awgEscalatedH2 && !afterHandover &&
                (it.awgSampleNetwork.isBlank() || it.awgSampleNetwork == physicalNetworkKey)
        } == true
        val awgFailed = awgDisconnected && (signals.awgUnreachable > 0 || escalated)
        if (awgFailed && tuning.customAwgConfigEnabled &&
            warpState.customAwgSummary != null
        ) {
            findings.add(
                ProblemFinding(
                    code = ProblemCode.CUSTOM_AWG_FAIL,
                    severity = ProblemSeverity.ERROR,
                    action = ProblemAction.OPEN_WARP_SETTINGS,
                )
            )
        } else if (awgFailed) {
            // Endpoint failures alone cannot distinguish routing, server or network policy.
            findings.add(
                ProblemFinding(
                    code = ProblemCode.AWG_UNREACHABLE,
                    severity = ProblemSeverity.WARNING,
                    action = ProblemAction.OPEN_WARP_SETTINGS,
                )
            )
        }

        // A tunnel closure alone cannot identify HTTP/3 or a QUIC failure.
        val masqueFatalError = mSnap != null && mSnap.phase != "connected" &&
            (mSnap.phase == "error" || !mSnap.errorCode.isNullOrBlank())
        // Reconnects accumulate over the session. They cannot diagnose a current outage.
        if (telemetry.masqueActive &&
            mSnap?.phase == "connected" && !afterHandover && mSnap.dnsLatencyMs >= 2_800L
        ) {
            findings.add(
                ProblemFinding(
                    code = ProblemCode.MASQUE_DNS_SLOW,
                    severity = ProblemSeverity.WARNING,
                    action = ProblemAction.OPEN_WARP_SETTINGS,
                    detail = "dnsMs=${mSnap.dnsLatencyMs}",
                )
            )
        } else if (mSnap != null && mSnap.phase != "connected" &&
            (masqueFatalError || (mSnap.transport == "http3" && signals.masqueH3Blackholes > 0))
        ) {
            val h3 = mSnap.transport == "http3"
            findings.add(
                ProblemFinding(
                    code = if (h3) ProblemCode.MASQUE_H3_STALL else ProblemCode.MASQUE_TUNNEL_FAILED,
                    severity = if (masqueFatalError) ProblemSeverity.ERROR else ProblemSeverity.WARNING,
                    action = ProblemAction.OPEN_WARP_SETTINGS,
                    detail = "transport=${mSnap.transport}, err=${mSnap.errorCode.orEmpty()}, reconnects=${mSnap.reconnectCount}",
                )
            )
        }

        // Enabling autopilot releases the manual strategy on the current link.
        val manualStrategy = when (physicalTransport) {
            ProbeTransport.MOBILE -> VelaDpiProxyController.isManualCustomStrategyActive(tuning, true)
            ProbeTransport.WIFI, ProbeTransport.ETHERNET -> VelaDpiProxyController.isManualCustomStrategyActive(tuning, false)
            ProbeTransport.OTHER, null -> VelaDpiProxyController.isManualCustomStrategyActive(tuning, false) ||
                VelaDpiProxyController.isManualCustomStrategyActive(tuning, true)
        }
        if (dpiRunning && !autopilotState.enabled && !manualStrategy &&
            (mode == TunnelRoutingMode.DPI_ONLY || mode == TunnelRoutingMode.HYBRID_WARP_SPLIT) &&
            signals.upstreamFails >= 3
        ) {
            findings.add(
                ProblemFinding(
                    code = ProblemCode.AUTOPILOT_OFF_DPI_FAIL,
                    severity = ProblemSeverity.WARNING,
                    action = ProblemAction.ENABLE_AUTOPILOT,
                    detail = "fails=${signals.upstreamFails}",
                )
            )
        }

        // Only the controller knows whether all candidate ports failed. Never log its raw error.
        if (!tgState.running && !tgState.lastError.isNullOrBlank()) {
            findings.add(
                ProblemFinding(
                    code = if (tgState.lastError == "port_busy") ProblemCode.TG_PORT_BUSY else ProblemCode.TG_START_FAILED,
                    severity = ProblemSeverity.ERROR,
                    action = ProblemAction.OPEN_TG_SETTINGS,
                )
            )
        } else if (tgState.running && isFullWarp && signals.tgErrors > 0) {
            findings.add(
                ProblemFinding(
                    code = ProblemCode.TG_BYPASS_IN_WARP,
                    severity = ProblemSeverity.INFO,
                    action = ProblemAction.OPEN_TG_SETTINGS,
                    detail = "tgErrors=${signals.tgErrors}",
                )
            )
        }

        // Repeated video failures indicate a symptom, not the cause.
        val hybridYtFailoverActive = mode == TunnelRoutingMode.HYBRID_WARP_SPLIT &&
            telemetry.awg?.awgConnected == true &&
            scopedLogs.any { it.lowercase(Locale.US).contains("hybrid youtube->awg failover enabled") }
        // TUN counters include unrelated sites and can span a network handover.
        if (dpiRunning && (mode == TunnelRoutingMode.DPI_ONLY || mode == TunnelRoutingMode.HYBRID_WARP_SPLIT) &&
            !hybridYtFailoverActive && signals.ytFails >= 4
        ) {
            findings.add(
                ProblemFinding(
                    code = ProblemCode.YOUTUBE_GGC_THROTTLE,
                    severity = ProblemSeverity.WARNING,
                    action = ProblemAction.RUN_NETWORK_TEST,
                    detail = "ytFails=${signals.ytFails}",
                )
            )
        }

        // 11. Whitelist mode restricting VPN to selected apps only
        if (tuning.appListType == "whitelist") {
            findings.add(
                ProblemFinding(
                    code = ProblemCode.APP_WHITELIST_ACTIVE,
                    severity = ProblemSeverity.INFO,
                    action = ProblemAction.OPEN_APP_FILTER,
                    detail = "${tuning.excludedPackages.size}",
                )
            )
        }

        val sorted = findings.sortedBy { it.severity.ordinal }
        val finalFindings = if (sorted.isEmpty()) {
            listOf(
                ProblemFinding(
                    code = ProblemCode.ALL_HEALTHY,
                    severity = ProblemSeverity.OK,
                    action = ProblemAction.NONE,
                )
            )
        } else {
            sorted
        }

        return ProblemAnalysisReport(
            findings = finalFindings,
            signals = signals,
            modeKey = mode.key,
            transport = mSnap?.transport ?: if (mode == TunnelRoutingMode.FULL_WARP_MASQUE) tuning.masqueTransport else "n/a",
            autopilotEnabled = autopilotState.enabled,
            strictPrivateDnsHost = strictPrivateDnsHost?.takeIf { it.isNotBlank() },
            batteryRestricted = batteryRestricted,
            batteryKnown = batteryUnrestricted != null,
            appListType = tuning.appListType,
            tgRunning = tgState.running,
            tgHttp80Enabled = if (tgState.running) tgState.httpPort80 else tuning.tgHttp80Enabled,
        )
    }

    fun formatSummaryHeader(report: ProblemAnalysisReport): String = buildString {
        appendLine("[AUTO-DIAGNOSIS]")
        for (f in report.findings) {
            val tag = when (f.severity) {
                ProblemSeverity.ERROR -> "[ERR]"
                ProblemSeverity.WARNING -> "[WARN]"
                ProblemSeverity.INFO -> "[INFO]"
                ProblemSeverity.OK -> "[OK]"
            }
            val suffix = if (f.detail.isNotBlank()) " (${f.detail})" else ""
            appendLine("$tag ${f.code.name}$suffix")
        }
        val s = report.signals
        appendLine(
            "Observed failure events (not root causes): dns=${s.dnsFailures} tcp=${s.tcpFailures} " +
                "tls=${s.tlsFailures} quicH3=${s.masqueH3Blackholes} server5xx=${s.http5xx} " +
                "unknown=${s.unclassifiedFailures}"
        )
        appendLine(
            "Signals: ytFails=${s.ytFails} upstreamFails=${s.upstreamFails} " +
                "masqueH3Blackholes=${s.masqueH3Blackholes} awgUnreachable=${s.awgUnreachable} " +
                "whitelist=${s.regionalWhitelistLogs} tgErrs=${s.tgErrors}"
        )
        appendLine(
            "Flags: mode=${report.modeKey} transport=${report.transport} " +
                "autopilot=${report.autopilotEnabled} privateDns=${report.strictPrivateDnsHost ?: "off"} " +
                "batteryRestricted=${if (report.batteryKnown) report.batteryRestricted.toString() else "unknown"} appFilter=${report.appListType} " +
                "tgProxy=${report.tgRunning} tgHttp80=${report.tgHttp80Enabled}"
        )
    }
}
