package app.velamirel.client.core

import android.os.Build
import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.autopilot.rescanBlockReason
import app.velamirel.client.dpi.DpiProxyUiState
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.tg.TelegramProxyState
import app.velamirel.client.warp.WarpUiState
import java.net.URI
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

// A VPN and a standalone proxy can use the same physical link. The key must match both.
internal fun AutopilotUiState.forNetworkOwner(liveKey: String?, vpnActive: Boolean): AutopilotUiState {
    val key = snapshot.networkKey
    val owner = if (vpnActive) "_vpn" else "_standalone"
    if (enabled && (key == liveKey || key.endsWith(owner)) && forNetwork(liveKey) === this) return this
    // The total number of saved profiles is global. All other fields belong to the session.
    return copy(snapshot = AutopilotStatusSnapshot(cachedTriplets = snapshot.cachedTriplets))
}

data class DeviceReportInfo(
    val manufacturer: String,
    val brand: String,
    val model: String,
    val deviceCode: String,
    val androidRelease: String,
    val sdkInt: Int,
    val securityPatch: String,
    val osSkin: String,
    val buildDisplay: String,
    val primaryAbi: String,
    val appId: String,
    val appVersion: String,
    val generatedAt: String,
)

/**
 * Formats structured, privacy-safe human-readable diagnostic reports for copy & `.log.txt` export.
 */
object VelaDiagnosticsFormatter {
    private const val PREVIEW_LIMIT_CHARS = 128 * 1024
    internal const val PREVIEW_LINES = 120

    private fun reportLines(logs: List<String>, limit: Int): List<String> {
        val first = (logs.size - limit.coerceAtLeast(0)).coerceAtLeast(0)
        if (limit > PREVIEW_LINES) return logs.subList(first, logs.size)
        // Keep whole entries. A line limit alone cannot bound the text sent to the clipboard.
        var left = PREVIEW_LIMIT_CHARS
        var start = logs.size
        while (start > first && logs[start - 1].length < left) {
            start--
            left -= logs[start].length + 1
        }
        return logs.subList(start, logs.size)
    }

    fun collectDeviceInfo(appId: String, appVersion: String): DeviceReportInfo {
        val manufacturer = safeBuildField { Build.MANUFACTURER }
        val brand = safeBuildField { Build.BRAND }
        val model = safeBuildField { Build.MODEL }
        val deviceCode = safeBuildField { Build.DEVICE }
        val androidRelease = safeBuildField { Build.VERSION.RELEASE }
        val sdkInt = runCatching { Build.VERSION.SDK_INT }.getOrDefault(0)
        val securityPatch = safeBuildField { Build.VERSION.SECURITY_PATCH }
        val buildDisplay = safeBuildField { Build.DISPLAY }
        val primaryAbi = runCatching { Build.SUPPORTED_ABIS.firstOrNull().orEmpty() }
            .getOrDefault("")
            .ifBlank { "unknown" }
        val osSkin = detectOsSkin()
        val tsFmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss Z", Locale.US)
        val generatedAt = tsFmt.format(Date())
        return DeviceReportInfo(
            manufacturer = manufacturer.ifBlank { "unknown" },
            brand = brand.ifBlank { manufacturer.ifBlank { "unknown" } },
            model = model.ifBlank { "unknown" },
            deviceCode = deviceCode.ifBlank { "unknown" },
            androidRelease = androidRelease.ifBlank { "unknown" },
            sdkInt = sdkInt,
            securityPatch = securityPatch.ifBlank { "unknown" },
            osSkin = osSkin,
            buildDisplay = buildDisplay.ifBlank { "unknown" },
            primaryAbi = primaryAbi,
            appId = appId,
            appVersion = appVersion,
            generatedAt = generatedAt,
        )
    }

    internal fun detectOsSkin(propReader: (String) -> String = ::readSystemProp): String {
        val hyperOs = propReader("ro.mi.os.version.name")
        if (hyperOs.isNotBlank()) {
            val inc = propReader("ro.mi.os.version.incremental")
            val clean = if (hyperOs.startsWith("HyperOS", ignoreCase = true)) hyperOs else "HyperOS $hyperOs"
            return if (inc.isNotBlank() && !clean.contains(inc)) "$clean ($inc)" else clean
        }
        val miui = propReader("ro.miui.ui.version.name")
        if (miui.isNotBlank()) {
            return if (miui.startsWith("MIUI", ignoreCase = true)) miui else "MIUI $miui"
        }
        val oneUiRaw = propReader("ro.build.version.oneui")
        if (oneUiRaw.isNotBlank()) {
            val oneUiNum = oneUiRaw.trim().toIntOrNull()
            return if (oneUiNum != null && oneUiNum >= 10000) {
                val major = oneUiNum / 10000
                val minor = (oneUiNum % 10000) / 100
                "One UI $major.$minor"
            } else {
                "One UI $oneUiRaw"
            }
        }
        val oplus = propReader("ro.build.version.oplusrom").ifBlank { propReader("ro.build.version.opporom") }
        if (oplus.isNotBlank()) {
            return "ColorOS/OxygenOS $oplus"
        }
        val realmeUi = propReader("ro.build.version.realmeui")
        if (realmeUi.isNotBlank()) {
            return "realme UI $realmeUi"
        }
        val magicOs = propReader("ro.build.version.magic")
        if (magicOs.isNotBlank()) {
            return "MagicOS $magicOs"
        }
        val emui = propReader("ro.build.version.emui")
        if (emui.isNotBlank()) {
            return emui
        }
        val vivo = propReader("ro.vivo.os.build.display.id")
        if (vivo.isNotBlank()) {
            return vivo
        }
        return "Stock Android"
    }

    internal fun trafficCounters(telemetry: DiagnosticTelemetry): String = buildString {
        val tun = telemetry.tun ?: return@buildString
        append("Пакеты TUN   : rx=${tun.tunRxPkts} | tx=${tun.tunTxPkts}")
        append("\nБайты DPI    : ↑${formatBytes(tun.txBytes)} / ↓${formatBytes(tun.rxBytes)}")
        telemetry.awg?.let {
            append("\nБайты AWG    : ↑${formatBytes(it.awgTxBytes)} / ↓${formatBytes(it.awgRxBytes)}")
        }
    }

    // Byte totals and DNS request counts survive reconnects. Only report an observed reply
    // or payload separately from establishment of the tunnel.
    private fun tunnelEvidence(telemetry: DiagnosticTelemetry, key: String?, logs: List<String>): String? {
        val awg = telemetry.awg
        val masque = telemetry.masque
        if (awg == null && !telemetry.masqueActive) return null
        val session = VelaProblemAnalyzer.sliceCurrentSessionLogs(logs.takeLast(VelaProblemAnalyzer.SIGNAL_WINDOW))
        var established = false
        var dns = "неизвестно"
        var rx = "неизвестно"
        if (awg != null && key != null && key == awg.awgSampleNetwork && awg.awgConnected) {
            established = awg.awgHandshakes > 0
            // The per-socket path trace counts payload from port 53, not DNS validation or SYN-ACK.
            val trace = session.lastOrNull {
                "vela-awg: awg_path " in it || "vela-awg: connected via " in it || "vela-awg: handover restart" in it
            }.orEmpty()
            fun positive(field: String) = (trace.substringAfter(" $field=", "").substringBefore(' ').toLongOrNull() ?: 0L) > 0L
            if (key.startsWith("cell_") && "vela-awg: awg_path " in trace &&
                (positive("dns_tcp") || positive("dns_udp"))
            ) dns = "данные с порта 53"
            val newerIssue = awg.awgIssueCount > 0 && awg.awgIssueAgeMs in 0L..awg.awgTcpDataAgeMs
            if (awg.awgTcpDataPackets > 0 && awg.awgTcpDataAgeMs in 0L..30_000L && !newerIssue) {
                rx = "TCP за 30 с"
            }
        } else if (masque?.phase == "connected" && key != null) {
            established = true
            // Native reconnects have no event ID, so a previous session cannot be attributed.
            if (masque.reconnectCount == 0L) for (line in session) {
                when {
                    "[APP/masque] tcp_dns tx=" in line || "masque_dns reset=network" in line -> {
                        dns = "неизвестно"
                        rx = "неизвестно"
                    }
                    "masque_dns upstream=reply " in line -> dns = "ответ получен"
                    "masque_dns upstream=no_reply" in line -> dns = "нет ответа"
                    "[APP/masque] endpoint_data=confirmed tx=${masque.transport}" in line &&
                        masque.txBytes > 0 && masque.rxBytes > 0 -> rx = "обмен подтверждён"
                }
            }
        }
        val handshake = if (established) "подтверждено" else "неизвестно"
        return "Туннель      : рукопожатие=$handshake | DNS=$dns | RX=$rx"
    }

    fun formatBytes(bytes: Long): String {
        val safe = bytes.coerceAtLeast(0L)
        return when {
            safe >= 1024L * 1024L * 1024L -> String.format(Locale.US, "%.2f GB", safe / (1024.0 * 1024.0 * 1024.0))
            safe >= 1024L * 1024L -> String.format(Locale.US, "%.2f MB", safe / (1024.0 * 1024.0))
            safe >= 1024L -> String.format(Locale.US, "%.1f KB", safe / 1024.0)
            else -> "$safe B"
        }
    }

    internal fun safeProviderLabel(raw: String): String =
        if ("://" in raw) sanitizeCustomDoh(raw) else redactSensitiveLogLine(raw)

    fun sanitizeCustomDoh(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return "none"
        return runCatching {
            val uri = URI(trimmed)
            val scheme = uri.scheme?.lowercase(Locale.US) ?: "https"
            val host = uri.host ?: return@runCatching "custom"
            val portPart = if (uri.port > 0) ":${uri.port}" else ""
            "$scheme://$host$portPart"
        }.getOrDefault("custom")
    }

    fun modeDisplayName(mode: TunnelRoutingMode): String = when (mode) {
        TunnelRoutingMode.DPI_ONLY -> "Чистый DPI"
        TunnelRoutingMode.HYBRID_WARP_SPLIT -> "Гибридный сплит (DPI + AWG)"
        TunnelRoutingMode.FULL_WARP_AWG -> "Полный WARP (AWG)"
        TunnelRoutingMode.FULL_WARP_MASQUE -> "Полный WARP (MASQUE)"
    }

    fun buildReport(
        device: DeviceReportInfo,
        coreInfo: VelaCoreInfo?,
        masqueReady: Boolean,
        vpnActive: Boolean,
        isMobileNetwork: Boolean,
        networkKey: String,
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
        physicalTransport: ProbeTransport? = if (isMobileNetwork) ProbeTransport.MOBILE else ProbeTransport.WIFI,
        batteryWarningAcknowledged: Boolean = false,
        logLimit: Int = Int.MAX_VALUE,
    ): String {
        val telemetry = DiagnosticTelemetry(vpnActive, warpState, tunSnap)
        val activeMode = telemetry.mode
        // The analyzer also includes the native code in its summary.
        val mSnap = telemetry.masque?.let {
            it.copy(errorCode = safeMasqueText(it.errorCode.orEmpty()), errorMessage = safeMasqueText(it.errorMessage.orEmpty()))
        }
        val masqueSni = tuning.masqueSni.trim()
        val tun = telemetry.tun
        val mobile = physicalTransport == ProbeTransport.MOBILE
        val networkLabel = when (physicalTransport) {
            ProbeTransport.MOBILE -> "Мобильная"
            ProbeTransport.WIFI -> "Wi-Fi"
            ProbeTransport.ETHERNET -> "Ethernet (LAN)"
            ProbeTransport.OTHER -> "Другая сеть"
            null -> "Нет физической сети"
        }
        val liveKey = when (physicalTransport) {
            ProbeTransport.MOBILE, ProbeTransport.WIFI, ProbeTransport.ETHERNET ->
                networkKey.takeIf { it.isNotBlank() && it != "default" }
            else -> null
        }
        val effManualActive = app.velamirel.client.dpi.VelaDpiProxyController.isManualCustomStrategyActive(tuning, mobile)
        val automatic = rescanBlockReason(
            vpnActive = vpnActive,
            engineActive = vpnActive || dpiState.running,
            mode = activeMode,
            manualStrategyActive = effManualActive,
            autopilotEnabled = autopilotState.enabled,
        ) == null
        val currentAutopilot = autopilotState.forNetworkOwner(liveKey.takeIf { automatic }, vpnActive)
        val apSnap = currentAutopilot.snapshot
        val visibleLogs = reportLines(logs, logLimit)
        val analysis = VelaProblemAnalyzer.analyze(
            vpnActive = vpnActive,
            tuning = tuning,
            tunSnap = tunSnap,
            warpState = if (mSnap == null) warpState else warpState.copy(masqueStatus = mSnap),
            autopilotState = currentAutopilot,
            dpiState = dpiState,
            tgState = tgState,
            logs = logs,
            strictPrivateDnsHost = strictPrivateDnsHost,
            batteryUnrestricted = batteryUnrestricted,
            oemAggressiveBgKiller = oemAggressiveBgKiller,
            batteryWarningAcknowledged = batteryWarningAcknowledged,
            physicalTransport = physicalTransport,
            physicalNetworkKey = liveKey,
        )
        val effectiveEndpoint = when {
            tuning.warpEndpointPreset == "custom" && tuning.customWarpEndpoint.isNotBlank() -> tuning.customWarpEndpoint.trim()
            tuning.warpEndpointPreset != "auto" && tuning.warpEndpointPreset != "custom" -> tuning.warpEndpointPreset
            else -> "auto"
        }
        val activePreset = tun?.preset?.takeIf { it.isNotBlank() } ?: dpiState.preset.key

        return buildString {
            appendLine("=== VELA MIREL — ДИАГНОСТИЧЕСКИЙ ОТЧЁТ ===")
            appendLine("Время отчёта : ${device.generatedAt}")
            appendLine("Приложение   : ${device.appId} v${device.appVersion}")
            if (coreInfo != null) {
                appendLine(
                    "Ядро         : ${coreInfo.engine} ${coreInfo.version} | " +
                        "MASQUE lib=${yn(masqueReady)} | " +
                        "TUN DNS=${coreInfo.virtualTunDnsV4}/${coreInfo.virtualTunDnsV6} | " +
                        "MSS=${coreInfo.warpSafeMss} | JNI bridge=${yn(coreInfo.dynamicJniMask and 1 != 0)} " +
                        "H2=${yn(coreInfo.dynamicJniMask and 2 != 0)}"
                )
            } else {
                appendLine("Ядро         : ожидает инициализации | MASQUE lib=${yn(masqueReady)}")
            }
            appendLine()
            append(redactSensitiveLogLine(VelaProblemAnalyzer.formatSummaryHeader(analysis)))
            appendLine()

            appendLine("[Устройство и ОС]")
            appendLine(
                "Устройство   : ${device.manufacturer} ${device.model} " +
                    "(brand=${device.brand}, code=${device.deviceCode})"
            )
            appendLine("Android      : ${device.androidRelease} (API ${device.sdkInt}, патч ${device.securityPatch})")
            appendLine("Прошивка/ОС  : ${device.osSkin} (${device.buildDisplay})")
            appendLine("Архитектура  : ${device.primaryAbi}")
            appendLine()

            appendLine("[Сеть и режим]")
            appendLine(
                "Состояние    : ${if (vpnActive) "VPN активен" else "VPN выключен"} | " +
                    "vpnType=${tuning.vpnMode}"
            )
            appendLine(
                "Режим        : ${modeDisplayName(activeMode)} (${activeMode.key}) | " +
                    "opMode=${tuning.engineOperatingMode}"
            )
            // An old build may provide a public AS number. Do not copy opaque network identifiers.
            val asn = apSnap.ispAsn.takeIf { it.matches(Regex("AS[0-9]{1,10}")) }
            appendLine(
                "Сеть         : $networkLabel | net=${liveKey ?: "-"}" +
                    (asn?.let { " | ISP=$it" } ?: "")
            )
            appendLine(
                "IP-стек      : ${tuning.ipStackMode} | Обход RU-приложений=${yn(tuning.bypassRuApps)} | " +
                    "Список=${tuning.appListType} (выбрано=${tuning.excludedPackages.size})"
            )
            appendLine()

            appendLine("[DPI и Автопилот]")
            appendLine(
                "Пресет / DPI : preset=$activePreset | method=${tuning.dpiDesyncMethod} | " +
                    "tlsRec=${yn(tuning.dpiTlsRecEnabled)} | anti16kb=${yn(tuning.dpiAnti16kbEnabled)} | " +
                    "dropSack=${yn(tuning.dpiDropSackEnabled)}"
            )
            val effStrategyName = app.velamirel.client.dpi.VelaDpiProxyController.effectiveStrategyName(tuning, mobile)
            val effCustomArgs = app.velamirel.client.dpi.VelaDpiProxyController.effectiveCustomArgs(tuning, mobile)
            // Idle snapshots retain the previous winner. Only attribute metrics to a live owner.
            val active = apSnap.takeIf { automatic && it.state == "active" }
            appendLine(
                "Доп. DPI     : hostAutolearn=${yn(tuning.hostAutolearnEnabled)} | " +
                    "dropQuic443=${yn(tuning.dropQuicOn443)} | " +
                    "splitNet=${yn(tuning.dpiSplitByNetwork)} | " +
                    "manualActive=${yn(effManualActive)} | " +
                    "strategyName=${redactSensitiveLogLine(effStrategyName.trim()).ifEmpty { "-" }} | " +
                    "customArgs=${redactSensitiveLogLine(effCustomArgs.trim()).ifEmpty { "none" }}"
            )
            appendLine(
                "Автопилот    : вкл=${yn(autopilotState.enabled)} | статус=${apSnap.state} | " +
                    "диагноз=${apSnap.diagnosis} | стратегия=${redactSensitiveLogLine(active?.activeLabel.orEmpty()).ifBlank { "-" }} | " +
                    "hs=${active?.handshakeMs?.takeIf { it > 0 }?.let { "${it}ms" } ?: "-"} | " +
                    "bps=${active?.scoreBps?.takeIf { it > 0 } ?: "-"} | кэш=${apSnap.cachedTriplets} | " +
                    "warpFallback=${yn(tuning.autopilotWarpFallback)}"
            )
            if (active?.hasActiveHistory == true) {
                appendLine(
                    "Качество     : scope=${active.historyScope} | rating=${active.historyRating}/100 | " +
                        "checks=${active.historySamples} | failed=${active.historyFailures}"
                )
            }
            if (automatic && (apSnap.state == "active" || apSnap.state == "warp_recommended")) {
                val decision = active?.decision
                val health = apSnap.health
                if (decision != null || health != null) {
                    appendLine(
                        "Решение      : action=${decision?.action ?: "-"} | reason=${decision?.reason ?: "-"} | " +
                            "runtimeHealth=${health?.code ?: "-"}"
                    )
                }
            }
            if (active != null && (active.tspuProfile.isNotBlank() || active.synthesizedArgs.isNotBlank())) {
                appendLine(
                    "Анализатор   : profile=${active.tspuProfile.ifBlank { "-" }} | " +
                        "synth=${redactSensitiveLogLine(active.synthesizedArgs).ifBlank { "-" }}"
                )
            }
            if (tun != null) {
                appendLine(
                    "TUN потоки   : up=${yn(tun.running)} | active=${tun.activeTcpFlows} | " +
                        "dpi=${tun.dpiFlows} | tg=${tun.telegramFlows} | " +
                        "dropQuic=${tun.droppedQuic} (пакеты UDP/443, отброшенные локальным правилом)"
                )
                val directMode = activeMode == TunnelRoutingMode.DPI_ONLY || activeMode == TunnelRoutingMode.HYBRID_WARP_SPLIT
                if (directMode && liveKey != null && (tun.directQuicSent > 0 || tun.directQuicFallback > 0)) {
                    // A late reply can count both as a timeout and as a reply on the same flow.
                    appendLine(
                        "Прямой QUIC  : потоков=${tun.directQuicSent} | с ответом=${tun.directQuicReply} | " +
                            "получили ≥16 КиБ=${tun.directQuicData} | без ответа в срок=${tun.directQuicTimeout} | " +
                            "подсказок перейти на TCP=${tun.directQuicFallback}"
                    )
                }
                appendLine(trafficCounters(telemetry))
                appendLine(
                    "TUN DPI      : hsOk=${tun.dpiHandshakeOk} | zeroEof=${tun.dpiZeroEof} | " +
                        "16KB_stall=${tun.dpiThrottled16kb}"
                )
            }
            appendLine()

            appendLine("[WARP (AWG / MASQUE)]")
            appendLine(
                "Настройки    : transport=${tuning.masqueTransport} | v4only=${yn(tuning.warpIpv4Only)} | " +
                    "endpoint=${redactSensitiveLogLine(effectiveEndpoint)} | " +
                    "masqueEndpoint=${if (tuning.masqueEndpoint.isEmpty()) "auto" else "manual"} | " +
                    "masqueSni=${if (masqueSni.isEmpty()) "auto" else "manual"} | " +
                    "junk=${tuning.awgJunkPreset} | I1=${tuning.awgI1Preset} | " +
                    "warpDnsSaved=${tuning.warpDnsPreset} | " +
                    "warpDnsOverride=${yn(MasqueConfigBuilder.resolveDnsUrls(tuning).warpOverrideUrl != null)} | splitTarget=${yn(tuning.targetWarpSplitEnabled)} | " +
                    "ytWarp=${yn(tuning.hybridYoutubeAlwaysWarp)} | " +
                    "customConf=${yn(tuning.customAwgConfigEnabled && warpState.customAwgSummary != null)}"
            )
            appendLine("Ключи WARP   : awgId=${yn(warpState.awgEnrolled)} | masqueId=${yn(warpState.masqueEnrolled)}")
            tunnelEvidence(telemetry, liveKey, logs)?.let { appendLine(it) }
            telemetry.awg?.let { awg ->
                appendLine(
                    "AWG          : awgUp=${yn(awg.awgConnected)} | phase=${awg.warpPhase} | " +
                        "mode=${awg.warpMode} | hs=${awg.awgHandshakes} | " +
                        "splitPkt=${awg.warpSplitPkts} | h2Esc=${yn(awg.awgEscalatedH2)}"
                )
            }
            if (!warpState.lastError.isNullOrBlank()) {
                val error = if (activeMode == TunnelRoutingMode.FULL_WARP_MASQUE) {
                    safeMasqueText(warpState.lastError)
                } else redactSensitiveLogLine(warpState.lastError)
                appendLine("Ошибка WARP  : $error")
            }
            if (mSnap != null) {
                appendLine(
                    "MASQUE       : phase=${mSnap.phase} | tx=${mSnap.transport} | fam=${mSnap.endpointFamily.ifBlank { "-" }} | " +
                        "v4=${yn(mSnap.ipv4Available)} | v6=${yn(mSnap.ipv6Available)} | rec=${mSnap.reconnectCount} | " +
                        "байты MASQUE=↑${formatBytes(mSnap.txBytes)} / ↓${formatBytes(mSnap.rxBytes)}"
                )
                appendLine(
                    "MASQUE DNS   : active=${safeProviderLabel(mSnap.activeDnsProvider)}(${mSnap.dnsLatencyMs}ms) | " +
                        "game=${safeProviderLabel(mSnap.activeGameDnsProvider)}(${mSnap.gameDnsLatencyMs}ms) | q=${mSnap.smartDnsQueries}"
                )
                if (mSnap.errorCode.isNotBlank() || mSnap.errorMessage.isNotBlank()) {
                    appendLine("MASQUE err   : code=${mSnap.errorCode} | msg=${mSnap.errorMessage}")
                }
            } else if (telemetry.masqueActive) {
                appendLine("MASQUE       : ожидание данных")
            }
            appendLine()

            appendLine("[DNS и Smart-DNS]")
            appendLine(
                "Конфиг DNS   : DoH=${yn(tuning.dohEnabled)} | провайдер=${tuning.dnsProvider} | " +
                    "custom=${sanitizeCustomDoh(tuning.customDohUrl)} | fallback=${tuning.dnsFallbackIp.ifBlank { "none" }} | " +
                    "strictPrivateDns=${strictPrivateDnsHost?.takeIf { it.isNotBlank() } ?: "off"}"
            )
            appendLine(
                "Smart-DNS    : AI=${yn(tuning.aiSplitEnabled)}(${tuning.aiDotSni}) | " +
                    "Игровой DNS=${yn(tuning.gameDnsEnabled)} | YouTube EU DoH (DPI/гибрид)=${yn(tuning.youtubeEuDoh)}"
            )
            val warpSitesCount = tuning.customSplitDomains.split(',').count { it.isNotBlank() }
            val bypassCount = tuning.customBypassDomains.split(',').count { it.isNotBlank() }
            appendLine(
                "Авто-режим   : split=${yn(tuning.modeSplitByNetwork)} " +
                    "(wifi=${tuning.wifiRoutingMode.ifBlank { "-" }} / mob=${tuning.mobileRoutingMode.ifBlank { "-" }}) | " +
                    "warpSites=$warpSitesCount | bypassSites=$bypassCount"
            )
            if (tun != null) {
                appendLine(
                    "Статистика   : запросов=${tun.dnsQueries} | кэш=${tun.dnsCacheHits} | " +
                        "fastSynth=${tun.dnsFastSynth} | aiSplit=${tun.dnsAiSplit} | rtt=${tun.dnsRttMs}ms"
                )
            }
            appendLine()

            appendLine("[Прокси (SOCKS5 / Telegram)]")
            appendLine(
                "SOCKS5       : активен=${yn(dpiState.running)}:${dpiState.listenPort} | " +
                    "LAN=${yn(tuning.lanProxyEnabled)} | bind=${tuning.proxyIp}:${tuning.proxyPort}"
            )
            appendLine(
                "Telegram     : inVpnSmart=${yn(tuning.telegramSmartRouting)} | " +
                    "dpiWebAwgRequested=${yn(tuning.telegramWebViaAwg)} | " +
                    "syncWithVpn=${yn(tuning.tgSyncWithVpn)} | " +
                    "MTProto=${yn(tgState.running)}:${tgState.listenPort} | " +
                    "CF=${yn(tuning.tgCfEnabled)}(${tuning.tgCfDomain.trim().ifEmpty { "auto" }}) | " +
                    "HTTP80=${yn(analysis.tgHttp80Enabled)} | tlsSplit=${yn(tuning.tgTlsSplit)} | " +
                    "pool=${tuning.tgPoolSize} | buf=${tuning.tgBufferKb}KB"
            )

            appendLine("Звонки Telegram: качество не проверялось. MTProto показывает только состояние прокси.")
            if (visibleLogs.any { "call_udp path=" in it }) {
                appendLine("Наблюдения UDP (call_udp) за время журнала. out — очередь AWG или запись в мост MASQUE, back — обратные пакеты, rejected — отказ при отправке.")
                appendLine("telegram_dc — узлы Telegram, stun_peer — другие узлы STUN любого приложения. Эти данные не подтверждают звук.")
                appendLine("Для IPv4 и IPv6 показаны исходящие запросы и входящие успешные ответы STUN Binding (bind/bound) и TURN Allocate (alloc/allocated).")
                appendLine("errors — входящие ошибки STUN, включая запрос авторизации. TURN send/data — отправка и приём, control — прочие служебные сообщения STUN/TURN.")
                appendLine("other_out/other_back — остальные UDP-пакеты в обе стороны. Счётчики накопительные, без привязки к конкретному звонку.")
            }
            if (visibleLogs.size < minOf(logLimit, logs.size)) {
                appendLine("Длинные строки не поместились в предпросмотр. Сохраните журнал в файл.")
            }
            if (visibleLogs.isNotEmpty()) {
                appendLine()
                appendLine("[Журнал событий (${visibleLogs.size} записей)]")
                visibleLogs.forEach { line ->
                    val masqueError = "[APP/masque]" in line && MASQUE_ERROR.containsMatchIn(line)
                    appendLine(if (masqueError) safeMasqueText(line) else redactSensitiveLogLine(line))
                }
            }
        }
    }

    // Historical errors can still name an earlier SNI after a change or a return to Auto.
    private val MASQUE_ERROR = Regex("""(?:\b|_)(?:err|error|failed|failure|sni)(?:\b|_)""", RegexOption.IGNORE_CASE)
    private val MASQUE_HOST = Regex("""(?<![A-Za-z0-9.-])[A-Za-z0-9-]+\.[A-Za-z0-9.-]+""")

    private fun safeMasqueText(text: String): String =
        MASQUE_HOST.replace(redactSensitiveLogLine(text)) { match ->
            // Preserve timestamps, measurements and numeric endpoint addresses.
            if (match.value.any(Char::isLetter)) "[REDACTED]" else match.value
        }

    private const val SECRET_FIELDS =
        "private_key|privateKey|preshared_key|presharedKey|identityJson|access_token|accessToken|refresh_token|refreshToken|" +
            "auth_token|authToken|token|secret|authorization|auth|sig|signature|bearer|license|license_key|licenseKey|api_key|apiKey|api-key|password|pass|cookie"
    private val JSON_SECRET_KEY = Regex(
        """\\?"($SECRET_FIELDS)\\?"\s*:\s*""",
        RegexOption.IGNORE_CASE,
    )
    private val CREDENTIAL_HEADER = Regex(
        """\b((?:set-)?cookie|(?:proxy-)?authorization|x-api-key)\s*:[^\r\n]*""",
        RegexOption.IGNORE_CASE,
    )
    private val URL_USERINFO = Regex(
        """(\b[a-z][a-z0-9+.-]{0,20}://)[^/\s?#@]+@""",
        RegexOption.IGNORE_CASE,
    )
    private val REDACT_KV_SECRET_REGEX = Regex(
        """\b($SECRET_FIELDS)\s*[:=]\s*("[^"]*"?|'[^']*'?|[^\s,;|&]+)""",
        RegexOption.IGNORE_CASE,
    )
    private val REDACT_BEARER_REGEX = Regex(
        """\b(Bearer|Basic)\s+[A-Za-z0-9._~+/-]+=*""",
        RegexOption.IGNORE_CASE,
    )
    private val REDACT_URL_QUERY_SECRET_REGEX = Regex(
        """([?&](?:token|access_token|key|api_key|apikey|secret|auth|authorization|sig|signature|password|pass|license)=)[^&\s"'#]+""",
        RegexOption.IGNORE_CASE,
    )
    private val REDACT_PKCS8_PREFIX_REGEX = Regex(
        """\b(MHcCAQEE|MIGHAgEA)[A-Za-z0-9+/=_-]*""",
    )

    // Repeated regex alternation over a long quoted value can exhaust a JVM stack.
    // Scan escaped strings once and fail closed for an incomplete or nested payload.
    private fun redactJsonValues(text: String): String {
        var match = JSON_SECRET_KEY.find(text) ?: return text
        val output = StringBuilder()
        var start = 0
        while (true) {
            output.append(text, start, match.range.first)
                .append('"').append(match.groupValues[1]).append("\":\"[REDACTED]\"")
            start = match.range.last + 1
            if (text.getOrNull(start) != '"') return output.toString()
            start++
            while (start < text.length) {
                when (text[start++]) {
                    '\\' -> if (start < text.length) start++
                    '"' -> break
                }
            }
            match = JSON_SECRET_KEY.find(text, start)
                ?: return output.append(text, start, text.length).toString()
        }
    }

    internal fun redactSensitiveLogLine(line: String): String {
        if (line.isEmpty()) return line
        var out = line
        if (out.contains("://") && out.contains('@')) {
            out = URL_USERINFO.replace(out) { it.groupValues[1] + "[REDACTED]@" }
        }
        if (out.contains("identityJson", ignoreCase = true) ||
            out.contains("private_key", ignoreCase = true) ||
            out.contains("privateKey", ignoreCase = true) ||
            out.contains("preshared_key", ignoreCase = true) ||
            out.contains("presharedKey", ignoreCase = true) ||
            out.contains("access_token", ignoreCase = true) ||
            out.contains("token", ignoreCase = true) ||
            out.contains("secret", ignoreCase = true) ||
            out.contains("auth", ignoreCase = true) ||
            out.contains("bearer", ignoreCase = true) ||
            out.contains("basic", ignoreCase = true) ||
            out.contains("license", ignoreCase = true) ||
            out.contains("api_key", ignoreCase = true) ||
            out.contains("api-key", ignoreCase = true) ||
            out.contains("apikey", ignoreCase = true) ||
            out.contains("password", ignoreCase = true) ||
            out.contains("pass", ignoreCase = true) ||
            out.contains("cookie", ignoreCase = true) ||
            out.contains("sig", ignoreCase = true) ||
            out.contains('?') ||
            out.contains('&')
        ) {
            if (out.contains('"')) out = redactJsonValues(out)
            if (out.contains(':')) out = CREDENTIAL_HEADER.replace(out) { it.groupValues[1] + ": [REDACTED]" }
            out = REDACT_URL_QUERY_SECRET_REGEX.replace(out) { m ->
                "${m.groupValues[1]}[REDACTED]"
            }
            out = REDACT_BEARER_REGEX.replace(out) { m ->
                "${m.groupValues[1]} [REDACTED]"
            }
            out = REDACT_KV_SECRET_REGEX.replace(out) { m ->
                "${m.groupValues[1]}=[REDACTED]"
            }
        }
        if (out.contains("MHcCAQEE") || out.contains("MIGHAgEA")) {
            out = REDACT_PKCS8_PREFIX_REGEX.replace(out, "[REDACTED]")
        }
        return out
    }

    private fun yn(flag: Boolean): String = if (flag) "да" else "нет"

    private inline fun safeBuildField(crossinline block: () -> String?): String =
        runCatching { block()?.trim().orEmpty() }.getOrDefault("")

    private fun readSystemProp(key: String): String = runCatching {
        val spClass = Class.forName("android.os.SystemProperties")
        val getMethod = spClass.getMethod("get", String::class.java, String::class.java)
        (getMethod.invoke(null, key, "") as? String)?.trim().orEmpty()
    }.getOrDefault("")
}
