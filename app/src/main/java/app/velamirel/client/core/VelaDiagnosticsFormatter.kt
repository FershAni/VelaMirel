package app.velamirel.client.core

import android.os.Build
import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.dpi.DpiProxyUiState
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.tg.TelegramProxyState
import app.velamirel.client.warp.WarpUiState
import java.net.URI
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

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

    fun formatBytes(bytes: Long): String {
        val safe = bytes.coerceAtLeast(0L)
        return when {
            safe >= 1024L * 1024L * 1024L -> String.format(Locale.US, "%.2f GB", safe / (1024.0 * 1024.0 * 1024.0))
            safe >= 1024L * 1024L -> String.format(Locale.US, "%.2f MB", safe / (1024.0 * 1024.0))
            safe >= 1024L -> String.format(Locale.US, "%.1f KB", safe / 1024.0)
            else -> "$safe B"
        }
    }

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
    ): String {
        val mSnap = warpState.masqueStatus
        val apSnap = autopilotState.snapshot
        val effectiveEndpoint = when {
            tuning.warpEndpointPreset == "custom" && tuning.customWarpEndpoint.isNotBlank() -> tuning.customWarpEndpoint.trim()
            tuning.warpEndpointPreset != "auto" && tuning.warpEndpointPreset != "custom" -> tuning.warpEndpointPreset
            else -> "auto"
        }
        val activePreset = tunSnap?.preset?.takeIf { it.isNotBlank() } ?: dpiState.preset.key

        return buildString {
            appendLine("=== VELA MIREL — ДИАГНОСТИЧЕСКИЙ ОТЧЁТ ===")
            appendLine("Время отчёта : ${device.generatedAt}")
            appendLine("Приложение   : ${device.appId} v${device.appVersion}")
            if (coreInfo != null) {
                appendLine(
                    "Ядро         : ${coreInfo.engine} ${coreInfo.version} | " +
                        "MASQUE lib=${yn(masqueReady)} | " +
                        "TUN DNS=${coreInfo.virtualTunDnsV4}/${coreInfo.virtualTunDnsV6} | " +
                        "MSS=${coreInfo.warpSafeMss}"
                )
            } else {
                appendLine("Ядро         : ожидает инициализации | MASQUE lib=${yn(masqueReady)}")
            }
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
                "Режим        : ${modeDisplayName(warpState.mode)} (${warpState.mode.key}) | " +
                    "opMode=${tuning.engineOperatingMode}"
            )
            appendLine(
                "Сеть / Опер. : ${if (isMobileNetwork) "Мобильная" else "Wi-Fi"} | " +
                    "net=${networkKey.ifBlank { apSnap.networkKey }} | ASN=${apSnap.ispAsn}"
            )
            appendLine(
                "IP-стек      : ${tuning.ipStackMode} | Обход RU-приложений=${yn(tuning.bypassRuApps)} | " +
                    "Список=${tuning.appListType} (исключено=${tuning.excludedPackages.size})"
            )
            appendLine()

            appendLine("[DPI и Автопилот]")
            appendLine(
                "Пресет / DPI : preset=$activePreset | method=${tuning.dpiDesyncMethod} | " +
                    "tlsRec=${yn(tuning.dpiTlsRecEnabled)} | anti16kb=${yn(tuning.dpiAnti16kbEnabled)} | " +
                    "dropSack=${yn(tuning.dpiDropSackEnabled)}"
            )
            val effManualActive = app.velamirel.client.dpi.VelaDpiProxyController.isManualCustomStrategyActive(tuning, isMobileNetwork)
            val effStrategyName = app.velamirel.client.dpi.VelaDpiProxyController.effectiveStrategyName(tuning, isMobileNetwork)
            val effCustomArgs = app.velamirel.client.dpi.VelaDpiProxyController.effectiveCustomArgs(tuning, isMobileNetwork)
            appendLine(
                "Доп. DPI     : hostAutolearn=${yn(tuning.hostAutolearnEnabled)} | " +
                    "dropQuic443=${yn(tuning.dropQuicOn443)} | " +
                    "splitNet=${yn(tuning.dpiSplitByNetwork)} | " +
                    "manualActive=${yn(effManualActive)} | " +
                    "strategyName=${effStrategyName.trim().ifEmpty { "-" }} | " +
                    "customArgs=${effCustomArgs.trim().ifEmpty { "none" }}"
            )
            appendLine(
                "Автопилот    : вкл=${yn(autopilotState.enabled)} | статус=${apSnap.state} | " +
                    "диагноз=${apSnap.diagnosis} | стратегия=${apSnap.activeLabel.ifBlank { "-" }} | " +
                    "hs=${apSnap.handshakeMs}ms | bps=${apSnap.scoreBps} | кэш=${apSnap.cachedTriplets} | " +
                    "warpFallback=${yn(tuning.autopilotWarpFallback)}"
            )
            if (apSnap.tspuProfile.isNotBlank() || apSnap.synthesizedArgs.isNotBlank()) {
                appendLine(
                    "Анализатор   : profile=${apSnap.tspuProfile.ifBlank { "-" }} | " +
                        "synth=${apSnap.synthesizedArgs.ifBlank { "-" }}"
                )
            }
            if (tunSnap != null) {
                appendLine(
                    "TUN потоки   : up=${yn(tunSnap.running)} | active=${tunSnap.activeTcpFlows} | " +
                        "dpi=${tunSnap.dpiFlows} | tg=${tunSnap.telegramFlows} | " +
                        "dropQuic=${tunSnap.droppedQuic} | трафик=↑${formatBytes(tunSnap.txBytes)} / ↓${formatBytes(tunSnap.rxBytes)}"
                )
                appendLine(
                    "TUN DPI      : hsOk=${tunSnap.dpiHandshakeOk} | zeroEof=${tunSnap.dpiZeroEof} | " +
                        "16KB_stall=${tunSnap.dpiThrottled16kb}"
                )
            }
            appendLine()

            appendLine("[WARP (AWG / MASQUE)]")
            appendLine(
                "Настройки    : transport=${tuning.masqueTransport} | v4only=${yn(tuning.warpIpv4Only)} | " +
                    "endpoint=$effectiveEndpoint | masqueSni=${tuning.masqueSni.ifBlank { "auto" }} | " +
                    "junk=${tuning.awgJunkPreset} | I1=${tuning.awgI1Preset} | " +
                    "warpDns=${tuning.warpDnsPreset} | splitTarget=${yn(tuning.targetWarpSplitEnabled)} | " +
                    "ytWarp=${yn(tuning.hybridYoutubeAlwaysWarp)} | " +
                    "customConf=${yn(tuning.customAwgConfigEnabled && warpState.customAwgSummary != null)}"
            )
            val awgRuntimeSuffix = if (tunSnap != null) {
                " | mode=${tunSnap.warpMode} | hs=${tunSnap.awgHandshakes} | " +
                    "splitPkt=${tunSnap.warpSplitPkts} | h2Esc=${yn(tunSnap.awgEscalatedH2)}"
            } else {
                ""
            }
            appendLine(
                "Ключи / AWG  : awgId=${yn(warpState.awgEnrolled)} | masqueId=${yn(warpState.masqueEnrolled)} | " +
                    "awgUp=${yn(warpState.awgConnected)} | phase=${warpState.warpPhase}$awgRuntimeSuffix"
            )
            if (!warpState.lastError.isNullOrBlank()) {
                appendLine("Ошибка WARP  : ${redactSensitiveLogLine(warpState.lastError)}")
            }
            if (mSnap != null) {
                appendLine(
                    "MASQUE       : phase=${mSnap.phase} | tx=${mSnap.transport} | fam=${mSnap.endpointFamily.ifBlank { "-" }} | " +
                        "v4=${yn(mSnap.ipv4Available)} | v6=${yn(mSnap.ipv6Available)} | rec=${mSnap.reconnectCount} | " +
                        "трафик=↑${formatBytes(mSnap.txBytes)} / ↓${formatBytes(mSnap.rxBytes)}"
                )
                appendLine(
                    "MASQUE DNS   : active=${mSnap.activeDnsProvider}(${mSnap.dnsLatencyMs}ms) | " +
                        "game=${mSnap.activeGameDnsProvider}(${mSnap.gameDnsLatencyMs}ms) | q=${mSnap.smartDnsQueries}"
                )
                if (mSnap.errorCode.isNotBlank() || mSnap.errorMessage.isNotBlank()) {
                    appendLine("MASQUE err   : code=${mSnap.errorCode} | msg=${redactSensitiveLogLine(mSnap.errorMessage)}")
                }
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
                    "Игровой DNS=${yn(tuning.gameDnsEnabled)} | YouTube EU DoH=${yn(tuning.youtubeEuDoh)}"
            )
            val warpSitesCount = tuning.customSplitDomains.split(',').count { it.isNotBlank() }
            val bypassCount = tuning.customBypassDomains.split(',').count { it.isNotBlank() }
            appendLine(
                "Авто-режим   : split=${yn(tuning.modeSplitByNetwork)} " +
                    "(wifi=${tuning.wifiRoutingMode.ifBlank { "-" }} / mob=${tuning.mobileRoutingMode.ifBlank { "-" }}) | " +
                    "warpSites=$warpSitesCount | bypassSites=$bypassCount"
            )
            if (tunSnap != null) {
                appendLine(
                    "Статистика   : запросов=${tunSnap.dnsQueries} | кэш=${tunSnap.dnsCacheHits} | " +
                        "fastSynth=${tunSnap.dnsFastSynth} | aiSplit=${tunSnap.dnsAiSplit} | rtt=${tunSnap.dnsRttMs}ms"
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
                    "syncWithVpn=${yn(tuning.tgSyncWithVpn)} | " +
                    "MTProto=${yn(tgState.running)}:${tgState.listenPort} | " +
                    "CF=${yn(tuning.tgCfEnabled)}(${tuning.tgCfDomain.trim().ifEmpty { "auto" }}) | " +
                    "HTTP80=${yn(tuning.tgHttp80Enabled)} | tlsSplit=${yn(tuning.tgTlsSplit)} | " +
                    "pool=${tuning.tgPoolSize} | buf=${tuning.tgBufferKb}KB"
            )

            if (logs.isNotEmpty()) {
                appendLine()
                appendLine("[Журнал событий (${logs.size} записей)]")
                logs.forEach { appendLine(redactSensitiveLogLine(it)) }
            }
        }
    }

    private val REDACT_JSON_SECRET_REGEX = Regex(
        """\\?"(private_key|privateKey|preshared_key|presharedKey|identityJson|access_token|token|secret|authorization|bearer|license|license_key|licenseKey|api_key|apiKey|password|pass|cookie)\\?"\s*:\s*\\?"(?:\\.|[^"\\])*\\?"?""",
        RegexOption.IGNORE_CASE,
    )
    private val REDACT_KV_SECRET_REGEX = Regex(
        """\b(private_key|privateKey|preshared_key|presharedKey|identityJson|access_token|token|secret|authorization|bearer|license|license_key|licenseKey|api_key|apiKey|password|pass|sig|signature)\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;|&]+)""",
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

    internal fun redactSensitiveLogLine(line: String): String {
        if (line.isEmpty()) return line
        var out = line
        if (out.contains("identityJson", ignoreCase = true) ||
            out.contains("private_key", ignoreCase = true) ||
            out.contains("privateKey", ignoreCase = true) ||
            out.contains("preshared_key", ignoreCase = true) ||
            out.contains("presharedKey", ignoreCase = true) ||
            out.contains("access_token", ignoreCase = true) ||
            out.contains("token", ignoreCase = true) ||
            out.contains("secret", ignoreCase = true) ||
            out.contains("authorization", ignoreCase = true) ||
            out.contains("bearer", ignoreCase = true) ||
            out.contains("basic", ignoreCase = true) ||
            out.contains("license", ignoreCase = true) ||
            out.contains("api_key", ignoreCase = true) ||
            out.contains("apikey", ignoreCase = true) ||
            out.contains("password", ignoreCase = true) ||
            out.contains("pass", ignoreCase = true) ||
            out.contains("cookie", ignoreCase = true) ||
            out.contains("sig", ignoreCase = true) ||
            out.contains('?') ||
            out.contains('&')
        ) {
            out = REDACT_JSON_SECRET_REGEX.replace(out) { m ->
                "\"${m.groupValues[1]}\":\"[REDACTED]\""
            }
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
