package app.velamirel.client.settings

import android.content.Context
import app.velamirel.client.BuildConfig
import app.velamirel.client.autopilot.VelaAutopilotController
import app.velamirel.client.core.DpiPreset
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.dpi.DpiStrategyCatalog
import app.velamirel.client.dpi.SavedDpiStrategy
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.tg.VelaTelegramProxyController
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.VelaAccentPreset
import app.velamirel.client.vpn.VelaQuickTileService
import app.velamirel.client.vpn.VelaVpnService
import app.velamirel.client.warp.VelaWarpController
import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.util.Locale

data class BackupImportSummary(
    val ok: Boolean,
    val sourceFormat: String,
    val importedKeys: Int,
    val error: String? = null,
)

internal data class ParsedBackupConfig(
    val ok: Boolean,
    val sourceFormat: String,
    val importedKeys: Int,
    val routingMode: TunnelRoutingMode? = null,
    val dpiPreset: DpiPreset? = null,
    val autopilotEnabled: Boolean? = null,
    val surfaceTheme: SurfaceTheme? = null,
    val accentPreset: VelaAccentPreset? = null,
    val animationsEnabled: Boolean? = null,
    val engineOperatingMode: String? = null,
    val expertMode: Boolean? = null,
    val largeFont: Boolean? = null,
    val vpnMode: String? = null,
    val lanProxyEnabled: Boolean? = null,
    val proxyIp: String? = null,
    val proxyPort: Int? = null,
    val ipStackMode: String? = null,
    val networkProfilesEnabled: Boolean? = null,
    val hostAutolearnEnabled: Boolean? = null,
    val dpiDesyncMethod: String? = null,
    val dpiTlsRecEnabled: Boolean? = null,
    val dpiAnti16kbEnabled: Boolean? = null,
    val dpiDropSackEnabled: Boolean? = null,
    val dpiCustomArgs: String? = null,
    val dpiManualStrategyActive: Boolean? = null,
    val dpiActiveStrategyName: String? = null,
    val dpiSplitByNetwork: Boolean? = null,
    val dpiMobileCustomArgs: String? = null,
    val dpiMobileManualStrategyActive: Boolean? = null,
    val dpiMobileActiveStrategyName: String? = null,
    val savedDpiStrategies: List<SavedDpiStrategy>? = null,
    val dpiBufferSize: Int? = null,
    val dpiMaxConnections: Int? = null,
    val dropQuicOn443: Boolean? = null,
    val aiSplitEnabled: Boolean? = null,
    val aiDotSni: String? = null,
    val youtubeEuDoh: Boolean? = null,
    val dohEnabled: Boolean? = null,
    val dnsProvider: String? = null,
    val customDohUrl: String? = null,
    val dnsFallbackIp: String? = null,
    val gameDnsEnabled: Boolean? = null,
    val bypassRuApps: Boolean? = null,
    val appListType: String? = null,
    val autopilotWarpFallback: Boolean? = null,
    val targetWarpSplitEnabled: Boolean? = null,
    val hybridYoutubeAlwaysWarp: Boolean? = null,
    val masqueTransport: String? = null,
    val masqueSni: String? = null,
    val warpIpv4Only: Boolean? = null,
    val warpEndpointPreset: String? = null,
    val awgJunkPreset: String? = null,
    val awgI1Preset: String? = null,
    val warpDnsPreset: String? = null,
    val customSplitDomains: String? = null,
    val customBypassDomains: String? = null,
    val modeSplitByNetwork: Boolean? = null,
    val wifiRoutingMode: String? = null,
    val mobileRoutingMode: String? = null,
    val customWarpEndpoint: String? = null,
    val customAwgConfigEnabled: Boolean? = null,
    val customAwgFallbackCfEndpoints: Boolean? = null,
    val telegramSmartRouting: Boolean? = null,
    val tgSyncWithVpn: Boolean? = null,
    val tgCfEnabled: Boolean? = null,
    val tgAutostart: Boolean? = null,
    val tgAutostop: Boolean? = null,
    val tgPoolSize: Int? = null,
    val tgBufferKb: Int? = null,
    val tgTlsSplit: Boolean? = null,
    val tgVerbose: Boolean? = null,
    val tgCfDomain: String? = null,
    val tgHttp80Enabled: Boolean? = null,
    val tvRemoteMode: Boolean? = null,
    val appLanguage: String? = null,
    val autoConnect: Boolean? = null,
    val autostartOnBoot: Boolean? = null,
    val excludedPackages: Set<String>? = null,
    val error: String? = null,
)

/**
 * Clean-room JSON backup exporter and legacy `ByeByeDPI+` configuration migrator.
 *
 * Uses `com.google.gson` tree APIs directly so both Android runtime and pure-JVM unit tests run
 * cleanly without `org.json` stubs or reflection ProGuard issues, enforces `<= 2 MiB`, and
 * sanitizes all endpoints, domains, DoT SNIs, and Android package identifiers.
 */
object VelaBackupManager {
    const val MAX_BACKUP_BYTES = 2 * 1024 * 1024
    const val FORMAT_VELA_MIREL = "velamirel"
    const val FORMAT_LEGACY_BYEDPI = "byedpi_legacy"

    private val prettyGson = GsonBuilder().setPrettyPrinting().create()

    private val PRE_DPI_TEST7_FORCED_HTTP80_VERSIONS = setOf(
        "0.2.0-pre-release4",
        "0.2.0-pre-release5",
        "0.2.0-pre-release6",
        "0.2.0-dpi-test1",
        "0.2.0-dpi-test2",
        "0.2.0-dpi-test3",
        "0.2.0-dpi-test4",
        "0.2.0-dpi-test5",
        "0.2.0-dpi-test6",
    )

    fun exportVelaBackupJson(context: Context): String {
        val appCtx = context.applicationContext
        val tuning = VelaSettingsStore.load(appCtx)
        val routingMode = VelaWarpController.loadSavedState(appCtx)
        val dpiPreset = VelaDpiProxyController.loadSavedPreset(appCtx)
        val autopilotEnabled = VelaAutopilotController.loadSavedEnabled(appCtx)

        val excludedArr = JsonArray().apply {
            tuning.excludedPackages.sorted().forEach { add(it) }
        }
        val settingsObj = JsonObject().apply {
            addProperty("routingMode", routingMode.key)
            addProperty("dpiPreset", dpiPreset.key)
            addProperty("autopilotEnabled", autopilotEnabled)
            addProperty("surfaceTheme", tuning.surfaceTheme.key)
            addProperty("accentPreset", tuning.accentPreset.key)
            addProperty("animationsEnabled", tuning.animationsEnabled)
            addProperty("engineOperatingMode", tuning.engineOperatingMode)
            addProperty("expertMode", tuning.expertMode)
            addProperty("largeFont", tuning.largeFont)
            addProperty("vpnMode", tuning.vpnMode)
            addProperty("lanProxyEnabled", tuning.lanProxyEnabled)
            addProperty("proxyIp", tuning.proxyIp)
            addProperty("proxyPort", tuning.proxyPort)
            addProperty("ipStackMode", tuning.ipStackMode)
            addProperty("networkProfilesEnabled", tuning.networkProfilesEnabled)
            addProperty("hostAutolearnEnabled", tuning.hostAutolearnEnabled)
            addProperty("dpiDesyncMethod", tuning.dpiDesyncMethod)
            addProperty("dpiTlsRecEnabled", tuning.dpiTlsRecEnabled)
            addProperty("dpiAnti16kbEnabled", tuning.dpiAnti16kbEnabled)
            addProperty("dpiDropSackEnabled", tuning.dpiDropSackEnabled)
            addProperty("dpiCustomArgs", tuning.dpiCustomArgs)
            addProperty("dpiManualStrategyActive", tuning.dpiManualStrategyActive)
            addProperty("dpiActiveStrategyName", tuning.dpiActiveStrategyName)
            addProperty("dpiSplitByNetwork", tuning.dpiSplitByNetwork)
            addProperty("dpiMobileCustomArgs", tuning.dpiMobileCustomArgs)
            addProperty("dpiMobileManualStrategyActive", tuning.dpiMobileManualStrategyActive)
            addProperty("dpiMobileActiveStrategyName", tuning.dpiMobileActiveStrategyName)
            add("savedDpiStrategies", JsonArray().apply {
                for (s in VelaSettingsStore.sanitizeSavedStrategies(tuning.savedDpiStrategies)) {
                    add(JsonObject().apply {
                        addProperty("id", s.id)
                        addProperty("name", s.name)
                        addProperty("args", s.args)
                    })
                }
            })
            addProperty("dpiBufferSize", tuning.dpiBufferSize)
            addProperty("dpiMaxConnections", tuning.dpiMaxConnections)
            addProperty("dropQuicOn443", tuning.dropQuicOn443)
            addProperty("aiSplitEnabled", tuning.aiSplitEnabled)
            addProperty("aiDotSni", tuning.aiDotSni)
            addProperty("youtubeEuDoh", tuning.youtubeEuDoh)
            addProperty("dohEnabled", tuning.dohEnabled)
            addProperty("dnsProvider", tuning.dnsProvider)
            addProperty("customDohUrl", tuning.customDohUrl)
            addProperty("dnsFallbackIp", tuning.dnsFallbackIp)
            addProperty("gameDnsEnabled", tuning.gameDnsEnabled)
            addProperty("bypassRuApps", tuning.bypassRuApps)
            addProperty("appListType", tuning.appListType)
            addProperty("autopilotWarpFallback", tuning.autopilotWarpFallback)
            addProperty("targetWarpSplitEnabled", tuning.targetWarpSplitEnabled)
            addProperty("hybridYoutubeAlwaysWarp", tuning.hybridYoutubeAlwaysWarp)
            addProperty("masqueTransport", tuning.masqueTransport)
            addProperty("masqueSni", tuning.masqueSni)
            addProperty("warpIpv4Only", tuning.warpIpv4Only)
            addProperty("warpEndpointPreset", tuning.warpEndpointPreset)
            addProperty("awgJunkPreset", tuning.awgJunkPreset)
            addProperty("awgI1Preset", tuning.awgI1Preset)
            addProperty("warpDnsPreset", tuning.warpDnsPreset)
            addProperty("customSplitDomains", tuning.customSplitDomains)
            addProperty("customBypassDomains", tuning.customBypassDomains)
            addProperty("modeSplitByNetwork", tuning.modeSplitByNetwork)
            addProperty("wifiRoutingMode", tuning.wifiRoutingMode)
            addProperty("mobileRoutingMode", tuning.mobileRoutingMode)
            addProperty("customWarpEndpoint", tuning.customWarpEndpoint)
            addProperty("customAwgConfigEnabled", tuning.customAwgConfigEnabled)
            addProperty("customAwgFallbackCfEndpoints", tuning.customAwgFallbackCfEndpoints)
            addProperty("telegramSmartRouting", tuning.telegramSmartRouting)
            addProperty("tgSyncWithVpn", tuning.tgSyncWithVpn)
            addProperty("tgCfEnabled", tuning.tgCfEnabled)
            addProperty("tgAutostart", tuning.tgAutostart)
            addProperty("tgAutostop", tuning.tgAutostop)
            addProperty("tgPoolSize", tuning.tgPoolSize)
            addProperty("tgBufferKb", tuning.tgBufferKb)
            addProperty("tgTlsSplit", tuning.tgTlsSplit)
            addProperty("tgVerbose", tuning.tgVerbose)
            addProperty("tgCfDomain", tuning.tgCfDomain)
            addProperty("tgHttp80Enabled", tuning.tgHttp80Enabled)
            addProperty("tvRemoteMode", tuning.tvRemoteMode)
            addProperty("appLanguage", tuning.appLanguage)
            addProperty("autoConnect", tuning.autoConnect)
            addProperty("autostartOnBoot", tuning.autostartOnBoot)
            add("excludedApps", excludedArr)
        }

        val root = JsonObject().apply {
            addProperty("app", FORMAT_VELA_MIREL)
            addProperty("schemaVersion", 1)
            addProperty("version", BuildConfig.VERSION_NAME)
            add("settings", settingsObj)
        }
        return prettyGson.toJson(root)
    }

    fun parseAndApplyBackupJson(context: Context, rawJson: String): BackupImportSummary {
        val parsed = parseBackupJson(rawJson)
        if (!parsed.ok) {
            return BackupImportSummary(
                ok = false,
                sourceFormat = parsed.sourceFormat,
                importedKeys = 0,
                error = parsed.error ?: "Invalid backup JSON",
            )
        }
        applyParsedBackup(context.applicationContext, parsed)
        return BackupImportSummary(
            ok = true,
            sourceFormat = parsed.sourceFormat,
            importedKeys = parsed.importedKeys,
        )
    }

    internal fun parseBackupJson(rawJson: String): ParsedBackupConfig {
        val rawBytes = rawJson.toByteArray(Charsets.UTF_8)
        if (rawJson.isBlank() || rawBytes.size > MAX_BACKUP_BYTES) {
            return ParsedBackupConfig(
                ok = false,
                sourceFormat = "unknown",
                importedKeys = 0,
                error = "Backup file is empty or exceeds 2 MiB",
            )
        }

        val rootEl = runCatching { JsonParser.parseString(rawJson) }.getOrNull()
        if (rootEl == null || !rootEl.isJsonObject) {
            return ParsedBackupConfig(
                ok = false,
                sourceFormat = "unknown",
                importedKeys = 0,
                error = "Malformed JSON document",
            )
        }
        val root = rootEl.asJsonObject
        val settings = root.optObj("settings")
            ?: return ParsedBackupConfig(
                ok = false,
                sourceFormat = "unknown",
                importedKeys = 0,
                error = "Missing settings object in backup",
            )

        val appTag = root.optStr("app").trim().lowercase(Locale.US)
        val schemaVersion = root.optInt("schemaVersion", 0)
        return if (appTag == FORMAT_VELA_MIREL || schemaVersion >= 1) {
            parseVelaNativeBackup(settings)
        } else {
            parseLegacyByeByeDpiBackup(root, settings)
        }
    }

    private fun parseVelaNativeBackup(settings: JsonObject): ParsedBackupConfig {
        var count = 0
        val routingMode = settings.optStr("routingMode")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { TunnelRoutingMode.fromKey(it) }
        val dpiPreset = settings.optStr("dpiPreset")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { DpiPreset.fromKey(it) }
        val autopilotEnabled = if (settings.hasNonNull("autopilotEnabled")) {
            count++
            settings.optBool("autopilotEnabled", true)
        } else null
        val surfaceTheme = settings.optStr("surfaceTheme")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { SurfaceTheme.fromKey(it) }
        val accentPreset = settings.optStr("accentPreset")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaAccentPreset.fromKey(it) }
        val animationsEnabled = if (settings.hasNonNull("animationsEnabled")) {
            count++
            settings.optBool("animationsEnabled", true)
        } else null
        val engineOperatingMode = settings.optStr("engineOperatingMode")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.OPERATING_MODE_KEYS, VelaSettingsStore.DEFAULT_OPERATING_MODE) }
        val expertMode = if (settings.hasNonNull("expertMode")) { count++; settings.optBool("expertMode", false) } else null
        val largeFont = if (settings.hasNonNull("largeFont")) { count++; settings.optBool("largeFont", false) } else null
        val vpnMode = settings.optStr("vpnMode")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.VPN_MODE_KEYS, VelaSettingsStore.DEFAULT_VPN_MODE) }
        val lanProxyEnabled = if (settings.hasNonNull("lanProxyEnabled")) { count++; settings.optBool("lanProxyEnabled", false) } else null
        val proxyIp = settings.optStr("proxyIp")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeBindIp(it) }
        val proxyPort = if (settings.hasNonNull("proxyPort")) { count++; settings.optInt("proxyPort", VelaSettingsStore.DEFAULT_PROXY_PORT).coerceIn(1024, 65535) } else null
        val ipStackMode = settings.optStr("ipStackMode")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.IP_STACK_KEYS, VelaSettingsStore.DEFAULT_IP_STACK_MODE) }
        val networkProfilesEnabled = if (settings.hasNonNull("networkProfilesEnabled")) { count++; settings.optBool("networkProfilesEnabled", true) } else null
        val hostAutolearnEnabled = if (settings.hasNonNull("hostAutolearnEnabled")) { count++; settings.optBool("hostAutolearnEnabled", true) } else null
        val dpiDesyncMethod = settings.optStr("dpiDesyncMethod")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.DPI_METHOD_KEYS, VelaSettingsStore.DEFAULT_DPI_METHOD) }
        val dpiTlsRecEnabled = if (settings.hasNonNull("dpiTlsRecEnabled")) { count++; settings.optBool("dpiTlsRecEnabled", true) } else null
        val dpiAnti16kbEnabled = if (settings.hasNonNull("dpiAnti16kbEnabled")) { count++; settings.optBool("dpiAnti16kbEnabled", false) } else null
        val dpiDropSackEnabled = if (settings.hasNonNull("dpiDropSackEnabled")) { count++; settings.optBool("dpiDropSackEnabled", false) } else null
        val dpiCustomArgs = if (settings.hasNonNull("dpiCustomArgs")) { count++; DpiStrategyCatalog.sanitizeArgs(settings.optStr("dpiCustomArgs")) } else null
        val dpiManualStrategyActive = if (settings.hasNonNull("dpiManualStrategyActive")) { count++; settings.optBool("dpiManualStrategyActive", false) } else null
        val dpiActiveStrategyName = if (settings.hasNonNull("dpiActiveStrategyName")) {
            count++
            DpiStrategyCatalog.sanitizeName(settings.optStr("dpiActiveStrategyName"))
        } else null
        val dpiSplitByNetwork = if (settings.hasNonNull("dpiSplitByNetwork")) {
            count++
            settings.optBool("dpiSplitByNetwork", false)
        } else null
        val dpiMobileCustomArgs = if (settings.hasNonNull("dpiMobileCustomArgs")) {
            count++
            DpiStrategyCatalog.sanitizeArgs(settings.optStr("dpiMobileCustomArgs"))
        } else null
        val dpiMobileManualStrategyActive = if (settings.hasNonNull("dpiMobileManualStrategyActive")) {
            count++
            settings.optBool("dpiMobileManualStrategyActive", false)
        } else null
        val dpiMobileActiveStrategyName = if (settings.hasNonNull("dpiMobileActiveStrategyName")) {
            count++
            DpiStrategyCatalog.sanitizeName(settings.optStr("dpiMobileActiveStrategyName"))
        } else null
        val savedDpiStrategies = settings.optArr("savedDpiStrategies")?.let { arr ->
            count++
            val list = ArrayList<SavedDpiStrategy>(arr.size())
            for (el in arr) {
                if (!el.isJsonObject) continue
                val o = el.asJsonObject
                list.add(
                    SavedDpiStrategy(
                        id = o.optStr("id"),
                        name = o.optStr("name"),
                        args = o.optStr("args"),
                    )
                )
            }
            VelaSettingsStore.sanitizeSavedStrategies(list)
        }
        val dpiBufferSize = if (settings.hasNonNull("dpiBufferSize")) { count++; settings.optInt("dpiBufferSize", 16384).coerceIn(4096, 131072) } else null
        val dpiMaxConnections = if (settings.hasNonNull("dpiMaxConnections")) { count++; settings.optInt("dpiMaxConnections", 512).coerceIn(64, 4096) } else null
        val dropQuicOn443 = if (settings.hasNonNull("dropQuicOn443")) {
            count++
            settings.optBool("dropQuicOn443", true)
        } else null
        val aiSplitEnabled = if (settings.hasNonNull("aiSplitEnabled")) {
            count++
            settings.optBool("aiSplitEnabled", true)
        } else null
        val aiDotSni = if (settings.hasNonNull("aiDotSni")) {
            count++
            VelaSettingsStore.sanitizeDotSni(settings.optStr("aiDotSni"))
        } else null
        val youtubeEuDoh = if (settings.hasNonNull("youtubeEuDoh")) {
            count++
            settings.optBool("youtubeEuDoh", true)
        } else null
        val dohEnabled = if (settings.hasNonNull("dohEnabled")) { count++; settings.optBool("dohEnabled", true) } else null
        val dnsProvider = settings.optStr("dnsProvider")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeDnsProvider(it) }
        val customDohUrl = if (settings.hasNonNull("customDohUrl")) {
            count++
            VelaSettingsStore.sanitizeCustomDohUrl(settings.optStr("customDohUrl"))
        } else null
        val dnsFallbackIp = settings.optStr("dnsFallbackIp")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeIpv4OrDefault(it, "1.1.1.1") }
        val gameDnsEnabled = if (settings.hasNonNull("gameDnsEnabled")) {
            count++
            settings.optBool("gameDnsEnabled", true)
        } else null
        val bypassRuApps = if (settings.hasNonNull("bypassRuApps")) { count++; settings.optBool("bypassRuApps", true) } else null
        val appListType = settings.optStr("appListType")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.APP_LIST_TYPE_KEYS, VelaSettingsStore.DEFAULT_APP_LIST_TYPE) }
        val autopilotWarpFallback = if (settings.hasNonNull("autopilotWarpFallback")) { count++; settings.optBool("autopilotWarpFallback", true) } else null
        val targetWarpSplitEnabled = if (settings.hasNonNull("targetWarpSplitEnabled")) { count++; settings.optBool("targetWarpSplitEnabled", true) } else null
        val hybridYoutubeAlwaysWarp = if (settings.hasNonNull("hybridYoutubeAlwaysWarp")) { count++; settings.optBool("hybridYoutubeAlwaysWarp", false) } else null
        val masqueTransport = settings.optStr("masqueTransport")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeMasqueTransport(it) }
        val masqueSni = if (settings.hasNonNull("masqueSni")) {
            count++
            VelaSettingsStore.sanitizeOptionalHost(settings.optStr("masqueSni"))
        } else null
        val warpIpv4Only = if (settings.hasNonNull("warpIpv4Only")) {
            count++
            settings.optBool("warpIpv4Only", false)
        } else null
        val warpEndpointPreset = settings.optStr("warpEndpointPreset")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.WARP_ENDPOINT_PRESET_KEYS, "auto") }
        val awgJunkPreset = settings.optStr("awgJunkPreset")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.AWG_JUNK_PRESET_KEYS, "auto") }
        val awgI1Preset = settings.optStr("awgI1Preset")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.AWG_I1_PRESET_KEYS, "auto") }
        val warpDnsPreset = settings.optStr("warpDnsPreset")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.WARP_DNS_PRESET_KEYS, "auto") }
        val customSplitDomains = if (settings.hasNonNull("customSplitDomains")) {
            count++
            VelaSettingsStore.formatDomainList(
                VelaSettingsStore.normalizeDomainList(settings.optStr("customSplitDomains"))
            )
        } else null
        val customBypassDomains = if (settings.hasNonNull("customBypassDomains")) {
            count++
            VelaSettingsStore.formatDomainList(
                VelaSettingsStore.normalizeDomainList(settings.optStr("customBypassDomains"))
            )
        } else null
        val modeSplitByNetwork = if (settings.hasNonNull("modeSplitByNetwork")) {
            count++
            settings.optBool("modeSplitByNetwork", false)
        } else null
        val wifiRoutingMode = if (settings.hasNonNull("wifiRoutingMode")) {
            count++
            settings.optStr("wifiRoutingMode").trim()
        } else null
        val mobileRoutingMode = if (settings.hasNonNull("mobileRoutingMode")) {
            count++
            settings.optStr("mobileRoutingMode").trim()
        } else null
        val customWarpEndpoint = if (settings.hasNonNull("customWarpEndpoint")) {
            count++
            VelaSettingsStore.sanitizeEndpoint(settings.optStr("customWarpEndpoint"))
        } else null
        val customAwgConfigEnabled = if (settings.hasNonNull("customAwgConfigEnabled")) {
            count++
            settings.optBool("customAwgConfigEnabled", false)
        } else null
        val customAwgFallbackCfEndpoints = if (settings.hasNonNull("customAwgFallbackCfEndpoints")) {
            count++
            settings.optBool("customAwgFallbackCfEndpoints", true)
        } else null
        val telegramSmartRouting = if (settings.hasNonNull("telegramSmartRouting")) { count++; settings.optBool("telegramSmartRouting", true) } else null
        val tgSyncWithVpn = if (settings.hasNonNull("tgSyncWithVpn")) { count++; settings.optBool("tgSyncWithVpn", false) } else null
        val tgCfEnabled = if (settings.hasNonNull("tgCfEnabled")) { count++; settings.optBool("tgCfEnabled", true) } else null
        val tgAutostart = if (settings.hasNonNull("tgAutostart")) { count++; settings.optBool("tgAutostart", false) } else null
        val tgAutostop = if (settings.hasNonNull("tgAutostop")) { count++; settings.optBool("tgAutostop", false) } else null
        val tgPoolSize = if (settings.hasNonNull("tgPoolSize")) { count++; settings.optInt("tgPoolSize", 4).coerceIn(1, 16) } else null
        val tgBufferKb = if (settings.hasNonNull("tgBufferKb")) { count++; settings.optInt("tgBufferKb", 256).coerceIn(32, 2048) } else null
        val tgTlsSplit = if (settings.hasNonNull("tgTlsSplit")) { count++; settings.optBool("tgTlsSplit", true) } else null
        val tgVerbose = if (settings.hasNonNull("tgVerbose")) { count++; settings.optBool("tgVerbose", false) } else null
        val tgCfDomain = if (settings.hasNonNull("tgCfDomain")) {
            count++
            VelaSettingsStore.sanitizeOptionalHost(settings.optStr("tgCfDomain"))
        } else null
        val tgHttp80Enabled = if (settings.hasNonNull("tgHttp80Enabled")) {
            count++
            settings.optBool("tgHttp80Enabled", true)
        } else null
        val tvRemoteMode = if (settings.hasNonNull("tvRemoteMode")) { count++; settings.optBool("tvRemoteMode", false) } else null
        val appLanguage = settings.optStr("appLanguage")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.APP_LANGUAGE_KEYS, VelaSettingsStore.DEFAULT_APP_LANGUAGE) }
        val autoConnect = if (settings.hasNonNull("autoConnect")) { count++; settings.optBool("autoConnect", false) } else null
        val autostartOnBoot = if (settings.hasNonNull("autostartOnBoot")) { count++; settings.optBool("autostartOnBoot", false) } else null
        val excludedApps = settings.optArr("excludedApps")?.let { arr ->
            count++
            val list = ArrayList<String>(arr.size())
            for (el in arr) {
                if (el.isJsonPrimitive) {
                    val pkg = el.asString
                    if (pkg.isNotBlank()) list.add(pkg)
                }
            }
            VelaSettingsStore.sanitizePackageList(list)
        }

        if (count == 0) {
            return ParsedBackupConfig(
                ok = false,
                sourceFormat = FORMAT_VELA_MIREL,
                importedKeys = 0,
                error = "No recognized Vela Mirel settings keys",
            )
        }

        return ParsedBackupConfig(
            ok = true,
            sourceFormat = FORMAT_VELA_MIREL,
            importedKeys = count,
            routingMode = routingMode,
            dpiPreset = dpiPreset,
            autopilotEnabled = autopilotEnabled,
            surfaceTheme = surfaceTheme,
            accentPreset = accentPreset,
            animationsEnabled = animationsEnabled,
            engineOperatingMode = engineOperatingMode,
            expertMode = expertMode,
            largeFont = largeFont,
            vpnMode = vpnMode,
            lanProxyEnabled = lanProxyEnabled,
            proxyIp = proxyIp,
            proxyPort = proxyPort,
            ipStackMode = ipStackMode,
            networkProfilesEnabled = networkProfilesEnabled,
            hostAutolearnEnabled = hostAutolearnEnabled,
            dpiDesyncMethod = dpiDesyncMethod,
            dpiTlsRecEnabled = dpiTlsRecEnabled,
            dpiAnti16kbEnabled = dpiAnti16kbEnabled,
            dpiDropSackEnabled = dpiDropSackEnabled,
            dpiCustomArgs = dpiCustomArgs,
            dpiManualStrategyActive = dpiManualStrategyActive,
            dpiActiveStrategyName = dpiActiveStrategyName,
            dpiSplitByNetwork = dpiSplitByNetwork,
            dpiMobileCustomArgs = dpiMobileCustomArgs,
            dpiMobileManualStrategyActive = dpiMobileManualStrategyActive,
            dpiMobileActiveStrategyName = dpiMobileActiveStrategyName,
            savedDpiStrategies = savedDpiStrategies,
            dpiBufferSize = dpiBufferSize,
            dpiMaxConnections = dpiMaxConnections,
            dropQuicOn443 = dropQuicOn443,
            aiSplitEnabled = aiSplitEnabled,
            aiDotSni = aiDotSni,
            youtubeEuDoh = youtubeEuDoh,
            dohEnabled = dohEnabled,
            dnsProvider = dnsProvider,
            customDohUrl = customDohUrl,
            dnsFallbackIp = dnsFallbackIp,
            gameDnsEnabled = gameDnsEnabled,
            bypassRuApps = bypassRuApps,
            appListType = appListType,
            autopilotWarpFallback = autopilotWarpFallback,
            targetWarpSplitEnabled = targetWarpSplitEnabled,
            hybridYoutubeAlwaysWarp = hybridYoutubeAlwaysWarp,
            masqueTransport = masqueTransport,
            masqueSni = masqueSni,
            warpIpv4Only = warpIpv4Only,
            warpEndpointPreset = warpEndpointPreset,
            awgJunkPreset = awgJunkPreset,
            awgI1Preset = awgI1Preset,
            warpDnsPreset = warpDnsPreset,
            customSplitDomains = customSplitDomains,
            customBypassDomains = customBypassDomains,
            modeSplitByNetwork = modeSplitByNetwork,
            wifiRoutingMode = wifiRoutingMode,
            mobileRoutingMode = mobileRoutingMode,
            customWarpEndpoint = customWarpEndpoint,
            customAwgConfigEnabled = customAwgConfigEnabled,
            customAwgFallbackCfEndpoints = customAwgFallbackCfEndpoints,
            telegramSmartRouting = telegramSmartRouting,
            tgSyncWithVpn = tgSyncWithVpn,
            tgCfEnabled = tgCfEnabled,
            tgAutostart = tgAutostart,
            tgAutostop = tgAutostop,
            tgPoolSize = tgPoolSize,
            tgBufferKb = tgBufferKb,
            tgTlsSplit = tgTlsSplit,
            tgVerbose = tgVerbose,
            tgCfDomain = tgCfDomain,
            tgHttp80Enabled = tgHttp80Enabled,
            tvRemoteMode = tvRemoteMode,
            appLanguage = appLanguage,
            autoConnect = autoConnect,
            autostartOnBoot = autostartOnBoot,
            excludedPackages = excludedApps,
        )
    }

    private fun parseLegacyByeByeDpiBackup(root: JsonObject, settings: JsonObject): ParsedBackupConfig {
        var count = 0

        val routingMode = when (settings.optStr("warp_routing_mode").trim().lowercase(Locale.US)) {
            "off" -> {
                count++
                TunnelRoutingMode.DPI_ONLY
            }
            "telegram_calls", "all_udp", "split" -> {
                count++
                TunnelRoutingMode.HYBRID_WARP_SPLIT
            }
            "full_warp", "full" -> {
                count++
                val useMasque = settings.optBool("warp_masque_rust_enabled", true) ||
                    settings.optStr("warp_manual_engine").equals("masque", ignoreCase = true)
                if (useMasque) TunnelRoutingMode.FULL_WARP_MASQUE else TunnelRoutingMode.FULL_WARP_AWG
            }
            else -> null
        }

        val autopilotEnabled = if (settings.hasNonNull("dpi_autopilot_enabled")) {
            count++
            settings.optBool("dpi_autopilot_enabled", true)
        } else null

        val cmdCombined = listOf(
            settings.optStr("byedpi_cmd_args"),
            settings.optStr("byedpi_cmd_args_wifi"),
            settings.optStr("byedpi_cmd_args_mobile"),
        ).joinToString(" ").lowercase(Locale.US)
        val hasCmdFlags = cmdCombined.isNotBlank() || settings.hasNonNull("byedpi_drop_sack")
        val dpiPreset = if (hasCmdFlags) {
            count++
            when {
                settings.optBool("byedpi_drop_sack", false) ||
                    cmdCombined.contains("--drop-sack") ||
                    cmdCombined.contains("-y ") ||
                    cmdCombined.contains("--wssize") -> DpiPreset.AGGRESSIVE_16KB
                cmdCombined.contains("--hostfakesplit") || cmdCombined.contains("--autottl") -> DpiPreset.HOME_ISP
                settings.optStr("byedpi_cmd_args_mobile").isNotBlank() &&
                    settings.optStr("byedpi_cmd_args_wifi").isBlank() -> DpiPreset.MOBILE_LTE
                else -> DpiPreset.AUTO_BALANCED
            }
        } else null

        val rawCustomDomains = buildString {
            append(settings.optStr("target_custom_domains"))
            root.optArr("domainLists")?.forEach { dlEl ->
                if (!dlEl.isJsonObject) return@forEach
                val dl = dlEl.asJsonObject
                val id = dl.optStr("id").lowercase(Locale.US)
                val builtIn = dl.optBool("isBuiltIn", false)
                if (!builtIn || id == "custom") {
                    dl.optArr("domains")?.forEach { dom ->
                        if (dom.isJsonPrimitive) {
                            append('\n').append(dom.asString)
                        }
                    }
                }
            }
        }
        val customSplitDomains = if (settings.hasNonNull("target_custom_domains") || root.hasNonNull("domainLists")) {
            count++
            VelaSettingsStore.sanitizeDomainsCsv(rawCustomDomains)
        } else null

        val epCustom = settings.optStr("warp_manual_endpoint_custom")
        val epBase = settings.optStr("warp_manual_endpoint")
        val customWarpEndpoint = when {
            epCustom.isNotBlank() -> {
                count++
                VelaSettingsStore.sanitizeEndpoint(epCustom)
            }
            epBase.contains(':') -> {
                count++
                VelaSettingsStore.sanitizeEndpoint(epBase)
            }
            else -> null
        }

        val aiSplitEnabled = if (settings.hasNonNull("doh_ai_split")) {
            count++
            settings.optBool("doh_ai_split", true)
        } else null

        val aiDotSni = if (settings.hasNonNull("doh_ai_custom_dns")) {
            count++
            VelaSettingsStore.sanitizeDotSni(settings.optStr("doh_ai_custom_dns"))
        } else null

        val youtubeEuDoh = if (settings.hasNonNull("youtube_eu_doh")) {
            count++
            settings.optBool("youtube_eu_doh", true)
        } else null

        val tgCfDomain = if (settings.hasNonNull("tg_ws_cf_domain")) {
            count++
            VelaSettingsStore.sanitizeOptionalHost(settings.optStr("tg_ws_cf_domain"))
        } else null

        val backupVer = root.optStr("version").trim().lowercase(Locale.US).removeSuffix("-debug")
        val tgHttp80Enabled = if (settings.hasNonNull("tg_ws_disable_secure")) {
            count++
            if (backupVer in PRE_DPI_TEST7_FORCED_HTTP80_VERSIONS) {
                true
            } else {
                settings.optBool("tg_ws_disable_secure", true)
            }
        } else null

        val surfaceTheme = when {
            settings.optBool("appearance_amoled", false) -> {
                count++
                SurfaceTheme.AMOLED
            }
            settings.optStr("app_theme").equals("light", ignoreCase = true) -> {
                count++
                SurfaceTheme.DAYLIGHT
            }
            settings.hasNonNull("app_theme") -> {
                count++
                SurfaceTheme.OBSIDIAN
            }
            else -> null
        }

        val engineOperatingMode = settings.optStr("engine_operating_mode")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.OPERATING_MODE_KEYS, VelaSettingsStore.DEFAULT_OPERATING_MODE) }
        val expertMode = if (settings.hasNonNull("ui_expert_mode")) { count++; settings.optBool("ui_expert_mode", false) } else null
        val largeFont = if (settings.hasNonNull("ui_large_font")) { count++; settings.optBool("ui_large_font", false) } else null
        val vpnMode = settings.optStr("byedpi_mode")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.VPN_MODE_KEYS, VelaSettingsStore.DEFAULT_VPN_MODE) }
        val gameDnsEnabled = if (settings.hasNonNull("game_freedom_enabled")) { count++; settings.optBool("game_freedom_enabled", false) } else null
        val lanProxyEnabled = if (settings.hasNonNull("lan_proxy_enabled")) { count++; settings.optBool("lan_proxy_enabled", false) } else null
        val proxyIp = settings.optStr("byedpi_proxy_ip")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeBindIp(it) }
        val proxyPort = settings.optStr("byedpi_proxy_port")
            .takeIf { it.isNotBlank() }
            ?.toIntOrNull()
            ?.also { count++ }
            ?.coerceIn(1024, 65535)
        val ipStackMode = settings.optStr("ip_stack_mode")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.IP_STACK_KEYS, VelaSettingsStore.DEFAULT_IP_STACK_MODE) }
        val warpIpv4Only = ipStackMode?.let { it == "ipv4_only" }
        val networkProfilesEnabled = if (settings.hasNonNull("network_profiles_enabled")) { count++; settings.optBool("network_profiles_enabled", true) } else null
        val hostAutolearnEnabled = if (settings.hasNonNull("host_autolearn_enabled")) { count++; settings.optBool("host_autolearn_enabled", true) } else null
        val dpiCustomArgs = if (settings.hasNonNull("byedpi_cmd_args")) {
            count++
            DpiStrategyCatalog.sanitizeArgs(settings.optStr("byedpi_cmd_args"))
        } else null
        val dpiManualStrategyActive = if (!dpiCustomArgs.isNullOrBlank() &&
            DpiStrategyCatalog.validateByeDpiStrategy(dpiCustomArgs).ok
        ) {
            true
        } else null
        val dpiAnti16kbEnabled = if (cmdCombined.contains("--wssize")) { count++; true } else null
        val dpiDropSackEnabled = if (settings.hasNonNull("byedpi_drop_sack") || cmdCombined.contains("--drop-sack")) {
            count++
            settings.optBool("byedpi_drop_sack", false) || cmdCombined.contains("--drop-sack")
        } else null
        val autopilotWarpFallback = if (settings.hasNonNull("autopilot_warp_fallback")) { count++; settings.optBool("autopilot_warp_fallback", true) } else null
        val targetWarpSplitEnabled = if (settings.hasNonNull("target_warp_split_enabled")) { count++; settings.optBool("target_warp_split_enabled", true) } else null
        val hybridYoutubeAlwaysWarp = if (settings.hasNonNull("warp_hybrid_youtube_always")) { count++; settings.optBool("warp_hybrid_youtube_always", false) } else null
        val masqueTransport = when (settings.optStr("warp_manual_engine").trim().lowercase(Locale.US)) {
            "masque_h3" -> { count++; "http3" }
            "masque_h2" -> { count++; "http2" }
            "auto" -> { count++; "auto" }
            else -> null
        }
        val warpEndpointPreset = settings.optStr("warp_manual_endpoint")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.WARP_ENDPOINT_PRESET_KEYS, "auto") }
        val awgJunkPreset = settings.optStr("warp_awg_junk_preset")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.AWG_JUNK_PRESET_KEYS, "auto") }
        val awgI1Preset = settings.optStr("warp_awg_i1_preset")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.AWG_I1_PRESET_KEYS, "auto") }
        val warpDnsPreset = settings.optStr("warp_dns_preset")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.WARP_DNS_PRESET_KEYS, "auto") }
        val telegramSmartRouting = if (settings.hasNonNull("telegram_smart_routing")) { count++; settings.optBool("telegram_smart_routing", true) } else null
        val tgCfEnabled = if (settings.hasNonNull("tg_ws_cf_enabled")) { count++; settings.optBool("tg_ws_cf_enabled", true) } else null
        val tgAutostart = if (settings.hasNonNull("tg_ws_autostart")) { count++; settings.optBool("tg_ws_autostart", false) } else null
        val tgAutostop = if (settings.hasNonNull("tg_ws_autostop")) { count++; settings.optBool("tg_ws_autostop", false) } else null
        val tgPoolSize = settings.optStr("tg_ws_pool_size")
            .takeIf { it.isNotBlank() }
            ?.toIntOrNull()
            ?.also { count++ }
            ?.coerceIn(1, 16)
        val tgBufferKb = settings.optStr("tg_ws_buffer_kb")
            .takeIf { it.isNotBlank() }
            ?.toIntOrNull()
            ?.also { count++ }
            ?.coerceIn(32, 2048)
        val tgTlsSplit = if (settings.hasNonNull("telegram_tls_split")) { count++; settings.optBool("telegram_tls_split", true) } else null
        val tgVerbose = if (settings.hasNonNull("tg_ws_verbose")) { count++; settings.optBool("tg_ws_verbose", false) } else null
        val dohEnabled = if (settings.hasNonNull("doh_enabled")) { count++; settings.optBool("doh_enabled", true) } else null
        val dnsProvider = settings.optStr("doh_provider")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { rawP ->
                if (rawP.equals("smart_auto", ignoreCase = true)) "auto" else VelaSettingsStore.sanitizeDnsProvider(rawP)
            }
        val customDohUrl = if (settings.hasNonNull("doh_custom_url")) {
            count++
            VelaSettingsStore.sanitizeCustomDohUrl(settings.optStr("doh_custom_url"))
        } else null
        val dnsFallbackIp = settings.optStr("dns_ip")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeIpv4OrDefault(it, "1.1.1.1") }
        val bypassRuApps = if (settings.hasNonNull("bypass_ru_apps")) { count++; settings.optBool("bypass_ru_apps", true) } else null
        val appListType = settings.optStr("applist_type")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.APP_LIST_TYPE_KEYS, VelaSettingsStore.DEFAULT_APP_LIST_TYPE) }
        val tvRemoteMode = if (settings.hasNonNull("tv_remote_mode")) { count++; settings.optBool("tv_remote_mode", false) } else null
        val appLanguage = settings.optStr("language")
            .takeIf { it.isNotBlank() }
            ?.also { count++ }
            ?.let { VelaSettingsStore.sanitizeEnumKey(it, VelaSettingsStore.APP_LANGUAGE_KEYS, VelaSettingsStore.DEFAULT_APP_LANGUAGE) }
        val autoConnect = if (settings.hasNonNull("auto_connect")) { count++; settings.optBool("auto_connect", false) } else null
        val autostartOnBoot = if (settings.hasNonNull("autostart")) { count++; settings.optBool("autostart", false) } else null

        val excludedPackages = root.optArr("apps")?.let { arr ->
            count++
            val pkgs = ArrayList<String>(arr.size())
            for (el in arr) {
                if (el.isJsonPrimitive) {
                    val pkg = el.asString
                    if (pkg.isNotBlank()) pkgs.add(pkg)
                }
            }
            VelaSettingsStore.sanitizePackageList(pkgs)
        }

        if (count == 0) {
            return ParsedBackupConfig(
                ok = false,
                sourceFormat = FORMAT_LEGACY_BYEDPI,
                importedKeys = 0,
                error = "Backup JSON contains no compatible keys",
            )
        }

        return ParsedBackupConfig(
            ok = true,
            sourceFormat = FORMAT_LEGACY_BYEDPI,
            importedKeys = count,
            routingMode = routingMode,
            dpiPreset = dpiPreset,
            autopilotEnabled = autopilotEnabled,
            surfaceTheme = surfaceTheme,
            engineOperatingMode = engineOperatingMode,
            expertMode = expertMode,
            largeFont = largeFont,
            vpnMode = vpnMode,
            lanProxyEnabled = lanProxyEnabled,
            proxyIp = proxyIp,
            proxyPort = proxyPort,
            ipStackMode = ipStackMode,
            networkProfilesEnabled = networkProfilesEnabled,
            hostAutolearnEnabled = hostAutolearnEnabled,
            dpiAnti16kbEnabled = dpiAnti16kbEnabled,
            dpiDropSackEnabled = dpiDropSackEnabled,
            dpiCustomArgs = dpiCustomArgs,
            dpiManualStrategyActive = dpiManualStrategyActive,
            aiSplitEnabled = aiSplitEnabled,
            aiDotSni = aiDotSni,
            youtubeEuDoh = youtubeEuDoh,
            dohEnabled = dohEnabled,
            dnsProvider = dnsProvider,
            customDohUrl = customDohUrl,
            dnsFallbackIp = dnsFallbackIp,
            gameDnsEnabled = gameDnsEnabled,
            bypassRuApps = bypassRuApps,
            appListType = appListType,
            autopilotWarpFallback = autopilotWarpFallback,
            targetWarpSplitEnabled = targetWarpSplitEnabled,
            hybridYoutubeAlwaysWarp = hybridYoutubeAlwaysWarp,
            masqueTransport = masqueTransport,
            warpIpv4Only = warpIpv4Only,
            warpEndpointPreset = warpEndpointPreset,
            awgJunkPreset = awgJunkPreset,
            awgI1Preset = awgI1Preset,
            warpDnsPreset = warpDnsPreset,
            customSplitDomains = customSplitDomains,
            customWarpEndpoint = customWarpEndpoint,
            telegramSmartRouting = telegramSmartRouting,
            tgSyncWithVpn = null,
            tgCfEnabled = tgCfEnabled,
            tgAutostart = tgAutostart,
            tgAutostop = tgAutostop,
            tgPoolSize = tgPoolSize,
            tgBufferKb = tgBufferKb,
            tgTlsSplit = tgTlsSplit,
            tgVerbose = tgVerbose,
            tgCfDomain = tgCfDomain,
            tgHttp80Enabled = tgHttp80Enabled,
            tvRemoteMode = tvRemoteMode,
            appLanguage = appLanguage,
            autoConnect = autoConnect,
            autostartOnBoot = autostartOnBoot,
            excludedPackages = excludedPackages,
        )
    }

    private fun applyParsedBackup(appCtx: Context, parsed: ParsedBackupConfig) {
        val currentTuning = VelaSettingsStore.load(appCtx)
        val effectiveIpStackMode = when {
            parsed.ipStackMode != null -> parsed.ipStackMode
            parsed.warpIpv4Only == true -> "ipv4_only"
            parsed.warpIpv4Only == false && currentTuning.ipStackMode == "ipv4_only" -> "auto"
            else -> currentTuning.ipStackMode
        }
        val effectiveWarpIpv4Only = parsed.warpIpv4Only ?: (effectiveIpStackMode == "ipv4_only")
        VelaSettingsStore.save(
            appCtx,
            currentTuning.copy(
                surfaceTheme = parsed.surfaceTheme ?: currentTuning.surfaceTheme,
                accentPreset = parsed.accentPreset ?: currentTuning.accentPreset,
                animationsEnabled = parsed.animationsEnabled ?: currentTuning.animationsEnabled,
                engineOperatingMode = parsed.engineOperatingMode ?: currentTuning.engineOperatingMode,
                expertMode = parsed.expertMode ?: currentTuning.expertMode,
                largeFont = parsed.largeFont ?: currentTuning.largeFont,
                vpnMode = parsed.vpnMode ?: currentTuning.vpnMode,
                lanProxyEnabled = parsed.lanProxyEnabled ?: currentTuning.lanProxyEnabled,
                proxyIp = parsed.proxyIp ?: currentTuning.proxyIp,
                proxyPort = parsed.proxyPort ?: currentTuning.proxyPort,
                ipStackMode = effectiveIpStackMode,
                networkProfilesEnabled = parsed.networkProfilesEnabled ?: currentTuning.networkProfilesEnabled,
                hostAutolearnEnabled = parsed.hostAutolearnEnabled ?: currentTuning.hostAutolearnEnabled,
                dpiDesyncMethod = parsed.dpiDesyncMethod ?: currentTuning.dpiDesyncMethod,
                dpiTlsRecEnabled = parsed.dpiTlsRecEnabled ?: currentTuning.dpiTlsRecEnabled,
                dpiAnti16kbEnabled = parsed.dpiAnti16kbEnabled ?: currentTuning.dpiAnti16kbEnabled,
                dpiDropSackEnabled = parsed.dpiDropSackEnabled ?: currentTuning.dpiDropSackEnabled,
                dpiCustomArgs = parsed.dpiCustomArgs ?: currentTuning.dpiCustomArgs,
                dpiManualStrategyActive = parsed.dpiManualStrategyActive ?: currentTuning.dpiManualStrategyActive,
                dpiActiveStrategyName = parsed.dpiActiveStrategyName ?: currentTuning.dpiActiveStrategyName,
                dpiSplitByNetwork = parsed.dpiSplitByNetwork ?: currentTuning.dpiSplitByNetwork,
                dpiMobileCustomArgs = parsed.dpiMobileCustomArgs ?: currentTuning.dpiMobileCustomArgs,
                dpiMobileManualStrategyActive = parsed.dpiMobileManualStrategyActive ?: currentTuning.dpiMobileManualStrategyActive,
                dpiMobileActiveStrategyName = parsed.dpiMobileActiveStrategyName ?: currentTuning.dpiMobileActiveStrategyName,
                savedDpiStrategies = parsed.savedDpiStrategies ?: currentTuning.savedDpiStrategies,
                dpiBufferSize = parsed.dpiBufferSize ?: currentTuning.dpiBufferSize,
                dpiMaxConnections = parsed.dpiMaxConnections ?: currentTuning.dpiMaxConnections,
                dropQuicOn443 = parsed.dropQuicOn443 ?: currentTuning.dropQuicOn443,
                aiSplitEnabled = parsed.aiSplitEnabled ?: currentTuning.aiSplitEnabled,
                aiDotSni = parsed.aiDotSni ?: currentTuning.aiDotSni,
                youtubeEuDoh = parsed.youtubeEuDoh ?: currentTuning.youtubeEuDoh,
                dohEnabled = parsed.dohEnabled ?: currentTuning.dohEnabled,
                dnsProvider = parsed.dnsProvider ?: currentTuning.dnsProvider,
                customDohUrl = parsed.customDohUrl ?: currentTuning.customDohUrl,
                dnsFallbackIp = parsed.dnsFallbackIp ?: currentTuning.dnsFallbackIp,
                gameDnsEnabled = parsed.gameDnsEnabled ?: currentTuning.gameDnsEnabled,
                bypassRuApps = parsed.bypassRuApps ?: currentTuning.bypassRuApps,
                appListType = parsed.appListType ?: currentTuning.appListType,
                autopilotWarpFallback = parsed.autopilotWarpFallback ?: currentTuning.autopilotWarpFallback,
                targetWarpSplitEnabled = parsed.targetWarpSplitEnabled ?: currentTuning.targetWarpSplitEnabled,
                hybridYoutubeAlwaysWarp = parsed.hybridYoutubeAlwaysWarp ?: currentTuning.hybridYoutubeAlwaysWarp,
                masqueTransport = parsed.masqueTransport ?: currentTuning.masqueTransport,
                masqueSni = parsed.masqueSni ?: currentTuning.masqueSni,
                warpIpv4Only = effectiveWarpIpv4Only,
                warpEndpointPreset = parsed.warpEndpointPreset ?: currentTuning.warpEndpointPreset,
                awgJunkPreset = parsed.awgJunkPreset ?: currentTuning.awgJunkPreset,
                awgI1Preset = parsed.awgI1Preset ?: currentTuning.awgI1Preset,
                warpDnsPreset = parsed.warpDnsPreset ?: currentTuning.warpDnsPreset,
                customSplitDomains = parsed.customSplitDomains ?: currentTuning.customSplitDomains,
                customBypassDomains = parsed.customBypassDomains ?: currentTuning.customBypassDomains,
                modeSplitByNetwork = parsed.modeSplitByNetwork ?: currentTuning.modeSplitByNetwork,
                wifiRoutingMode = parsed.wifiRoutingMode ?: currentTuning.wifiRoutingMode,
                mobileRoutingMode = parsed.mobileRoutingMode ?: currentTuning.mobileRoutingMode,
                customWarpEndpoint = parsed.customWarpEndpoint ?: currentTuning.customWarpEndpoint,
                customAwgConfigEnabled = parsed.customAwgConfigEnabled ?: currentTuning.customAwgConfigEnabled,
                customAwgFallbackCfEndpoints = parsed.customAwgFallbackCfEndpoints ?: currentTuning.customAwgFallbackCfEndpoints,
                telegramSmartRouting = parsed.telegramSmartRouting ?: currentTuning.telegramSmartRouting,
                tgSyncWithVpn = parsed.tgSyncWithVpn ?: currentTuning.tgSyncWithVpn,
                tgCfEnabled = parsed.tgCfEnabled ?: currentTuning.tgCfEnabled,
                tgAutostart = parsed.tgAutostart ?: currentTuning.tgAutostart,
                tgAutostop = parsed.tgAutostop ?: currentTuning.tgAutostop,
                tgPoolSize = parsed.tgPoolSize ?: currentTuning.tgPoolSize,
                tgBufferKb = parsed.tgBufferKb ?: currentTuning.tgBufferKb,
                tgTlsSplit = parsed.tgTlsSplit ?: currentTuning.tgTlsSplit,
                tgVerbose = parsed.tgVerbose ?: currentTuning.tgVerbose,
                tgCfDomain = parsed.tgCfDomain ?: currentTuning.tgCfDomain,
                tgHttp80Enabled = parsed.tgHttp80Enabled ?: currentTuning.tgHttp80Enabled,
                tvRemoteMode = parsed.tvRemoteMode ?: currentTuning.tvRemoteMode,
                appLanguage = parsed.appLanguage ?: currentTuning.appLanguage,
                autoConnect = parsed.autoConnect ?: currentTuning.autoConnect,
                autostartOnBoot = parsed.autostartOnBoot ?: currentTuning.autostartOnBoot,
                excludedPackages = parsed.excludedPackages ?: currentTuning.excludedPackages,
            ),
        )

        val targetMode = parsed.routingMode ?: parsed.engineOperatingMode?.let {
            when (it) {
                "dpi_only" -> TunnelRoutingMode.DPI_ONLY
                "warp_only" -> TunnelRoutingMode.FULL_WARP_MASQUE
                else -> TunnelRoutingMode.HYBRID_WARP_SPLIT
            }
        }
        parsed.dpiPreset?.let { VelaDpiProxyController.setPreset(appCtx, it) }
        if (targetMode != null) {
            VelaWarpController.setMode(appCtx, targetMode)
        }
        parsed.autopilotEnabled?.let { apEnabled ->
            val vpnRunning = VelaVpnService.isRunning.value
            val standaloneRunning = VelaDpiProxyController.state.value.running
            val curMode = VelaWarpController.state.value.mode
            val effectiveVpnForAutopilot = vpnRunning &&
                curMode != TunnelRoutingMode.FULL_WARP_MASQUE &&
                curMode != TunnelRoutingMode.FULL_WARP_AWG
            val (_, vpnNetKey) = VelaVpnService.currentNetworkContext()
            val isMobile = if (vpnRunning) {
                VelaVpnService.currentNetworkContext().first
            } else {
                VelaDpiProxyController.isCellularActive(appCtx)
            }
            VelaAutopilotController.setEnabled(
                context = appCtx,
                enabled = apEnabled,
                vpnRunning = effectiveVpnForAutopilot,
                standaloneRunning = standaloneRunning,
                isMobile = isMobile,
                netKey = if (vpnRunning) vpnNetKey else if (isMobile) "standalone_cell" else "standalone_wifi",
                preferredPreset = VelaDpiProxyController.state.value.preset,
            )
        }
        if (targetMode == null) {
            VelaVpnService.onLiveTuningChanged(appCtx)
        }
        VelaDpiProxyController.onLiveTuningChanged(appCtx)
        VelaTelegramProxyController.onLiveTuningChanged(appCtx)
        VelaQuickTileService.requestSync(appCtx)
    }

    private fun JsonObject.hasNonNull(key: String): Boolean {
        val el = get(key) ?: return false
        return !el.isJsonNull
    }

    private fun JsonObject.optObj(key: String): JsonObject? {
        val el = get(key) ?: return null
        return if (el.isJsonObject) el.asJsonObject else null
    }

    private fun JsonObject.optArr(key: String): JsonArray? {
        val el = get(key) ?: return null
        return if (el.isJsonArray) el.asJsonArray else null
    }

    private fun JsonObject.optStr(key: String, default: String = ""): String {
        val el = get(key) ?: return default
        return if (el.isJsonPrimitive) el.asString else default
    }

    private fun JsonObject.optBool(key: String, default: Boolean): Boolean {
        val el = get(key) ?: return default
        return if (el.isJsonPrimitive) runCatching { el.asBoolean }.getOrDefault(default) else default
    }

    private fun JsonObject.optInt(key: String, default: Int): Int {
        val el = get(key) ?: return default
        return if (el.isJsonPrimitive) runCatching { el.asInt }.getOrDefault(default) else default
    }
}
