package app.velamirel.client.settings

import android.content.Context
import android.content.SharedPreferences
import app.velamirel.client.core.MasqueAddress
import app.velamirel.client.dpi.DpiStrategyCatalog
import app.velamirel.client.dpi.SavedDpiStrategy
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.VelaAccentPreset
import app.velamirel.xraylab.InterfaceScale
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.security.SecureRandom
import java.util.Locale
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class VelaTuningSettings(
    val surfaceTheme: SurfaceTheme = SurfaceTheme.OCEAN,
    val accentPreset: VelaAccentPreset = VelaAccentPreset.CYAN_PRISM,
    val animationsEnabled: Boolean = true,
    val engineOperatingMode: String = VelaSettingsStore.DEFAULT_OPERATING_MODE,
    val expertMode: Boolean = false,
    val largeFont: Boolean = false,
    val interfaceScale: InterfaceScale = InterfaceScale.AUTO,
    val vpnMode: String = VelaSettingsStore.DEFAULT_VPN_MODE,
    val lanProxyEnabled: Boolean = false,
    val showSocks5OnHome: Boolean = false,
    val proxyIp: String = VelaSettingsStore.DEFAULT_PROXY_IP,
    val proxyPort: Int = VelaSettingsStore.DEFAULT_PROXY_PORT,
    val ipStackMode: String = VelaSettingsStore.DEFAULT_IP_STACK_MODE,
    /** Legacy backup only. Active routing uses modeSplitByNetwork. */
    val networkProfilesEnabled: Boolean = true,
    val hostAutolearnEnabled: Boolean = true,
    val dpiDesyncMethod: String = VelaSettingsStore.DEFAULT_DPI_METHOD,
    val dpiTlsRecEnabled: Boolean = true,
    val dpiAnti16kbEnabled: Boolean = false,
    val dpiDropSackEnabled: Boolean = false,
    val dpiCustomArgs: String = "",
    val dpiManualStrategyActive: Boolean = false,
    val dpiActiveStrategyName: String = "",
    val dpiSplitByNetwork: Boolean = false,
    val dpiMobileCustomArgs: String = "",
    val dpiMobileManualStrategyActive: Boolean = false,
    val dpiMobileActiveStrategyName: String = "",
    val savedDpiStrategies: List<SavedDpiStrategy> = emptyList(),
    /** Legacy backup only. The Rust engine manages its buffer size. */
    val dpiBufferSize: Int = 16384,
    /** Legacy backup only. This value does not limit current engine connections. */
    val dpiMaxConnections: Int = 512,
    val dropQuicOn443: Boolean = true,
    val aiSplitEnabled: Boolean = true,
    val aiDotSni: String = VelaSettingsStore.DEFAULT_AI_DOT_SNI,
    val youtubeEuDoh: Boolean = true,
    val dohEnabled: Boolean = true,
    val dnsProvider: String = VelaSettingsStore.DEFAULT_DNS_PROVIDER,
    val customDohUrl: String = "",
    val dnsFallbackIp: String = "1.1.1.1",
    val gameDnsEnabled: Boolean = true,
    val bypassRuApps: Boolean = true,
    val appListType: String = VelaSettingsStore.DEFAULT_APP_LIST_TYPE,
    val autopilotWarpFallback: Boolean = true,
    val targetWarpSplitEnabled: Boolean = true,
    val hybridYoutubeAlwaysWarp: Boolean = false,
    val telegramWebViaAwg: Boolean = false,
    val masqueTransport: String = VelaSettingsStore.DEFAULT_MASQUE_TRANSPORT,
    val masqueSni: String = "",
    val masqueEndpoint: String = "",
    val warpIpv4Only: Boolean = false,
    val warpEndpointPreset: String = "auto",
    val awgJunkPreset: String = "auto",
    val awgI1Preset: String = "auto",
    val warpDnsPreset: String = "auto",
    val customSplitDomains: String = "",
    val customBypassDomains: String = "",
    val modeSplitByNetwork: Boolean = false,
    val wifiRoutingMode: String = "",
    val mobileRoutingMode: String = "",
    val customWarpEndpoint: String = "",
    val customAwgConfigEnabled: Boolean = false,
    val customAwgFallbackCfEndpoints: Boolean = true,
    val telegramSmartRouting: Boolean = true,
    val tgSyncWithVpn: Boolean = false,
    val tgCfEnabled: Boolean = true,
    val tgAutostart: Boolean = false,
    /** Legacy backup only. Does not stop the proxy on idle. */
    val tgAutostop: Boolean = false,
    val tgPoolSize: Int = 4,
    val tgBufferKb: Int = 256,
    val tgTlsSplit: Boolean = true,
    val tgVerbose: Boolean = false,
    val tgCfDomain: String = "",
    val tgHttp80Enabled: Boolean = true,
    /** Legacy backup only. D-pad focus works independently of this value. */
    val tvRemoteMode: Boolean = false,
    val appLanguage: String = VelaSettingsStore.DEFAULT_APP_LANGUAGE,
    val autoConnect: Boolean = false,
    val autostartOnBoot: Boolean = false,
    val autoCheckUpdates: Boolean = true,
    val showWhatsNewOnUpdate: Boolean = true,
    val excludedPackages: Set<String> = emptySet(),
)

/**
 * Single source of truth for user-configurable tuning, surface themes, split domains,
 * and excluded apps, shared across UI, `VelaVpnService`, `VelaDpiProxyController`, and `VelaTelegramProxyController`.
 */
object VelaSettingsStore {
    const val PREFS_NAME = InterfaceScale.PREFS_NAME
    const val DEFAULT_AI_DOT_SNI = "d.webshiftvpn.ru"
    const val DEFAULT_DNS_PROVIDER = "auto"
    const val DEFAULT_MASQUE_TRANSPORT = "auto"
    const val DEFAULT_OPERATING_MODE = "auto_mixed"
    const val DEFAULT_VPN_MODE = "vpn"
    const val DEFAULT_PROXY_IP = "127.0.0.1"
    const val DEFAULT_PROXY_PORT = 1080
    const val DEFAULT_IP_STACK_MODE = "auto"
    const val DEFAULT_DPI_METHOD = "auto"
    const val DEFAULT_APP_LIST_TYPE = "blacklist"
    const val DEFAULT_APP_LANGUAGE = "system"

    val OPERATING_MODE_KEYS = listOf("auto_mixed", "dpi_only", "warp_only")
    val VPN_MODE_KEYS = listOf("vpn", "proxy")
    val IP_STACK_KEYS = listOf("auto", "ipv4_only", "dual_stack")
    val DPI_METHOD_KEYS = listOf("auto", "multisplit", "hostfakesplit", "disorder", "oob")
    val APP_LIST_TYPE_KEYS = listOf("disable", "blacklist", "whitelist")
    val APP_LANGUAGE_KEYS = listOf("system", "ru", "en")
    val WARP_ENDPOINT_PRESET_KEYS = listOf(
        "auto",
        "162.159.192.2:1014",
        "162.159.192.2:854",
        "188.114.96.2:859",
        "162.159.192.1:500",
        "162.159.192.1:4500",
        "162.159.198.1:443",
        "custom",
    )
    val AWG_JUNK_PRESET_KEYS = listOf("auto", "jc4_40_70", "jc5_100_200", "jc6_50_220", "jc8_24_88", "off")
    val AWG_I1_PRESET_KEYS = listOf("auto", "v1_full_quic", "v2_compact_quic", "v3_dynamic_quic", "v4_dual_dns_stun", "v5_dual_stun_quic", "off")
    val WARP_DNS_PRESET_KEYS = listOf("auto", "cloudflare", "google", "adguard", "quad9", "malw", "xbox", "astracat", "comss")
    val DNS_PROVIDER_KEYS = listOf(
        "auto",
        "adguard",
        "yandex",
        "comss",
        "cloudflare",
        "quad9",
        "google",
        "malw",
        "xbox",
        "astracat",
        "custom",
    )
    val MASQUE_TRANSPORT_KEYS = listOf("auto", "http3", "http2")
    val DEFAULT_RU_EXCLUDED_PACKAGES = linkedSetOf(
        // Russian banks & payments
        "ru.sberbankmobile",
        "ru.sberbankmobile_alpha",
        "ru.sberbank.sberbankid",
        "ru.sberbank.spasibo",
        "com.sberbank.sdbol",
        "com.idamob.tinkoff.android",
        "ru.tinkoff.investing",
        "ru.tinkoff.mb.biz",
        "ru.tinkoff.sme",
        "com.tinkoff.acquiring",
        "ru.alfabank.mobile.android",
        "ru.alfabank.oavdo.amc",
        "ru.alfadirect.app",
        "ru.vtb24.mobilebanking.android",
        "ru.vtb.mobilebank",
        "ru.vtb.android",
        "com.vtb.mobilebank",
        "ru.vtb.invest",
        "ru.gazprombank.android.mobilebank.app",
        "ru.gpb.business",
        "ru.raiffeisennews",
        "ru.raiffeisen.rmobile",
        "ru.sovcomcard.halva.v1",
        "logo.com.mbanking",
        "ru.psbank.business",
        "ru.rshb.dbo",
        "ru.mkb.mobile",
        "ru.uralsib.mb",
        "ru.letobank.Prometheus",
        "ru.mts.money",
        "ru.ozon.fintech.finance",
        "com.yandex.bank",
        "com.yandex.pay",
        "ru.yandex.money",
        "ru.bcs.bcsbank",
        "ru.akbars.mobile",
        "ru.bspb",
        "ru.homecredit.mycredit",
        "ru.otpbank.mobile",
        "ru.rencredit.app.mobile",
        "ru.rosbank.android",
        "ru.unicredit.android",
        "ru.sinara.bank",
        "ru.ubrr.dbo",
        "ru.nspk.mirpay",
        "ru.nspk.sbpay",

        // Russian marketplaces, retail & delivery
        "ru.ozon.app.android",
        "ru.ozon.app.android.lite",
        "ru.ozon.seller",
        "com.wildberries.ru",
        "ru.wildberries.seller",
        "ru.wb.pvz",
        "ru.beru.android",
        "ru.yandex.taxi",
        "ru.foodfox.client",
        "com.yandex.lavka",
        "ru.goods.marketplace",
        "ru.megamarket.marketplace",
        "ru.instamart",
        "com.avito.android",
        "com.lamoda.lite",
        "ru.aliexpress.buyer",
        "com.kazanexpress.app",
        "ru.dns.shop.android",
        "ru.mvideo.app",
        "ru.eldorado.mobile",
        "ru.citilink.app",
        "ru.detmir.android",
        "ru.samokat.app",
        "ru.vkusvill",
        "ru.pyaterochka.app.browser",
        "ru.tander.magnit",
        "ru.perekrestok.app",
        "com.lenta.app",
        "com.cdek.app",
        "ru.pochta.android",
        "ru.boxberry.app",

        // Russian government, tax & carrier self-care apps
        "ru.gosuslugi.android",
        "ru.rostel",
        "ru.rostel.gosuslugi",
        "ru.gosuslugi.auto",
        "ru.gosuslugi.dom",
        "ru.gosuslugi.goskey",
        "ru.gosuslugi.culture",
        "ru.gosuslugi.pos",
        "ru.gosuslugi.biometrics",
        "ru.gosuslugi.pass",
        "ru.gosuslugi.mvd",
        "ru.esialk.mobile",
        "ru.nalog.lkfl",
        "com.gnivc.selfemployed",
        "ru.mos.app",
        "ru.mos.emias",
        "ru.mts.mymts",
        "ru.megafon.mlk",
        "ru.beeline.services",
        "ru.tele2.mytele2",
        "ru.yota.android",

        // Russian social, video, media, Yandex, maps, travel & classifieds (browsers stay protected)
        "com.vkontakte.android",
        "com.vk.im",
        "com.vk.vkvideo",
        "com.vk.calls",
        "ru.vk.store",
        "com.vk.clips",
        "com.uma.musicvk",
        "com.vk.music",
        "com.vk.love",
        "com.vk.admin",
        "ru.vk.mail",
        "ru.vk.sferum",
        "com.vk.sferum",
        "com.vtosters.lite",
        "com.vtosters.lite.beta",
        "com.vtosters.android",
        "ru.vtosters.lite",
        "com.perm.kate_new_6",
        "com.perm.kate",
        "com.vk.mp3mod",
        "ru.vkx.app",
        "com.vkx.app",
        "ru.ok.android",
        "ru.mail.mailapp",
        "ru.mail.cloud",
        "ru.zen.android",
        "ru.rutube.app",
        "ru.kinopoisk",
        "ru.rt.video.app.mobile",
        "ru.more.play",
        "ru.start.androidmobile",
        "ru.tnt_premier",
        "ru.ivi.client",
        "ru.mts.kion",
        "ru.okko.android",
        "ru.yandex.searchplugin",
        "ru.yandex.yandexmaps",
        "ru.yandex.yandexnavi",
        "ru.yandex.music",
        "ru.yandex.mail",
        "ru.yandex.disk",
        "ru.yandex.weatherplugin",
        "com.yandex.iot",
        "ru.yandex.eda",
        "ru.yandex.market",
        "ru.dublgis.dgismobile",
        "ru.rzd.pass",
        "ru.aeroflot.app",
        "ru.s7.android",
        "ru.aviasales",
        "ru.cian.main",
        "ru.hh.android",
        "ru.auto.ara",
        "ru.drom.auto.android.application",
        "ru.eapteka.app",
        "ru.sberhealth.app",
        "ru.dodopizza.app",
        "ru.kuper.app",
        "ru.max.messenger",
        "ru.oneme.app",
        "center.basis.dion",
        "vc.dion.mail",
    )

    private const val KEY_SURFACE_THEME = "surface_theme_key"
    private const val KEY_LAST_DARK_THEME = "last_dark_surface_theme"
    private const val KEY_OCEAN_THEME_MIGRATED_V1 = "ocean_theme_migrated_v1"
    private const val KEY_ACCENT_PRESET = "accent_preset_key"
    private const val KEY_ANIMATIONS_ENABLED = "ui_animations_enabled"
    private const val KEY_OPERATING_MODE = "engine_operating_mode"
    private const val KEY_EXPERT_MODE = "ui_expert_mode"
    private const val KEY_LARGE_FONT = InterfaceScale.KEY_LARGE_FONT
    private const val KEY_VPN_MODE = "byedpi_mode"
    private const val KEY_LAN_PROXY = "lan_proxy_enabled"
    private const val KEY_HOME_SOCKS5 = "show_socks5_on_home"
    private const val KEY_PROXY_IP = "byedpi_proxy_ip"
    private const val KEY_PROXY_PORT = "byedpi_proxy_port"
    private const val KEY_IP_STACK_MODE = "ip_stack_mode"
    private const val KEY_NETWORK_PROFILES = "network_profiles_enabled"
    private const val KEY_HOST_AUTOLEARN = "host_autolearn_enabled"
    private const val KEY_DPI_METHOD = "dpi_desync_method"
    private const val KEY_DPI_TLSREC = "dpi_tlsrec_enabled"
    private const val KEY_DPI_ANTI_16KB = "dpi_anti_16kb_enabled"
    private const val KEY_DPI_DROP_SACK = "dpi_drop_sack_enabled"
    private const val KEY_DPI_CUSTOM_ARGS = "byedpi_cmd_args"
    private const val KEY_DPI_MANUAL_STRATEGY_ACTIVE = "dpi_manual_strategy_active"
    private const val KEY_DPI_ACTIVE_STRATEGY_NAME = "dpi_active_strategy_name"
    private const val KEY_DPI_SPLIT_BY_NETWORK = "dpi_split_by_network"
    private const val KEY_DPI_MOBILE_CUSTOM_ARGS = "dpi_mobile_custom_args"
    private const val KEY_DPI_MOBILE_MANUAL_STRATEGY_ACTIVE = "dpi_mobile_manual_strategy_active"
    private const val KEY_DPI_MOBILE_ACTIVE_STRATEGY_NAME = "dpi_mobile_active_strategy_name"
    private const val KEY_DPI_SAVED_STRATEGIES = "dpi_saved_strategies_v1"
    private const val KEY_DPI_BUFFER_SIZE = "byedpi_buffer_size"
    private const val KEY_DPI_MAX_CONNS = "byedpi_max_connections"
    private const val KEY_DROP_QUIC_443 = "tun_drop_quic_443"
    private const val KEY_AI_SPLIT_ENABLED = "dns_ai_split_enabled"
    private const val KEY_AI_DOT_SNI = "dns_ai_dot_sni"
    private const val KEY_YT_EU_DOH = "dns_youtube_eu_doh"
    private const val KEY_DOH_ENABLED = "doh_enabled"
    private const val KEY_DNS_PROVIDER = "dns_provider_key"
    private const val KEY_CUSTOM_DOH_URL = "dns_custom_doh_url"
    private const val KEY_DNS_FALLBACK_IP = "dns_ip"
    private const val KEY_GAME_DNS_ENABLED = "dns_game_enabled"
    private const val KEY_BYPASS_RU_APPS = "bypass_ru_apps"
    private const val KEY_APP_LIST_TYPE = "applist_type"
    private const val KEY_AUTOPILOT_WARP_FALLBACK = "autopilot_warp_fallback"
    private const val KEY_TARGET_WARP_SPLIT = "target_warp_split_enabled"
    private const val KEY_HYBRID_YT_WARP = "warp_hybrid_youtube_always"
    private const val KEY_TELEGRAM_WEB_VIA_AWG = "telegram_web_via_awg"
    private const val KEY_TG_SECRET = "tg_ws_persistent_secret"
    private const val KEY_MASQUE_TRANSPORT = "warp_masque_transport"
    private const val KEY_MASQUE_SNI = "warp_masque_sni"
    private const val KEY_MASQUE_ENDPOINT = "warp_masque_endpoint"
    private const val KEY_WARP_IPV4_ONLY = "warp_ipv4_only"
    private const val KEY_WARP_ENDPOINT_PRESET = "warp_manual_endpoint"
    private const val KEY_AWG_JUNK_PRESET = "warp_awg_junk_preset"
    private const val KEY_AWG_I1_PRESET = "warp_awg_i1_preset"
    private const val KEY_WARP_DNS_PRESET = "warp_dns_preset"
    private const val KEY_CUSTOM_SPLIT_DOMAINS = "warp_custom_split_domains"
    private const val KEY_CUSTOM_BYPASS_DOMAINS = "custom_bypass_domains"
    private const val KEY_MODE_SPLIT_BY_NETWORK = "mode_split_by_network"
    private const val KEY_WIFI_ROUTING_MODE = "wifi_routing_mode"
    private const val KEY_MOBILE_ROUTING_MODE = "mobile_routing_mode"
    private const val KEY_CUSTOM_WARP_ENDPOINT = "warp_custom_endpoint"
    private const val KEY_CUSTOM_AWG_CONFIG_ENABLED = "warp_custom_awg_enabled"
    private const val KEY_CUSTOM_AWG_FALLBACK_CF = "warp_custom_awg_fallback_cf"
    private const val KEY_TG_SMART_ROUTING = "telegram_smart_routing"
    private const val KEY_TG_SYNC_WITH_VPN = "tg_sync_with_vpn"
    private const val KEY_TG_CF_ENABLED = "tg_ws_cf_enabled"
    private const val KEY_TG_AUTOSTART = "tg_ws_autostart"
    private const val KEY_TG_AUTOSTOP = "tg_ws_autostop"
    private const val KEY_TG_POOL_SIZE = "tg_ws_pool_size"
    private const val KEY_TG_BUFFER_KB = "tg_ws_buffer_kb"
    private const val KEY_TG_TLS_SPLIT = "telegram_tls_split"
    private const val KEY_TG_VERBOSE = "tg_ws_verbose"
    private const val KEY_TG_CF_DOMAIN = "tg_cf_domain"
    private const val KEY_TG_HTTP80_ENABLED = "tg_http80_enabled"
    private const val KEY_TG_HTTP80_MIGRATED_V101 = "tg_http80_restore_http80_v101"
    private const val KEY_TV_REMOTE_MODE = "tv_remote_mode"
    private const val KEY_APP_LANGUAGE = "language"
    private const val KEY_AUTO_CONNECT = "auto_connect"
    private const val KEY_AUTOSTART = "autostart"
    private const val KEY_AUTO_CHECK_UPDATES = "app_auto_check_updates"
    private const val KEY_SHOW_WHATS_NEW_ON_UPDATE = "app_show_whats_new_on_update"
    const val PREF_LAST_SEEN_VERSION_CODE = "app_last_seen_version_code"
    private const val KEY_EXCLUDED_PACKAGES = "vpn_excluded_packages_csv"

    private val HOSTNAME_REGEX = Regex("^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$")
    private val IPV4_REGEX = Regex("^((25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)$")
    private val PACKAGE_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z0-9_]+)+$")
    private val TG_SECRET_REGEX = Regex("^dd[0-9a-f]{32}$")
    private val tgSecretLock = Any()
    private val secureRandom = SecureRandom()

    private val _state = MutableStateFlow(VelaTuningSettings())
    val state: StateFlow<VelaTuningSettings> = _state.asStateFlow()

    fun load(context: Context): VelaTuningSettings {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return readPreferences(prefs).also { _state.value = it }
    }

    internal fun readPreferences(prefs: SharedPreferences): VelaTuningSettings {
        val rawAiDot = prefs.getString(KEY_AI_DOT_SNI, null).orEmpty()
        val migratedAiDot = migrateLegacyAiDotSni(rawAiDot)
        if (rawAiDot.trim().equals("dns.malw.link", ignoreCase = true)) {
            prefs.edit().putString(KEY_AI_DOT_SNI, migratedAiDot).apply()
        }
        val rawTheme = prefs.getString(KEY_SURFACE_THEME, null)
        val oceanMigrated = prefs.getBoolean(KEY_OCEAN_THEME_MIGRATED_V1, false)
        val migratedTheme = migrateLegacyDefaultTheme(rawTheme, oceanMigrated)
        if (!oceanMigrated) {
            prefs.edit()
                .putString(KEY_SURFACE_THEME, migratedTheme.key)
                .putBoolean(KEY_OCEAN_THEME_MIGRATED_V1, true)
                .apply()
        }
        val tgHttp80Migrated = prefs.getBoolean(KEY_TG_HTTP80_MIGRATED_V101, false)
        val migratedTgHttp80 = migrateLegacyTgHttp80(
            rawValue = prefs.getBoolean(KEY_TG_HTTP80_ENABLED, true),
            alreadyMigrated = tgHttp80Migrated,
        )
        if (!tgHttp80Migrated) {
            prefs.edit()
                .putBoolean(KEY_TG_HTTP80_ENABLED, migratedTgHttp80)
                .putBoolean(KEY_TG_HTTP80_MIGRATED_V101, true)
                .apply()
        }
        val sites = SiteFilterRules.routes(
            prefs.getString(KEY_CUSTOM_SPLIT_DOMAINS, null).orEmpty(),
            prefs.getString(KEY_CUSTOM_BYPASS_DOMAINS, null).orEmpty(),
        )
        val awgPreset = sanitizeEnumKey(prefs.getString(KEY_WARP_ENDPOINT_PRESET, null), WARP_ENDPOINT_PRESET_KEYS, "auto")
        val awgAddress = sanitizeEndpoint(prefs.getString(KEY_CUSTOM_WARP_ENDPOINT, null).orEmpty())
        val masqueAddress = prefs.getString(KEY_MASQUE_ENDPOINT, null)
        return VelaTuningSettings(
            surfaceTheme = migratedTheme,
            accentPreset = VelaAccentPreset.fromKey(prefs.getString(KEY_ACCENT_PRESET, null)),
            animationsEnabled = prefs.getBoolean(KEY_ANIMATIONS_ENABLED, true),
            engineOperatingMode = sanitizeEnumKey(prefs.getString(KEY_OPERATING_MODE, null), OPERATING_MODE_KEYS, DEFAULT_OPERATING_MODE),
            expertMode = prefs.getBoolean(KEY_EXPERT_MODE, false),
            largeFont = prefs.getBoolean(KEY_LARGE_FONT, false),
            interfaceScale = InterfaceScale.fromKey(prefs.getString(InterfaceScale.KEY_SCALE, null)),
            vpnMode = sanitizeEnumKey(prefs.getString(KEY_VPN_MODE, null), VPN_MODE_KEYS, DEFAULT_VPN_MODE),
            lanProxyEnabled = prefs.getBoolean(KEY_LAN_PROXY, false),
            showSocks5OnHome = prefs.getBoolean(KEY_HOME_SOCKS5, false),
            proxyIp = sanitizeBindIp(prefs.getString(KEY_PROXY_IP, null).orEmpty()),
            proxyPort = prefs.getInt(KEY_PROXY_PORT, DEFAULT_PROXY_PORT).coerceIn(1024, 65535),
            ipStackMode = sanitizeEnumKey(prefs.getString(KEY_IP_STACK_MODE, null), IP_STACK_KEYS, DEFAULT_IP_STACK_MODE),
            networkProfilesEnabled = prefs.getBoolean(KEY_NETWORK_PROFILES, true),
            hostAutolearnEnabled = prefs.getBoolean(KEY_HOST_AUTOLEARN, true),
            dpiDesyncMethod = sanitizeEnumKey(prefs.getString(KEY_DPI_METHOD, null), DPI_METHOD_KEYS, DEFAULT_DPI_METHOD),
            dpiTlsRecEnabled = prefs.getBoolean(KEY_DPI_TLSREC, true),
            dpiAnti16kbEnabled = prefs.getBoolean(KEY_DPI_ANTI_16KB, false),
            dpiDropSackEnabled = prefs.getBoolean(KEY_DPI_DROP_SACK, false),
            dpiCustomArgs = DpiStrategyCatalog.sanitizeArgs(prefs.getString(KEY_DPI_CUSTOM_ARGS, null).orEmpty()),
            dpiManualStrategyActive = prefs.getBoolean(KEY_DPI_MANUAL_STRATEGY_ACTIVE, false),
            dpiActiveStrategyName = DpiStrategyCatalog.sanitizeName(prefs.getString(KEY_DPI_ACTIVE_STRATEGY_NAME, null).orEmpty()),
            dpiSplitByNetwork = prefs.getBoolean(KEY_DPI_SPLIT_BY_NETWORK, false),
            dpiMobileCustomArgs = DpiStrategyCatalog.sanitizeArgs(prefs.getString(KEY_DPI_MOBILE_CUSTOM_ARGS, null).orEmpty()),
            dpiMobileManualStrategyActive = prefs.getBoolean(KEY_DPI_MOBILE_MANUAL_STRATEGY_ACTIVE, false),
            dpiMobileActiveStrategyName = DpiStrategyCatalog.sanitizeName(prefs.getString(KEY_DPI_MOBILE_ACTIVE_STRATEGY_NAME, null).orEmpty()),
            savedDpiStrategies = decodeSavedStrategies(prefs.getString(KEY_DPI_SAVED_STRATEGIES, null)),
            dpiBufferSize = prefs.getInt(KEY_DPI_BUFFER_SIZE, 16384).coerceIn(4096, 131072),
            dpiMaxConnections = prefs.getInt(KEY_DPI_MAX_CONNS, 512).coerceIn(64, 4096),
            dropQuicOn443 = prefs.getBoolean(KEY_DROP_QUIC_443, true),
            aiSplitEnabled = prefs.getBoolean(KEY_AI_SPLIT_ENABLED, true),
            aiDotSni = migratedAiDot,
            youtubeEuDoh = prefs.getBoolean(KEY_YT_EU_DOH, true),
            dohEnabled = prefs.getBoolean(KEY_DOH_ENABLED, true),
            dnsProvider = sanitizeDnsProvider(prefs.getString(KEY_DNS_PROVIDER, null).orEmpty()),
            customDohUrl = sanitizeCustomDohUrl(prefs.getString(KEY_CUSTOM_DOH_URL, null).orEmpty()),
            dnsFallbackIp = sanitizeIpv4OrDefault(prefs.getString(KEY_DNS_FALLBACK_IP, null).orEmpty(), "1.1.1.1"),
            gameDnsEnabled = prefs.getBoolean(KEY_GAME_DNS_ENABLED, true),
            bypassRuApps = prefs.getBoolean(KEY_BYPASS_RU_APPS, true),
            appListType = sanitizeEnumKey(prefs.getString(KEY_APP_LIST_TYPE, null), APP_LIST_TYPE_KEYS, DEFAULT_APP_LIST_TYPE),
            autopilotWarpFallback = prefs.getBoolean(KEY_AUTOPILOT_WARP_FALLBACK, true),
            targetWarpSplitEnabled = prefs.getBoolean(KEY_TARGET_WARP_SPLIT, true),
            hybridYoutubeAlwaysWarp = prefs.getBoolean(KEY_HYBRID_YT_WARP, false),
            telegramWebViaAwg = prefs.getBoolean(KEY_TELEGRAM_WEB_VIA_AWG, false),
            masqueTransport = sanitizeMasqueTransport(prefs.getString(KEY_MASQUE_TRANSPORT, null).orEmpty()),
            masqueSni = sanitizeOptionalHost(prefs.getString(KEY_MASQUE_SNI, null).orEmpty()),
            masqueEndpoint = if (masqueAddress == null) MasqueAddress.inherited(awgPreset, awgAddress).orEmpty()
                else MasqueAddress.normalize(masqueAddress).orEmpty(),
            warpIpv4Only = prefs.getBoolean(KEY_WARP_IPV4_ONLY, false),
            warpEndpointPreset = awgPreset,
            awgJunkPreset = sanitizeEnumKey(prefs.getString(KEY_AWG_JUNK_PRESET, null), AWG_JUNK_PRESET_KEYS, "auto"),
            awgI1Preset = sanitizeEnumKey(prefs.getString(KEY_AWG_I1_PRESET, null), AWG_I1_PRESET_KEYS, "auto"),
            warpDnsPreset = sanitizeEnumKey(prefs.getString(KEY_WARP_DNS_PRESET, null), WARP_DNS_PRESET_KEYS, "auto"),
            customSplitDomains = sites.warp,
            customBypassDomains = sites.direct,
            modeSplitByNetwork = prefs.getBoolean(KEY_MODE_SPLIT_BY_NETWORK, false),
            wifiRoutingMode = prefs.getString(KEY_WIFI_ROUTING_MODE, null).orEmpty().trim(),
            mobileRoutingMode = prefs.getString(KEY_MOBILE_ROUTING_MODE, null).orEmpty().trim(),
            customWarpEndpoint = awgAddress,
            customAwgConfigEnabled = prefs.getBoolean(KEY_CUSTOM_AWG_CONFIG_ENABLED, false),
            customAwgFallbackCfEndpoints = prefs.getBoolean(KEY_CUSTOM_AWG_FALLBACK_CF, true),
            telegramSmartRouting = prefs.getBoolean(KEY_TG_SMART_ROUTING, true),
            tgSyncWithVpn = prefs.getBoolean(KEY_TG_SYNC_WITH_VPN, false),
            tgCfEnabled = prefs.getBoolean(KEY_TG_CF_ENABLED, true),
            tgAutostart = prefs.getBoolean(KEY_TG_AUTOSTART, false),
            tgAutostop = prefs.getBoolean(KEY_TG_AUTOSTOP, false),
            tgPoolSize = prefs.getInt(KEY_TG_POOL_SIZE, 4).coerceIn(1, 16),
            tgBufferKb = prefs.getInt(KEY_TG_BUFFER_KB, 256).coerceIn(32, 2048),
            tgTlsSplit = prefs.getBoolean(KEY_TG_TLS_SPLIT, true),
            tgVerbose = prefs.getBoolean(KEY_TG_VERBOSE, false),
            tgCfDomain = sanitizeOptionalHost(prefs.getString(KEY_TG_CF_DOMAIN, null).orEmpty()),
            tgHttp80Enabled = migratedTgHttp80,
            tvRemoteMode = prefs.getBoolean(KEY_TV_REMOTE_MODE, false),
            appLanguage = sanitizeEnumKey(prefs.getString(KEY_APP_LANGUAGE, null), APP_LANGUAGE_KEYS, DEFAULT_APP_LANGUAGE),
            autoConnect = prefs.getBoolean(KEY_AUTO_CONNECT, false),
            autostartOnBoot = prefs.getBoolean(KEY_AUTOSTART, false),
            autoCheckUpdates = prefs.getBoolean(KEY_AUTO_CHECK_UPDATES, true),
            showWhatsNewOnUpdate = prefs.getBoolean(KEY_SHOW_WHATS_NEW_ON_UPDATE, true),
            excludedPackages = sanitizePackageList(
                prefs.getString(KEY_EXCLUDED_PACKAGES, null).orEmpty().split(',', '\n', ' ')
            ),
        )
    }

    fun save(context: Context, next: VelaTuningSettings): VelaTuningSettings {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return writePreferences(prefs, next).also { _state.value = it }
    }

    internal fun writePreferences(prefs: SharedPreferences, next: VelaTuningSettings): VelaTuningSettings {
        val cleanIpStack = sanitizeEnumKey(next.ipStackMode, IP_STACK_KEYS, DEFAULT_IP_STACK_MODE)
        val sites = SiteFilterRules.routes(next.customSplitDomains, next.customBypassDomains)
        val clean = next.copy(
            engineOperatingMode = sanitizeEnumKey(next.engineOperatingMode, OPERATING_MODE_KEYS, DEFAULT_OPERATING_MODE),
            vpnMode = sanitizeEnumKey(next.vpnMode, VPN_MODE_KEYS, DEFAULT_VPN_MODE),
            proxyIp = sanitizeBindIp(next.proxyIp),
            proxyPort = next.proxyPort.coerceIn(1024, 65535),
            ipStackMode = cleanIpStack,
            warpIpv4Only = cleanIpStack == "ipv4_only",
            dpiDesyncMethod = sanitizeEnumKey(next.dpiDesyncMethod, DPI_METHOD_KEYS, DEFAULT_DPI_METHOD),
            dpiCustomArgs = DpiStrategyCatalog.sanitizeArgs(next.dpiCustomArgs),
            dpiManualStrategyActive = next.dpiManualStrategyActive && next.dpiCustomArgs.isNotBlank(),
            dpiActiveStrategyName = DpiStrategyCatalog.sanitizeName(next.dpiActiveStrategyName),
            dpiSplitByNetwork = next.dpiSplitByNetwork,
            dpiMobileCustomArgs = DpiStrategyCatalog.sanitizeArgs(next.dpiMobileCustomArgs),
            dpiMobileManualStrategyActive = next.dpiMobileManualStrategyActive && next.dpiMobileCustomArgs.isNotBlank(),
            dpiMobileActiveStrategyName = DpiStrategyCatalog.sanitizeName(next.dpiMobileActiveStrategyName),
            savedDpiStrategies = sanitizeSavedStrategies(next.savedDpiStrategies),
            dpiBufferSize = next.dpiBufferSize.coerceIn(4096, 131072),
            dpiMaxConnections = next.dpiMaxConnections.coerceIn(64, 4096),
            aiDotSni = migrateLegacyAiDotSni(next.aiDotSni),
            dnsProvider = sanitizeDnsProvider(next.dnsProvider),
            customDohUrl = sanitizeCustomDohUrl(next.customDohUrl),
            dnsFallbackIp = sanitizeIpv4OrDefault(next.dnsFallbackIp, "1.1.1.1"),
            appListType = sanitizeEnumKey(next.appListType, APP_LIST_TYPE_KEYS, DEFAULT_APP_LIST_TYPE),
            masqueTransport = sanitizeMasqueTransport(next.masqueTransport),
            masqueSni = sanitizeOptionalHost(next.masqueSni),
            masqueEndpoint = MasqueAddress.normalize(next.masqueEndpoint).orEmpty(),
            warpEndpointPreset = sanitizeEnumKey(next.warpEndpointPreset, WARP_ENDPOINT_PRESET_KEYS, "auto"),
            awgJunkPreset = sanitizeEnumKey(next.awgJunkPreset, AWG_JUNK_PRESET_KEYS, "auto"),
            awgI1Preset = sanitizeEnumKey(next.awgI1Preset, AWG_I1_PRESET_KEYS, "auto"),
            warpDnsPreset = sanitizeEnumKey(next.warpDnsPreset, WARP_DNS_PRESET_KEYS, "auto"),
            customSplitDomains = sites.warp,
            customBypassDomains = sites.direct,
            modeSplitByNetwork = next.modeSplitByNetwork,
            wifiRoutingMode = next.wifiRoutingMode.trim(),
            mobileRoutingMode = next.mobileRoutingMode.trim(),
            customWarpEndpoint = sanitizeEndpoint(next.customWarpEndpoint),
            customAwgConfigEnabled = next.customAwgConfigEnabled,
            customAwgFallbackCfEndpoints = next.customAwgFallbackCfEndpoints,
            tgPoolSize = next.tgPoolSize.coerceIn(1, 16),
            tgBufferKb = next.tgBufferKb.coerceIn(32, 2048),
            tgCfDomain = sanitizeOptionalHost(next.tgCfDomain),
            appLanguage = sanitizeEnumKey(next.appLanguage, APP_LANGUAGE_KEYS, DEFAULT_APP_LANGUAGE),
            excludedPackages = sanitizePackageList(next.excludedPackages),
        )
        // Explicit choices must survive even when they are saved before the first load.
        prefs.edit()
            .putString(KEY_SURFACE_THEME, clean.surfaceTheme.key)
            .putBoolean(KEY_OCEAN_THEME_MIGRATED_V1, true)
            .putString(KEY_ACCENT_PRESET, clean.accentPreset.key)
            .putBoolean(KEY_ANIMATIONS_ENABLED, clean.animationsEnabled)
            .putString(KEY_OPERATING_MODE, clean.engineOperatingMode)
            .putBoolean(KEY_EXPERT_MODE, clean.expertMode)
            .putBoolean(KEY_LARGE_FONT, clean.largeFont)
            .putString(InterfaceScale.KEY_SCALE, clean.interfaceScale.key)
            .putString(KEY_VPN_MODE, clean.vpnMode)
            .putBoolean(KEY_LAN_PROXY, clean.lanProxyEnabled)
            .putBoolean(KEY_HOME_SOCKS5, clean.showSocks5OnHome)
            .putString(KEY_PROXY_IP, clean.proxyIp)
            .putInt(KEY_PROXY_PORT, clean.proxyPort)
            .putString(KEY_IP_STACK_MODE, clean.ipStackMode)
            .putBoolean(KEY_NETWORK_PROFILES, clean.networkProfilesEnabled)
            .putBoolean(KEY_HOST_AUTOLEARN, clean.hostAutolearnEnabled)
            .putString(KEY_DPI_METHOD, clean.dpiDesyncMethod)
            .putBoolean(KEY_DPI_TLSREC, clean.dpiTlsRecEnabled)
            .putBoolean(KEY_DPI_ANTI_16KB, clean.dpiAnti16kbEnabled)
            .putBoolean(KEY_DPI_DROP_SACK, clean.dpiDropSackEnabled)
            .putString(KEY_DPI_CUSTOM_ARGS, clean.dpiCustomArgs)
            .putBoolean(KEY_DPI_MANUAL_STRATEGY_ACTIVE, clean.dpiManualStrategyActive)
            .putString(KEY_DPI_ACTIVE_STRATEGY_NAME, clean.dpiActiveStrategyName)
            .putBoolean(KEY_DPI_SPLIT_BY_NETWORK, clean.dpiSplitByNetwork)
            .putString(KEY_DPI_MOBILE_CUSTOM_ARGS, clean.dpiMobileCustomArgs)
            .putBoolean(KEY_DPI_MOBILE_MANUAL_STRATEGY_ACTIVE, clean.dpiMobileManualStrategyActive)
            .putString(KEY_DPI_MOBILE_ACTIVE_STRATEGY_NAME, clean.dpiMobileActiveStrategyName)
            .putString(KEY_DPI_SAVED_STRATEGIES, encodeSavedStrategies(clean.savedDpiStrategies))
            .putInt(KEY_DPI_BUFFER_SIZE, clean.dpiBufferSize)
            .putInt(KEY_DPI_MAX_CONNS, clean.dpiMaxConnections)
            .putBoolean(KEY_DROP_QUIC_443, clean.dropQuicOn443)
            .putBoolean(KEY_AI_SPLIT_ENABLED, clean.aiSplitEnabled)
            .putString(KEY_AI_DOT_SNI, clean.aiDotSni)
            .putBoolean(KEY_YT_EU_DOH, clean.youtubeEuDoh)
            .putBoolean(KEY_DOH_ENABLED, clean.dohEnabled)
            .putString(KEY_DNS_PROVIDER, clean.dnsProvider)
            .putString(KEY_CUSTOM_DOH_URL, clean.customDohUrl)
            .putString(KEY_DNS_FALLBACK_IP, clean.dnsFallbackIp)
            .putBoolean(KEY_GAME_DNS_ENABLED, clean.gameDnsEnabled)
            .putBoolean(KEY_BYPASS_RU_APPS, clean.bypassRuApps)
            .putString(KEY_APP_LIST_TYPE, clean.appListType)
            .putBoolean(KEY_AUTOPILOT_WARP_FALLBACK, clean.autopilotWarpFallback)
            .putBoolean(KEY_TARGET_WARP_SPLIT, clean.targetWarpSplitEnabled)
            .putBoolean(KEY_HYBRID_YT_WARP, clean.hybridYoutubeAlwaysWarp)
            .putBoolean(KEY_TELEGRAM_WEB_VIA_AWG, clean.telegramWebViaAwg)
            .putString(KEY_MASQUE_TRANSPORT, clean.masqueTransport)
            .putString(KEY_MASQUE_SNI, clean.masqueSni)
            .putString(KEY_MASQUE_ENDPOINT, clean.masqueEndpoint)
            .putBoolean(KEY_WARP_IPV4_ONLY, clean.warpIpv4Only)
            .putString(KEY_WARP_ENDPOINT_PRESET, clean.warpEndpointPreset)
            .putString(KEY_AWG_JUNK_PRESET, clean.awgJunkPreset)
            .putString(KEY_AWG_I1_PRESET, clean.awgI1Preset)
            .putString(KEY_WARP_DNS_PRESET, clean.warpDnsPreset)
            .putString(KEY_CUSTOM_SPLIT_DOMAINS, clean.customSplitDomains)
            .putString(KEY_CUSTOM_BYPASS_DOMAINS, clean.customBypassDomains)
            .putBoolean(KEY_MODE_SPLIT_BY_NETWORK, clean.modeSplitByNetwork)
            .putString(KEY_WIFI_ROUTING_MODE, clean.wifiRoutingMode)
            .putString(KEY_MOBILE_ROUTING_MODE, clean.mobileRoutingMode)
            .putString(KEY_CUSTOM_WARP_ENDPOINT, clean.customWarpEndpoint)
            .putBoolean(KEY_CUSTOM_AWG_CONFIG_ENABLED, clean.customAwgConfigEnabled)
            .putBoolean(KEY_CUSTOM_AWG_FALLBACK_CF, clean.customAwgFallbackCfEndpoints)
            .putBoolean(KEY_TG_SMART_ROUTING, clean.telegramSmartRouting)
            .putBoolean(KEY_TG_SYNC_WITH_VPN, clean.tgSyncWithVpn)
            .putBoolean(KEY_TG_CF_ENABLED, clean.tgCfEnabled)
            .putBoolean(KEY_TG_AUTOSTART, clean.tgAutostart)
            .putBoolean(KEY_TG_AUTOSTOP, clean.tgAutostop)
            .putInt(KEY_TG_POOL_SIZE, clean.tgPoolSize)
            .putInt(KEY_TG_BUFFER_KB, clean.tgBufferKb)
            .putBoolean(KEY_TG_TLS_SPLIT, clean.tgTlsSplit)
            .putBoolean(KEY_TG_VERBOSE, clean.tgVerbose)
            .putString(KEY_TG_CF_DOMAIN, clean.tgCfDomain)
            .putBoolean(KEY_TG_HTTP80_ENABLED, clean.tgHttp80Enabled)
            .putBoolean(KEY_TG_HTTP80_MIGRATED_V101, true)
            .putBoolean(KEY_TV_REMOTE_MODE, clean.tvRemoteMode)
            .putString(KEY_APP_LANGUAGE, clean.appLanguage)
            .putBoolean(KEY_AUTO_CONNECT, clean.autoConnect)
            .putBoolean(KEY_AUTOSTART, clean.autostartOnBoot)
            .putBoolean(KEY_AUTO_CHECK_UPDATES, clean.autoCheckUpdates)
            .putBoolean(KEY_SHOW_WHATS_NEW_ON_UPDATE, clean.showWhatsNewOnUpdate)
            .putString(KEY_EXCLUDED_PACKAGES, clean.excludedPackages.sorted().joinToString(","))
            .apply()
        return clean
    }

    fun cycleTheme(context: Context): SurfaceTheme {
        val current = load(context)
        val next = current.surfaceTheme.next()
        setSurfaceTheme(context, next)
        return next
    }

    internal fun lastDarkTheme(context: Context): SurfaceTheme {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return SurfaceTheme.fromKey(prefs.getString(KEY_LAST_DARK_THEME, null))
            .takeUnless { it.isLight } ?: SurfaceTheme.OCEAN
    }

    fun setSurfaceTheme(context: Context, theme: SurfaceTheme) {
        val dark = if (theme.isLight) _state.value.surfaceTheme else theme
        val edit = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
        if (!dark.isLight) edit.putString(KEY_LAST_DARK_THEME, dark.key)
        edit
            .putString(KEY_SURFACE_THEME, theme.key)
            .putBoolean(KEY_OCEAN_THEME_MIGRATED_V1, true)
            .apply()
        _state.value = _state.value.copy(surfaceTheme = theme)
    }

    fun setAccentPreset(context: Context, preset: VelaAccentPreset) {
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_ACCENT_PRESET, preset.key)
            .apply()
        _state.value = _state.value.copy(accentPreset = preset)
    }

    fun setAnimationsEnabled(context: Context, enabled: Boolean) {
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_ANIMATIONS_ENABLED, enabled)
            .apply()
        _state.value = _state.value.copy(animationsEnabled = enabled)
    }

    fun getLastSeenVersionCode(context: Context): Int =
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getInt(PREF_LAST_SEEN_VERSION_CODE, 0)

    fun markWhatsNewSeen(context: Context, versionCode: Int) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putInt(PREF_LAST_SEEN_VERSION_CODE, versionCode)
            .apply()
    }

    internal fun shouldAutoShowWhatsNewLogic(
        lastSeenVersionCode: Int,
        showWhatsNewOnUpdate: Boolean,
        currentVersionCode: Int,
    ): Boolean = showWhatsNewOnUpdate && lastSeenVersionCode < currentVersionCode

    fun getOrCreateTgSecret(context: Context): String = synchronized(tgSecretLock) {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val existing = prefs.getString(KEY_TG_SECRET, null)?.trim()?.lowercase(Locale.US).orEmpty()
        if (TG_SECRET_REGEX.matches(existing)) {
            return existing
        }
        val fresh = generateTgDdSecret()
        prefs.edit().putString(KEY_TG_SECRET, fresh).apply()
        return fresh
    }

    internal fun persistTgSecret(context: Context, secret: String): Boolean = synchronized(tgSecretLock) {
        require(TG_SECRET_REGEX.matches(secret))
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_TG_SECRET, secret)
            .commit()
    }

    internal fun generateTgDdSecret(): String {
        val bytes = ByteArray(16)
        secureRandom.nextBytes(bytes)
        return "dd" + bytes.joinToString("") { b -> "%02x".format(Locale.US, b) }
    }

    internal fun sanitizeEnumKey(raw: String?, allowed: List<String>, defaultVal: String): String {
        val norm = raw?.trim()?.lowercase().orEmpty()
        return if (norm in allowed) norm else defaultVal
    }

    internal fun sanitizeBindIp(raw: String): String {
        val trimmed = raw.trim()
        return if (IPV4_REGEX.matches(trimmed)) trimmed else DEFAULT_PROXY_IP
    }

    internal fun sanitizeIpv4OrDefault(raw: String, defaultVal: String): String {
        val trimmed = raw.trim()
        return if (IPV4_REGEX.matches(trimmed)) trimmed else defaultVal
    }

    internal fun sanitizeDnsProvider(raw: String): String =
        sanitizeEnumKey(raw, DNS_PROVIDER_KEYS, DEFAULT_DNS_PROVIDER)

    internal fun sanitizeMasqueTransport(raw: String): String =
        sanitizeEnumKey(raw, MASQUE_TRANSPORT_KEYS, DEFAULT_MASQUE_TRANSPORT)

    internal fun sanitizeCustomDohUrl(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() }) return ""
        return when {
            trimmed.startsWith("https://", ignoreCase = true) -> trimmed.take(256)
            trimmed.startsWith("tls://", ignoreCase = true) -> trimmed.take(256)
            else -> {
                val host = extractCleanHost(trimmed)
                if (host.contains('.')) "https://$host/dns-query" else ""
            }
        }
    }

    internal fun sanitizeDotSni(raw: String): String {
        val host = extractCleanHost(raw)
        return if (host.isNotEmpty() && host.contains('.')) host else DEFAULT_AI_DOT_SNI
    }

    internal fun migrateLegacyAiDotSni(raw: String): String {
        val sanitized = sanitizeDotSni(raw)
        return if (sanitized.equals("dns.malw.link", ignoreCase = true)) {
            DEFAULT_AI_DOT_SNI
        } else {
            sanitized
        }
    }

    internal fun sanitizeOptionalHost(raw: String): String {
        val host = extractCleanHost(raw)
        return if (host.contains('.')) host else ""
    }

    internal fun sanitizeDomainsCsv(raw: String): String {
        val out = LinkedHashSet<String>()
        raw.split(',', '\n', '\r', '\t', ' ', ';').forEach { token ->
            var cleaned = token.trim().lowercase()
            cleaned = cleaned.removePrefix("https://").removePrefix("http://")
            cleaned = cleaned.substringBefore('/').substringBefore('?').substringBefore(':')
            cleaned = cleaned.removePrefix("*.").trim('.')
            if (cleaned.length <= 253 && cleaned.contains('.') && HOSTNAME_REGEX.matches(cleaned)) {
                out.add(cleaned)
            }
        }
        return out.joinToString(", ")
    }

    internal fun sanitizeEndpoint(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ""
        val portIdx = trimmed.lastIndexOf(':')
        if (portIdx <= 0 || portIdx >= trimmed.length - 1) return ""
        val host = trimmed.substring(0, portIdx).trim()
        val port = trimmed.substring(portIdx + 1).trim().toIntOrNull() ?: return ""
        if (port !in 1..65535 || host.any { it.isWhitespace() }) return ""
        return "$host:$port"
    }

    internal fun sanitizeSavedStrategies(raw: List<SavedDpiStrategy>): List<SavedDpiStrategy> {
        val out = ArrayList<SavedDpiStrategy>(raw.size.coerceAtMost(DpiStrategyCatalog.MAX_SAVED_STRATEGIES))
        val seenIds = HashSet<String>()
        for (item in raw) {
            if (out.size >= DpiStrategyCatalog.MAX_SAVED_STRATEGIES) break
            val args = DpiStrategyCatalog.sanitizeArgs(item.args)
            if (args.isEmpty()) continue
            val id = item.id.trim().take(36).ifBlank { "strat_${out.size + 1}" }
            if (!seenIds.add(id)) continue
            val name = DpiStrategyCatalog.sanitizeName(item.name).ifBlank { "Custom ${out.size + 1}" }
            out.add(SavedDpiStrategy(id = id, name = name, args = args))
        }
        return out
    }

    internal fun encodeSavedStrategies(list: List<SavedDpiStrategy>): String {
        val arr = JsonArray()
        for (s in sanitizeSavedStrategies(list)) {
            arr.add(JsonObject().apply {
                addProperty("id", s.id)
                addProperty("name", s.name)
                addProperty("args", s.args)
            })
        }
        return arr.toString()
    }

    internal fun decodeSavedStrategies(raw: String?): List<SavedDpiStrategy> {
        if (raw.isNullOrBlank()) return emptyList()
        return runCatching {
            val arr = JsonParser.parseString(raw).asJsonArray
            val list = ArrayList<SavedDpiStrategy>(arr.size())
            for (el in arr) {
                if (!el.isJsonObject) continue
                val obj = el.asJsonObject
                val id = obj.get("id")?.let { runCatching { it.asString }.getOrNull() }.orEmpty()
                val name = obj.get("name")?.let { runCatching { it.asString }.getOrNull() }.orEmpty()
                val args = obj.get("args")?.let { runCatching { it.asString }.getOrNull() }.orEmpty()
                list.add(SavedDpiStrategy(id = id, name = name, args = args))
            }
            sanitizeSavedStrategies(list)
        }.getOrDefault(emptyList())
    }

    internal fun migrateLegacyDefaultTheme(
        rawThemeKey: String?,
        alreadyMigrated: Boolean,
    ): SurfaceTheme = if (
        !alreadyMigrated &&
        (rawThemeKey.isNullOrBlank() || rawThemeKey.equals(SurfaceTheme.AMOLED.key, ignoreCase = true))
    ) {
        SurfaceTheme.OCEAN
    } else {
        SurfaceTheme.fromKey(rawThemeKey)
    }

    internal fun migrateLegacyTgHttp80(
        rawValue: Boolean,
        alreadyMigrated: Boolean,
    ): Boolean = if (!alreadyMigrated) true else rawValue

    fun normalizeDomainList(raw: String): List<String> {
        if (raw.isBlank()) return emptyList()
        val out = ArrayList<String>()
        val seen = HashSet<String>()
        for (token in raw.split(',', ';', '\n', '\r', ' ', '\t')) {
            var s = token.trim().lowercase(Locale.ROOT)
            if (s.isEmpty()) continue
            for (scheme in arrayOf("https://", "http://", "tls://", "quic://")) {
                if (s.startsWith(scheme)) {
                    s = s.removePrefix(scheme)
                    break
                }
            }
            s = s.substringBefore('/').substringBefore('?')
            if (!s.startsWith('[') && ':' in s) {
                s = s.substringBefore(':')
            }
            while (s.startsWith("*.")) {
                s = s.removePrefix("*.")
            }
            val clean = s.trim('.')
            if (clean.isNotEmpty() && '.' in clean && clean.length <= 253 && HOSTNAME_REGEX.matches(clean) && seen.add(clean)) {
                out.add(clean)
                if (out.size >= 256) break
            }
        }
        return out
    }

    fun formatDomainList(domains: List<String>): String = domains.joinToString(",")

    internal fun sanitizePackageList(raw: Collection<String>): Set<String> {
        val out = LinkedHashSet<String>()
        raw.forEach { item ->
            val pkg = item.trim()
            if (pkg.length in 3..128 && PACKAGE_REGEX.matches(pkg)) {
                out.add(pkg)
            }
        }
        return out
    }

    private fun extractCleanHost(raw: String): String {
        var host = raw.trim().lowercase()
        for (scheme in arrayOf("https://", "http://", "tls://", "quic://")) {
            if (host.startsWith(scheme)) {
                host = host.removePrefix(scheme)
                break
            }
        }
        host = host.substringBefore('/').substringBefore('?').substringBefore(':')
        return if (host.length <= 253 && HOSTNAME_REGEX.matches(host)) host else ""
    }
}
