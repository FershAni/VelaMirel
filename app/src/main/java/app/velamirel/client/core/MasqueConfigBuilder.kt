package app.velamirel.client.core

import app.velamirel.client.settings.VelaTuningSettings
import com.google.gson.GsonBuilder
import com.google.gson.JsonParser
import com.google.gson.annotations.SerializedName

data class MasqueDomainRule(
    @SerializedName("domain") val domain: String = "",
    @SerializedName("target") val target: String = "",
)

data class MasqueStartConfigPayload(
    @SerializedName("transport") val transport: String = "auto",
    @SerializedName("tlsFingerprint") val tlsFingerprint: String = "chrome155",
    @SerializedName("congestionControl") val congestionControl: String = "bbr3",
    @SerializedName("ipPolicy") val ipPolicy: String = "auto",
    @SerializedName("mtu") val mtu: Int = 1280,
    @SerializedName("allowLan") val allowLan: Boolean = false,
    @SerializedName("customEndpointV4") val customEndpointV4: String? = null,
    @SerializedName("customEndpointV6") val customEndpointV6: String? = null,
    @SerializedName("sni") val sni: String? = null,
    @SerializedName("dnsMode") val dnsMode: String = "selective",
    @SerializedName("dnsPreset") val dnsPreset: String? = null,
    @SerializedName("customDnsEndpoint") val customDnsEndpoint: String? = null,
    @SerializedName("gamesDnsPreset") val gamesDnsPreset: String? = null,
    @SerializedName("gamesCustomDnsEndpoint") val gamesCustomDnsEndpoint: String? = null,
    @SerializedName("enabledDnsCategories") val enabledDnsCategories: List<String>? = null,
    @SerializedName("customSmartDomains") val customSmartDomains: List<String>? = null,
    @SerializedName("domainRules") val domainRules: List<MasqueDomainRule>? = null,
) {
    companion object {
        val DEFAULT_SELECTIVE_CATEGORIES = listOf("ai", "games", "music", "social", "work_dev")
    }
}

/**
 * Builds canonical `configJson` payloads for `libmasquevpn.so` (`mirrly-binary-contract` §4.3)
 * and computes virtual TUN DNS requirements (`MBC-003`).
 */
object MasqueConfigBuilder {
    const val VIRTUAL_TUN_DNS_V4 = "192.0.2.3"
    const val VIRTUAL_TUN_DNS_V6 = "2001:db8:1111::3"
    const val STANDARD_TUN_DNS_V4 = "1.1.1.1"
    const val STANDARD_TUN_DNS_V6 = "2606:4700:4700::1111"
    const val DEFAULT_AI_MASQUE_DOH_URL = "https://d.webshiftvpn.ru/dns-query"

    private val gson = GsonBuilder().disableHtmlEscaping().create()

    /**
     * When `dnsMode != "standard"`, `VpnService.Builder` MUST assign `192.0.2.3` / `2001:db8:1111::3`
     * so Android 9-16 Opportunistic Private DNS never upgrades `1.1.1.1` to port 853 (`MBC-003`).
     */
    fun shouldUseVirtualTunDns(dnsMode: String): Boolean {
        val normalized = dnsMode.trim().lowercase()
        return normalized !in setOf("standard", "1.1.1.1", "cloudflare")
    }

    fun resolveTunDnsPair(dnsMode: String): Pair<String, String> =
        if (shouldUseVirtualTunDns(dnsMode)) {
            VIRTUAL_TUN_DNS_V4 to VIRTUAL_TUN_DNS_V6
        } else {
            STANDARD_TUN_DNS_V4 to STANDARD_TUN_DNS_V6
        }

    /**
     * Selects Android TUN addresses and the default transport family. An explicit
     * outer endpoint overrides only the transport family in buildStartPayload.
     */
    fun resolveMasqueIpStack(
        ipStackMode: String,
        warpIpv4Only: Boolean,
        masqueV6: String?,
    ): Pair<Boolean, String> {
        val explicitIpv4Only = warpIpv4Only || ipStackMode.trim().equals("ipv4_only", ignoreCase = true)
        return when {
            explicitIpv4Only -> true to "ipv4_only"
            !masqueV6.isNullOrBlank() -> false to "auto"
            else -> true to "ipv4_only"
        }
    }

    /**
     * Resolves ordered MASQUE transport attempts: explicit/forced `http2` stays H2-only,
     * while `auto` and `http3` try HTTP/3 (QUIC) first with HTTP/2 fallback.
     */
    fun resolveMasqueTransports(
        requestedTransport: String,
        forceH2Transport: Boolean,
    ): List<String> = when {
        forceH2Transport || requestedTransport.trim().equals("http2", ignoreCase = true) -> listOf("http2")
        else -> listOf("http3", "http2")
    }

    fun buildConfigJson(payload: MasqueStartConfigPayload): String {
        val clamped = payload.copy(
            mtu = payload.mtu.coerceIn(1280, 9000),
            customSmartDomains = payload.customSmartDomains?.takeIf { it.isNotEmpty() }?.take(512),
            domainRules = payload.domainRules?.takeIf { it.isNotEmpty() }?.take(256),
        )
        return gson.toJson(clamped)
    }

    /**
     * Extracts assigned WARP TUN IPv4/IPv6 interface addresses from `libmasquevpn.so`
     * portable identity JSON (`ipv4`/`ipv6`), stripping CIDR suffix (`/32`, `/128`).
     */
    fun extractMasqueTunAddresses(identityJson: String): Pair<String, String?> {
        if (identityJson.isBlank()) return "172.16.0.2" to null
        return runCatching {
            val root = JsonParser.parseString(identityJson).asJsonObject
            val rawV4 = root.get("ipv4")?.takeIf { it.isJsonPrimitive }?.asString?.trim()
                ?: root.getAsJsonObject("interface")?.getAsJsonObject("addresses")
                    ?.get("v4")?.takeIf { it.isJsonPrimitive }?.asString?.trim()
            val rawV6 = root.get("ipv6")?.takeIf { it.isJsonPrimitive }?.asString?.trim()
                ?: root.getAsJsonObject("interface")?.getAsJsonObject("addresses")
                    ?.get("v6")?.takeIf { it.isJsonPrimitive }?.asString?.trim()
            val v4 = rawV4?.substringBefore('/')?.trim()?.takeIf { isValidIpv4Literal(it) } ?: "172.16.0.2"
            val v6 = rawV6?.substringBefore('/')?.trim()?.takeIf { it.contains(':') && !it.startsWith("::") }
            v4 to v6
        }.getOrDefault("172.16.0.2" to null)
    }

    /**
     * Sanitizes optional custom MASQUE endpoint (`host` or `host:443`). WireGuard-only
     * ports (`:2408`, `:500`, `:4500`, etc.) are rejected so `libmasquevpn.so` never fails config validation.
     */
    fun sanitizeMasqueEndpoints(raw: String): Pair<String?, String?> {
        val ep = raw.trim()
        if (ep.isEmpty()) return null to null
        if (ep.startsWith("[")) {
            val closeIdx = ep.indexOf(']')
            if (closeIdx > 1) {
                val hostV6 = ep.substring(1, closeIdx)
                val tail = ep.substring(closeIdx + 1)
                val portOk = tail.isEmpty() || tail == ":443"
                if (portOk && isValidIpv6Literal(hostV6)) {
                    return null to hostV6
                }
            }
            return null to null
        }
        val colonCount = ep.count { it == ':' }
        if (colonCount > 1) {
            return if (isValidIpv6Literal(ep)) null to ep else null to null
        }
        if (colonCount == 1) {
            val hostV4 = ep.substringBefore(':').trim()
            val portV4 = ep.substringAfter(':').trim()
            return if (portV4 == "443" && isValidIpv4Literal(hostV4)) hostV4 to null else null to null
        }
        return if (isValidIpv4Literal(ep)) ep to null else null to null
    }

    val SUPERCELL_DOMAINS = listOf(
        "supercell.com",
        "supercell.net",
        "supercellid.com",
        "supercellstore.com",
        "brawlstars.com",
        "brawlstarsgame.com",
        "clashroyale.com",
        "clashroyaleapp.com",
        "clashofclans.com",
        "clashmini.com",
        "squadbustersgame.com",
        "haydaygame.com",
        "boombeach.com",
    )

    val EXTRA_GEMINI_DOMAINS = listOf(
        "geller-pa.googleapis.com",
        "signaler-pa.googleapis.com",
        "waa-pa.googleapis.com",
        "jnn-pa.googleapis.com",
        "bard-pa.googleapis.com",
    )

    val EXTRA_AI_DOMAINS = (
        EXTRA_GEMINI_DOMAINS + listOf(
            "alkalimakersuite-pa.clients6.google.com",
            "aisandbox-pa.googleapis.com",
            "aistudio.google.com",
            "notebooklm.google.com",
            "labs.google",
            "generativelanguage.googleapis.com",
            "gemini.google.com",
            "chatgpt.com",
            "openai.com",
            "oaistatic.com",
            "oaiusercontent.com",
            "claude.ai",
            "anthropic.com",
            "claudeusercontent.com",
            "grok.com",
            "x.ai",
            "perplexity.ai",
            "copilot.microsoft.com",
            "sydney.bing.com",
        )
    ).distinct()

    val YOUTUBE_SMART_DOMAINS = listOf(
        "youtube.com",
        "youtu.be",
        "googlevideo.com",
        "ytimg.com",
        "youtubei.googleapis.com",
        "ggpht.com",
        "jnn-pa.googleapis.com",
    )

    /** The tunnel override and the selected provider are mutually exclusive. */
    data class DnsUrls(val warpOverrideUrl: String? = null, val providerUrl: String? = null)

    fun resolveDnsUrls(tuning: VelaTuningSettings): DnsUrls {
        if (!tuning.dohEnabled) return DnsUrls()
        return when (tuning.dnsProvider) {
            "auto" -> DnsUrls(warpOverrideUrl = resolveWarpDnsOverrideUrl(tuning.warpDnsPreset))
            "custom" -> DnsUrls(providerUrl = tuning.customDohUrl.takeIf { it.isNotBlank() })
            else -> DnsUrls(providerUrl = resolveMasqueDnsUrl(tuning.dnsProvider))
        }
    }

    fun resolveMasqueDnsUrl(providerKey: String): String? = when (providerKey.trim().lowercase()) {
        "adguard" -> "https://dns.adguard-dns.com/dns-query"
        "yandex" -> "https://dns.yandex.net/dns-query"
        "comss" -> "https://dns.comss.one/dns-query"
        "cloudflare" -> "https://cloudflare-dns.com/dns-query"
        "quad9" -> "https://dns.quad9.net/dns-query"
        "google" -> "https://dns.google/dns-query"
        "malw" -> "https://dns.malw.link/dns-query"
        "xbox" -> "https://xbox-dns.ru/dns-query"
        "astracat" -> "https://dns.astracat.ru/dns-query"
        else -> null
    }

    fun resolveWarpDnsOverrideUrl(presetKey: String): String? = when (presetKey.trim().lowercase()) {
        "cloudflare" -> "https://cloudflare-dns.com/dns-query"
        "cloudflare_1001" -> "https://1.0.0.1/dns-query"
        "google" -> "https://dns.google/dns-query"
        "google_8844" -> "https://8.8.4.4/dns-query"
        "adguard" -> "https://dns.adguard-dns.com/dns-query"
        "quad9" -> "https://dns.quad9.net/dns-query"
        "malw" -> "https://dns.malw.link/dns-query"
        "xbox" -> "https://xbox-dns.ru/dns-query"
        "astracat" -> "https://dns.astracat.ru/dns-query"
        "comss" -> "https://dns.comss.one/dns-query"
        else -> null
    }

    @Suppress("UNUSED_PARAMETER") // The local YouTube resolver is outside the MASQUE rule set.
    fun buildDomainRules(
        aiSplitEnabled: Boolean,
        gameDnsEnabled: Boolean,
        youtubeEuDoh: Boolean,
        isFullCustom: Boolean = false,
        aiTarget: String = DEFAULT_AI_MASQUE_DOH_URL,
    ): List<MasqueDomainRule> {
        val rules = ArrayList<MasqueDomainRule>(48)
        if (gameDnsEnabled) {
            SUPERCELL_DOMAINS.forEach { rules.add(MasqueDomainRule(domain = it, target = "nullsproxy")) }
        }
        if (isFullCustom && aiSplitEnabled && aiTarget.isNotBlank()) {
            EXTRA_AI_DOMAINS.forEach { rules.add(MasqueDomainRule(domain = it, target = aiTarget)) }
        }
        // The YouTube resolver belongs to the Rust TUN path. MASQUE has no equivalent rule.
        return rules
    }

    /**
     * Builds the canonical `MasqueStartConfigPayload` matching working `libmasquevpn.so` schema 1:1
     * (`selective` with pinned `d.webshiftvpn.ru` / `game_auto`, `full_custom`, or `standard`).
     */
    fun buildStartPayload(
        transport: String,
        ipPolicy: String,
        allowLan: Boolean,
        customEndpointV4: String?,
        customEndpointV6: String?,
        sni: String?,
        warpOverrideUrl: String?,
        providerUrl: String?,
        aiDotSni: String,
        aiSplitEnabled: Boolean,
        gameDnsEnabled: Boolean,
        youtubeEuDoh: Boolean,
        customSmartDomains: List<String>,
        mtu: Int = 1280,
    ): MasqueStartConfigPayload {
        val rawAi = aiDotSni.trim()
        val isDefaultAiHost = rawAi.isEmpty() ||
            rawAi.equals("auto", ignoreCase = true) ||
            rawAi.equals("dns.malw.link", ignoreCase = true) ||
            rawAi.equals("d.webshiftvpn.ru", ignoreCase = true)
        val effectiveAiEndpoint = if (isDefaultAiHost) {
            DEFAULT_AI_MASQUE_DOH_URL
        } else if (rawAi.contains("://")) {
            rawAi
        } else if (rawAi.endsWith(":853")) {
            "tls://$rawAi"
        } else {
            "https://$rawAi/dns-query"
        }

        // The native transport keeps its default for the other family. A manual server
        // must pin the outer connection even when the TUN itself carries a different family.
        val endpointPolicy = when {
            !customEndpointV4.isNullOrBlank() && customEndpointV6.isNullOrBlank() -> "ipv4_only"
            !customEndpointV6.isNullOrBlank() && customEndpointV4.isNullOrBlank() -> "ipv6_only"
            else -> ipPolicy
        }
        val cleanCustomDomains = customSmartDomains.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        return when {
            warpOverrideUrl != null -> {
                val rules = buildDomainRules(
                    aiSplitEnabled = aiSplitEnabled && !warpOverrideUrl.equals(effectiveAiEndpoint, ignoreCase = true),
                    gameDnsEnabled = gameDnsEnabled,
                    youtubeEuDoh = youtubeEuDoh,
                    isFullCustom = true,
                    aiTarget = effectiveAiEndpoint,
                )
                MasqueStartConfigPayload(
                    transport = transport,
                    ipPolicy = endpointPolicy,
                    allowLan = allowLan,
                    customEndpointV4 = customEndpointV4,
                    customEndpointV6 = customEndpointV6,
                    sni = sni,
                    dnsMode = "full_custom",
                    dnsPreset = "custom",
                    customDnsEndpoint = warpOverrideUrl,
                    gamesDnsPreset = if (gameDnsEnabled) "game_auto" else null,
                    enabledDnsCategories = if (gameDnsEnabled) listOf("games") else null,
                    customSmartDomains = cleanCustomDomains.takeIf { it.isNotEmpty() },
                    domainRules = rules.takeIf { it.isNotEmpty() },
                    mtu = mtu,
                )
            }
            providerUrl != null -> {
                val rules = buildDomainRules(
                    aiSplitEnabled = aiSplitEnabled && !providerUrl.equals(effectiveAiEndpoint, ignoreCase = true),
                    gameDnsEnabled = gameDnsEnabled,
                    youtubeEuDoh = youtubeEuDoh,
                    isFullCustom = true,
                    aiTarget = effectiveAiEndpoint,
                )
                MasqueStartConfigPayload(
                    transport = transport,
                    ipPolicy = endpointPolicy,
                    allowLan = allowLan,
                    customEndpointV4 = customEndpointV4,
                    customEndpointV6 = customEndpointV6,
                    sni = sni,
                    dnsMode = "full_custom",
                    dnsPreset = "custom",
                    customDnsEndpoint = providerUrl,
                    gamesDnsPreset = if (gameDnsEnabled) "game_auto" else null,
                    enabledDnsCategories = if (gameDnsEnabled) listOf("games") else null,
                    customSmartDomains = cleanCustomDomains.takeIf { it.isNotEmpty() },
                    domainRules = rules.takeIf { it.isNotEmpty() },
                    mtu = mtu,
                )
            }
            aiSplitEnabled || gameDnsEnabled || cleanCustomDomains.isNotEmpty() -> {
                val cats = ArrayList<String>(2)
                if (aiSplitEnabled) {
                    cats.add("ai")
                }
                if (gameDnsEnabled) {
                    cats.add("games")
                }
                val smartList = ArrayList<String>(EXTRA_AI_DOMAINS.size + cleanCustomDomains.size)
                if (aiSplitEnabled) {
                    smartList.addAll(EXTRA_AI_DOMAINS)
                }
                cleanCustomDomains.forEach { d ->
                    if (d !in smartList) smartList.add(d)
                }
                val rules = buildDomainRules(
                    aiSplitEnabled = aiSplitEnabled,
                    gameDnsEnabled = gameDnsEnabled,
                    youtubeEuDoh = youtubeEuDoh,
                    isFullCustom = false,
                    aiTarget = effectiveAiEndpoint,
                )
                MasqueStartConfigPayload(
                    transport = transport,
                    ipPolicy = endpointPolicy,
                    allowLan = allowLan,
                    customEndpointV4 = customEndpointV4,
                    customEndpointV6 = customEndpointV6,
                    sni = sni,
                    dnsMode = "selective",
                    dnsPreset = if (aiSplitEnabled) "custom" else null,
                    customDnsEndpoint = if (aiSplitEnabled) effectiveAiEndpoint else null,
                    gamesDnsPreset = if (gameDnsEnabled) "game_auto" else null,
                    enabledDnsCategories = cats.takeIf { it.isNotEmpty() },
                    customSmartDomains = smartList.takeIf { it.isNotEmpty() },
                    domainRules = rules.takeIf { it.isNotEmpty() },
                    mtu = mtu,
                )
            }
            else -> MasqueStartConfigPayload(
                transport = transport,
                ipPolicy = endpointPolicy,
                allowLan = allowLan,
                customEndpointV4 = customEndpointV4,
                customEndpointV6 = customEndpointV6,
                sni = sni,
                dnsMode = "standard",
                mtu = mtu,
            )
        }
    }

    private fun isValidIpv4Literal(raw: String): Boolean {
        val parts = raw.split('.')
        if (parts.size != 4) return false
        return parts.all { p ->
            val n = p.toIntOrNull()
            n != null && n in 0..255
        }
    }

    private fun isValidIpv6Literal(raw: String): Boolean {
        val s = raw.trim()
        if (s.isEmpty() || !s.contains(':') || s.contains(":::")) return false
        if (!s.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' }) return false
        val dbl = s.indexOf("::")
        if (dbl != -1 && s.indexOf("::", dbl + 2) != -1) return false
        val parts = if (dbl != -1) {
            val left = if (dbl == 0) emptyList() else s.substring(0, dbl).split(':')
            val rightStart = dbl + 2
            val right = if (rightStart >= s.length) emptyList() else s.substring(rightStart).split(':')
            if (left.size + right.size >= 8) return false
            left + right
        } else {
            val groups = s.split(':')
            if (groups.size != 8) return false
            groups
        }
        return parts.all { g -> g.length in 1..4 }
    }
}
