package app.velamirel.client.warp

import com.google.gson.annotations.SerializedName
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

data class CustomAwgProfile(
    @SerializedName("label") val label: String = "",
    @SerializedName("privateKey") val privateKey: String = "",
    @SerializedName("peerPublicKey") val peerPublicKey: String = "",
    @SerializedName("presharedKey") val presharedKey: String = "",
    @SerializedName("addressV4") val addressV4: String = "172.16.0.2",
    @SerializedName("addressV6") val addressV6: String = "",
    @SerializedName("endpoint") val endpoint: String = "",
    @SerializedName("dns") val dns: String = "",
    @SerializedName("mtu") val mtu: Int = 1280,
    @SerializedName("clientId") val clientId: String = "",
    @SerializedName("jc") val jc: Int = 0,
    @SerializedName("jmin") val jmin: Int = 0,
    @SerializedName("jmax") val jmax: Int = 0,
    @SerializedName("s1") val s1: Int = 0,
    @SerializedName("s2") val s2: Int = 0,
    @SerializedName("s3") val s3: Int = 0,
    @SerializedName("s4") val s4: Int = 0,
    @SerializedName("h1") val h1: Long = 1L,
    @SerializedName("h1Max") val h1Max: Long = 0L,
    @SerializedName("h2") val h2: Long = 2L,
    @SerializedName("h2Max") val h2Max: Long = 0L,
    @SerializedName("h3") val h3: Long = 3L,
    @SerializedName("h3Max") val h3Max: Long = 0L,
    @SerializedName("h4") val h4: Long = 4L,
    @SerializedName("h4Max") val h4Max: Long = 0L,
    @SerializedName("i1") val i1: String = "",
    @SerializedName("i2") val i2: String = "",
    @SerializedName("i3") val i3: String = "",
    @SerializedName("i4") val i4: String = "",
    @SerializedName("i5") val i5: String = "",
    @SerializedName("isCloudflareWarp") val isCloudflareWarp: Boolean = false,
) {
    fun customICount(): Int = listOf(i1, i2, i3, i4, i5).count { it.isNotBlank() }

    fun effectiveH1Max(): Long = if (h1Max > h1) h1Max else h1

    fun effectiveH2Max(): Long = if (h2Max > h2) h2Max else h2

    fun effectiveH3Max(): Long = if (h3Max > h3) h3Max else h3

    fun effectiveH4Max(): Long = if (h4Max > h4) h4Max else h4

    fun hasHeaderRanges(): Boolean =
        effectiveH1Max() > h1 ||
            effectiveH2Max() > h2 ||
            effectiveH3Max() > h3 ||
            effectiveH4Max() > h4

    fun isAwg2(): Boolean = s3 > 0 || s4 > 0 || hasHeaderRanges()

    fun firstDnsV4(): String = dns
        .split(',', ';', ' ', '\t', '\n', '\r')
        .map { it.trim().substringBefore('/').trim() }
        .firstOrNull { token -> CustomAwgConfigParser.isValidIpv4(token) }
        .orEmpty()

    fun toSummary(): CustomAwgSummary = CustomAwgSummary(
        label = label.ifBlank { endpoint.substringBefore(':').ifBlank { "AWG" } },
        endpoint = endpoint,
        isCloudflareWarp = isCloudflareWarp,
        jc = jc,
        jmin = jmin,
        jmax = jmax,
        hasI1 = i1.isNotBlank(),
        customICount = customICount(),
        s1 = s1,
        s2 = s2,
        s3 = s3,
        s4 = s4,
        hasS3S4 = s3 > 0 || s4 > 0,
        hasHeaderRanges = hasHeaderRanges(),
        hasPsk = presharedKey.isNotBlank(),
    )
}

data class CustomAwgSummary(
    @SerializedName("label") val label: String = "",
    @SerializedName("endpoint") val endpoint: String = "",
    @SerializedName("isCloudflareWarp") val isCloudflareWarp: Boolean = false,
    @SerializedName("jc") val jc: Int = 0,
    @SerializedName("jmin") val jmin: Int = 0,
    @SerializedName("jmax") val jmax: Int = 0,
    @SerializedName("hasI1") val hasI1: Boolean = false,
    @SerializedName("customICount") val customICount: Int = 0,
    @SerializedName("s1") val s1: Int = 0,
    @SerializedName("s2") val s2: Int = 0,
    @SerializedName("s3") val s3: Int = 0,
    @SerializedName("s4") val s4: Int = 0,
    @SerializedName("hasS3S4") val hasS3S4: Boolean = false,
    @SerializedName("hasHeaderRanges") val hasHeaderRanges: Boolean = false,
    @SerializedName("hasPsk") val hasPsk: Boolean = false,
)

sealed class CustomAwgParseResult {
    data class Success(
        val profile: CustomAwgProfile,
        val warnings: List<String> = emptyList(),
    ) : CustomAwgParseResult()

    data class Error(val code: String) : CustomAwgParseResult()
}

/**
 * Pure JVM/Android parser for WireGuard / AmneziaWG 1.5 / 2.0 `.conf` files.
 * Uses Kotlin's Base64 codec so validation also works on Android API 24 and 25.
 */
object CustomAwgConfigParser {
    const val MAX_CONFIG_BYTES = 64 * 1024
    const val CLOUDFLARE_WARP_PUBKEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

    private val IPV4_REGEX = Regex("^((25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)$")

    fun parse(rawText: String, fallbackLabel: String = ""): CustomAwgParseResult {
        val cleaned = rawText.removePrefix("\uFEFF")
        if (cleaned.isBlank()) {
            return CustomAwgParseResult.Error("empty")
        }
        if (cleaned.toByteArray(Charsets.UTF_8).size > MAX_CONFIG_BYTES) {
            return CustomAwgParseResult.Error("too_large")
        }

        val interfaceMap = LinkedHashMap<String, String>()
        val peerMap = LinkedHashMap<String, String>()
        var section = ""

        for (rawLine in cleaned.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith('#') || line.startsWith(';')) continue
            if (line.startsWith('[') && line.endsWith(']')) {
                section = line.substring(1, line.length - 1).trim().lowercase()
                continue
            }
            val eqIdx = line.indexOf('=')
            if (eqIdx <= 0) continue
            val key = line.substring(0, eqIdx).trim().lowercase()
            val value = line.substring(eqIdx + 1).trim()
            if (value.isEmpty()) continue
            when (section) {
                "interface" -> interfaceMap[key] = value
                "peer" -> peerMap[key] = value
            }
        }

        val privateKey = interfaceMap["privatekey"].orEmpty().trim()
        if (!isValidKey32Base64(privateKey)) {
            return CustomAwgParseResult.Error("invalid_private_key")
        }

        val peerPublicKey = peerMap["publickey"].orEmpty().trim()
        if (!isValidKey32Base64(peerPublicKey)) {
            return CustomAwgParseResult.Error("invalid_public_key")
        }

        val presharedKey = peerMap["presharedkey"].orEmpty().trim()
        if (presharedKey.isNotEmpty() && !isValidKey32Base64(presharedKey)) {
            return CustomAwgParseResult.Error("invalid_preshared_key")
        }

        val endpoint = normalizeEndpoint(peerMap["endpoint"].orEmpty())
            ?: return CustomAwgParseResult.Error("invalid_endpoint")

        var addressV4 = ""
        var addressV6 = ""
        val rawAddresses = interfaceMap["address"].orEmpty()
        for (token in rawAddresses.split(',')) {
            val ipOnly = token.trim().substringBefore('/').trim()
            if (ipOnly.isEmpty()) continue
            if (IPV4_REGEX.matches(ipOnly) && addressV4.isEmpty()) {
                addressV4 = ipOnly
            } else if (ipOnly.contains(':') && addressV6.isEmpty()) {
                addressV6 = ipOnly
            }
        }
        if (addressV4.isEmpty()) {
            addressV4 = "172.16.0.2"
        }

        val clientId = peerMap["reserved"].orEmpty()
            .ifBlank { interfaceMap["reserved"].orEmpty() }
            .ifBlank { interfaceMap["clientid"].orEmpty() }
            .trim()

        val mtu = interfaceMap["mtu"]?.toIntOrNull()?.coerceIn(576, 1500) ?: 1280
        val dns = interfaceMap["dns"].orEmpty().trim()
        val jc = interfaceMap["jc"]?.toIntOrNull()?.coerceIn(0, 12) ?: 0
        val jmin = interfaceMap["jmin"]?.toIntOrNull()?.coerceIn(0, 1024) ?: 0
        val jmax = interfaceMap["jmax"]?.toIntOrNull()?.coerceIn(0, 1024) ?: 0
        val s1 = interfaceMap["s1"]?.toIntOrNull()?.coerceIn(0, 512) ?: 0
        val s2 = interfaceMap["s2"]?.toIntOrNull()?.coerceIn(0, 512) ?: 0
        val s3 = interfaceMap["s3"]?.toIntOrNull()?.coerceIn(0, 512) ?: 0
        val s4 = interfaceMap["s4"]?.toIntOrNull()?.coerceIn(0, 512) ?: 0

        val (h1, h1Max) = parseMagicHeaderRange(interfaceMap["h1"], 1L)
        val (h2, h2Max) = parseMagicHeaderRange(interfaceMap["h2"], 2L)
        val (h3, h3Max) = parseMagicHeaderRange(interfaceMap["h3"], 3L)
        val (h4, h4Max) = parseMagicHeaderRange(interfaceMap["h4"], 4L)

        val iPackets = ArrayList<String>(5)
        for (iKey in listOf("i1", "i2", "i3", "i4", "i5")) {
            val spec = interfaceMap[iKey].orEmpty().trim()
            if (spec.isNotEmpty() && !isValidCpsSpec(spec)) {
                return CustomAwgParseResult.Error("invalid_i_packet")
            }
            iPackets.add(spec)
        }

        val isCfWarp = peerPublicKey == CLOUDFLARE_WARP_PUBKEY || isCloudflareWarpEndpoint(endpoint)
        val warnings = ArrayList<String>(2)

        val cleanLabel = fallbackLabel.trim()
            .removeSuffix(".conf")
            .removeSuffix(".CONF")
            .take(48)
            .ifBlank { if (isCfWarp) "WARP ($endpoint)" else endpoint }

        val profile = CustomAwgProfile(
            label = cleanLabel,
            privateKey = privateKey,
            peerPublicKey = peerPublicKey,
            presharedKey = presharedKey,
            addressV4 = addressV4,
            addressV6 = addressV6,
            endpoint = endpoint,
            dns = dns,
            mtu = mtu,
            clientId = clientId,
            jc = jc,
            jmin = jmin,
            jmax = jmax.coerceAtLeast(jmin),
            s1 = s1,
            s2 = s2,
            s3 = s3,
            s4 = s4,
            h1 = h1,
            h1Max = h1Max,
            h2 = h2,
            h2Max = h2Max,
            h3 = h3,
            h3Max = h3Max,
            h4 = h4,
            h4Max = h4Max,
            i1 = iPackets[0],
            i2 = iPackets[1],
            i3 = iPackets[2],
            i4 = iPackets[3],
            i5 = iPackets[4],
            isCloudflareWarp = isCfWarp,
        )
        return CustomAwgParseResult.Success(profile = profile, warnings = warnings)
    }

    @OptIn(ExperimentalEncodingApi::class)
    internal fun isValidKey32Base64(value: String): Boolean {
        val trimmed = value.trim()
        if (trimmed.isEmpty()) return false
        return runCatching {
            Base64.withPadding(Base64.PaddingOption.PRESENT_OPTIONAL).decode(trimmed).size == 32
        }.getOrDefault(false)
    }

    internal fun isValidCpsSpec(spec: String): Boolean {
        var rest = spec
        var sawTag = false
        while (true) {
            val trimmed = rest.trimStart()
            if (trimmed.isEmpty()) break
            if (!trimmed.startsWith('<')) return false
            val closeIdx = trimmed.indexOf('>')
            if (closeIdx <= 1) return false
            val body = trimmed.substring(1, closeIdx).trim()
            rest = trimmed.substring(closeIdx + 1)
            sawTag = true

            if (body.equals("c", ignoreCase = true) || body.equals("t", ignoreCase = true)) {
                continue
            }
            val wsIdx = body.indexOfFirst { it.isWhitespace() }
            if (wsIdx <= 0) return false
            val kind = body.substring(0, wsIdx).lowercase()
            val arg = body.substring(wsIdx + 1).trim()
            when (kind) {
                "b" -> {
                    val hexPrefix = when {
                        arg.startsWith("0x", ignoreCase = true) -> arg.substring(2)
                        else -> return false
                    }
                    val compact = hexPrefix.filterNot { it.isWhitespace() }
                    if (compact.isEmpty() || compact.length % 2 != 0) return false
                    if (!compact.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return false
                }
                "r", "rc", "rd" -> {
                    val n = arg.toIntOrNull() ?: return false
                    if (n < 1 || n > 4096) return false
                }
                else -> return false
            }
        }
        return sawTag
    }

    internal fun isValidIpv4(value: String): Boolean = IPV4_REGEX.matches(value.trim())

    internal fun parseMagicHeaderRange(raw: String?, defaultVal: Long): Pair<Long, Long> {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty()) return defaultVal to defaultVal
        val dashIdx = trimmed.indexOf('-')
        if (dashIdx < 0) {
            val parsed = trimmed.toLongOrNull() ?: return defaultVal to defaultVal
            val clamped = parsed.coerceIn(1L, 0xFFFF_FFFFL)
            return clamped to clamped
        }
        val minVal = trimmed.substring(0, dashIdx).trim().toLongOrNull() ?: return defaultVal to defaultVal
        val maxVal = trimmed.substring(dashIdx + 1).trim().toLongOrNull() ?: minVal
        val clampedMin = minVal.coerceIn(1L, 0xFFFF_FFFFL)
        val clampedMax = maxVal.coerceIn(1L, 0xFFFF_FFFFL)
        return if (clampedMin <= clampedMax) clampedMin to clampedMax else clampedMax to clampedMin
    }

    private fun normalizeEndpoint(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() }) return null
        val portIdx = trimmed.lastIndexOf(':')
        if (portIdx <= 0 || portIdx >= trimmed.length - 1) return null
        val host = trimmed.substring(0, portIdx).trim()
        val port = trimmed.substring(portIdx + 1).trim().toIntOrNull() ?: return null
        if (host.isEmpty() || port !in 1..65535) return null
        return if (host.startsWith('[') && host.endsWith(']')) {
            val inner = host.substring(1, host.length - 1)
            if (inner.contains(':')) "$host:$port" else null
        } else {
            "$host:$port"
        }
    }

    private fun isCloudflareWarpEndpoint(endpoint: String): Boolean {
        val host = endpoint.substringBeforeLast(':').trim().trimStart('[').trimEnd(']').lowercase()
        if (host == "engage.cloudflareclient.com") return true
        val parts = host.split('.')
        if (parts.size != 4) return false
        val o0 = parts[0].toIntOrNull() ?: return false
        val o1 = parts[1].toIntOrNull() ?: return false
        val o2 = parts[2].toIntOrNull() ?: return false
        return (o0 == 162 && o1 == 159 && o2 in 192..195) ||
            (o0 == 188 && o1 == 114 && o2 in 96..99)
    }
}
