package app.velamirel.xraylab

import com.google.gson.JsonObject
import java.net.InetAddress
import java.net.URI

private val profileSchemes = listOf("vless://", "vmess://", "trojan://", "ss://", "shadowsocks://", "hy2://", "hysteria2://")

internal fun isProfileLink(value: String) = profileSchemes.any { value.startsWith(it, ignoreCase = true) }

internal enum class ProxyFormat { XRAY, SING_BOX, CLASH }

/** Only validated, immutable settings are retained. No original feed objects or display labels. */
internal sealed interface ProxySettings {
    val security: String
    val network: String
    val usesTls: Boolean get() = false
    val hasFinalMask: Boolean get() = false
    fun link(host: String, port: Int): String
    fun outbound(serverIp: String, port: Int): Map<String, Any>
}

internal fun parsedProxy(
    host: String, port: Int, settings: ProxySettings,
): ParsedLine {
    if (port !in 1..65535 || host.isEmpty()) return ParsedLine(null, ImportReason.MALFORMED)
    val name = host.lowercase()
    Vless.addressIssue(name, stored = false)?.let { issue ->
        if (settings.security != "shadowsocks" || issue != ImportReason.UNSAFE) return ParsedLine(null, issue)
        // Never resolve a feed-supplied hostname here. Only classify a valid literal or a local name.
        val reason = when {
            name == "localhost" || name.endsWith(".localhost") -> ImportReason.SS_LOOPBACK
            name.all { it in '0'..'9' } -> ImportReason.SS_NUMERIC
            Vless.localName(name) -> ImportReason.SS_LOCAL
            !isLiteral(name) -> ImportReason.MALFORMED
            InetAddress.getByName(name).isLoopbackAddress -> ImportReason.SS_LOOPBACK
            else -> ImportReason.SS_RESERVED
        }
        return ParsedLine(null, reason)
    }
    val address = if (':' in name) Vless.canonicalIpv6(name) else name
    // Canonical links must be readable by the same URI parser after a cold start.
    // Some syntactically valid DNS labels (e.g. a numeric-leading TLD) are not URI hosts.
    val authority = if (':' in address) "[$address]" else address
    if (URI("https://$authority:$port").host == null) return ParsedLine(null, ImportReason.MALFORMED)
    val profile = Profile(
        host = address, port = port, security = settings.security, network = settings.network,
        id = "", sni = "", fingerprint = null, flow = "", pbk = null, sid = "", proxy = settings,
    )
    // The encrypted snapshot reserves one LF per entry. Its identity is also used by network history.
    val link = profile.subscriptionLink()
    if (link.length >= Vless.MAX_LINK) return ParsedLine(null, ImportReason.TOO_LONG)
    if (link.any { it !in '!'..'~' }) return ParsedLine(null, ImportReason.MALFORMED)
    return ParsedLine(profile, null)
}

internal fun parseAdditionalOutbound(entry: JsonObject, format: ProxyFormat): ParsedLine? {
    val field = if (format == ProxyFormat.XRAY) "protocol" else "type"
    val kind = entry.get(field)?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }
        ?.asString?.lowercase() ?: return null
    return when (kind) {
        "vmess", "trojan" -> when (format) {
            ProxyFormat.XRAY -> parseRelayXray(entry)
            ProxyFormat.SING_BOX -> parseRelaySingBox(entry)
            ProxyFormat.CLASH -> parseRelayClash(entry)
        }
        "ss", "shadowsocks" -> parseShadowsocksJson(entry, format)
        "hy2", "hysteria2" -> parseHysteriaJson(entry, format)
        "hysteria" -> if (format == ProxyFormat.XRAY) parseHysteriaJson(entry, format) else null
        else -> null
    }
}
