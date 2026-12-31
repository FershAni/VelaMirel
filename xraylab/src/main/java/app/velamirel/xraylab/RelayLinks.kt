package app.velamirel.xraylab

import java.net.URI
import java.net.URLDecoder
import kotlin.io.encoding.Base64

private class InvalidRelayLink(val reason: ImportReason) : IllegalArgumentException()

private fun rejectLink(reason: ImportReason = ImportReason.MALFORMED): Nothing = throw InvalidRelayLink(reason)

// Userinfo and Base64 have literal '+'. Only query fields use form encoding.
private fun decodeField(raw: String, query: Boolean = false): String {
    val value = URLDecoder.decode(if (query) raw else raw.replace("+", "%2B"), "UTF-8")
    if (value.any { it.isISOControl() || it == '\uFFFD' }) rejectLink(ImportReason.UNSAFE)
    return value
}

private fun relayOptions(query: String): MutableMap<String, String> {
    val fields = mutableMapOf<String, String>()
    if (query.isEmpty()) return fields
    for (pair in query.splitToSequence('&')) {
        if ('=' !in pair) rejectLink()
        val name = decodeField(pair.substringBefore('='), query = true)
        val key = when (name) {
            "network", "net", "obfs" -> "type"
            "serverName", "servername", "peer" -> "sni"
            "fingerprint" -> "fp"
            "insecure", "skip-cert-verify" -> "allowInsecure"
            "alterId", "alterID" -> "aid"
            "scy", "cipher" -> "encryption"
            "obfsParam" -> "host"
            "tls" -> "security"
            else -> name
        }
        if (key.isEmpty() || key in fields) rejectLink()
        val value = decodeField(pair.substringAfter('='), query = true)
        fields[key] = when (name) {
            "tls" -> when (value.lowercase()) {
                "1", "true", "tls" -> "tls"
                "0", "false", "none" -> "none"
                else -> rejectLink(ImportReason.UNSUPPORTED_VALUE)
            }
            "obfs" -> if (value == "none") "tcp" else value
            else -> value
        }
    }
    return fields
}

private fun decodeVmessBody(payload: String): String = try {
    val encoded = decodeField(payload.removeSuffix("/"))
    val codec = if ('-' in encoded || '_' in encoded) Base64.UrlSafe else Base64.Default
    codec.withPadding(Base64.PaddingOption.ABSENT_OPTIONAL).decode(encoded)
        .decodeToString(throwOnInvalidSequence = true)
} catch (_: Exception) {
    rejectLink(ImportReason.VMESS)
}

private fun readRelayLink(link: String): ParsedLine {
    if (link.length > Vless.MAX_LINK) rejectLink(ImportReason.TOO_LONG)
    val protocol = link.substringBefore("://").lowercase()
    if (protocol != "vmess" && protocol != "trojan") rejectLink()
    val payload = link.substringAfter("://").substringBefore('?')
    val query = link.substringAfter('?', "")
    val legacyCipher: String?
    val uri: URI
    if ('@' !in payload) {
        if (protocol == "trojan") rejectLink(ImportReason.TROJAN)
        val decoded = decodeVmessBody(payload)
        if (decoded.trimStart().startsWith('{') || decoded.startsWith('\uFEFF')) {
            if (query.isNotEmpty()) rejectLink(ImportReason.UNSUPPORTED_OPTION)
            return parseVmessShare(decoded)
        }
        // Legacy VMess stores cipher:uuid@host:port inside Base64, with options outside it.
        if (':' !in decoded.substringBefore('@') || '@' !in decoded) rejectLink(ImportReason.VMESS)
        legacyCipher = decoded.substringBefore(':')
        uri = URI("vmess://" + decoded.substringAfter(':'))
    } else {
        legacyCipher = null
        uri = URI("$protocol://$payload")
    }
    if (uri.rawPath !in listOf("", "/") || uri.rawQuery != null || uri.rawFragment != null) rejectLink()
    val host = uri.host?.removeSurrounding("[", "]") ?: rejectLink()
    val credential = decodeField(uri.rawUserInfo ?: rejectLink())
    val options = relayOptions(query)
    val cipher = if (protocol == "vmess") {
        if (options.remove("aid")?.let { it != "0" } == true) rejectLink(ImportReason.UNSUPPORTED_VALUE)
        if (legacyCipher != null && "encryption" in options) rejectLink()
        legacyCipher ?: options.remove("encryption") ?: "auto"
    } else "auto"
    val tls = when (options.remove("security")?.lowercase()) {
        null -> protocol == "trojan"
        "tls" -> true
        "none" -> false
        else -> rejectLink(ImportReason.UNSUPPORTED_VALUE)
    }
    if (!tls && protocol == "trojan") rejectLink(ImportReason.UNSAFE)
    if (options.remove("allowInsecure")?.lowercase() !in listOf(null, "0", "false")) rejectLink(ImportReason.UNSAFE)
    if (options.remove("headerType") !in listOf(null, "none")) rejectLink(ImportReason.UNSUPPORTED_VALUE)
    if ("packetEncoding" in options) rejectLink(ImportReason.PACKET_ENCODING)
    val network = options.remove("type")?.lowercase() ?: "tcp"
    val grpc = network == "grpc"
    val xhttp = network == "xhttp" || network == "splithttp"
    val http = xhttp || network == "ws" || network == "websocket"
    if (grpc && "serviceName" !in options) rejectLink(ImportReason.GRPC)
    val spec = RelaySpec(
        protocol = protocol, host = host, port = uri.port, credential = credential, cipher = cipher,
        tls = tls, network = network,
        sni = options.remove("sni").orEmpty(), fingerprint = options.remove("fp").orEmpty(),
        alpn = options.remove("alpn").orEmpty(),
        authority = when {
            grpc -> options.remove("authority").orEmpty()
            http -> options.remove("host").orEmpty()
            else -> ""
        },
        path = if (http) options.remove("path").orEmpty() else "",
        serviceName = if (grpc) options.remove("serviceName").orEmpty() else "",
        mode = if (grpc || xhttp) options.remove("mode").orEmpty() else "",
    )
    if (options.keys.any { it !in setOf("remarks", "remark", "ps", "name") }) rejectLink(ImportReason.UNSUPPORTED_OPTION)
    return parseRelay(spec)
}

internal fun parseRelayLink(link: String): ParsedLine = try {
    readRelayLink(link)
} catch (e: InvalidRelayLink) {
    ParsedLine(null, e.reason)
} catch (_: Exception) {
    // Neither URI syntax errors nor decoder exceptions may expose the original link.
    ParsedLine(null, ImportReason.MALFORMED)
}
