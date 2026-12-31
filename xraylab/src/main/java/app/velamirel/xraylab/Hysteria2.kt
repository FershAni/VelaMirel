package app.velamirel.xraylab

import com.google.gson.JsonElement
import com.google.gson.JsonObject
import okhttp3.HttpUrl
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder

/** Only fields represented by both the canonical link and the pinned QUIC dialer. */
private data class Hysteria2(
    private val auth: String,
    private val serverName: String,
    private val salamander: String?,
) : ProxySettings {
    override val security = "hysteria2"
    override val network = "quic"
    override val hasFinalMask get() = salamander != null

    override fun toString() = "Hysteria2([redacted])"

    override fun link(host: String, port: Int) = buildString {
        append("hysteria2://").append(encode(auth)).append('@')
        append(if (':' in host) "[$host]" else host).append(':').append(port)
        append("/?sni=").append(encode(serverName))
        if (salamander != null) append("&obfs=salamander&obfs-password=").append(encode(salamander))
    }

    private fun encode(value: String) = URLEncoder.encode(value, "UTF-8").replace("+", "%20")

    override fun outbound(serverIp: String, port: Int): Map<String, Any> {
        // The destination has already been resolved on the current physical network.
        // The TLS identity remains that of the original host even when the IP changes.
        val stream = mutableMapOf<String, Any>(
            "network" to "hysteria", "security" to "tls",
            "tlsSettings" to mapOf("serverName" to serverName, "alpn" to listOf("h3")),
            "hysteriaSettings" to mapOf("version" to 2, "auth" to auth),
        )
        if (salamander != null) {
            val mask = mapOf("type" to "salamander", "settings" to mapOf("password" to salamander))
            stream["finalmask"] = mapOf("udp" to listOf(mask))
        }
        return mapOf(
            "protocol" to "hysteria",
            "settings" to mapOf("version" to 2, "address" to serverIp, "port" to port),
            "streamSettings" to stream,
        )
    }
}

private class InvalidHysteria(val reason: ImportReason) : IllegalArgumentException()

private fun rejectHy(reason: ImportReason = ImportReason.MALFORMED): Nothing = throw InvalidHysteria(reason)

private inline fun parseHy(block: () -> ParsedLine): ParsedLine = try {
    block()
} catch (failure: InvalidHysteria) {
    ParsedLine(null, failure.reason)
} catch (_: Exception) {
    // URI exceptions can contain the whole link, including the authentication header.
    ParsedLine(null, ImportReason.MALFORMED)
}

private val sniLabel = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

private fun hysteriaProfile(
    host: String, port: Int, auth: String, sni: String?, obfs: String?, password: String?,
): ParsedLine {
    if (auth.isBlank() || auth.trim() != auth) rejectHy()
    if (auth.length > Vless.MAX_LINK || (password?.length ?: 0) > Vless.MAX_LINK) rejectHy(ImportReason.TOO_LONG)
    for (field in listOfNotNull(auth, password)) {
        if (field.any { it.isISOControl() || it == '\uFFFD' }) rejectHy(ImportReason.UNSAFE)
        field.encodeToByteArray(throwOnInvalidSequence = true)
    }
    val name = sni.orEmpty().ifEmpty { host }.lowercase()
    if (name == "frommitm") rejectHy(ImportReason.UNSAFE)
    val identity = if (':' in name) {
        if (name.any { it !in "0123456789abcdef:." }) rejectHy()
        HttpUrl.Builder().scheme("https").host(name).build().host
    } else {
        if (name.length !in 1..253 || !name.split('.').all(sniLabel::matches)) rejectHy()
        name
    }
    val mask = when (obfs) {
        null, "" -> if (password.isNullOrEmpty()) null else rejectHy(ImportReason.MASK_INVALID)
        "salamander" -> password?.takeIf { it.isNotEmpty() } ?: rejectHy(ImportReason.MASK_INVALID)
        else -> rejectHy(ImportReason.HYSTERIA2_OBFS)
    }
    return parsedProxy(host, port, Hysteria2(auth, identity, mask))
}

// RFC 3986 userinfo contains literal '+'. Query parameters follow URL form encoding.
private fun decodeHy(value: String): String = URLDecoder.decode(value, "UTF-8").also {
    if ('\uFFFD' in it || it.any(Char::isISOControl)) rejectHy()
}

internal fun parseHysteriaLink(link: String): ParsedLine = parseHy {
    val uri = URI(link)
    if (uri.scheme.lowercase() !in setOf("hy2", "hysteria2")) rejectHy(ImportReason.HYSTERIA)
    if (uri.rawPath !in listOf("", "/")) rejectHy(ImportReason.UNSUPPORTED_OPTION)
    val host = uri.host?.removeSurrounding("[", "]") ?: rejectHy()
    if (uri.rawAuthority.endsWith(":")) rejectHy()
    val port = if (uri.port == -1) 443 else uri.port
    val auth = uri.rawUserInfo?.let { decodeHy(it.replace("+", "%2B")) } ?: rejectHy(ImportReason.HYSTERIA2)
    val fields = mutableMapOf<String, String>()
    for (pair in uri.rawQuery.orEmpty().splitToSequence('&')) {
        if (pair.isEmpty()) continue
        if ('=' !in pair) rejectHy()
        val key = when (val name = decodeHy(pair.substringBefore('='))) {
            "allowInsecure" -> "insecure"
            else -> name
        }
        if (key.isEmpty() || key in fields) rejectHy()
        fields[key] = decodeHy(pair.substringAfter('='))
    }
    when (fields.remove("insecure")?.lowercase()) {
        "1", "true" -> rejectHy(ImportReason.HYSTERIA2_INSECURE)
        null, "0", "false" -> Unit
        else -> rejectHy()
    }
    if (fields.remove("alpn")?.let { it != "h3" } == true) rejectHy(ImportReason.UNSUPPORTED_VALUE)
    if (fields.keys.any { it !in setOf("sni", "obfs", "obfs-password") }) rejectHy(ImportReason.UNSUPPORTED_OPTION)
    hysteriaProfile(host, port, auth, fields["sni"], fields["obfs"], fields["obfs-password"])
}

private fun JsonObject.onlyHy(vararg fields: String) {
    if (keySet().any { it !in fields }) rejectHy(ImportReason.UNSUPPORTED_OPTION)
}

private fun JsonElement.hyText(): String {
    if (!isJsonPrimitive || !asJsonPrimitive.isString) rejectHy()
    return asString
}

private fun JsonObject.hyString(key: String) = get(key)?.hyText() ?: rejectHy()

private fun JsonObject.hyObject(key: String) = get(key) as? JsonObject ?: rejectHy()

private fun JsonObject.hyInt(key: String, quoted: Boolean = false): Int {
    val value = get(key) ?: rejectHy()
    if (!value.isJsonPrimitive || !value.asJsonPrimitive.isNumber && !(quoted && value.asJsonPrimitive.isString)) rejectHy()
    val number = value.asString.toIntOrNull() ?: rejectHy()
    if (number.toString() != value.asString) rejectHy()
    return number
}

private fun JsonObject.hyFlag(key: String): Boolean {
    val value = get(key) ?: return false
    if (!value.isJsonPrimitive || !value.asJsonPrimitive.isBoolean) rejectHy()
    return value.asBoolean
}

private fun JsonObject.checkHyTls(insecure: String) {
    if (hyFlag(insecure)) rejectHy(ImportReason.HYSTERIA2_INSECURE)
    get("alpn")?.let {
        val protocol = if (it.isJsonArray) it.asJsonArray.singleOrNull()?.hyText() else it.hyText()
        if (protocol != "h3") rejectHy(ImportReason.UNSUPPORTED_VALUE)
    }
}

private fun JsonObject.salamanderPassword(): String? {
    onlyHy("tcp", "udp", "quicParams")
    get("tcp")?.takeUnless { it.isJsonNull }?.let {
        if (!it.isJsonArray || it.asJsonArray.size() != 0) rejectHy(ImportReason.MASK_INVALID)
    }
    if (get("quicParams")?.isJsonNull == false) rejectHy(ImportReason.UNSUPPORTED_OPTION)
    val udp = get("udp")?.takeUnless { it.isJsonNull } ?: return null
    if (!udp.isJsonArray) rejectHy(ImportReason.MASK_INVALID)
    if (udp.asJsonArray.size() == 0) return null
    val mask = udp.asJsonArray.singleOrNull() as? JsonObject ?: rejectHy(ImportReason.HYSTERIA2_OBFS)
    mask.onlyHy("type", "settings")
    if (mask.hyString("type") != "salamander") rejectHy(ImportReason.HYSTERIA2_OBFS)
    val settings = mask.hyObject("settings")
    settings.onlyHy("password")
    return settings.hyString("password")
}

private fun JsonObject.xrayHysteria(): ParsedLine {
    if (!hyString("protocol").equals("hysteria", true)) rejectHy(ImportReason.HYSTERIA2)
    if (!has("settings")) rejectHy(ImportReason.HYSTERIA)
    val server = hyObject("settings")
    if (!server.has("version") || server.hyInt("version") != 2) rejectHy(ImportReason.HYSTERIA)
    onlyHy("protocol", "tag", "settings", "streamSettings", "mux")
    if (has("mux")) {
        val mux = hyObject("mux")
        mux.onlyHy("enabled")
        if (!mux.has("enabled") || mux.hyFlag("enabled")) rejectHy(ImportReason.UNSUPPORTED_OPTION)
    }
    server.onlyHy("version", "address", "port")
    val stream = hyObject("streamSettings")
    stream.onlyHy("network", "method", "security", "tlsSettings", "hysteriaSettings", "finalmask")
    if (stream.has("method") && stream.has("network")) rejectHy()
    val network = stream.hyString(if (stream.has("method")) "method" else "network")
    if (!network.equals("hysteria", true)) rejectHy(ImportReason.UNSUPPORTED_TRANSPORT)
    if (!stream.hyString("security").equals("tls", true)) rejectHy(ImportReason.HYSTERIA2_INSECURE)
    val transport = stream.hyObject("hysteriaSettings")
    transport.onlyHy("version", "auth")
    if (transport.hyInt("version") != 2) rejectHy(ImportReason.HYSTERIA)
    val tls = if (stream.has("tlsSettings")) stream.hyObject("tlsSettings") else JsonObject()
    tls.checkHyTls("allowInsecure")
    tls.onlyHy("serverName", "alpn", "allowInsecure")
    val password = if (stream.has("finalmask")) stream.hyObject("finalmask").salamanderPassword() else null
    return hysteriaProfile(
        server.hyString("address"), server.hyInt("port"), transport.hyString("auth"),
        tls.get("serverName")?.hyText(), password?.let { "salamander" }, password,
    )
}

private fun JsonObject.singBoxHysteria(): ParsedLine {
    if (!has("server")) rejectHy(ImportReason.HYSTERIA2)
    onlyHy("type", "tag", "server", "server_port", "password", "obfs", "tls", "up_mbps", "down_mbps")
    val tls = hyObject("tls")
    if (!tls.hyFlag("enabled")) rejectHy(ImportReason.HYSTERIA2_INSECURE)
    tls.checkHyTls("insecure")
    tls.onlyHy("enabled", "server_name", "insecure", "alpn")
    for (key in listOf("up_mbps", "down_mbps")) {
        if (has(key) && hyInt(key) != 0) rejectHy(ImportReason.UNSUPPORTED_OPTION)
    }
    val obfs = if (has("obfs")) hyObject("obfs") else null
    obfs?.onlyHy("type", "password")
    return hysteriaProfile(
        hyString("server"), hyInt("server_port"), hyString("password"),
        tls.get("server_name")?.hyText(), obfs?.hyString("type"), obfs?.hyString("password"),
    )
}

private fun JsonObject.clashHysteria(): ParsedLine {
    checkHyTls("skip-cert-verify")
    onlyHy("name", "type", "server", "port", "password", "sni", "alpn", "obfs", "obfs-password", "skip-cert-verify", "udp")
    if (has("udp") && !hyFlag("udp")) rejectHy(ImportReason.UNSUPPORTED_OPTION)
    return hysteriaProfile(
        hyString("server"), hyInt("port", quoted = true), hyString("password"),
        get("sni")?.hyText(), get("obfs")?.hyText(), get("obfs-password")?.hyText(),
    )
}

internal fun parseHysteriaJson(entry: JsonObject, format: ProxyFormat): ParsedLine = parseHy {
    when (format) {
        ProxyFormat.XRAY -> entry.xrayHysteria()
        ProxyFormat.SING_BOX -> entry.singBoxHysteria()
        ProxyFormat.CLASH -> entry.clashHysteria()
    }
}
