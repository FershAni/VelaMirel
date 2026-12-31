package app.velamirel.xraylab

import com.google.gson.JsonElement
import com.google.gson.JsonObject
import java.net.URI
import java.net.URLEncoder
import kotlin.io.encoding.Base64

private class SsRejection(val reason: ImportReason) : IllegalArgumentException()
private fun reject(reason: ImportReason = ImportReason.MALFORMED): Nothing = throw SsRejection(reason)

// Neither a URI exception nor a decoding failure may escape with the original credentials.
private inline fun readSs(parse: () -> ParsedLine) = try {
    parse()
} catch (e: SsRejection) {
    ParsedLine(null, e.reason)
} catch (_: Exception) {
    ParsedLine(null, ImportReason.MALFORMED)
}

private data class ShadowsocksSettings(val method: String, val password: String) : ProxySettings {
    override val security = "shadowsocks"
    override val network = "tcp"
    override fun toString() = "ShadowsocksSettings([redacted])"

    override fun link(host: String, port: Int): String {
        val user = if (method.startsWith("2022-")) {
            method + ":" + URLEncoder.encode(password, "UTF-8")
        } else {
            Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT).encode("$method:$password".encodeToByteArray())
        }
        val address = if (':' in host) "[$host]" else host
        return "ss://$user@$address:$port"
    }

    // Xray removed settings.servers. Project the one validated peer into flat settings.
    override fun outbound(serverIp: String, port: Int): Map<String, Any> = mapOf(
        "protocol" to security,
        "settings" to mapOf("address" to serverIp, "port" to port, "method" to method, "password" to password),
    )
}

private fun ssSettings(rawMethod: String, password: String): ShadowsocksSettings {
    if (password.isEmpty()) reject()
    if (password.length > Vless.MAX_LINK) reject(ImportReason.TOO_LONG)
    if (password.any(Char::isISOControl)) reject(ImportReason.SS_CREDENTIAL)
    password.encodeToByteArray(throwOnInvalidSequence = true)
    val method = when (val name = rawMethod.lowercase()) {
        "aes-128-gcm", "aead_aes_128_gcm" -> "aes-128-gcm"
        "aes-256-gcm", "aead_aes_256_gcm" -> "aes-256-gcm"
        "chacha20-ietf-poly1305", "chacha20-poly1305", "aead_chacha20_poly1305" -> "chacha20-ietf-poly1305"
        "xchacha20-ietf-poly1305", "xchacha20-poly1305", "aead_xchacha20_poly1305" -> "xchacha20-ietf-poly1305"
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305" -> name
        else -> reject(ImportReason.SS_METHOD)
    }
    if (method.startsWith("2022-")) {
        val size = if (method == "2022-blake3-aes-128-gcm") 16 else 32
        if (method == "2022-blake3-chacha20-poly1305" && ':' in password) reject(ImportReason.UNSUPPORTED_VALUE)
        for (part in password.split(':')) {
            val bytes = Base64.decode(part)
            if (bytes.size != size || Base64.encode(bytes) != part) reject()
        }
    }
    return ShadowsocksSettings(method, password)
}

private fun String.ssBase64(): String {
    val codec = if ('-' in this || '_' in this) Base64.UrlSafe else Base64.Default
    return codec.withPadding(Base64.PaddingOption.ABSENT_OPTIONAL).decode(this)
        .decodeToString(throwOnInvalidSequence = true)
}

// SIP002 uses URI escaping, so a literal '+' must not turn into a space.
private fun String.unescapeSs(): String {
    val data = encodeToByteArray(throwOnInvalidSequence = true)
    var size = 0
    var pos = 0
    while (pos < data.size) {
        val b = data[pos++]
        if (b == '%'.code.toByte()) {
            if (pos + 2 > data.size) reject()
            val hi = data[pos++].toInt().toChar().digitToInt(16)
            val lo = data[pos++].toInt().toChar().digitToInt(16)
            data[size++] = (hi * 16 + lo).toByte()
        } else data[size++] = b
    }
    return data.decodeToString(endIndex = size, throwOnInvalidSequence = true)
}

internal fun parseShadowsocksLink(link: String, hasLabel: Boolean): ParsedLine = readSs {
    val payload = link.substringAfter("://").substringBefore('?')
    val query = link.substringAfter('?', "")
    if (query.isNotEmpty()) {
        val seen = mutableSetOf<String>()
        for (pair in query.split('&')) {
            val key = pair.substringBefore('=').unescapeSs()
            if ('=' !in pair || !seen.add(key)) reject()
            val value = pair.substringAfter('=').unescapeSs()
            when (key) {
                "plugin" -> if (value.isNotEmpty()) reject(ImportReason.SS_PLUGIN)
                "type" -> if (value != "tcp" && value != "raw") reject(ImportReason.UNSUPPORTED_TRANSPORT)
                "security" -> if (value != "none") reject(ImportReason.UNSUPPORTED_OPTION)
                else -> reject(ImportReason.UNSUPPORTED_OPTION)
            }
        }
    }
    val credentials: String
    val endpoint: String
    if ('@' in payload) {
        val user = payload.substringBefore('@').unescapeSs()
        credentials = if (':' in user) user else user.ssBase64()
        endpoint = payload.substringAfter('@')
    } else {
        if ('.' in payload) reject(ImportReason.SHADOWSOCKS)
        // A port digit (or a path slash) cannot end its Base64 encoding in '/'.
        // Remove only the outer path separator, then unescape the token, never the password.
        val decoded = payload.removeSuffix("/").unescapeSs().ssBase64()
        if ('@' !in decoded) reject()
        credentials = decoded.substringBeforeLast('@')
        endpoint = decoded.substringAfterLast('@')
    }
    if (':' !in credentials) reject()
    val uri = URI("ss://$endpoint")
    if (uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null ||
        uri.rawPath !in listOf("", "/") || uri.port !in 1..65535) reject()
    val host = uri.host?.removeSurrounding("[", "]") ?: reject()
    val result = parsedProxy(host, uri.port, ssSettings(credentials.substringBefore(':'), credentials.substringAfter(':')))
    // Some feeds reuse the literal host "1" for a series of informational labels.
    // Keep only the rejection category. Never interpret a label as a replacement server.
    if (hasLabel && host == "1" && result.reason == ImportReason.SS_NUMERIC) {
        reject(ImportReason.SS_LABEL_ONLY)
    }
    result
}

private fun JsonObject.only(vararg names: String) {
    if (keySet().any { it !in names }) reject(ImportReason.UNSUPPORTED_OPTION)
}

private fun JsonElement.text(): String {
    if (!isJsonPrimitive || !asJsonPrimitive.isString) reject()
    return asString
}

private fun JsonObject.text(key: String) = get(key)?.text() ?: reject()

private fun JsonObject.section(key: String) = get(key)?.takeIf { it.isJsonObject }?.asJsonObject ?: reject()

private fun JsonObject.requireFlag(key: String, expected: Boolean) {
    val item = get(key) ?: return
    if (!item.isJsonPrimitive || !item.asJsonPrimitive.isBoolean) reject()
    if (item.asBoolean != expected) reject(ImportReason.UNSUPPORTED_OPTION)
}

private fun JsonObject.noMux(key: String) {
    if (!has(key)) return
    val mux = section(key)
    mux.only("enabled")
    if (!mux.has("enabled")) reject()
    mux.requireFlag("enabled", false)
}

private fun JsonObject.ssHost(key: String): String {
    val item = get(key) ?: reject()
    if (item.isJsonPrimitive && item.asJsonPrimitive.isNumber) reject(ImportReason.SS_NUMBER_FIELD)
    return item.text()
}

private fun JsonObject.ssPort(key: String, allowString: Boolean): Int {
    val item = get(key) ?: reject()
    if (!item.isJsonPrimitive || !item.asJsonPrimitive.isNumber && !(allowString && item.asJsonPrimitive.isString)) reject()
    val port = item.asString.toIntOrNull() ?: reject()
    if (port !in 1..65535 || port.toString() != item.asString) reject()
    return port
}

private fun JsonObject.xrayPeer(): JsonObject {
    only("protocol", "tag", "settings", "streamSettings", "mux")
    noMux("mux")
    if (has("streamSettings")) {
        val stream = section("streamSettings")
        stream.only("network", "security")
        if (stream.has("network") && stream.text("network") !in setOf("tcp", "raw")) reject(ImportReason.UNSUPPORTED_TRANSPORT)
        if (stream.has("security") && stream.text("security") != "none") reject(ImportReason.UNSUPPORTED_OPTION)
    }
    val settings = section("settings")
    val peer = if (settings.has("servers")) {
        settings.only("servers")
        val servers = settings.get("servers")
        if (!servers.isJsonArray || servers.asJsonArray.size() != 1) reject(ImportReason.UNSUPPORTED_OPTION)
        servers.asJsonArray[0].takeIf { it.isJsonObject }?.asJsonObject ?: reject()
    } else settings
    peer.only("address", "port", "method", "password", "email", "level")
    if (peer.has("level") && peer.get("level").toString() != "0") reject(ImportReason.UNSUPPORTED_VALUE)
    return peer
}

internal fun parseShadowsocksJson(entry: JsonObject, format: ProxyFormat): ParsedLine = readSs {
    if (entry.keySet().all { it in setOf("protocol", "type", "tag", "name") }) reject(ImportReason.SHADOWSOCKS)
    if (entry.has("plugin") && entry.text("plugin").isNotEmpty() ||
        entry.has("plugin_opts") || entry.has("plugin-opts")) reject(ImportReason.SS_PLUGIN)
    when (format) {
        ProxyFormat.XRAY -> {
            val peer = entry.xrayPeer()
            parsedProxy(peer.ssHost("address"), peer.ssPort("port", false), ssSettings(peer.text("method"), peer.text("password")))
        }
        ProxyFormat.SING_BOX -> {
            entry.only("type", "tag", "server", "server_port", "method", "password", "plugin", "multiplex", "udp_over_tcp", "network")
            entry.requireFlag("udp_over_tcp", false)
            entry.noMux("multiplex")
            entry.get("network")?.let {
                if (!it.isJsonArray || it.asJsonArray.size() != 2 ||
                    it.asJsonArray.map { item -> item.text() }.toSet() != setOf("tcp", "udp")) reject(ImportReason.UNSUPPORTED_OPTION)
            }
            parsedProxy(entry.ssHost("server"), entry.ssPort("server_port", false), ssSettings(entry.text("method"), entry.text("password")))
        }
        ProxyFormat.CLASH -> {
            entry.only("type", "name", "server", "port", "cipher", "password", "plugin", "udp", "udp-over-tcp", "tfo", "mptcp", "smux")
            entry.requireFlag("udp", true)
            for (key in listOf("udp-over-tcp", "tfo", "mptcp")) entry.requireFlag(key, false)
            entry.noMux("smux")
            parsedProxy(entry.ssHost("server"), entry.ssPort("port", true), ssSettings(entry.text("cipher"), entry.text("password")))
        }
    }
}
