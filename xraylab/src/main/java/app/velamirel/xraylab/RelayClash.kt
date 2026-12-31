package app.velamirel.xraylab

import com.google.gson.JsonElement
import com.google.gson.JsonObject

private val commonFields = setOf(
    "name", "type", "server", "port", "network", "tls", "skip-cert-verify", "alpn",
    "client-fingerprint", "udp", "tfo", "mptcp", "smux", "ws-opts", "grpc-opts", "xhttp-opts",
)
private val vmessFields = commonFields + setOf("uuid", "alterId", "cipher", "servername")
private val trojanFields = commonFields + setOf("password", "sni")

private class InvalidClashRelay(val reason: ImportReason) : IllegalArgumentException()
private fun reject(reason: ImportReason = ImportReason.MALFORMED): Nothing = throw InvalidClashRelay(reason)

private fun JsonElement.text(): String {
    if (!isJsonPrimitive || !asJsonPrimitive.isString) reject()
    return asString
}

private fun JsonObject.flag(key: String, default: Boolean = false): Boolean {
    val value = get(key) ?: return default
    if (!value.isJsonPrimitive || !value.asJsonPrimitive.isBoolean) reject()
    return value.asBoolean
}

// The YAML reader retains decimal scalars as strings. Reject ambiguous forms such as 0443.
private fun JsonElement.decimal(range: IntRange): Int {
    if (!isJsonPrimitive || asJsonPrimitive.isBoolean) reject()
    val number = asString.toIntOrNull() ?: reject()
    if (number !in range || number.toString() != asString) reject()
    return number
}

private fun JsonObject.options(key: String, vararg fields: String): JsonObject {
    val options = get(key)?.takeIf { it.isJsonObject }?.asJsonObject ?: reject()
    if (options.keySet().any { it !in fields }) reject(ImportReason.UNSUPPORTED_OPTION)
    return options
}

private fun JsonObject.withWebSocket(base: RelaySpec): RelaySpec {
    val ws = options("ws-opts", "path", "headers", "max-early-data", "early-data-header-name",
        "v2ray-http-upgrade", "v2ray-http-upgrade-fast-open")
    if (ws.flag("v2ray-http-upgrade") || ws.flag("v2ray-http-upgrade-fast-open")) {
        reject(ImportReason.UNSUPPORTED_OPTION)
    }
    val host = ws.get("headers")?.let {
        if (!it.isJsonObject) reject()
        if (it.asJsonObject.size() == 0) return@let ""
        val header = it.asJsonObject.entrySet().singleOrNull() ?: reject()
        if (!header.key.equals("Host", true)) reject(ImportReason.UNSUPPORTED_OPTION)
        header.value.text()
    }.orEmpty()
    val path = ws.get("path")?.text().orEmpty().ifEmpty { "/" }
    val early = ws.get("max-early-data")?.decimal(0..4096) ?: 0
    val header = ws.get("early-data-header-name")?.text().orEmpty()
    val encodedPath = when {
        early == 0 && header.isEmpty() -> path
        early > 0 && header.equals("Sec-WebSocket-Protocol", true) && '?' !in path -> "$path?ed=$early"
        else -> reject(ImportReason.UNSUPPORTED_VALUE)
    }
    // Mihomo uses the WS Host when the VMess TLS server name is omitted.
    val sni = if (base.tls && base.protocol == "vmess" && base.sni.isEmpty()) host.substringBefore(':') else base.sni
    return base.copy(authority = host, path = encodedPath, sni = sni)
}

private fun JsonObject.withTransport(base: RelaySpec): RelaySpec {
    for (field in listOf("ws-opts", "grpc-opts", "xhttp-opts")) {
        if (has(field) && field != "${base.network}-opts") reject(ImportReason.UNSUPPORTED_OPTION)
    }
    return when (base.network) {
        "tcp" -> base
        "ws" -> if (has("ws-opts")) withWebSocket(base) else base
        "grpc" -> {
            val grpc = options("grpc-opts", "grpc-service-name")
            base.copy(serviceName = grpc.get("grpc-service-name")?.text() ?: reject())
        }
        "xhttp" -> {
            if (!has("xhttp-opts")) return base
            val xhttp = options("xhttp-opts", "host", "path", "mode")
            base.copy(
                authority = xhttp.get("host")?.text().orEmpty(),
                path = xhttp.get("path")?.text().orEmpty(),
                mode = xhttp.get("mode")?.text().orEmpty(),
            )
        }
        else -> reject(ImportReason.UNSUPPORTED_TRANSPORT)
    }
}

/** JSON and YAML both supply a single proxy. Keep only the fields supported by the relay. */
internal fun parseRelayClash(entry: JsonObject): ParsedLine = try {
    val protocol = entry.get("type")?.text()?.lowercase() ?: reject()
    val allowed = when (protocol) {
        "vmess" -> vmessFields
        "trojan" -> trojanFields
        else -> reject(unsupportedProtocolReason(protocol))
    }
    val tls = entry.flag("tls", protocol == "trojan")
    if (entry.flag("skip-cert-verify") || protocol == "trojan" && !tls) reject(ImportReason.UNSAFE)
    if (entry.has("packet-encoding")) reject(ImportReason.PACKET_ENCODING)
    if (entry.keySet().any { it !in allowed }) reject(ImportReason.UNSUPPORTED_OPTION)
    if (!entry.flag("udp", true)) reject(ImportReason.UNSUPPORTED_VALUE)
    if (entry.flag("tfo") || entry.flag("mptcp") ||
        entry.has("smux") && entry.options("smux", "enabled").flag("enabled")
    ) reject(ImportReason.UNSUPPORTED_OPTION)
    entry.get("alterId")?.let { if (it.decimal(0..65535) != 0) reject(ImportReason.UNSUPPORTED_VALUE) }
    val alpn = entry.get("alpn")?.let { value ->
        if (!value.isJsonArray || value.asJsonArray.size() == 0) reject()
        value.asJsonArray.joinToString(",") { item ->
            item.text().also { if (it.isEmpty() || ',' in it) reject() }
        }
    }.orEmpty()
    val spec = RelaySpec(
        protocol = protocol,
        host = entry.get("server")?.text() ?: reject(),
        port = entry.get("port")?.decimal(1..65535) ?: reject(),
        credential = entry.get(if (protocol == "vmess") "uuid" else "password")?.text() ?: reject(),
        cipher = entry.get("cipher")?.text() ?: "auto",
        tls = tls,
        network = entry.get("network")?.text()?.lowercase() ?: "tcp",
        sni = entry.get(if (protocol == "vmess") "servername" else "sni")?.text().orEmpty(),
        fingerprint = entry.get("client-fingerprint")?.text().orEmpty(),
        alpn = alpn,
    )
    parseRelay(entry.withTransport(spec))
} catch (e: InvalidClashRelay) {
    ParsedLine(null, e.reason)
}
