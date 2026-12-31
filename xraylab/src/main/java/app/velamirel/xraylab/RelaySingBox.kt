package app.velamirel.xraylab

import com.google.gson.JsonElement
import com.google.gson.JsonObject

private class InvalidSingRelay(val reason: ImportReason) : IllegalArgumentException()
private fun reject(reason: ImportReason = ImportReason.MALFORMED): Nothing = throw InvalidSingRelay(reason)

private fun JsonObject.only(vararg names: String) {
    if (keySet().any { it !in names }) reject(ImportReason.UNSUPPORTED_OPTION)
}

private fun JsonObject.section(key: String): JsonObject =
    if (has(key)) get(key) as? JsonObject ?: reject() else JsonObject()

private fun JsonElement.text(): String {
    if (!isJsonPrimitive || !asJsonPrimitive.isString) reject()
    return asString
}

private fun JsonObject.required(key: String) = get(key)?.text() ?: reject()
private fun JsonObject.optional(key: String) = get(key)?.text().orEmpty()

private fun JsonObject.flag(key: String): Boolean {
    val value = get(key) ?: return false
    if (!value.isJsonPrimitive || !value.asJsonPrimitive.isBoolean) reject()
    return value.asBoolean
}

private fun JsonObject.integer(key: String): Int {
    val value = get(key) ?: reject()
    if (!value.isJsonPrimitive || !value.asJsonPrimitive.isNumber) reject()
    return value.asString.toIntOrNull() ?: reject()
}

private fun JsonObject.requireDisabled(key: String) {
    val options = section(key)
    options.only("enabled")
    if (options.flag("enabled")) reject(ImportReason.UNSUPPORTED_OPTION)
}

private fun RelaySpec.withTls(options: JsonObject): RelaySpec {
    if (options.flag("insecure") || options.flag("disable_sni")) reject(ImportReason.UNSAFE)
    if (!options.flag("enabled")) {
        if (protocol == "trojan" || !options.has("enabled")) reject(ImportReason.UNSAFE)
        options.only("enabled", "insecure", "disable_sni")
        return this
    }
    options.only("enabled", "insecure", "disable_sni", "server_name", "alpn", "utls", "reality")
    options.requireDisabled("reality")
    val utls = options.section("utls")
    val fp = if (utls.flag("enabled")) {
        utls.only("enabled", "fingerprint")
        utls.optional("fingerprint").ifEmpty { "chrome" }
    } else {
        utls.only("enabled")
        ""
    }
    val protocols = options.get("alpn")?.let { value ->
        val items = if (value.isJsonArray) value.asJsonArray.map { it.text() } else listOf(value.text())
        if (items.any { it.isEmpty() || ',' in it }) reject()
        items.joinToString(",")
    }.orEmpty()
    return copy(tls = true, sni = options.optional("server_name"), fingerprint = fp, alpn = protocols)
}

private fun RelaySpec.withWebSocket(options: JsonObject): RelaySpec {
    options.only("type", "headers", "path", "max_early_data", "early_data_header_name")
    val headers = options.section("headers")
    if (headers.keySet().any { !it.equals("host", ignoreCase = true) }) reject(ImportReason.UNSUPPORTED_OPTION)
    if (headers.size() > 1) reject()
    val host = headers.entrySet().firstOrNull()?.value?.let { value ->
        if (value.isJsonArray) value.asJsonArray.singleOrNull()?.text() ?: reject() else value.text()
    }.orEmpty()
    val path = options.optional("path").ifEmpty { "/" }
    if ('?' in path) reject(ImportReason.UNSUPPORTED_VALUE)
    val early = if (options.has("max_early_data")) options.integer("max_early_data") else 0
    val header = options.optional("early_data_header_name")
    // Xray's ed option carries early data only in the WebSocket subprotocol header.
    val mapped = when {
        early == 0 && header.isEmpty() -> path
        early in 1..4096 && header.equals("Sec-WebSocket-Protocol", ignoreCase = true) -> "$path?ed=$early"
        else -> reject(ImportReason.UNSUPPORTED_OPTION)
    }
    return copy(network = "ws", authority = host, path = mapped)
}

private fun RelaySpec.withTransport(options: JsonObject): RelaySpec = when (options.required("type")) {
    "tcp", "raw" -> {
        options.only("type")
        this
    }
    "ws", "websocket" -> withWebSocket(options)
    "grpc" -> {
        options.only("type", "service_name")
        val service = options.get("service_name")?.text() ?: reject(ImportReason.GRPC)
        if ('/' in service) reject(ImportReason.GRPC)
        copy(network = "grpc", serviceName = service)
    }
    "xhttp", "splithttp" -> {
        options.only("type", "host", "path", "mode")
        copy(network = "xhttp", authority = options.optional("host"), path = options.optional("path"),
            mode = options.optional("mode"))
    }
    else -> reject(ImportReason.UNSUPPORTED_TRANSPORT)
}

/** Project only representable sing-box options. Profile checks and serialization are shared across formats. */
internal fun parseRelaySingBox(entry: JsonObject): ParsedLine = try {
    val type = entry.required("type").lowercase()
    if (type !in setOf("vmess", "trojan") || entry.keySet().all { it == "type" || it == "tag" }) {
        reject(unsupportedProtocolReason(type))
    }
    if (entry.has("packet_encoding")) reject(ImportReason.PACKET_ENCODING)
    val vmess = type == "vmess"
    val fields = if (vmess) {
        arrayOf("uuid", "security", "alter_id", "global_padding", "authenticated_length")
    } else arrayOf("password")
    entry.only("type", "tag", "server", "server_port", "network", "multiplex", "tls", "transport", *fields)
    entry.get("tag")?.text()
    entry.requireDisabled("multiplex")
    // The top-level network restricts application traffic, independently of the tunnel transport.
    entry.get("network")?.let { value ->
        if (!value.isJsonArray || value.asJsonArray.size() != 2 ||
            value.asJsonArray.map { it.text() }.toSet() != setOf("tcp", "udp")
        ) reject(ImportReason.UNSUPPORTED_OPTION)
    }
    if (vmess && (entry.has("alter_id") && entry.integer("alter_id") != 0 ||
            entry.flag("global_padding") || entry.flag("authenticated_length"))
    ) reject(ImportReason.UNSUPPORTED_OPTION)
    if (!vmess && !entry.has("tls")) reject(ImportReason.UNSAFE)
    var spec = RelaySpec(
        protocol = type,
        host = entry.required("server"),
        port = entry.integer("server_port"),
        credential = entry.required(if (vmess) "uuid" else "password"),
        cipher = entry.get("security")?.text() ?: "auto",
        tls = false,
    )
    if (entry.has("tls")) spec = spec.withTls(entry.section("tls"))
    if (entry.has("transport")) spec = spec.withTransport(entry.section("transport"))
    parseRelay(spec)
} catch (e: InvalidSingRelay) {
    ParsedLine(null, e.reason)
}
