package app.velamirel.xraylab

import com.google.gson.JsonElement
import com.google.gson.JsonObject
import java.net.URLEncoder

private val clashKeys = setOf(
    "name", "type", "server", "port", "uuid", "tls", "skip-cert-verify", "servername",
    "client-fingerprint", "reality-opts", "network", "flow", "encryption", "alpn", "udp",
    "ws-opts", "grpc-opts", "xhttp-opts", "tfo", "mptcp", "smux",
)
private val hostSyntax = Regex("[A-Za-z0-9.:-]{1,253}")
private val idSyntax = Regex("[a-fA-F0-9-]{36}")
private class ClashRejection(val reason: ImportReason) : IllegalArgumentException()
private fun reject(reason: ImportReason = ImportReason.MALFORMED): Nothing = throw ClashRejection(reason)

private fun JsonElement.text(): String {
    if (!isJsonPrimitive || !asJsonPrimitive.isString) reject()
    return asString
}

// Mihomo also decodes quoted integers. Only canonical decimal values are
// unambiguous across JSON, YAML and its base-detecting integer decoder.
private fun JsonElement.decimal(range: IntRange): Int {
    if (!isJsonPrimitive || asJsonPrimitive.isBoolean) reject()
    val value = asString.toIntOrNull() ?: reject()
    if (value !in range || value.toString() != asString) reject()
    return value
}

private fun JsonObject.flag(key: String): Boolean {
    val item = get(key) ?: return false
    if (!item.isJsonPrimitive || !item.asJsonPrimitive.isBoolean) reject()
    return item.asBoolean
}

private fun JsonObject.fields(key: String, vararg allowed: String): JsonObject {
    val entry = get(key) ?: reject()
    if (!entry.isJsonObject) reject()
    if (entry.asJsonObject.keySet().any { it !in allowed }) reject(ImportReason.UNSUPPORTED_OPTION)
    return entry.asJsonObject
}

private fun JsonObject.webSocket(args: MutableMap<String, String>) {
    val options = fields("ws-opts", "path", "headers", "max-early-data", "early-data-header-name",
        "v2ray-http-upgrade", "v2ray-http-upgrade-fast-open")
    if (options.flag("v2ray-http-upgrade") || options.flag("v2ray-http-upgrade-fast-open")) {
        reject(ImportReason.UNSUPPORTED_OPTION)
    }
    options.get("headers")?.let { headers ->
        if (!headers.isJsonObject) reject()
        val header = headers.asJsonObject.entrySet().singleOrNull() ?: reject()
        if (!header.key.equals("Host", ignoreCase = true)) reject(ImportReason.UNSUPPORTED_OPTION)
        val host = header.value.text()
        args["host"] = host
        // Mihomo uses the WS Host for TLS when servername was omitted.
        if (host.isNotEmpty() && args["sni"].isNullOrEmpty()) args["sni"] = host.substringBefore(':')
    }
    val path = options.get("path")?.text().orEmpty().ifEmpty { "/" }
    val early = options.get("max-early-data")?.decimal(0..4096) ?: 0
    val header = options.get("early-data-header-name")?.text().orEmpty()
    // Without a header Mihomo appends data to the path. Xray's ?ed= form
    // uses only Sec-WebSocket-Protocol, so never substitute it for that mode.
    args["path"] = when {
        early == 0 && header.isEmpty() -> path
        early > 0 && header.equals("Sec-WebSocket-Protocol", ignoreCase = true) && '?' !in path -> "$path?ed=$early"
        else -> reject(ImportReason.UNSUPPORTED_VALUE)
    }
}

/** Project a single Clash/Mihomo proxy into the same validated representation as a VLESS URI. */
internal fun parseClashOutbound(proxy: JsonObject): ParsedLine =
    parseAdditionalOutbound(proxy, ProxyFormat.CLASH) ?: parseClashVless(proxy)

private fun parseClashVless(proxy: JsonObject): ParsedLine = try {
    val type = proxy.get("type")?.text()?.takeIf { it.isNotBlank() } ?: reject()
    if (!type.equals("vless", true)) reject(unsupportedProtocolReason(type))
    if (!proxy.flag("tls") || proxy.flag("skip-cert-verify")) reject(ImportReason.UNSAFE)
    if (proxy.has("packet-encoding")) reject(ImportReason.PACKET_ENCODING)
    if (proxy.keySet().any { it !in clashKeys }) reject(ImportReason.UNSUPPORTED_OPTION)
    if (proxy.has("udp") && !proxy.flag("udp")) reject(ImportReason.UNSUPPORTED_VALUE)
    if (proxy.flag("tfo") || proxy.flag("mptcp") ||
        proxy.has("smux") && proxy.fields("smux", "enabled").flag("enabled")
    ) reject(ImportReason.UNSUPPORTED_OPTION)
    val host = proxy.get("server")?.text() ?: reject()
    val id = proxy.get("uuid")?.text() ?: reject()
    val port = proxy.get("port")?.decimal(1..65535) ?: reject()
    if (!hostSyntax.matches(host) || !idSyntax.matches(id)) reject()
    val network = proxy.get("network")?.text()?.lowercase() ?: "tcp"
    if (network !in setOf("tcp", "ws", "grpc", "xhttp")) reject(ImportReason.UNSUPPORTED_TRANSPORT)
    val reality = proxy.has("reality-opts")
    val args = mutableMapOf("type" to network, "security" to if (reality) "reality" else "tls")
    proxy.get("servername")?.let { args["sni"] = it.text() }
    proxy.get("client-fingerprint")?.let { args["fp"] = it.text() }
    proxy.get("flow")?.let { args["flow"] = it.text() }
    proxy.get("encryption")?.let { args["encryption"] = it.text().ifEmpty { "none" } }
    proxy.get("alpn")?.let { value ->
        if (!value.isJsonArray || value.asJsonArray.size() == 0) reject()
        args["alpn"] = value.asJsonArray.joinToString(",") { protocol ->
            protocol.text().also { if (',' in it) reject() }
        }
    }
    if (reality) {
        val options = proxy.fields("reality-opts", "public-key", "short-id")
        args["pbk"] = options.get("public-key")?.text() ?: reject()
        options.get("short-id")?.let { args["sid"] = it.text() }
    }
    for (kind in listOf("ws", "grpc", "xhttp")) {
        val key = "$kind-opts"
        if (!proxy.has(key)) continue
        if (kind != network) reject(ImportReason.UNSUPPORTED_OPTION)
        when (kind) {
            "ws" -> proxy.webSocket(args)
            "grpc" -> {
                val options = proxy.fields(key, "grpc-service-name")
                args["serviceName"] = options.get("grpc-service-name")?.text() ?: reject()
            }
            "xhttp" -> {
                val options = proxy.fields(key, "path", "host", "mode")
                options.entrySet().forEach { (name, value) -> args[name] = value.text() }
            }
        }
    }
    val authority = if (':' in host) "[$host]" else host
    val query = args.entries.joinToString("&") { it.key + "=" + URLEncoder.encode(it.value, "UTF-8") }
    Vless.classifyLine("vless://$id@$authority:$port?$query")
} catch (e: ClashRejection) {
    ParsedLine(null, e.reason)
}
