package app.velamirel.xraylab

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject

private class SingBoxRejection(val reason: ImportReason) : IllegalArgumentException()
private fun rejectSingBox(reason: ImportReason = ImportReason.MALFORMED): Nothing = throw SingBoxRejection(reason)

private fun JsonObject.allow(vararg names: String) {
    if (keySet().any { it !in names }) rejectSingBox(ImportReason.UNSUPPORTED_OPTION)
}

private fun JsonObject.section(name: String): JsonObject =
    if (has(name)) get(name) as? JsonObject ?: rejectSingBox() else JsonObject()

private fun JsonObject.flag(name: String): Boolean {
    val value = get(name) ?: return false
    if (!value.isJsonPrimitive || !value.asJsonPrimitive.isBoolean) rejectSingBox()
    return value.asBoolean
}

private fun JsonElement.stringValue(): String {
    if (!isJsonPrimitive || !asJsonPrimitive.isString) rejectSingBox()
    return asString
}

private fun JsonObject.mapTls(stream: JsonObject) {
    allow("enabled", "insecure", "disable_sni", "server_name", "alpn", "utls", "reality")
    if (!flag("enabled") || flag("insecure") || flag("disable_sni")) rejectSingBox(ImportReason.UNSAFE)
    val identity = JsonObject()
    get("server_name")?.let { identity.add("serverName", it) }
    val utls = section("utls")
    val fingerprinted = utls.flag("enabled")
    if (fingerprinted) {
        utls.allow("enabled", "fingerprint")
        val fp = utls.get("fingerprint")?.stringValue().orEmpty().ifEmpty { "chrome" }
        identity.addProperty("fingerprint", fp)
    } else {
        utls.allow("enabled")
    }

    val reality = section("reality")
    if (reality.flag("enabled")) {
        reality.allow("enabled", "public_key", "short_id")
        if (!fingerprinted || has("alpn")) rejectSingBox(ImportReason.UNSUPPORTED_OPTION)
        identity.add("publicKey", reality.get("public_key"))
        reality.get("short_id")?.let { identity.add("shortId", it) }
        stream.addProperty("security", "reality")
        stream.add("realitySettings", identity)
    } else {
        reality.allow("enabled")
        get("alpn")?.let { protocols ->
            identity.add("alpn", if (protocols.isJsonArray) protocols else JsonArray().apply { add(protocols) })
        }
        stream.addProperty("security", "tls")
        stream.add("tlsSettings", identity)
    }
}

private fun JsonObject.mapTransport(stream: JsonObject) {
    when (get("type")?.stringValue()) {
        "ws" -> Unit
        "grpc" -> {
            allow("type", "service_name")
            val name = get("service_name")?.stringValue() ?: rejectSingBox(ImportReason.GRPC)
            // A leading slash has Xray-specific custom method semantics.
            if ('/' in name) rejectSingBox(ImportReason.GRPC)
            stream.addProperty("network", "grpc")
            stream.add("grpcSettings", JsonObject().apply { addProperty("serviceName", name) })
            return
        }
        null -> rejectSingBox()
        else -> rejectSingBox(ImportReason.UNSUPPORTED_TRANSPORT)
    }
    allow("type", "headers", "path", "max_early_data", "early_data_header_name")
    val ws = JsonObject()
    val path = get("path")?.stringValue().orEmpty().ifEmpty { "/" }
    if ('?' in path) rejectSingBox(ImportReason.UNSUPPORTED_VALUE)
    val early = get("max_early_data")?.let {
        if (!it.isJsonPrimitive || !it.asJsonPrimitive.isNumber) rejectSingBox()
        it.asString.toIntOrNull() ?: rejectSingBox()
    } ?: 0
    val header = get("early_data_header_name")?.stringValue().orEmpty()
    // sing-box defaults to appending data to the path. Only the explicit
    // WebSocket subprotocol header is compatible with Xray's ?ed= option.
    val mappedPath = when {
        early == 0 && header.isEmpty() -> path
        early in 1..4096 && header.equals("Sec-WebSocket-Protocol", ignoreCase = true) -> "$path?ed=$early"
        else -> rejectSingBox(ImportReason.UNSUPPORTED_OPTION)
    }
    ws.addProperty("path", mappedPath)
    val headers = section("headers")
    if (headers.keySet().any { it.lowercase() != "host" }) rejectSingBox(ImportReason.UNSUPPORTED_OPTION)
    if (headers.size() > 1) rejectSingBox()
    headers.entrySet().firstOrNull()?.value?.let { value ->
        val host = if (value.isJsonArray) value.asJsonArray.singleOrNull() ?: rejectSingBox() else value
        ws.addProperty("host", host.stringValue())
    }
    stream.addProperty("network", "ws")
    stream.add("wsSettings", ws)
}

/** Project only representable sing-box fields, then use the same validation as native Xray JSON. */
internal fun parseSingBoxOutbound(entry: JsonObject): ParsedLine =
    parseAdditionalOutbound(entry, ProxyFormat.SING_BOX) ?: parseSingBoxVless(entry)

private fun parseSingBoxVless(entry: JsonObject): ParsedLine = try {
    val type = entry.get("type")?.stringValue() ?: rejectSingBox()
    if (type != "vless") rejectSingBox(unsupportedProtocolReason(type))
    if (entry.has("packet_encoding")) rejectSingBox(ImportReason.PACKET_ENCODING)
    entry.allow("type", "tag", "server", "server_port", "uuid", "flow", "tls", "transport", "multiplex", "network")
    entry.get("tag")?.stringValue()
    // sing-box network restricts the allowed application protocols, not the tunnel transport.
    entry.get("network")?.let { networks ->
        if (!networks.isJsonArray || networks.asJsonArray.size() != 2 ||
            networks.asJsonArray.map { it.stringValue() }.toSet() != setOf("tcp", "udp")
        ) rejectSingBox(ImportReason.UNSUPPORTED_OPTION)
    }
    val mux = entry.section("multiplex")
    mux.allow("enabled")
    if (mux.flag("enabled")) rejectSingBox(ImportReason.UNSUPPORTED_OPTION)

    val settings = JsonObject().apply {
        add("address", entry.get("server"))
        add("port", entry.get("server_port"))
        add("id", entry.get("uuid"))
        entry.get("flow")?.let {
            if (it.stringValue() !in listOf("", "xtls-rprx-vision")) rejectSingBox(ImportReason.UNSUPPORTED_VALUE)
            add("flow", it)
        }
    }
    val stream = JsonObject()
    entry.section("tls").mapTls(stream)
    if (entry.has("transport")) entry.section("transport").mapTransport(stream)
    parseJsonOutbound(JsonObject().apply {
        addProperty("protocol", "vless")
        add("settings", settings)
        add("streamSettings", stream)
    })
} catch (e: SingBoxRejection) {
    ParsedLine(null, e.reason)
}
