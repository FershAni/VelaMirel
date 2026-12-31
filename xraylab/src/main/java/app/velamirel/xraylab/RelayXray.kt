package app.velamirel.xraylab

import com.google.gson.JsonElement
import com.google.gson.JsonObject

private class InvalidRelayOutbound(val reason: ImportReason) : IllegalArgumentException()
private fun reject(reason: ImportReason = ImportReason.MALFORMED): Nothing = throw InvalidRelayOutbound(reason)

private fun JsonObject.only(vararg names: String) {
    if (has("packetEncoding")) reject(ImportReason.PACKET_ENCODING)
    if (keySet().any { it !in names }) reject(ImportReason.UNSUPPORTED_OPTION)
}

private fun JsonElement.text(): String {
    if (!isJsonPrimitive || !asJsonPrimitive.isString) reject()
    val value = asString
    if (value.length > Vless.MAX_LINK) reject(ImportReason.TOO_LONG)
    if (value.any { it.isISOControl() }) reject(ImportReason.UNSAFE)
    if (value.any { it.isSurrogate() } && !Charsets.UTF_8.newEncoder().canEncode(value)) reject(ImportReason.UNSAFE)
    return value
}

private fun JsonObject.text(name: String, default: String? = null) = get(name)?.text() ?: default ?: reject()
private fun JsonObject.obj(name: String) = get(name) as? JsonObject ?: reject()
private fun JsonObject.optional(name: String) = if (has(name)) obj(name) else JsonObject()

private fun JsonObject.singleObject(name: String): JsonObject {
    val values = get(name)?.takeIf { it.isJsonArray }?.asJsonArray ?: reject()
    if (values.size() != 1) reject(ImportReason.UNSUPPORTED_VALUE)
    return values[0] as? JsonObject ?: reject()
}

private fun JsonObject.integer(name: String): Int {
    val value = get(name) ?: reject()
    if (!value.isJsonPrimitive || !value.asJsonPrimitive.isNumber) reject()
    return value.asString.toIntOrNull() ?: reject()
}

private fun JsonObject.requireZero(vararg names: String) {
    for (name in names) if (has(name) && integer(name) != 0) reject(ImportReason.UNSUPPORTED_VALUE)
}

private fun JsonObject.flag(name: String): Boolean {
    val value = get(name) ?: return false
    if (!value.isJsonPrimitive || !value.asJsonPrimitive.isBoolean) reject()
    return value.asBoolean
}

private fun JsonObject.account(protocol: String): RelaySpec {
    val server: JsonObject
    val user: JsonObject
    if (protocol == "vmess") {
        if (has("vnext")) {
            only("vnext")
            server = singleObject("vnext")
            server.only("address", "port", "users")
            user = server.singleObject("users")
            user.only("id", "security", "alterId", "aid", "email", "level")
        } else {
            only("address", "port", "id", "security", "alterId", "aid", "email", "level")
            server = this
            user = this
        }
        user.requireZero("alterId", "aid")
    } else {
        server = if (has("servers")) {
            only("servers")
            singleObject("servers")
        } else this
        server.only("address", "port", "password", "level", "email")
        user = server
    }
    user.requireZero("level")
    // VMess user security selects the payload cipher, independently of stream TLS.
    return RelaySpec(
        protocol = protocol, host = server.text("address"), port = server.integer("port"),
        credential = user.text(if (protocol == "vmess") "id" else "password"),
        cipher = user.text("security", "auto"),
    )
}

private fun JsonObject.tls(spec: RelaySpec): RelaySpec {
    only("serverName", "fingerprint", "alpn", "allowInsecure", "disableSystemRoot", "enableSessionResumption",
        "pinnedPeerCertSha256", "verifyPeerCertByName", "echConfigList")
    if (flag("allowInsecure") || flag("disableSystemRoot")) reject(ImportReason.UNSAFE)
    if (flag("enableSessionResumption") || text("pinnedPeerCertSha256", "").isNotEmpty() ||
        text("verifyPeerCertByName", "").isNotEmpty() || text("echConfigList", "").isNotEmpty()
    ) reject(ImportReason.UNSUPPORTED_OPTION)
    val alpn = get("alpn")?.let { value ->
        if (value.isJsonArray) value.asJsonArray.joinToString(",") {
            val id = it.text()
            if (id.isEmpty() || ',' in id) reject()
            id
        } else value.text()
    }.orEmpty()
    return spec.copy(tls = true, sni = text("serverName", ""), fingerprint = text("fingerprint", ""), alpn = alpn)
}

private fun JsonObject.transport(account: RelaySpec): RelaySpec {
    val network = text("network", "tcp").lowercase()
    val section = when (network) {
        "tcp", "raw" -> if (has("rawSettings")) "rawSettings" else "tcpSettings"
        "ws", "websocket" -> "wsSettings"
        "grpc" -> "grpcSettings"
        "xhttp", "splithttp" -> if (has("splithttpSettings")) "splithttpSettings" else "xhttpSettings"
        else -> reject(ImportReason.UNSUPPORTED_TRANSPORT)
    }
    val base = account.copy(network = network)
    val spec = when (text("security", "none").lowercase()) {
        "tls" -> {
            only("security", "network", "tlsSettings", section)
            optional("tlsSettings").tls(base)
        }
        "none" -> {
            if (base.protocol == "trojan") reject(ImportReason.UNSAFE)
            only("security", "network", section)
            base
        }
        else -> reject(ImportReason.UNSUPPORTED_VALUE)
    }
    val options = optional(section)
    return when (section) {
        "tcpSettings", "rawSettings" -> {
            options.only("header", "acceptProxyProtocol")
            if (options.flag("acceptProxyProtocol")) reject(ImportReason.UNSUPPORTED_OPTION)
            val header = options.optional("header")
            header.only("type")
            if (header.text("type", "none") != "none") reject(ImportReason.UNSUPPORTED_VALUE)
            spec
        }
        "wsSettings" -> {
            options.only("host", "headers", "path", "heartbeatPeriod", "acceptProxyProtocol")
            options.requireZero("heartbeatPeriod")
            if (options.flag("acceptProxyProtocol")) reject(ImportReason.UNSUPPORTED_OPTION)
            val headers = options.optional("headers")
            if (headers.keySet().any { !it.equals("host", ignoreCase = true) }) reject(ImportReason.UNSUPPORTED_OPTION)
            if (headers.size() > 1 || headers.size() != 0 && options.has("host")) reject()
            val host = headers.entrySet().firstOrNull()?.value?.text() ?: options.text("host", "")
            spec.copy(authority = host, path = options.text("path", ""))
        }
        "grpcSettings" -> {
            options.only("serviceName", "authority", "multiMode", "idle_timeout", "health_check_timeout",
                "initial_windows_size", "user_agent", "permit_without_stream")
            options.requireZero("idle_timeout", "health_check_timeout", "initial_windows_size")
            if (options.flag("permit_without_stream") || options.text("user_agent", "").isNotEmpty()) {
                reject(ImportReason.UNSUPPORTED_OPTION)
            }
            spec.copy(serviceName = options.text("serviceName"), authority = options.text("authority", ""),
                mode = if (options.flag("multiMode")) "multi" else "gun")
        }
        else -> {
            options.only("host", "path", "mode")
            spec.copy(authority = options.text("host", ""), path = options.text("path", ""), mode = options.text("mode", ""))
        }
    }
}

internal fun parseRelayXray(entry: JsonObject): ParsedLine = try {
    val protocol = entry.text("protocol").lowercase()
    if (protocol !in setOf("vmess", "trojan") || entry.keySet().all { it == "protocol" || it == "tag" }) {
        reject(unsupportedProtocolReason(protocol))
    }
    entry.only("protocol", "tag", "settings", "streamSettings", "mux")
    if (entry.has("mux")) {
        val mux = entry.obj("mux")
        mux.only("enabled")
        if (!mux.has("enabled") || mux.flag("enabled")) reject(ImportReason.UNSUPPORTED_OPTION)
    }
    val account = entry.obj("settings").account(protocol)
    parseRelay(entry.optional("streamSettings").transport(account))
} catch (e: InvalidRelayOutbound) {
    ParsedLine(null, e.reason)
}
