package app.velamirel.xraylab

import com.google.gson.JsonElement
import com.google.gson.JsonObject
import java.net.URLEncoder

private class InvalidRecord(val reason: ImportReason) : IllegalArgumentException()
private fun reject(reason: ImportReason = ImportReason.MALFORMED): Nothing = throw InvalidRecord(reason)

private fun JsonObject.only(vararg names: String) {
    if (has("packetEncoding")) reject(ImportReason.PACKET_ENCODING)
    if (keySet().any { it !in names }) reject(ImportReason.UNSUPPORTED_OPTION)
}

private fun JsonElement.text(): String {
    if (!isJsonPrimitive || !asJsonPrimitive.isString) reject()
    return asJsonPrimitive.asString.also { value ->
        if (value.length > Vless.MAX_LINK) reject(ImportReason.TOO_LONG)
        if (value.any { it.isISOControl() || it.isSurrogate() }) reject(ImportReason.UNSAFE)
    }
}

private fun JsonObject.required(name: String): String = get(name)?.text() ?: reject()
private fun JsonObject.obj(name: String): JsonObject = get(name) as? JsonObject ?: reject()
private fun JsonObject.singleObject(name: String): JsonObject {
    val array = get(name)?.takeIf { it.isJsonArray }?.asJsonArray ?: reject()
    if (array.size() != 1) reject(ImportReason.UNSUPPORTED_VALUE)
    return array[0] as? JsonObject ?: reject()
}

private fun JsonObject.disabled(name: String, reason: ImportReason = ImportReason.UNSAFE) {
    val flag = get(name) ?: return
    if (!flag.isJsonPrimitive || !flag.asJsonPrimitive.isBoolean || flag.asBoolean) reject(reason)
}

private fun JsonObject.integer(name: String): Int {
    val number = get(name) ?: reject()
    if (!number.isJsonPrimitive || !number.asJsonPrimitive.isNumber) reject()
    return number.asString.toIntOrNull() ?: reject()
}

// Exporters sometimes serialize all fields. Only consume values identical
// to the corresponding zero values in the pinned Xray config structs.
private fun JsonObject.zero(name: String) {
    if (has(name) && integer(name) != 0) reject(ImportReason.UNSUPPORTED_OPTION)
}

private fun JsonObject.emptyText(name: String) {
    if (has(name) && required(name).isNotEmpty()) reject(ImportReason.UNSUPPORTED_OPTION)
}

private fun JsonObject.optional(name: String): JsonObject = if (has(name)) obj(name) else JsonObject()

private fun JsonObject.identity(security: String, params: MutableMap<String, String>) {
    disabled("allowInsecure")
    get("serverName")?.let { params["sni"] = it.text() }
    get("fingerprint")?.let { params["fp"] = it.text() }
    if (security == "tls") {
        only("serverName", "fingerprint", "allowInsecure", "alpn", "enableSessionResumption",
            "disableSystemRoot", "pinnedPeerCertSha256", "verifyPeerCertByName", "echConfigList")
        disabled("enableSessionResumption", ImportReason.UNSUPPORTED_OPTION)
        disabled("disableSystemRoot")
        emptyText("pinnedPeerCertSha256")
        emptyText("verifyPeerCertByName")
        emptyText("echConfigList")
        get("alpn")?.let { value ->
            // Xray's StringList accepts a comma-delimited scalar or an
            // array. An array item containing a comma is one invalid ID.
            params["alpn"] = if (value.isJsonArray) {
                val protocols = value.asJsonArray.map { it.text() }
                if (protocols.any { ',' in it }) reject()
                protocols.joinToString(",")
            } else value.text()
        }
    } else {
        only("serverName", "fingerprint", "publicKey", "password", "shortId", "spiderX", "show")
        disabled("show")
        if (has("password") && has("publicKey")) reject()
        params["pbk"] = required(if (has("password")) "password" else "publicKey")
        get("shortId")?.let { params["sid"] = it.text() }
        get("spiderX")?.let { params["spx"] = it.text() }
    }
}

private fun JsonObject.transport(params: MutableMap<String, String>) {
    val security = required("security").lowercase()
    if (security == "none") reject(ImportReason.UNSAFE)
    if (security != "tls" && security != "reality") reject(ImportReason.UNSUPPORTED_VALUE)
    val network = get("network")?.text()?.lowercase() ?: "tcp"
    val section = when (network) {
        "tcp", "raw" -> if (has("rawSettings")) "rawSettings" else "tcpSettings"
        "ws", "websocket" -> "wsSettings"
        "xhttp", "splithttp" -> if (has("splithttpSettings")) "splithttpSettings" else "xhttpSettings"
        "grpc" -> "grpcSettings"
        else -> reject(ImportReason.UNSUPPORTED_TRANSPORT)
    }
    val auth = security + "Settings"
    only("network", "security", auth, section, "finalmask")
    // Validate before URI encoding: a UTF-8 encoder could replace an unpaired
    // surrogate in a custom header with '?' and silently change its bytes.
    get("finalmask")?.let { mask ->
        val checked = parseFinalMask(mask.toString(), network)
        checked.reason?.let { reject(it) }
        checked.json?.let { params["fm"] = it }
    }
    params["security"] = security
    params["type"] = network
    optional(auth).identity(security, params)
    val options = optional(section)
    when (section) {
        "rawSettings", "tcpSettings" -> {
            options.only("header", "acceptProxyProtocol")
            options.disabled("acceptProxyProtocol", ImportReason.UNSUPPORTED_OPTION)
            if (options.has("header")) {
                val header = options.obj("header")
                header.only("type")
                params["headerType"] = header.required("type")
            }
        }
        "grpcSettings" -> {
            options.only("serviceName", "authority", "multiMode", "idle_timeout", "health_check_timeout",
                "permit_without_stream", "initial_windows_size", "user_agent")
            options.zero("idle_timeout")
            options.zero("health_check_timeout")
            options.zero("initial_windows_size")
            options.disabled("permit_without_stream", ImportReason.UNSUPPORTED_OPTION)
            options.emptyText("user_agent")
            options.get("serviceName")?.let { params["serviceName"] = it.text() }
            options.get("authority")?.let { params["authority"] = it.text() }
            options.get("multiMode")?.let {
                if (!it.isJsonPrimitive || !it.asJsonPrimitive.isBoolean) reject()
                params["mode"] = if (it.asBoolean) "multi" else "gun"
            }
        }
        else -> {
            val ws = section == "wsSettings"
            if (ws) {
                options.only("path", "host", "headers", "acceptProxyProtocol", "heartbeatPeriod")
                options.disabled("acceptProxyProtocol", ImportReason.UNSUPPORTED_OPTION)
                options.zero("heartbeatPeriod")
            } else options.only("path", "host", "mode")
            options.get("path")?.let { params["path"] = it.text() }
            options.get("mode")?.let { params["mode"] = it.text() }
            options.get("host")?.let { params["host"] = it.text() }
            if (options.has("headers")) {
                val headers = options.obj("headers")
                if (headers.keySet().any { it.lowercase() != "host" }) reject(ImportReason.UNSUPPORTED_OPTION)
                if (headers.size() > 1 || headers.size() != 0 && "host" in params) reject()
                headers.entrySet().firstOrNull()?.let { params["host"] = it.value.text() }
            }
        }
    }
}

private val identifier = Regex("[0-9a-fA-F-]{36}")
private val address = Regex("[a-zA-Z0-9.:-]{1,253}")

/** Select scalar fields only. Build a single canonical candidate for the existing VLESS validator.
 * No object, tag, listener, socket option or routing directive from the feed reaches Xray. */
internal fun parseJsonOutbound(outbound: JsonObject): ParsedLine =
    parseAdditionalOutbound(outbound, ProxyFormat.XRAY) ?: parseJsonVless(outbound)

private fun parseJsonVless(outbound: JsonObject): ParsedLine = try {
    val protocol = outbound.required("protocol").lowercase()
    if (protocol != "vless") reject(unsupportedProtocolReason(protocol))
    outbound.only("protocol", "settings", "streamSettings", "tag", "mux")
    // The pinned Xray ignores legacy mux. Only an explicitly disabled block is equivalent to omission.
    if (outbound.has("mux")) {
        val mux = outbound.obj("mux")
        mux.only("enabled")
        val enabled = mux.get("enabled") ?: reject()
        if (!enabled.isJsonPrimitive || !enabled.asJsonPrimitive.isBoolean) reject()
        if (enabled.asBoolean) reject(ImportReason.UNSUPPORTED_OPTION)
    }
    val settings = outbound.obj("settings")
    val server: JsonObject
    val user: JsonObject
    if (settings.has("vnext")) {
        settings.only("vnext")
        server = settings.singleObject("vnext")
        server.only("address", "port", "users")
        user = server.singleObject("users")
        user.only("id", "flow", "encryption", "level", "email")
    } else {
        settings.only("address", "port", "id", "flow", "encryption", "level", "email")
        server = settings
        user = settings
    }
    if (user.has("level") && user.integer("level") != 0) reject(ImportReason.UNSUPPORTED_VALUE)
    val id = user.required("id")
    val host = server.required("address")
    val port = server.integer("port")
    if (!identifier.matches(id) || !address.matches(host) || port !in 1..65535) reject()
    val authority = if (':' in host) "[$host]" else host
    val params = mutableMapOf<String, String>()
    user.get("encryption")?.let { params["encryption"] = it.text() }
    user.get("flow")?.let { params["flow"] = it.text() }
    outbound.obj("streamSettings").transport(params)
    val query = params.entries.joinToString("&") { it.key + "=" + URLEncoder.encode(it.value, "UTF-8") }
    Vless.classifyLine("vless://$id@$authority:$port?$query")
} catch (e: InvalidRecord) {
    ParsedLine(null, e.reason)
}
