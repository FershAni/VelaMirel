package app.velamirel.xraylab

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.Strictness
import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken

private val shareFields = setOf(
    "v", "ps", "add", "port", "id", "aid", "alterId", "scy", "net", "type", "host", "path",
    "tls", "sni", "alpn", "fp", "allowInsecure", "insecure", "serviceName", "authority", "mode",
)

private fun rejected(reason: ImportReason = ImportReason.MALFORMED) = ParsedLine(null, reason)

/** The decoded v2rayN object is flat. Read names before building the object to catch duplicate keys. */
internal fun parseVmessShare(json: String): ParsedLine {
    if (json.length > Vless.MAX_LINK) return rejected(ImportReason.TOO_LONG)
    val entry = JsonObject()
    try {
        JsonReader(json.reader()).use { reader ->
            reader.strictness = Strictness.STRICT
            reader.beginObject()
            while (reader.hasNext()) {
                val name = reader.nextName()
                if (entry.has(name)) return rejected()
                if (name !in shareFields) return rejected(ImportReason.UNSUPPORTED_OPTION)
                when (reader.peek()) {
                    JsonToken.NUMBER, JsonToken.STRING, JsonToken.BOOLEAN ->
                        entry.add(name, JsonParser.parseReader(reader))
                    else -> return rejected()
                }
            }
            reader.endObject()
            if (reader.peek() != JsonToken.END_DOCUMENT) return rejected()
        }
    } catch (_: Exception) {
        // A JSON reader error may contain a private field or part of the link.
        return rejected()
    }
    return parseVmessObject(entry)
}

internal fun parseVmessObject(entry: JsonObject): ParsedLine {
    for ((name, element) in entry.entrySet()) {
        if (name !in shareFields) return rejected(ImportReason.UNSUPPORTED_OPTION)
        if (!element.isJsonPrimitive) return rejected()
        val value = element.asJsonPrimitive
        when (name) {
            "port", "v", "aid", "alterId" -> if (!value.isNumber && !value.isString) return rejected()
            "allowInsecure", "insecure" -> {
                if (!value.isBoolean || value.asBoolean) return rejected(ImportReason.UNSAFE)
                continue
            }
            else -> if (!value.isString) return rejected()
        }
        val text = value.asString
        if (text.length > Vless.MAX_LINK) return rejected(ImportReason.TOO_LONG)
        if (name != "ps" && text.any { it.isISOControl() || it.isSurrogate() }) return rejected(ImportReason.UNSAFE)
    }
    fun field(name: String) = entry[name]?.asString.orEmpty()
    if (entry.has("v") && field("v") != "2") return rejected(ImportReason.UNSUPPORTED_VALUE)
    if (entry.has("aid") && entry.has("alterId") || entry.has("allowInsecure") && entry.has("insecure")) {
        return rejected()
    }
    if (entry.has("aid") && field("aid") != "0" || entry.has("alterId") && field("alterId") != "0") {
        return rejected(ImportReason.UNSUPPORTED_OPTION)
    }
    val address = field("add")
    val port = field("port")
    if (port.length !in 1..5 || port.first() == '0' || port.any { it !in '0'..'9' }) return rejected()
    val tls = when (field("tls").lowercase()) {
        "tls" -> true
        "", "none" -> false
        else -> return rejected(ImportReason.UNSUPPORTED_VALUE)
    }
    val network = field("net").lowercase().ifEmpty { "tcp" }
    val grpc = network == "grpc"
    val type = field("type").lowercase().takeUnless { it == "none" }.orEmpty()
    if (type.isNotEmpty() && !grpc && network != "xhttp" && network != "splithttp") {
        return rejected(ImportReason.UNSUPPORTED_OPTION)
    }
    // v2rayN stores the gRPC service in path. Explicit aliases must not overwrite those values.
    if (grpc && !entry.has("path") && !entry.has("serviceName")) return rejected(ImportReason.GRPC)
    if (!grpc && (entry.has("serviceName") || entry.has("authority"))) return rejected(ImportReason.UNSUPPORTED_OPTION)
    if (entry.has("authority") && entry.has("host") || entry.has("serviceName") && entry.has("path") ||
        type.isNotEmpty() && entry.has("mode")
    ) return rejected()
    return parseRelay(RelaySpec(
        protocol = "vmess",
        host = if (':' in address) address.removeSurrounding("[", "]") else address,
        port = port.toInt(),
        credential = field("id"),
        cipher = field("scy").ifEmpty { "auto" },
        tls = tls,
        network = network,
        sni = field("sni"),
        fingerprint = field("fp"),
        alpn = field("alpn"),
        authority = field("host").ifEmpty { field("authority") },
        path = if (grpc) "" else field("path"),
        serviceName = if (grpc) field("path").ifEmpty { field("serviceName") } else "",
        mode = type.ifEmpty { field("mode") },
    ))
}
