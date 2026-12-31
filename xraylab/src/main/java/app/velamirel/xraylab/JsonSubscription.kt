package app.velamirel.xraylab

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.JsonPrimitive
import com.google.gson.Strictness
import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader

private const val JSON_BYTES = 8L * 1024 * 1024
private const val MAX_JSON_RECORDS = 10_000
private const val MAX_DEPTH = 32
private const val MAX_FIELDS = 256
private val linkFields = setOf("links", "urls", "profiles")

/** Bound the decompressed bytes, including when a server omits Content-Length. */
private class JsonBody(input: InputStream, private val expected: Long, prefixBytes: Long) : FilterInputStream(input) {
    private var received = prefixBytes
    private var quotedBytes = -1
    private var escaped = false

    override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        if (Thread.currentThread().isInterrupted || received > JSON_BYTES) throw IOException()
        val count = super.read(buffer, offset, minOf(length, (JSON_BYTES + 1 - received).toInt()))
        if (count < 0) {
            if (expected >= 0 && received != expected) throw IOException()
        } else {
            received += count
            if (count == 0 || received > JSON_BYTES || expected >= 0 && received > expected) throw IOException()
            // Bound names and strings before JsonReader builds a String, even in ignored subtrees.
            for (i in offset until offset + count) {
                val c = buffer[i].toInt().toChar()
                when {
                    quotedBytes < 0 -> if (c == '"') quotedBytes = 0
                    !escaped && c == '"' -> quotedBytes = -1
                    else -> {
                        if (++quotedBytes > 65536) throw IOException()
                        escaped = !escaped && c == '\\'
                    }
                }
            }
        }
        return count
    }
}

internal fun readJsonSubscription(
    input: InputStream, contentLength: Long, prefixBytes: Long,
    allowLinks: Boolean = true, previewLine: ((String) -> Unit)? = null,
): ImportReport {
    if (contentLength !in -1L..JSON_BYTES) throw IOException()
    try {
        val chars = InputStreamReader(JsonBody(input, contentLength, prefixBytes), Charsets.UTF_8.newDecoder())
        val reader = JsonReader(chars).apply { strictness = Strictness.STRICT }
        return JsonGroups(reader).read(allowLinks, previewLine)
    } catch (_: Exception) {
        // Parser exceptions may contain a JSON path, an endpoint or a value from the feed.
        throw IOException("Invalid subscription JSON")
    }
}

/** Both structured formats validate the entire document, even after the storage cap. */
internal class StructuredProfiles(private val recordLimit: Int) {
    private val profiles = ArrayList<Profile>()
    private val seen = HashSet<Profile>()
    private val counts = mutableMapOf<ImportReason, Int>()
    private val skipped = mutableListOf<SkippedLine>()
    private var total = 0

    fun accept(result: ParsedLine, position: Int = total + 1) {
        if (++total > recordLimit) throw IOException()
        val profile = result.profile
        val reason = when {
            profile == null -> checkNotNull(result.reason)
            !seen.add(profile) -> ImportReason.DUPLICATE
            profiles.size == Vless.MAX_PROFILES -> ImportReason.LIMIT
            else -> {
                profiles.add(profile)
                return
            }
        }
        counts[reason] = (counts[reason] ?: 0) + 1
        if (skipped.size < MAX_SKIPPED_DETAILS) skipped.add(SkippedLine(position, reason))
    }

    fun report(json: Boolean, clash: Boolean, singBox: Boolean = false, expiry: Long? = null) =
        ImportReport(profiles, total, skipped, counts, ImportReason.LIMIT in counts, json, singBox, expiry, clash)
}

/** Consume every group, materializing at most one bounded outbound. Never import global settings. */
private class JsonGroups(private val reader: JsonReader) {
    private val output = StructuredProfiles(MAX_JSON_RECORDS)
    private var nodes = 0
    private var recordNodes = 0
    private var singBox = false
    private var clash = false

    fun read(allowLinks: Boolean, previewLine: ((String) -> Unit)?): ImportReport {
        var expiry: Long? = null
        fun acceptLink(line: String, position: Int) {
            if (line.length > TXT_MAX_LINE || line.any { it.isISOControl() || it == '\u2028' || it == '\u2029' }) {
                throw IOException()
            }
            if (previewLine != null) {
                previewLine(line)
            } else {
                expiry = inlineExpiry(line, expiry, false)
                if (line.isNotBlank()) output.accept(classifyFeedLine(line), position)
            }
        }
        var wrapped: ArrayDeque<String>? = null
        when (reader.peek()) {
            JsonToken.BEGIN_OBJECT -> wrapped = group(allowLinks)
            JsonToken.BEGIN_ARRAY -> {
                reader.beginArray()
                var groups = 0
                val links = allowLinks && reader.peek() == JsonToken.STRING
                while (reader.hasNext()) {
                    if (!links) {
                        if (++groups > 1024) throw IOException()
                        group()
                        continue
                    }
                    // A list of links is a separate document, never a subtree of a config.
                    if (++groups > MAX_JSON_RECORDS || reader.peek() != JsonToken.STRING) throw IOException()
                    acceptLink(reader.nextString(), groups)
                }
                reader.endArray()
            }
            else -> throw IOException()
        }
        if (reader.peek() != JsonToken.END_DOCUMENT) throw IOException()
        wrapped?.let { lines ->
            var position = 0
            while (lines.isNotEmpty()) {
                if (Thread.currentThread().isInterrupted) throw IOException()
                acceptLink(lines.removeFirst(), ++position)
            }
        }
        return output.report(json = true, clash = clash, singBox = singBox, expiry = expiry)
    }

    private fun group(allowLinks: Boolean = false): ArrayDeque<String>? {
        // A single outbound may also be exported without its outer configuration. Never
        // materialize global routing, DNS or listener subtrees to decide which form we have.
        var grouped = false
        var unknown = false
        var first = true
        var wrapped: ArrayDeque<String>? = null
        val candidate = JsonObject()
        recordNodes = 0
        fields { key ->
            when {
                allowLinks && first && key in linkFields && reader.peek() == JsonToken.BEGIN_ARRAY -> {
                    unknown = true
                    wrapped = linkField()
                }
                key == "outbounds" || key == "proxies" -> {
                    if (grouped) throw IOException()
                    grouped = true
                    if (key == "proxies") clash = true
                    reader.beginArray()
                    while (reader.hasNext()) {
                        recordNodes = 0
                        accept(value(depth = 1, keep = true), proxy = key == "proxies")
                    }
                    reader.endArray()
                }
                !grouped && key in outboundKeys ->
                    candidate.add(key, value(depth = 1, keep = true, tentative = true))
                else -> {
                    unknown = true
                    value(depth = 1, keep = false)
                }
            }
            first = false
        }
        if (!grouped && candidate.isStandaloneOutbound()) {
            if (recordNodes > 1024) throw IOException()
            if (unknown) candidate.add("_unsupported", JsonNull.INSTANCE)
            accept(candidate)
        }
        return wrapped
    }

    // A second field makes this config metadata. Defer callbacks and validate ignored subtrees too.
    private fun linkField(): ArrayDeque<String>? {
        countNode()
        reader.beginArray()
        var links: ArrayDeque<String>? = ArrayDeque()
        while (reader.hasNext()) {
            if (links == null || links.size >= MAX_JSON_RECORDS || reader.peek() != JsonToken.STRING) {
                links = null
                value(depth = 2, keep = false)
            } else {
                countNode()
                val line = reader.nextString()
                if (line.length > TXT_MAX_LINE) links = null else links.addLast(line)
            }
        }
        reader.endArray()
        if (reader.hasNext()) return null
        return links ?: throw IOException()
    }

    private fun countNode() {
        if (++nodes > 400_000) throw IOException()
    }

    private fun JsonObject.isVmessShare() =
        !has("protocol") && has("add") && has("port") && has("id")

    private fun JsonObject.isStandaloneOutbound(): Boolean {
        if (has("protocol") || isVmessShare()) return true
        val type = get("type") ?: return false
        if (has("server") || has("server_port") || has("uuid")) return true
        // Count incomplete Shadowsocks records too. Only the format parser may select a server.
        return (has("method") || has("password")) && type.isJsonPrimitive && type.asJsonPrimitive.isString &&
            unsupportedProtocolReason(type.asString) == ImportReason.SHADOWSOCKS
    }

    private fun accept(entry: JsonElement, proxy: Boolean = false) {
        val result = when {
            entry !is JsonObject -> ParsedLine(null, ImportReason.MALFORMED)
            proxy -> parseClashOutbound(entry)
            entry.isVmessShare() -> parseVmessObject(entry)
            entry.has("type") -> {
                singBox = true
                parseSingBoxOutbound(entry)
            }
            else -> parseJsonOutbound(entry)
        }
        output.accept(result)
    }

    private inline fun fields(consume: (String) -> Unit) {
        reader.beginObject()
        val names = HashSet<String>()
        while (reader.hasNext()) {
            val name = reader.nextName()
            if (name.length > 256 || names.size == MAX_FIELDS || !names.add(name)) throw IOException()
            consume(name)
        }
        reader.endObject()
    }

    // Visit ignored subtrees too. A deep or ambiguous document must not replace a known-good list.
    private fun value(depth: Int, keep: Boolean, tentative: Boolean = false): JsonElement {
        if (depth > MAX_DEPTH) throw IOException()
        if (keep && ++recordNodes > 1024) {
            // Until the last field, this might just be metadata preceding an outbounds array.
            if (!tentative) throw IOException()
            return value(depth, keep = false)
        }
        countNode()
        return when (reader.peek()) {
            JsonToken.BEGIN_OBJECT -> {
                val obj = if (keep) JsonObject() else null
                fields { name ->
                    val child = value(depth + 1, keep, tentative)
                    if (recordNodes <= 1024) obj?.add(name, child)
                }
                obj ?: JsonNull.INSTANCE
            }
            JsonToken.BEGIN_ARRAY -> {
                reader.beginArray()
                val array = if (keep) JsonArray() else null
                while (reader.hasNext()) {
                    val child = value(depth + 1, keep, tentative)
                    if (recordNodes <= 1024) array?.add(child)
                }
                reader.endArray()
                array ?: JsonNull.INSTANCE
            }
            JsonToken.STRING -> {
                val text = reader.nextString()
                if (text.length > 65536) throw IOException()
                if (keep) JsonPrimitive(text) else JsonNull.INSTANCE
            }
            JsonToken.NUMBER -> if (keep) {
                // Keep the numeric token for field validation. Mapping an invalid integer
                // to null would silently disable a malformed finalmask setting.
                JsonParser.parseReader(reader)
            } else {
                reader.skipValue()
                JsonNull.INSTANCE
            }
            JsonToken.BOOLEAN -> JsonPrimitive(reader.nextBoolean())
            JsonToken.NULL -> { reader.nextNull(); JsonNull.INSTANCE }
            else -> throw IOException()
        }
    }
}

private val outboundKeys = setOf(
    "protocol", "tag", "settings", "streamSettings", "mux", "type", "server", "server_port", "uuid",
    "method", "password", "plugin", "plugin_opts", "plugin-opts", "udp_over_tcp", "obfs", "up_mbps", "down_mbps",
    "flow", "tls", "transport", "multiplex", "network", "packet_encoding", "packetEncoding",
    "alter_id", "security", "global_padding", "authenticated_length",
    "v", "ps", "add", "port", "id", "aid", "alterId", "scy", "net", "host", "path", "sni", "alpn", "fp",
    "allowInsecure", "insecure", "serviceName", "authority", "mode",
)
