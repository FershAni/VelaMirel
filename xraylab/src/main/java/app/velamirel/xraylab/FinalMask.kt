package app.velamirel.xraylab

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import com.google.gson.JsonPrimitive
import com.google.gson.Strictness
import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import java.io.IOException
import kotlin.io.encoding.Base64

// The JSON may contain private header bytes. Do not include it in diagnostics.
internal class MaskResult(
    val json: String? = null,
    val reason: ImportReason? = null,
    val slowFirstWrite: Boolean = false,
)

private class MaskRejected(val reason: ImportReason) : IllegalArgumentException()
private fun rejectMask(reason: ImportReason = ImportReason.MASK_SETTINGS): Nothing = throw MaskRejected(reason)

/** VLESS transports in this app all dial TCP. Hysteria's UDP settings are validated separately. */
internal fun parseFinalMask(raw: String, network: String): MaskResult = try {
    if (raw.length > Vless.MAX_LINK) rejectMask(ImportReason.TOO_LONG)
    val root = JsonReader(raw.reader()).use { reader ->
        reader.strictness = Strictness.STRICT
        val value = reader.maskValue(0)
        if (reader.peek() != JsonToken.END_DOCUMENT || !value.isJsonObject) rejectMask(ImportReason.MASK_INVALID)
        value.asJsonObject
    }
    if (root.keySet().any { it != "tcp" && it != "udp" && it != "quicParams" }) {
        rejectMask(ImportReason.MASK_UNKNOWN)
    }
    val tcp = root.chain("tcp")
    val udp = root.chain("udp")
    val quic = root.get("quicParams")?.takeUnless { it.isJsonNull }
    if (quic != null && !quic.isJsonObject) rejectMask(ImportReason.MASK_INVALID)
    if (udp.size() > 0) rejectMask(ImportReason.MASK_TRANSPORT)
    if (tcp.size() == 0 && quic == null) {
        MaskResult()
    } else {
        if (network !in setOf("tcp", "raw", "ws", "websocket", "xhttp", "splithttp", "grpc")) {
            rejectMask(ImportReason.MASK_TRANSPORT)
        }
        val seen = mutableSetOf<String>()
        var slowFirstWrite = false
        for (mask in tcp) {
            val item = mask.asJsonObject
            item.allowOnly("type", "settings")
            val type = item.get("type")?.string() ?: rejectMask(ImportReason.FINAL_MASK)
            if (type != "fragment" && type != "header-custom") rejectMask(ImportReason.MASK_HANDLER)
            if (!seen.add(type)) rejectMask()
            val settings = item.get("settings") as? JsonObject ?: rejectMask()
            if (type == "fragment") {
                // Older fragment exports use "interval" for the same millisecond
                // range. The pinned core reads "delay" and would ignore the old name.
                if (settings.has("interval")) {
                    if (settings.has("delay") || settings.has("delays")) rejectMask()
                    settings.add("delay", settings.remove("interval"))
                    // Restore canonical key order for equality with a native delay export.
                    item.add("settings", JsonObject().apply {
                        for (key in settings.keySet().sorted()) add(key, settings.get(key))
                    })
                }
                slowFirstWrite = settings.checkFragment()
            } else {
                // A preamble sent through an inner fragment wrapper consumes its first write.
                if ("fragment" in seen) rejectMask()
                settings.checkHeader()
            }
        }
        // QUIC options are dormant on TCP, but even an explicit {} creates a Go config.
        // Keep them distinct from omission and never let a subscription enable process-wide debug.
        quic?.asJsonObject?.checkQuicParams(network)
        MaskResult(json = JsonObject().apply {
            if (quic != null) add("quicParams", quic)
            if (tcp.size() > 0) add("tcp", tcp)
        }.toString(), slowFirstWrite = slowFirstWrite)
    }
} catch (e: MaskRejected) {
    MaskResult(reason = e.reason)
} catch (_: IOException) {
    MaskResult(reason = ImportReason.MASK_INVALID)
} catch (_: IllegalStateException) {
    MaskResult(reason = ImportReason.MASK_INVALID)
}

// Sort object keys for stable catalogue identity. Preserve array order, reject duplicate names
// (including escaped aliases) before constructing a tree, and never coerce numbers to null.
private fun JsonReader.maskValue(depth: Int): JsonElement {
    if (depth > 9) rejectMask(ImportReason.MASK_INVALID)
    return when (peek()) {
        JsonToken.BEGIN_OBJECT -> {
            beginObject()
            val fields = sortedMapOf<String, JsonElement>()
            while (hasNext()) {
                val name = nextName()
                if (name in fields) rejectMask(ImportReason.MASK_INVALID)
                fields[name] = maskValue(depth + 1)
            }
            endObject()
            JsonObject().apply { fields.forEach { (name, value) -> add(name, value) } }
        }
        JsonToken.BEGIN_ARRAY -> {
            beginArray()
            val array = JsonArray()
            while (hasNext()) array.add(maskValue(depth + 1))
            endArray()
            array
        }
        JsonToken.NULL -> { nextNull(); JsonNull.INSTANCE }
        JsonToken.BOOLEAN -> JsonPrimitive(nextBoolean())
        JsonToken.NUMBER -> JsonPrimitive(nextString().toIntOrNull() ?: rejectMask(ImportReason.MASK_INVALID))
        JsonToken.STRING -> JsonPrimitive(nextString())
        else -> rejectMask(ImportReason.MASK_INVALID)
    }
}

private fun JsonObject.chain(name: String): JsonArray {
    val raw = get(name)?.takeUnless { it.isJsonNull } ?: return JsonArray()
    if (!raw.isJsonArray || raw.asJsonArray.any { !it.isJsonObject }) rejectMask(ImportReason.MASK_INVALID)
    return raw.asJsonArray
}

private fun JsonObject.allowOnly(vararg names: String) {
    if (keySet().any { it !in names }) rejectMask()
}

private fun JsonElement.string(): String {
    if (!isJsonPrimitive || !asJsonPrimitive.isString) rejectMask()
    return asString
}

private fun JsonElement.integer(range: IntRange): Int {
    if (!isJsonPrimitive || !asJsonPrimitive.isNumber || asInt !in range) rejectMask()
    return asInt
}

private val maskRange = Regex("[0-9]+(?:-[0-9]+)?")

private fun JsonElement.range(bounds: IntRange): IntRange {
    if (isJsonPrimitive && asJsonPrimitive.isNumber) return integer(bounds).let { it..it }
    val text = string()
    if (!maskRange.matches(text)) rejectMask()
    val from = text.substringBefore('-').toIntOrNull() ?: rejectMask()
    val to = text.substringAfter('-').toIntOrNull() ?: rejectMask()
    if (from !in bounds || to !in bounds || from > to) rejectMask()
    return from..to
}

// crypto.RandBetween in the pinned core samples [from, to), or from for a singleton.
private fun IntRange.maximumSample() = maxOf(first, last - 1)

private fun JsonObject.checkFragment(): Boolean {
    allowOnly("packets", "length", "lengths", "delay", "delays", "maxSplit")
    val firstOnly = get("packets")?.let {
        val packets = it.string()
        packets.equals("tlshello", true) || (packets.isNotEmpty() && it.range(1..65535).last == 1)
    } == true
    // Xray silently prefers a nonempty vector over its scalar. Ambiguous inputs cannot round-trip.
    fun segments(scalar: String, vector: String, bounds: IntRange): List<IntRange> {
        if (has(vector)) {
            val items = get(vector) as? JsonArray ?: rejectMask()
            if (has(scalar) || items.size() !in 1..64) rejectMask()
            return items.map { it.range(bounds) }
        }
        return listOf(get(scalar)?.range(bounds) ?: (0..0))
    }
    if (!has("length") && !has("lengths")) rejectMask()
    val lengths = segments("length", "lengths", 1..65535)
    val delays = segments("delay", "delays", 0..1000)
    val split = get("maxSplit")?.range(0..1024)
    // Bound the worst case for one 16 KiB record. Xray repeats the last vector values,
    // sleeps even after the final write, and treats a sampled maxSplit of zero as unlimited.
    var remaining = 16 * 1024
    var splits = split?.takeIf { it.first > 0 }?.maximumSample() ?: remaining
    var waitMs = 0
    for (index in 0 until maxOf(lengths.size, delays.size)) {
        val length = lengths.getOrElse(index) { lengths.last() }.first
        val delay = delays.getOrElse(index) { delays.last() }.maximumSample()
        val repeats = if (index >= lengths.lastIndex && index >= delays.lastIndex) {
            minOf(splits, (remaining + length - 1) / length)
        } else 1
        waitMs += delay * repeats
        if (waitMs > 8000) {
            // The first write (especially ClientHello) has no known size at import.
            // Warn and probe the unchanged settings under checkThrough's timeout.
            // Repeated fragmentation of full data records still has a hard budget.
            if (firstOnly) return true
            rejectMask(ImportReason.MASK_DELAY)
        }
        remaining -= length * repeats
        splits -= repeats
        if (remaining <= 0 || splits <= 0) break
    }
    return false
}

private fun JsonObject.checkQuicParams(network: String) {
    var congestion = ""
    var upload = false
    for ((key, value) in entrySet()) {
        when (key) {
            "congestion" -> {
                congestion = value.string().lowercase()
                if (congestion !in setOf("", "brutal", "force-brutal", "bbr", "reno")) rejectMask()
            }
            "bbrProfile" -> if (value.string().lowercase() !in setOf("", "standard", "aggressive", "conservative")) rejectMask()
            "brutalUp" -> upload = value.bandwidthEnabled()
            "brutalDown" -> value.bandwidthEnabled()
            "initStreamReceiveWindow", "maxStreamReceiveWindow", "initConnectionReceiveWindow",
            "maxConnectionReceiveWindow" -> value.zeroOr(16384..Int.MAX_VALUE)
            "maxIncomingStreams" -> value.zeroOr(8..Int.MAX_VALUE)
            "maxIdleTimeout" -> value.zeroOr(4..120)
            "keepAlivePeriod" -> value.zeroOr(2..60)
            "debug", "disablePathMTUDiscovery", "disableChromeParrot", "disableGSO",
            "disableStatelessReset", "brutalDisableLossCompensation" -> {
                if (!value.isJsonPrimitive || !value.asJsonPrimitive.isBoolean) rejectMask()
                if (key == "debug" && value.asBoolean) rejectMask()
            }
            else -> rejectMask()
        }
    }
    if (congestion == "force-brutal" && !upload) rejectMask()
    if (congestion == "brutal" && (network == "xhttp" || network == "splithttp")) rejectMask()
}

private fun JsonElement.zeroOr(range: IntRange) {
    val n = integer(0..range.last)
    if (n != 0 && n !in range) rejectMask()
}

private fun JsonElement.bandwidthEnabled(): Boolean {
    val text = string().trim().lowercase()
    if (text.isEmpty()) return false
    val number = text.takeWhile { it in '0'..'9' || it == '.' }
    val scale = when (text.drop(number.length).trim()) {
        "", "b", "bps" -> 1.0
        "k", "kb", "kbps" -> 1e3
        "m", "mb", "mbps" -> 1e6
        "g", "gb", "gbps" -> 1e9
        "t", "tb", "tbps" -> 1e12
        else -> rejectMask()
    }
    val bytes = (number.toDoubleOrNull() ?: rejectMask()) * scale / 8
    if (bytes == 0.0) return false
    if (bytes !in 65536.0..1e18) rejectMask()
    return true
}

// Fixed client/server sequences and bounded random fields only. No evaluation, variable
// capture, address substitution, or server-side error handlers in imported client profiles.
private fun JsonObject.checkHeader() {
    allowOnly("clients", "servers")
    var bytes = 0
    var delay = 0
    for (name in keySet()) {
        val sequences = get(name) as? JsonArray ?: rejectMask()
        for (sequence in sequences) {
            if (!sequence.isJsonArray || sequence.asJsonArray.size() == 0) rejectMask()
            for (value in sequence.asJsonArray) {
                val item = value as? JsonObject ?: rejectMask()
                if (name == "clients") {
                    item.allowOnly("delay", "type", "packet", "rand", "randRange")
                    delay += item.get("delay")?.range(0..1000)?.maximumSample() ?: 0
                } else {
                    item.allowOnly("type", "packet", "rand")
                }
                bytes += if (item.has("rand")) {
                    if (item.has("packet") || item.has("type")) rejectMask()
                    item.get("randRange")?.range(0..255)
                    item.get("rand").integer(1..512)
                } else {
                    if (item.has("randRange")) rejectMask()
                    item.headerBytes()
                }
                if (bytes > 512 || delay > 1000) rejectMask()
            }
        }
    }
    if (bytes == 0) rejectMask()
}

private fun JsonObject.headerBytes(): Int {
    val packet = get("packet") ?: rejectMask()
    val size = when (get("type")?.string()?.lowercase()) {
        null, "", "array" -> {
            if (!packet.isJsonArray) rejectMask()
            packet.asJsonArray.forEach { it.integer(0..255) }
            packet.asJsonArray.size()
        }
        "str" -> {
            val text = packet.string()
            if (text.any { it.isSurrogate() || it == '\uFFFD' }) rejectMask()
            text.encodeToByteArray().size
        }
        "hex" -> {
            val text = packet.string()
            if (text.length % 2 != 0 || text.any { it !in "0123456789abcdefABCDEF" }) rejectMask()
            text.length / 2
        }
        "base64" -> {
            val text = packet.string()
            val bytes = try { Base64.decode(text) } catch (_: IllegalArgumentException) { rejectMask() }
            if (Base64.encode(bytes) != text) rejectMask()
            bytes.size
        }
        else -> rejectMask()
    }
    if (size == 0) rejectMask()
    return size
}
