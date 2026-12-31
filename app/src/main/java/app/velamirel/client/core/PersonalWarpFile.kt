package app.velamirel.client.core

import com.google.gson.JsonObject
import com.google.gson.Strictness
import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import java.io.IOException
import java.io.InputStream

/** Portable preferences only. The receiving device supplies its own WARP identity. */
internal object PersonalWarpFile {
    private const val MAX_BYTES = 2 * 1024
    private const val FORMAT = "vela-warp"
    private const val VERSION = 1

    fun encode(profile: WarpProfile): String {
        require(profile.endpoint in PersonalWarp.points)
        val network = when (profile.slot) {
            WarpSlot.WIFI -> "wifi"
            WarpSlot.MOBILE -> "mobile"
        }
        return JsonObject().apply {
            addProperty("format", FORMAT)
            addProperty("version", VERSION)
            addProperty("network", network)
            addProperty("endpoint", profile.endpoint)
        }.toString()
    }

    fun decode(text: String): WarpProfile? {
        if (text.length > MAX_BYTES || text.encodeToByteArray().size > MAX_BYTES) return null
        return try {
            JsonReader(text.reader()).use { reader ->
                reader.strictness = Strictness.STRICT
                if (reader.peek() != JsonToken.BEGIN_OBJECT) return null
                reader.beginObject()
                // A JSON tree would silently overwrite duplicate keys.
                val fields = mutableMapOf<String, String>()
                while (reader.hasNext()) {
                    val name = reader.nextName()
                    if (name in fields) return null
                    val expected = when (name) {
                        "format", "network", "endpoint" -> JsonToken.STRING
                        "version" -> JsonToken.NUMBER
                        else -> return null
                    }
                    if (reader.peek() != expected) return null
                    fields[name] = reader.nextString()
                }
                reader.endObject()
                if (reader.peek() != JsonToken.END_DOCUMENT) return null
                if (fields["format"] != FORMAT || fields["version"] != VERSION.toString()) return null
                val slot = when (fields["network"]) {
                    "wifi" -> WarpSlot.WIFI
                    "mobile" -> WarpSlot.MOBILE
                    else -> return null
                }
                val endpoint = fields["endpoint"] ?: return null
                if (endpoint !in PersonalWarp.points) return null
                WarpProfile(slot, endpoint)
            }
        } catch (_: IOException) {
            null
        }
    }

    /** The caller owns the stream. Read one extra byte to distinguish truncation from EOF. */
    fun read(input: InputStream): WarpProfile? {
        val buffer = ByteArray(MAX_BYTES + 1)
        var size = 0
        return try {
            while (size < buffer.size) {
                val count = input.read(buffer, size, buffer.size - size)
                if (count < 0) return decode(buffer.decodeToString(0, size, throwOnInvalidSequence = true))
                if (count == 0) return null
                size += count
            }
            null
        } catch (_: IOException) {
            null
        }
    }
}
