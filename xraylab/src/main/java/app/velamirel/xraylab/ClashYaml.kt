package app.velamirel.xraylab

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import com.google.gson.JsonPrimitive
import java.io.IOException
import org.snakeyaml.engine.v2.api.LoadSettings
import org.snakeyaml.engine.v2.api.lowlevel.Parse
import org.snakeyaml.engine.v2.events.AliasEvent
import org.snakeyaml.engine.v2.events.CollectionStartEvent
import org.snakeyaml.engine.v2.events.DocumentEndEvent
import org.snakeyaml.engine.v2.events.DocumentStartEvent
import org.snakeyaml.engine.v2.events.Event
import org.snakeyaml.engine.v2.events.MappingEndEvent
import org.snakeyaml.engine.v2.events.MappingStartEvent
import org.snakeyaml.engine.v2.events.NodeEvent
import org.snakeyaml.engine.v2.events.ScalarEvent
import org.snakeyaml.engine.v2.events.SequenceEndEvent
import org.snakeyaml.engine.v2.events.SequenceStartEvent
import org.snakeyaml.engine.v2.events.StreamEndEvent
import org.snakeyaml.engine.v2.events.StreamStartEvent
import org.snakeyaml.engine.v2.schema.FailsafeSchema

internal const val YAML_BYTES = 2 * 1024 * 1024
internal const val YAML_PREFIX = 4096
private val mappingKey = Regex("""(?:[A-Za-z0-9._-]{1,128}|"[^"]{1,128}"|'[^']{1,128}'):(?:\s.*)?""")

/** Detection only. Once recognized, a malformed mapping can never fall back to a list of links. */
internal fun looksLikeYaml(bytes: ByteArray, length: Int = bytes.size): Boolean {
    val text = bytes.decodeToString(0, minOf(length, YAML_PREFIX)).removePrefix("\uFEFF")
    val first = text.lineSequence().map { it.trim() }.firstOrNull { it.isNotEmpty() && !it.startsWith('#') }
        ?: return false
    return first == "---" || first.startsWith("--- ") || first.startsWith('%') || mappingKey.matches(first)
}

internal fun readClashYaml(bytes: ByteArray): ImportReport {
    if (bytes.size > YAML_BYTES) throw IOException()
    try {
        val text = bytes.decodeToString(throwOnInvalidSequence = true).removePrefix("\uFEFF")
        var expiry: Long? = null
        for (line in text.lineSequence()) {
            if (Thread.currentThread().isInterrupted || line.length > 65536) throw IOException()
            expiry = inlineExpiry(line, expiry, line.length > Vless.MAX_LINK)
        }
        val settings = LoadSettings.builder().setSchema(FailsafeSchema()).setUseMarks(true)
            .setAllowDuplicateKeys(false).setAllowRecursiveKeys(false).setMaxAliasesForCollections(0)
            .setCodePointLimit(YAML_BYTES).build()
        return ClashEvents(Parse(settings).parseString(text).iterator()).read(expiry)
    } catch (_: Exception) {
        // SnakeYAML exceptions may quote lines containing URLs or credentials.
        throw IOException("Invalid subscription YAML")
    }
}

/** Inspect events only. No object constructors, expansion, custom tags or external provider fetches. */
private class ClashEvents(private val events: Iterator<Event>) {
    private val output = StructuredProfiles(recordLimit = 8192)
    private var remaining = 200_000
    private var proxyBudget = 0

    private fun take(): Event {
        if (--remaining < 0 || Thread.currentThread().isInterrupted || !events.hasNext()) throw IOException()
        val event = events.next()
        if (event is AliasEvent || event is NodeEvent && event.anchor.isPresent ||
            event is CollectionStartEvent && event.tag.isPresent ||
            event is ScalarEvent && (event.tag.isPresent || event.value.length > 65536)
        ) throw IOException()
        return event
    }

    fun read(expiry: Long?): ImportReport {
        if (take() !is StreamStartEvent) throw IOException()
        val start = take() as? DocumentStartEvent ?: throw IOException()
        if (start.specVersion.isPresent || start.tags.isNotEmpty() || take() !is MappingStartEvent) throw IOException()
        fields { key, event ->
            when (key) {
                "proxies" -> {
                    if (event !is SequenceStartEvent) throw IOException()
                    while (true) {
                        val first = take()
                        if (first is SequenceEndEvent) break
                        proxyBudget = 512
                        val obj = value(first, 1, keep = true)
                        val result = if (obj is JsonObject) parseClashOutbound(obj)
                        else ParsedLine(null, ImportReason.MALFORMED)
                        output.accept(result, first.startMark.get().line + 1)
                    }
                }
                "outbounds" -> throw IOException()
                else -> value(event, 1, keep = false)
            }
        }
        if (take() !is DocumentEndEvent || take() !is StreamEndEvent || events.hasNext()) throw IOException()
        return output.report(json = false, clash = true, expiry = expiry)
    }

    private fun fields(consume: (String, Event) -> Unit) {
        val keys = hashSetOf<String>()
        while (true) {
            val event = take()
            if (event is MappingEndEvent) return
            val key = (event as? ScalarEvent)?.value ?: throw IOException()
            if (key.isEmpty() || key == "<<" || key.length > 256 || keys.size >= 256 || !keys.add(key)) {
                throw IOException()
            }
            consume(key, take())
        }
    }

    private fun value(event: Event, depth: Int, keep: Boolean): JsonElement {
        if (depth > 20 || keep && --proxyBudget < 0) throw IOException()
        return when (event) {
            is MappingStartEvent -> {
                val obj = if (keep) JsonObject() else null
                fields { key, child ->
                    val decoded = value(child, depth + 1, keep)
                    obj?.add(key, decoded)
                }
                obj ?: JsonNull.INSTANCE
            }
            is SequenceStartEvent -> {
                val list = if (keep) JsonArray() else null
                while (true) {
                    val next = take()
                    if (next is SequenceEndEvent) break
                    val decoded = value(next, depth + 1, keep)
                    list?.add(decoded)
                }
                list ?: JsonNull.INSTANCE
            }
            is ScalarEvent -> when {
                !keep -> JsonNull.INSTANCE
                event.value.length > Vless.MAX_LINK -> throw IOException()
                !event.isPlain -> JsonPrimitive(event.value)
                event.value.equals("true", true) -> JsonPrimitive(true)
                event.value.equals("false", true) -> JsonPrimitive(false)
                else -> JsonPrimitive(event.value)
            }
            else -> throw IOException()
        }
    }
}
