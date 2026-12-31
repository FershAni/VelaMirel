package app.velamirel.xraylab

import java.io.IOException
import java.io.InputStream
import java.net.URLDecoder
import java.nio.ByteBuffer
import java.nio.CharBuffer

private const val TXT_MAX_BYTES = 8 * 1024 * 1024
internal const val TXT_MAX_LINE = 8192
internal const val HAPP_ADD = "happ://add/"

/** Non-sensitive metadata only. Never keep a protected link, an installation ID or a device ID. */
internal data class HappNotices(
    val limited: Int = 0,
    val unknownVersion: Int = 0,
    val malformed: Int = 0,
    val expiresAtSeconds: Long? = null,
)

internal data class TxtImport(
    val profiles: List<Profile>,
    val sources: List<String>,
    val duplicates: Int,
    val skipped: Int,
    val happ: Int,
    val notices: HappNotices = HappNotices(),
) {
    override fun toString() = "TxtImport([redacted])"
}

/** Parse only the documented expiry field. Directives cannot rewrite a URL or trigger a request. */
internal fun inlineExpiry(line: CharSequence, previous: Long?, oversized: Boolean): Long? {
    val first = line.indexOfFirst { !it.isWhitespace() }
    if (first < 0 || line[first] != '#') return previous
    val trimmed = line.subSequence(first, line.length)
    if (!trimmed.startsWith("#subscription-userinfo:", ignoreCase = true)) return previous
    if (oversized) throw IOException()
    var earliest = previous
    for (field in trimmed.toString().substringAfter(':').split(';')) {
        if (!field.substringBefore('=').trim().equals("expire", ignoreCase = true)) continue
        val seconds = field.substringAfter('=', "").trim().toLongOrNull() ?: throw IOException()
        if (seconds !in 0L..Long.MAX_VALUE / 1000) throw IOException()
        if (seconds > 0 && (earliest == null || seconds < earliest)) earliest = seconds
    }
    return earliest
}

/** The fragment is normally a local label. Check device restrictions before dropping that label. */
private fun hasDeviceLimit(link: String): Boolean {
    val query = link.substringBefore('#').substringAfter('?', "")
    val label = link.substringAfter('#', "")
    return sequenceOf(query, label.substringAfter('?', label)).any { part ->
        part.splitToSequence('&').any { item ->
            val rawName = item.substringBefore('=')
            val name = if ('=' in item && '%' in rawName) URLDecoder.decode(rawName, "UTF-8") else rawName
            name.equals("installid", true) || name.equals("hwid", true)
        }
    }
}

/** Local preview only. Validate the entire file, including comments and lines past the quotas. */
internal fun readTxtImport(stream: InputStream, onSkipped: (ImportReason) -> Unit = {}): TxtImport = stream.use {
    val preview = TxtPreview(onSkipped)
    val decoder = Charsets.UTF_8.newDecoder()
    val bytes = ByteBuffer.allocate(8192)
    val chars = CharBuffer.allocate(bytes.capacity())
    var remaining = TXT_MAX_BYTES
    var first = true
    while (true) {
        if (Thread.currentThread().isInterrupted) throw IOException()
        // Probe at most one byte past the limit. Keep split UTF-8 sequences between reads.
        val count = stream.read(bytes.array(), bytes.position(), minOf(bytes.remaining(), remaining + 1))
        if (count == 0 || count > remaining) throw IOException()
        if (count > 0) {
            remaining -= count
            bytes.position(bytes.position() + count)
        }
        bytes.flip()
        chars.clear()
        val status = decoder.decode(bytes, chars, count < 0)
        if (status.isError) status.throwException()
        bytes.compact()
        for (i in 0 until chars.position()) {
            val c = chars[i]
            if (!first || c != '\uFEFF') preview.accept(c)
            first = false
        }
        if (count < 0) break
    }
    preview.finish()
}

internal class TxtPreview(private val onSkipped: (ImportReason) -> Unit) {
    private val profiles = linkedSetOf<Profile>()
    private val sources = linkedMapOf<String, String>()
    private val line = StringBuilder()
    private var oversized = false
    private var duplicates = 0
    private var skipped = 0
    private var happ = 0
    private var limited = 0
    private var unknownVersion = 0
    private var malformed = 0
    private var expiresAtSeconds: Long? = null

    fun accept(c: Char) {
        when {
            c == '\r' || c == '\n' -> {
                if (line.isNotEmpty()) consumeLine()
                line.setLength(0)
                oversized = false
            }
            line.isEmpty() && c.isWhitespace() -> return
            line.length == TXT_MAX_LINE -> oversized = true
            else -> line.append(c)
        }
    }

    fun finish(): TxtImport {
        accept('\n')
        val notices = HappNotices(limited, unknownVersion, malformed, expiresAtSeconds)
        // Local profiles share a persistent group with no provider refresh or per-file expiry.
        if (expiresAtSeconds != null) {
            return TxtImport(emptyList(), emptyList(), duplicates, skipped + profiles.size + sources.size, happ, notices)
        }
        return TxtImport(profiles.toList(), sources.values.toList(), duplicates, skipped, happ, notices)
    }

    private fun skip(reason: ImportReason) {
        skipped++
        onSkipped(reason)
    }

    private fun consumeLine() {
        if (line[0] == '#') {
            expiresAtSeconds = inlineExpiry(line, expiresAtSeconds, oversized)
            return
        }
        if (oversized) {
            skip(ImportReason.TOO_LONG)
            return
        }
        val raw = line.toString().trimEnd()
        val wrapped = raw.startsWith(HAPP_ADD, ignoreCase = true)
        val value = if (wrapped) raw.substring(HAPP_ADD.length) else openImportTarget(raw) ?: raw
        when {
            value.startsWith("happ://crypt", ignoreCase = true) -> protectedLink(value)
            value.startsWith("https://", ignoreCase = true) -> addSource(value, wrapped)
            isProfileLink(value) -> {
                val parsed = Vless.classifyLine(value)
                val profile = parsed.profile
                when {
                    profile == null -> skip(checkNotNull(parsed.reason))
                    profile in profiles -> duplicates++
                    profiles.size == Vless.MAX_PROFILES -> skip(ImportReason.LIMIT)
                    else -> profiles.add(profile)
                }
            }
            wrapped -> {
                malformed++
                skipped++
            }
            value.startsWith("http://", ignoreCase = true) -> skip(ImportReason.UNSAFE)
            else -> skip(Vless.classifyLine(value).reason ?: ImportReason.MALFORMED)
        }
    }

    private fun protectedLink(link: String) {
        val scheme = link.substringAfter("://").substringBefore('/').lowercase()
        val payload = link.substringAfter("://").substringAfter('/', "").substringBefore('#').substringBefore('?')
        when {
            payload.isBlank() || payload.any { it.isWhitespace() || it.isISOControl() } -> malformed++
            scheme == "crypt" || scheme == "crypto" || scheme == "crypt4" || scheme == "crypt5" -> {
                happ++
                return
            }
            else -> unknownVersion++
        }
        skipped++
    }

    private fun addSource(value: String, wrapped: Boolean) {
        try {
            if (hasDeviceLimit(value)) {
                limited++
                skipped++
                return
            }
            val source = FinderGithub.downloadAddress(SubscriptionHttp.source(value))
            val url = SubscriptionHttp.url(source)
            val key = url.toString()
            when {
                Vless.localName(url.host.trimEnd('.')) -> skip(ImportReason.UNSAFE)
                key in sources -> duplicates++
                sources.size == MAX_SOURCES -> skip(ImportReason.LIMIT)
                else -> sources[key] = source
            }
        } catch (_: IllegalArgumentException) {
            if (wrapped) {
                malformed++
                skipped++
            } else skip(ImportReason.UNSAFE)
        }
    }
}
