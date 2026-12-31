package app.velamirel.xraylab

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import kotlin.io.encoding.Base64
import okio.GzipSource
import okio.buffer
import okio.source

internal const val MAX_PASTE = 8192
internal class ImportDraft private constructor(val text: String, val tooLong: Boolean) {
    constructor() : this("", false)
    val canRead get() = !tooLong && text.isNotBlank()

    companion object {
        fun from(value: String) = if (value.length > MAX_PASTE) ImportDraft("", true) else ImportDraft(value, false)
    }
}

private const val DOCUMENT_LIMIT = 8 * 1024 * 1024
internal enum class DocumentKind {
    TEXT, BASE64, JSON_LINKS, XRAY_JSON, SING_BOX_JSON, SING_BOX_BPF, CLASH, OPEN_VPN, HAPP, HAPP_CRYPT, UNKNOWN,
}

private val noEntries = TxtImport(emptyList(), emptyList(), 0, 0, 0)

internal class ProfileDocument(
    val kind: DocumentKind,
    val batch: TxtImport = noEntries,
    val report: ImportReport? = null,
    val openVpn: OpenVpnPreview? = null,
    val textReasons: Map<ImportReason, Int> = emptyMap(),
) {
    override fun toString() = "ProfileDocument(kind=$kind)"
}

/** The document provider is untrusted. Do not rely on MIME, reported size, mark, or available(). */
internal fun readDocumentBytes(stream: InputStream, limit: Int = DOCUMENT_LIMIT): ByteArray {
    val result = ByteArrayOutputStream()
    val chunk = ByteArray(8192)
    while (true) {
        if (Thread.currentThread().isInterrupted) throw IOException()
        val n = stream.read(chunk, 0, minOf(chunk.size, limit - result.size() + 1))
        if (n < 0) break
        if (n == 0 || result.size() + n > limit) throw IOException()
        result.write(chunk, 0, n)
    }
    return result.toByteArray()
}

/** A single complete gzip member with CRC and size verification, bounded on both sides. */
internal fun ByteArray.unpackDocument(): ByteArray {
    if (firstOrNull()?.toInt() != 0x1f) return this
    if (size < 18 || this[1] != 0x8b.toByte() || this[2].toInt() != 8 || this[3].toInt() and 0xe0 != 0) {
        throw IOException()
    }
    val data = GzipSource(inputStream().source()).buffer().use { readDocumentBytes(it.inputStream()) }
    if (data.isEmpty() || data[0].toInt() == 0x1f || data[0].toInt() == 3) throw IOException()
    return data
}

private fun ByteArray.startOfContent(): Int {
    var i = if (size >= 3 && this[0] == 0xef.toByte() && this[1] == 0xbb.toByte() &&
        this[2] == 0xbf.toByte()) 3 else 0
    while (i < size && this[i].toInt().toChar() in " \n\r\t") i++
    return i
}

/** At most one Base64 layer, only for local input. Inner URLs still require human confirmation. */
private fun decodeList(bytes: ByteArray, start: Int): ByteArray? {
    if (bytes.size - start < 8) return null
    var standard = false
    var url = false
    var length = 0
    for (i in start until bytes.size) {
        when (bytes[i].toInt().toChar()) {
            ' ', '\r', '\n', '\t' -> continue
            '+', '/' -> standard = true
            '-', '_' -> url = true
            in 'a'..'z', in 'A'..'Z', in '0'..'9', '=' -> Unit
            else -> return null
        }
        length++
    }
    if (standard && url) return null
    val data = ByteArray(length)
    var pos = 0
    for (i in start until bytes.size) if (bytes[i].toInt() > 32) data[pos++] = bytes[i]
    val codec = if (url) Base64.UrlSafe else Base64.Default
    return try {
        codec.withPadding(Base64.PaddingOption.ABSENT_OPTIONAL).decode(data)
    } catch (_: IllegalArgumentException) {
        null
    }
}

private fun jsonDocument(
    json: ByteArray, start: Int, expiry: Long? = null, bpf: Boolean = false,
): ProfileDocument {
    if (!json.opensJson(start)) throw IOException()
    var lines: TxtPreview? = null
    val reasons = mutableMapOf<ImportReason, Int>()
    val report = readJsonSubscription(json.inputStream(start, json.size - start), json.size.toLong(), start.toLong(), !bpf) { line ->
        val preview = lines ?: TxtPreview { reasons[it] = (reasons[it] ?: 0) + 1 }.also { lines = it }
        line.forEach(preview::accept)
        preview.accept('\n')
    }
    lines?.let { return ProfileDocument(DocumentKind.JSON_LINKS, it.finish(), textReasons = reasons).withExpiry(expiry) }
    if (bpf && report.clash) throw IOException()
    return structuredDocument(report.withExpiry(expiry), bpf)
}

// An expiring source cannot be copied to a permanent local group without a refresh address.
private fun ProfileDocument.withExpiry(value: Long?): ProfileDocument {
    if (value == null) return this
    val existing = batch.notices.expiresAtSeconds
    if (existing != null && existing <= value) return this
    val empty = batch.copy(
        profiles = emptyList(), sources = emptyList(),
        skipped = batch.skipped + batch.profiles.size + batch.sources.size,
        notices = batch.notices.copy(expiresAtSeconds = value),
    )
    return ProfileDocument(kind, empty, textReasons = textReasons)
}

private fun structuredDocument(report: ImportReport, bpf: Boolean = false): ProfileDocument {
    val kind = when {
        bpf -> DocumentKind.SING_BOX_BPF
        report.clash -> DocumentKind.CLASH
        report.total == 0 -> DocumentKind.UNKNOWN
        report.singBox -> DocumentKind.SING_BOX_JSON
        else -> DocumentKind.XRAY_JSON
    }
    val duplicates = report.counts[ImportReason.DUPLICATE] ?: 0
    val expiry = report.expiresAtSeconds
    if (expiry != null) {
        return ProfileDocument(kind, noEntries.copy(skipped = report.total, notices = HappNotices(expiresAtSeconds = expiry)))
    }
    return ProfileDocument(
        kind, TxtImport(report.profiles, emptyList(), duplicates, report.counts.values.sum() - duplicates, 0),
        report.copy(profiles = emptyList()),
    )
}

/** Inspect before import. Never follow URLs from VPN config fields or from a remotely fetched list. */
internal fun readProfileDocument(stream: InputStream, extension: String = ""): ProfileDocument {
    val raw = stream.use { readDocumentBytes(it) }.unpackDocument()
    val hint = extension.lowercase().removePrefix(".")
    if (hint == "ovpn") {
        val info = inspectOpenVpn(raw, explicit = true) ?: throw IOException()
        return ProfileDocument(DocumentKind.OPEN_VPN, openVpn = info)
    }
    if (hint == "bpf" || raw.firstOrNull()?.toInt() == 3) {
        val config = readSingBoxProfile(raw)
        if (config.isEmpty()) return ProfileDocument(DocumentKind.SING_BOX_BPF)
        return jsonDocument(config, config.startOfContent(), bpf = true)
    }
    val prefix = SubscriptionPrefix()
    val content = prefix.find(raw)
    if (raw.opensJson(content)) return jsonDocument(raw, content, prefix.expiry)
    val decoded = if (content >= 0) decodeList(raw, content) else null
    val bytes = decoded ?: raw
    if (decoded != null) {
        val inner = SubscriptionPrefix()
        val index = inner.find(decoded)
        if (decoded.opensJson(index)) {
            return jsonDocument(decoded, index, listOfNotNull(prefix.expiry, inner.expiry).minOrNull())
        }
    }
    if (hint == "json") throw IOException()
    if (bytes.any { it.toInt() == 0 }) throw IOException()
    if (hint == "yaml" || hint == "yml" || looksLikeYaml(bytes)) return structuredDocument(readClashYaml(bytes).withExpiry(prefix.expiry))
    inspectOpenVpn(bytes, explicit = false)?.let {
        return ProfileDocument(DocumentKind.OPEN_VPN, openVpn = it)
    }
    val reasons = mutableMapOf<ImportReason, Int>()
    val batch = readTxtImport(bytes.inputStream()) { reason -> reasons[reason] = (reasons[reason] ?: 0) + 1 }
    val start = bytes.startOfContent()
    val kind = when {
        batch.profiles.isEmpty() && batch.sources.isEmpty() -> when {
            batch.happ > 0 -> DocumentKind.HAPP_CRYPT
            batch.notices != HappNotices() -> DocumentKind.HAPP
            else -> DocumentKind.UNKNOWN
        }
        decoded != null -> DocumentKind.BASE64
        bytes.decodeToString(start, minOf(start + 11, bytes.size))
            .equals("happ://add/", ignoreCase = true) -> DocumentKind.HAPP
        else -> DocumentKind.TEXT
    }
    return ProfileDocument(kind, batch, textReasons = reasons).withExpiry(prefix.expiry)
}
