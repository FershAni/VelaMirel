package app.velamirel.xraylab

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.PushbackInputStream
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import kotlin.io.encoding.Base64

private const val BLOCK = 8192
private const val MAX_DOWNLOAD = 64L * 1024 * 1024
private const val MAX_WRAPPED_JSON = 8L * 1024 * 1024
internal const val MAX_SKIPPED_DETAILS = 256

internal fun parseSubscriptionReport(text: String): ImportReport {
    if (text.length > Vless.MAX_BYTES) throw IOException()
    val bytes = text.encodeToByteArray(throwOnInvalidSequence = true)
    if (bytes.size > Vless.MAX_BYTES) throw IOException()
    return readSubscriptionReport(bytes.inputStream(), bytes.size.toLong())
}

internal fun readSubscription(stream: InputStream, contentLength: Long): List<Profile> =
    readSubscriptionReport(stream, contentLength).profiles.ifEmpty { throw IOException() }

/**
 * Keep both possible interpretations of a Base64 prefix until the format is known.
 * A provider refresh validates the whole body even after the bounded catalog is full.
 * A local sample can stop at the profile limit and reports truncation explicitly.
 */
internal fun readSubscriptionReport(
    stream: InputStream,
    contentLength: Long,
    verifyRemainder: Boolean = false,
): ImportReport = stream.use {
    if (contentLength !in -1L..MAX_DOWNLOAD) throw IOException()
    val plain = LinkLines(verifyRemainder)
    var wrapped: WrappedList? = WrappedList(verifyRemainder)
    val block = ByteArray(BLOCK)
    val prefix = SubscriptionPrefix()
    var total = 0L
    while (true) {
        if (Thread.currentThread().isInterrupted) throw IOException()
        val remaining = MAX_DOWNLOAD - total
        // With no Content-Length, probe one byte for EOF at the exact limit.
        var count = if (total == contentLength) -1 else stream.read(block, 0, remaining.coerceIn(1L, BLOCK.toLong()).toInt())
        // A provider can fragment a YAML mapping key across arbitrary network reads.
        if (total == 0L && count > 0) {
            while (count < YAML_PREFIX && (contentLength < 0 || count < contentLength)) {
                if (Thread.currentThread().isInterrupted) throw IOException()
                val more = stream.read(block, count, YAML_PREFIX - count)
                if (more < 0) break
                if (more == 0) throw IOException()
                count += more
            }
        }
        val eof = count < 0
        if (eof && contentLength >= 0 && total != contentLength) throw IOException()
        if (!eof) total += count
        if (count == 0 || total > MAX_DOWNLOAD || contentLength >= 0 && total > contentLength) throw IOException()
        if (count > 0 && total == count.toLong() &&
            (block[0].toInt() == 3 || block[0].toInt() == 0x1f || looksLikeYaml(block, count))) {
            val envelope = PushbackInputStream(stream, BLOCK)
            envelope.unread(block, 0, count)
            val yaml = block[0].toInt() != 3 && block[0].toInt() != 0x1f
            val bytes = if (yaml) readDocumentBytes(envelope, YAML_BYTES) else readDocumentBytes(envelope)
            if (contentLength >= 0 && contentLength != bytes.size.toLong()) throw IOException()
            if (block[0].toInt() == 0x1f) {
                val data = bytes.unpackDocument()
                return readSubscriptionReport(data.inputStream(), data.size.toLong(), verifyRemainder)
            }
            if (yaml) return readClashYaml(bytes)
            val config = readSingBoxProfile(bytes)
            if (config.isEmpty()) throw IOException()
            val report = readJsonSubscription(config.inputStream(), config.size.toLong(), 0L, allowLinks = false)
            if (report.clash) throw IOException()
            return report
        }
        // Retain original line numbers for lists, even after many blank blocks. Once a JSON
        // opener is seen the entire document must validate, with no fallback to line scanning.
        val index = prefix.find(block, count)
        if (block.opensJson(index)) {
            val json = PushbackInputStream(stream, BLOCK)
            json.unread(block, index, count - index)
            return readJsonSubscription(json, contentLength, total - count + index).withExpiry(prefix.expiry)
        }
        val size = count.coerceAtLeast(0)
        plain.feed(block, size, eof)
        if (!prefix.reading && wrapped?.feed(block, index.coerceAtLeast(0), size, eof) == false) wrapped = null
        if (eof || !verifyRemainder && (plain.full || wrapped?.lines?.full == true)) break
    }
    if (prefix.reading) plain.report() else wrapped?.report()?.withExpiry(prefix.expiry) ?: plain.report()
}

/** Strict UTF-8 including ignored lines. A split code point needs at most three carry bytes. */
private class LinkLines(private val verifyRemainder: Boolean, blockSize: Int = BLOCK) {
    private val profiles = linkedSetOf<Profile>()
    val full get() = profiles.size == Vless.MAX_PROFILES
    val hasProfiles get() = profiles.isNotEmpty()
    private var overflowProven = false
    private val skipped = mutableListOf<SkippedLine>()
    private val counts = IntArray(ImportReason.entries.size)
    private var lineNumber = 1
    private var total = 0
    private var previousCr = false
    private val decoder = Charsets.UTF_8.newDecoder()
    private val bytes = ByteBuffer.allocate(blockSize + 3)
    private val chars = CharBuffer.allocate(blockSize + 3)
    private val line = StringBuilder(Vless.MAX_LINK)
    private var hasContent = false
    private var oversized = false
    private var first = true
    private var openVpn = false
    private var expiresAtSeconds: Long? = null

    fun report(): ImportReport {
        if (openVpn) throw IOException()
        return ImportReport(
            profiles.toList(), total, skipped.toList(),
            ImportReason.entries.associateWith { counts[it.ordinal] }.filterValues { it > 0 },
            truncated = if (verifyRemainder) overflowProven else full, expiresAtSeconds = expiresAtSeconds,
        )
    }

    fun feed(data: ByteArray, count: Int, eof: Boolean) {
        bytes.put(data, 0, count)
        bytes.flip()
        chars.clear()
        val status = decoder.decode(bytes, chars, eof)
        bytes.compact()
        val text = chars.array()
        for (i in 0 until chars.position()) {
            val c = text[i]
            if (first) {
                first = false
                if (c == '\uFEFF') continue
            }
            if (c == '\r' || c == '\n') {
                if (c != '\n' || !previousCr) finishLine()
                if (full && !verifyRemainder) return
                previousCr = c == '\r'
            } else {
                previousCr = false
                if (!hasContent && !c.isWhitespace()) hasContent = true
                // Only an outer profile wrapper gets the larger TXT allowance.
                // Vless.classifyLine still enforces MAX_LINK after unwrapping.
                if (!oversized) {
                    if (line.length == TXT_MAX_LINE ||
                        line.length == Vless.MAX_LINK && !hasProfileWrapper(line)
                    ) oversized = true else line.append(c)
                }
            }
        }
        if (status.isError) status.throwException()
        if (eof) finishLine()
    }

    private fun finishLine() {
        if (hasContent && !openVpn) {
            // Full verification classifies only through the first distinct omitted profile.
            // The rest of the response is still checked for encoding, expiry and format.
            val classify = !overflowProven && (!full || verifyRemainder)
            if (classify) total++
            expiresAtSeconds = inlineExpiry(line, expiresAtSeconds, oversized)
            if (isOpenVpnDirective(line)) {
                // A raw Base64 chunk could coincidentally spell a directive. Only reject
                // this interpretation, and fail if it is the one selected at EOF.
                openVpn = true
            } else if (classify) {
                if (oversized) {
                    skip(ImportReason.TOO_LONG)
                } else {
                    val parsed = classifyFeedLine(line.toString())
                    val profile = parsed.profile
                    when {
                        profile == null -> skip(checkNotNull(parsed.reason))
                        profile in profiles -> skip(ImportReason.DUPLICATE)
                        full -> {
                            overflowProven = true
                            skip(ImportReason.LIMIT)
                        }
                        else -> profiles.add(profile)
                    }
                }
            }
        }
        lineNumber++
        line.setLength(0)
        hasContent = false
        oversized = false
    }

    private fun skip(reason: ImportReason) {
        counts[reason.ordinal]++
        if (skipped.size < MAX_SKIPPED_DETAILS) skipped.add(SkippedLine(lineNumber, reason))
    }
}

private class WrappedList(verifyRemainder: Boolean) {
    val lines = LinkLines(verifyRemainder, BLOCK + YAML_PREFIX)
    private val prefix = SubscriptionPrefix()
    private var structured: ByteArrayOutputStream? = null
    private var yaml = false
    private var decodedBytes = 0L
    private val codec = Base64.Default.withPadding(Base64.PaddingOption.ABSENT_OPTIONAL)
    private val encoded = ByteArray(BLOCK + 8)
    private val decoded = ByteArray(BLOCK + YAML_PREFIX)
    private var buffered = 0
    private var used = 0
    private var standard = false
    private var urlSafe = false
    private var padding = 0

    fun report(): ImportReport {
        val body = structured ?: return lines.report()
        if (yaml) return readClashYaml(body.toByteArray())
        return readJsonSubscription(body.toByteArray().inputStream(), decodedBytes, decodedBytes - body.size())
            .withExpiry(prefix.expiry)
    }

    fun feed(bytes: ByteArray, offset: Int, count: Int, eof: Boolean): Boolean {
        var valid = true
        for (i in offset until count) {
            val c = bytes[i].toInt().toChar()
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') continue
            if (padding > 0 && c != '=') {
                valid = false
                break
            }
            when (c) {
                '+', '/' -> standard = true
                '-', '_' -> urlSafe = true
                '=' -> padding++
                in 'A'..'Z', in 'a'..'z', in '0'..'9' -> Unit
                else -> valid = false
            }
            if (!valid || standard && urlSafe || padding > 2) {
                valid = false
                break
            }
            encoded[used++] = when (c) {
                '-' -> '+'
                '_' -> '/'
                else -> c
            }.code.toByte()
        }
        // Carry only an incomplete quartet across reads. Padding terminates the alphabet.
        val ready = if (eof && valid) used else used / 4 * 4
        if (ready == 0 && !eof && valid) return true
        val size = try {
            buffered + codec.decodeIntoByteArray(encoded, decoded, destinationOffset = buffered, endIndex = ready)
        } catch (_: IllegalArgumentException) {
            if (structured != null || lines.hasProfiles) throw IOException()
            return false
        }
        encoded.copyInto(encoded, startIndex = ready, endIndex = used)
        used -= ready
        // Detection must see the same prefix even when metadata leaves just one quartet
        // in the first network read. Flush short and damaged envelopes before fallback.
        if (decodedBytes == 0L && valid && !eof && size < YAML_PREFIX) {
            buffered = size
            return true
        }
        buffered = 0
        val start = prefix.find(decoded, size).takeIf { decoded.opensJson(it) } ?: -1
        if (decodedBytes == 0L && start < 0 && looksLikeYaml(decoded, size)) yaml = true
        if (start >= 0 || yaml && structured == null) structured = ByteArrayOutputStream()
        decodedBytes += size
        val body = structured
        if (body != null) {
            // Count decoded BOM and whitespace too. A damaged wrapper cannot become a plain list.
            if (!valid || decodedBytes > MAX_WRAPPED_JSON || yaml && decodedBytes > YAML_BYTES) throw IOException()
            val from = start.coerceAtLeast(0)
            body.write(decoded, from, size - from)
        } else {
            // A valid wrapped profile can share a read with the first damaged character.
            // Examine the decoded prefix before allowing a fallback to plain text.
            try {
                lines.feed(decoded, size, eof || !valid)
            } catch (_: CharacterCodingException) {
                if (lines.hasProfiles) throw IOException()
                return false
            }
            if (!valid) {
                if (lines.hasProfiles) throw IOException()
                return false
            }
        }
        return true
    }
}
