package app.velamirel.xraylab

import java.io.IOException
import java.io.InputStreamReader
import okio.Buffer
import okio.GzipSource
import okio.source

private const val PROFILE_LIMIT = 8 * 1024 * 1024
private const val LOCAL = 0
private const val REMOTE = 2

/**
 * Decode the ordinary sing-box ProfileContent envelope (v0/v1). The caller must pass the
 * returned bytes through the strict subscription JSON reader. No metadata leaves this function.
 */
internal fun readSingBoxProfile(bytes: ByteArray): ByteArray = try {
    require(bytes.size in 20..PROFILE_LIMIT && bytes[0].toInt() == 3)
    val version = bytes[1].toInt()
    require(version in 0..1)
    require(bytes[4].toInt() == 8 && (bytes[5].toInt() and 0xe0) == 0)
    val record = Buffer()
    // Read exactly one gzip member to EOF so Okio verifies CRC, size and trailing input.
    // The limit includes the name, path and schedule, even though we discard them.
    GzipSource(bytes.inputStream(2, bytes.size - 2).source()).use { source ->
        while (true) {
            if (Thread.currentThread().isInterrupted) throw IOException()
            val n = source.read(record, minOf(8192L, PROFILE_LIMIT + 1L - record.size))
            if (n == -1L) break
            require(n > 0 && record.size <= PROFILE_LIMIT)
        }
    }

    record.readProfileField() // Name
    val type = record.readInt()
    require(type in LOCAL..REMOTE)
    val config = record.readProfileField()
    if (type != LOCAL) record.readProfileField() // Cloud or remote path, never a new subscription.
    if (type == REMOTE || version == 0 && type != LOCAL) {
        require(record.readByte().toInt() in 0..1)
        if (version == 1) record.skip(4) // Update interval
        record.skip(8) // Last update
    }
    require(record.exhausted())
    if (config.isEmpty()) {
        require(type == REMOTE)
    } else {
        var index = if (config.size >= 3 && config[0] == 0xef.toByte() &&
            config[1] == 0xbb.toByte() && config[2] == 0xbf.toByte()
        ) 3 else 0
        while (index < config.size && config[index].toInt().toChar() in " \t\r\n") index++
        require(index < config.size && config[index].toInt().toChar() in "{[")
    }
    config
} catch (_: Exception) {
    throw IOException("Invalid sing-box profile")
}

private fun Buffer.readProfileField(): ByteArray {
    // A canonical unsigned varint within the record limit fits in four groups of seven bits.
    var length = 0
    for (shift in 0..21 step 7) {
        val group = readByte().toInt() and 0xff
        length = length or ((group and 0x7f) shl shift)
        if (group >= 128) continue
        require((shift == 0 || group != 0) && length <= size)
        val field = readByteArray(length.toLong())
        // Validate without allocating one large String for every field.
        InputStreamReader(field.inputStream(), Charsets.UTF_8.newDecoder()).use { reader ->
            val scratch = CharArray(4096)
            while (reader.read(scratch) >= 0) {
                if (Thread.currentThread().isInterrupted) throw IOException()
            }
        }
        return field
    }
    throw IOException()
}
