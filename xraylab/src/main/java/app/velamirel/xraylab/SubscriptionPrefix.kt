package app.velamirel.xraylab

import java.io.ByteArrayOutputStream
import java.io.IOException

/** Only complete leading # lines are metadata. Never search inside the payload for another format. */
internal class SubscriptionPrefix {
    private val bom = byteArrayOf(0xef.toByte(), 0xbb.toByte(), 0xbf.toByte())
    private var bomIndex = 0
    private val comment = ByteArrayOutputStream()
    var reading = true
        private set
    var expiry: Long? = null
        private set

    /** Offset into this block, or -1 if the payload starts elsewhere. */
    fun find(bytes: ByteArray, count: Int = bytes.size): Int {
        if (!reading) return -1
        for (i in 0 until count) {
            if (bomIndex < bom.size) {
                if (bytes[i] == bom[bomIndex]) {
                    bomIndex++
                    continue
                }
                // EF also starts valid non-BOM code points. The normal UTF-8 reader checks them.
                if (bomIndex != 0) {
                    reading = false
                    return -1
                }
                bomIndex = bom.size
            }
            val c = bytes[i].toInt().toChar()
            if (comment.size() > 0) {
                if (c == '\n' || c == '\r') {
                    val line = comment.toByteArray().decodeToString(throwOnInvalidSequence = true)
                    expiry = inlineExpiry(line, expiry, line.length > Vless.MAX_LINK)
                    comment.reset()
                } else {
                    if (comment.size() >= 65536) throw IOException()
                    comment.write(bytes[i].toInt())
                }
            } else if (c == '#') {
                comment.write(c.code)
            } else if (c !in " \t\r\n") {
                reading = false
                return i
            }
        }
        return -1
    }
}

internal fun ByteArray.opensJson(index: Int) = index >= 0 && this[index].toInt().toChar() in "{["

internal fun ImportReport.withExpiry(value: Long?): ImportReport =
    if (value != null && (expiresAtSeconds == null || value < expiresAtSeconds)) copy(expiresAtSeconds = value)
    else this
