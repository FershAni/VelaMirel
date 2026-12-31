package app.velamirel.xraylab

import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.NotFoundException
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.multi.qrcode.detector.MultiDetector
import com.google.zxing.qrcode.decoder.Decoder
import java.io.IOException
import java.io.InputStream

internal const val QR_IMAGE_MAX_BYTES = 8 * 1024 * 1024

internal fun readQrImageBytes(stream: InputStream): ByteArray =
    stream.use { readDocumentBytes(it, QR_IMAGE_MAX_BYTES) }

// Refuse oversized rasters instead of downsampling, which could hide a second QR.
internal fun qrImageSizeAllowed(width: Int, height: Int): Boolean =
    width in 1..4096 && height in 1..4096 && width.toLong() * height <= 4L * 1024 * 1024

internal fun decodeQrDraft(width: Int, height: Int, pixels: IntArray): String? {
    if (!qrImageSizeAllowed(width, height) || pixels.size != width * height) return null
    val hints = mapOf(DecodeHintType.TRY_HARDER to true)
    val image = BinaryBitmap(HybridBinarizer(RGBLuminanceSource(width, height, pixels)))
    val codes = try {
        MultiDetector(image.blackMatrix).detectMulti(hints)
    } catch (_: NotFoundException) {
        return null
    }
    val decoder = Decoder()
    var text: String? = null
    for (candidate in codes) {
        if (Thread.currentThread().isInterrupted) throw IOException()
        val decoded = try {
            decoder.decode(candidate.bits, hints)
        } catch (_: ReaderException) {
            continue
        }
        // Do not assemble structured-append fragments or accept two readable symbols.
        if (text != null || decoded.hasStructuredAppend()) return null
        text = decoded.text ?: return null
    }
    val value = text?.takeIf { it.length <= MAX_PASTE && it.isNotBlank() } ?: return null
    // Pure recognition only. The existing explicit Preview and Import still own all writes/fetches.
    val recognized = try {
        readProfileDocument(value.byteInputStream()).batch
    } catch (_: IOException) {
        return null
    }
    return value.takeIf { recognized.sources.isNotEmpty() || recognized.profiles.isNotEmpty() }
}
