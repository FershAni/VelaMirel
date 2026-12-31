package app.velamirel.xraylab

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import java.io.ByteArrayInputStream
import java.io.IOException
import org.junit.Assert.*
import org.junit.Test

class QrImageDraftTest {
    private val source = "https://vela-qr-fixture.example/subscription"
    private val other = "vless://00000000-0000-4000-8000-000000000001@vela-qr-fixture.example:443?security=tls"

    private fun image(vararg codes: String): Pair<Int, IntArray> {
        val width = 300 * codes.size
        val pixels = IntArray(width * 300) { -1 }
        codes.forEachIndexed { index, text ->
            val code = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 300, 300)
            for (y in 0 until 300) for (x in 0 until 300) {
                if (code[x, y]) pixels[y * width + index * 300 + x] = 0xff000000.toInt()
            }
        }
        return width to pixels
    }

    @Test fun singleSupportedQrYieldsExactDraftText() {
        for (text in listOf(source, other)) {
            val (width, pixels) = image(text)
            assertEquals(text, decodeQrDraft(width, 300, pixels))
        }
    }

    @Test fun multipleBlankAndUnsupportedQrNeverProduceDraft() {
        for (codes in listOf(arrayOf(source, other), arrayOf(source, source),
            arrayOf(source, "unrelated text"), arrayOf("unrelated text"), arrayOf(" "))) {
            val (width, pixels) = image(*codes)
            assertNull(decodeQrDraft(width, 300, pixels))
        }
        assertNull(decodeQrDraft(300, 300, IntArray(90_000) { -1 }))
    }

    @Test fun malformedOrLargeRasterAndOversizeBytesAreRejected() {
        assertNull(decodeQrDraft(300, 300, IntArray(5)))
        assertNull(decodeQrDraft(Int.MAX_VALUE, Int.MAX_VALUE, IntArray(0)))
        assertThrows(IOException::class.java) {
            readQrImageBytes(ByteArrayInputStream(ByteArray(QR_IMAGE_MAX_BYTES + 1)))
        }
    }
}
