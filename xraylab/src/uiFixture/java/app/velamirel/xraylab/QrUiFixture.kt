package app.velamirel.xraylab

import android.graphics.Bitmap
import androidx.activity.ComponentActivity
import androidx.lifecycle.ViewModelProvider
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import java.io.ByteArrayOutputStream

/** No device gallery, network or real subscription material. */
class QrUiFixture(owner: ComponentActivity) {
    private val vm = ViewModelProvider(owner)[XrayViewModel::class.java]
    val ready get() = vm.loaded
    val hasDraft get() = vm.draft.canRead
    val hasPreview get() = vm.pendingDocument != null

    fun draftIs(value: String) = vm.draft.text == value
    fun manualEdit(value: String) = vm.changeDraft(value)

    fun cyclePrimaryOwner() {
        check(XrayEngine.sessions.claimPrimary())
        XrayEngine.sessions.releasePrimary()
    }

    companion object {
        fun png(text: String): ByteArray {
            val edge = 300
            val qr = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, edge, edge)
            val pixels = IntArray(edge * edge) { i -> if (qr[i % edge, i / edge]) 0xff000000.toInt() else -1 }
            val bitmap = Bitmap.createBitmap(pixels, edge, edge, Bitmap.Config.ARGB_8888)
            return try {
                ByteArrayOutputStream().use { output ->
                    check(bitmap.compress(Bitmap.CompressFormat.PNG, 100, output))
                    output.toByteArray()
                }
            } finally {
                bitmap.recycle()
            }
        }
    }
}
