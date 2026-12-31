package app.velamirel.xraylab

import android.content.ActivityNotFoundException
import android.content.ContentResolver
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible
import java.io.IOException

internal data class QrImportOwner(val xray: Long, val primary: Long)
internal data class QrDraftTicket(val draft: ImportDraft, val revision: Long, val owner: QrImportOwner)

internal data class QrImportAction(val available: Boolean, val pick: () -> Unit)

internal fun readQrImage(resolver: ContentResolver, uri: Uri): String? {
    if (uri.scheme != ContentResolver.SCHEME_CONTENT) return null
    val mime = resolver.getType(uri)
    if (mime != null && !mime.startsWith("image/", ignoreCase = true)) return null
    val stream = resolver.openInputStream(uri) ?: return null
    val encoded = readQrImageBytes(stream)
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeByteArray(encoded, 0, encoded.size, bounds)
    // Decode one static raster. Reject ambiguous/unsupported container types before allocating pixels.
    if (bounds.outMimeType !in setOf("image/png", "image/jpeg") ||
        !qrImageSizeAllowed(bounds.outWidth, bounds.outHeight)) return null
    val bitmap = BitmapFactory.decodeByteArray(encoded, 0, encoded.size,
        BitmapFactory.Options().apply { inScaled = false; inPreferredConfig = Bitmap.Config.ARGB_8888 })
        ?: return null
    return try {
        val width = bitmap.width
        val height = bitmap.height
        if (!qrImageSizeAllowed(width, height)) return null
        val pixels = IntArray(width * height)
        bitmap.getPixels(pixels, 0, width, 0, 0, width, height)
        decodeQrDraft(width, height, pixels)
    } finally {
        bitmap.recycle()
    }
}

/** Exists only on the import page. In-flight picker and decode results are not restored. */
@Composable
internal fun rememberQrImportAction(vm: XrayViewModel): QrImportAction {
    val resolver = LocalContext.current.contentResolver
    val scope = rememberCoroutineScope()
    var request by remember { mutableStateOf<QrDraftTicket?>(null) }
    var reading by remember { mutableStateOf(false) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        val ticket = request ?: return@rememberLauncherForActivityResult
        request = null
        if (uri == null || vm.qrDraftTicket() != ticket) return@rememberLauncherForActivityResult
        reading = true
        scope.launch {
            try {
                val text = runInterruptible(Dispatchers.IO) { readQrImage(resolver, uri) }
                vm.completeQrDraft(ticket, text)
            } catch (_: IOException) {
                vm.completeQrDraft(ticket, null)
            } catch (_: SecurityException) {
                vm.completeQrDraft(ticket, null)
            } catch (_: IllegalArgumentException) {
                vm.completeQrDraft(ticket, null)
            } finally {
                reading = false
            }
        }
    }
    return QrImportAction(request == null && !reading && vm.qrDraftTicket() != null) {
        if (request == null && !reading) vm.qrDraftTicket()?.let { ticket ->
            request = ticket
            try {
                launcher.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
            } catch (_: ActivityNotFoundException) {
                request = null
                vm.completeQrDraft(ticket, null)
            } catch (_: SecurityException) {
                request = null
                vm.completeQrDraft(ticket, null)
            }
        }
    }
}
