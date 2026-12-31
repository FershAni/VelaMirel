package app.velamirel.client.ui.screens

import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import app.velamirel.client.R

/** Only explicit Paste taps reach this function. Do not resolve URIs or log clipboard data. */
internal fun Context.pasteEditorText(): String? {
    val text = try {
        val data = getSystemService(ClipboardManager::class.java)?.primaryClip
        if (data != null && data.itemCount > 0) data.getItemAt(0).text?.toString() else null
    } catch (_: RuntimeException) {
        null
    }
    if (text.isNullOrBlank()) {
        Toast.makeText(this, R.string.paste_unavailable, Toast.LENGTH_SHORT).show()
        return null
    }
    return text
}
