package app.velamirel.client.ui.screens

import androidx.annotation.StringRes
import app.velamirel.client.R
import app.velamirel.client.core.warpFailureLabel

@StringRes
internal fun connectionErrorLabel(raw: String): Int = when {
    raw == "port_busy" || raw.startsWith("bind_failed") -> R.string.err_port_busy
    listOf("registration", "enroll", "warp", "keystore", "masque").any { raw.contains(it, ignoreCase = true) } ->
        warpFailureLabel(raw)
    else -> R.string.err_engine_start
}
