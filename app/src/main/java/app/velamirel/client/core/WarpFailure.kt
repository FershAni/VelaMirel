package app.velamirel.client.core

import androidx.annotation.StringRes
import app.velamirel.client.R

/** Collapse transport details to a fixed vocabulary. Native strings can contain private fields. */
internal fun warpFailureCode(raw: String?): String {
    val code = raw.orEmpty().lowercase().replace('_', ' ')
    return when {
        code == "warp storage read" -> "warp_storage_read"
        "keystore" in code || code == "warp storage save" -> "warp_storage_save"
        code == "warp engine load" -> "warp_engine_load"
        code == "masque inspect" -> "masque_inspect"
        "dns" in code || "unknownhost" in code || "resolve host" in code -> "warp_registration_dns"
        "timeout" in code || "timed out" in code || "deadline exceeded" in code -> "warp_registration_timeout"
        "network" in code || "unreachable" in code || "connect failed" in code -> "warp_registration_network"
        else -> "warp_registration_failed"
    }
}

@StringRes
internal fun warpFailureLabel(raw: String?): Int = when (warpFailureCode(raw)) {
    "warp_storage_read" -> R.string.warp_storage_read
    "warp_storage_save" -> R.string.warp_storage_failed
    "warp_engine_load" -> R.string.warp_engine_failed
    "masque_inspect" -> R.string.warp_inspect_failed
    "warp_registration_dns" -> R.string.warp_reg_dns
    "warp_registration_timeout" -> R.string.warp_reg_timeout
    "warp_registration_network" -> R.string.warp_reg_network
    else -> R.string.warp_reg_failed
}

@StringRes
internal fun warpStartFailureLabel(reason: String, registrationError: String?): Int = when (reason) {
    "missing_profile" -> R.string.awg_start_missing_profile
    "registration_failed" -> warpFailureLabel(registrationError)
    else -> R.string.awg_start_setup_failed
}
