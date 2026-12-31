package app.velamirel.client.core

/** Unbracketed IP only. MASQUE always connects on port 443. Empty means automatic. */
internal object MasqueAddress {
    fun normalize(raw: String): String? {
        if (raw.isEmpty()) return ""
        val address = raw.trim()
        if (address.length !in 2..45 || address.any { it.isWhitespace() }) return null
        val (v4, v6) = MasqueConfigBuilder.sanitizeMasqueEndpoints(address)
        if (v4 != null) {
            // Reject non-decimal spelling before it reaches the native IP parser.
            return v4.takeIf { ip -> ip.split('.').all { it.toIntOrNull()?.toString() == it } }
        }
        return v6?.lowercase()
    }

    /** Only inherit the active address from pre-split settings. A saved AWG draft is not active. */
    fun inherited(preset: String?, custom: String?): String? {
        val endpoint = if (preset == "custom") custom else preset
        return endpoint?.takeIf { it.endsWith(":443") }?.let(::normalize)
    }
}
