package app.velamirel.xraylab

/** Shared input to validation. Never retain the subscription object or log its fields. */
internal data class RelaySpec(
    val protocol: String,
    val host: String,
    val port: Int,
    val credential: String,
    val cipher: String = "auto",
    val tls: Boolean = protocol == "trojan",
    val network: String = "tcp",
    val sni: String = "",
    val fingerprint: String = "",
    val alpn: String = "",
    val authority: String = "",
    val path: String = "",
    val serviceName: String = "",
    val mode: String = "",
) {
    override fun toString() = "RelaySpec"
}
