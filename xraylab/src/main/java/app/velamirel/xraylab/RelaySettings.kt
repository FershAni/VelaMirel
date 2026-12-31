package app.velamirel.xraylab

import java.net.URLEncoder

private val vmessId = Regex("[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
private val vmessCiphers = setOf("auto", "aes-128-gcm", "chacha20-poly1305")

private fun authorityHost(name: String) = if (':' in name) "[$name]" else name

internal fun parseRelay(spec: RelaySpec): ParsedLine = try {
    validatedRelay(spec)
} catch (_: Exception) {
    // Neither URI exceptions nor a malformed credential may reach the import report.
    ParsedLine(null, ImportReason.MALFORMED)
}

private fun validatedRelay(spec: RelaySpec): ParsedLine {
    fun reject(reason: ImportReason = ImportReason.MALFORMED) = ParsedLine(null, reason)
    val protocol = spec.protocol.lowercase()
    if (protocol != "vmess" && protocol != "trojan") return reject(ImportReason.UNSUPPORTED_PROTOCOL)
    val vmess = protocol == "vmess"
    if (!vmess && !spec.tls) return reject(ImportReason.UNSAFE)
    if (spec.port !in 1..65535 || spec.host.isEmpty() || spec.credential.isBlank()) return reject()
    if (spec.credential.length > Vless.MAX_LINK) return reject(ImportReason.TOO_LONG)
    val credential = if (vmess) spec.credential.lowercase() else spec.credential
    if (credential.any { it.isISOControl() || it == '\uFFFD' }) return reject(ImportReason.UNSAFE)
    credential.encodeToByteArray(throwOnInvalidSequence = true)
    if (vmess && !vmessId.matches(credential)) return reject()
    val cipher = spec.cipher.lowercase()
    if (cipher !in vmessCiphers || !vmess && cipher != "auto") return reject(ImportReason.UNSUPPORTED_VALUE)

    val rawHost = spec.host.lowercase()
    Vless.addressIssue(rawHost, stored = false)?.let { return reject(it) }
    val host = if (':' in rawHost) Vless.canonicalIpv6(rawHost) else rawHost
    val network = when (spec.network.lowercase()) {
        "tcp", "raw" -> "tcp"
        "ws", "websocket" -> "ws"
        "grpc" -> "grpc"
        "xhttp", "splithttp" -> "xhttp"
        else -> return reject(ImportReason.UNSUPPORTED_TRANSPORT)
    }
    if (!spec.tls && (spec.sni.isNotEmpty() || spec.fingerprint.isNotEmpty() || spec.alpn.isNotEmpty())) {
        return reject(ImportReason.UNSUPPORTED_OPTION)
    }
    val name = spec.sni.lowercase()
    val sni = when {
        !spec.tls -> ""
        name.isEmpty() -> host
        Vless.validName(name) -> name
        ':' in host && ':' in name && isLiteral(name) && Vless.canonicalIpv6(name) == host -> host
        else -> return reject()
    }
    val fp = spec.fingerprint.lowercase()
    if (sni == "frommitm" || fp == "unsafe") return reject(ImportReason.UNSAFE)
    if (fp.isNotEmpty() && fp !in Vless.fingerprints ||
        spec.alpn.isNotEmpty() && !Vless.validAlpn(network, spec.alpn) ||
        fp == "android" && (network == "grpc" || spec.alpn.startsWith("h2"))
    ) return reject(ImportReason.UNSUPPORTED_VALUE)

    val http = network == "ws" || network == "xhttp"
    if (!http && spec.path.isNotEmpty() || network == "tcp" && spec.authority.isNotEmpty() ||
        network != "grpc" && spec.serviceName.isNotEmpty() ||
        network != "grpc" && network != "xhttp" && spec.mode.isNotEmpty()
    ) return reject(ImportReason.UNSUPPORTED_OPTION)
    val path = if (http) spec.path.ifEmpty { "/" } else ""
    if (http && !Vless.validHttpPath(network, path)) return reject(ImportReason.UNSUPPORTED_VALUE)
    if (network == "grpc" && !Vless.validGrpcService(spec.serviceName)) return reject(ImportReason.GRPC)
    val mode = when (network) {
        "grpc" -> spec.mode.ifEmpty { "gun" }.takeIf { it == "gun" || it == "multi" }
        "xhttp" -> spec.mode.ifEmpty { "auto" }.takeIf { it in setOf("auto", "packet-up", "stream-up", "stream-one") }
        else -> ""
    } ?: return reject(ImportReason.UNSUPPORTED_VALUE)
    // Resolve the implicit virtual host before the physical socket is pinned to an IP.
    val defaultHost = authorityHost(sni.ifEmpty { host })
    val authority = if (network == "tcp") "" else spec.authority.lowercase().ifEmpty { defaultHost }
    if (authority != defaultHost && !Vless.validAuthority(authority)) return reject(ImportReason.UNSUPPORTED_VALUE)
    val clean = spec.copy(
        protocol = protocol, host = host, credential = credential, cipher = cipher,
        network = network, sni = sni, fingerprint = fp, authority = authority, path = path, mode = mode,
    )
    return parsedProxy(host, spec.port, RelaySettings(clean))
}

private data class RelaySettings(private val spec: RelaySpec) : ProxySettings {
    override val security get() = spec.protocol
    override val network get() = spec.network
    override val usesTls get() = spec.tls
    private val transportSecurity get() = if (usesTls) "tls" else "none"

    override fun toString() = "RelaySettings([redacted])"

    private fun encode(value: String) = URLEncoder.encode(value, "UTF-8").replace("+", "%20")

    override fun link(host: String, port: Int) = buildString {
        append(security).append("://").append(encode(spec.credential)).append('@')
        append(authorityHost(host)).append(':').append(port)
        append("?type=").append(network).append("&security=").append(transportSecurity)
        if (security == "vmess") append("&encryption=").append(spec.cipher)
        if (usesTls) append("&sni=").append(encode(spec.sni))
        if (spec.fingerprint.isNotEmpty()) append("&fp=").append(spec.fingerprint)
        if (spec.alpn.isNotEmpty()) append("&alpn=").append(encode(spec.alpn))
        if (network == "grpc") {
            append("&authority=").append(encode(spec.authority))
            append("&serviceName=").append(encode(spec.serviceName))
        } else if (network != "tcp") {
            append("&host=").append(encode(spec.authority))
            append("&path=").append(encode(spec.path))
        }
        if (spec.mode.isNotEmpty()) append("&mode=").append(spec.mode)
    }

    override fun outbound(serverIp: String, port: Int): Map<String, Any> {
        val settings = mutableMapOf<String, Any>("address" to serverIp, "port" to port)
        if (security == "vmess") {
            settings["id"] = spec.credential
            settings["security"] = spec.cipher
        } else {
            settings["password"] = spec.credential
        }
        val stream = mutableMapOf<String, Any>("network" to network, "security" to transportSecurity)
        if (usesTls) {
            val identity = mutableMapOf<String, Any>("serverName" to spec.sni)
            if (spec.fingerprint.isNotEmpty()) identity["fingerprint"] = spec.fingerprint
            if (spec.alpn.isNotEmpty()) identity["alpn"] = spec.alpn.split(',')
            stream["tlsSettings"] = identity
        }
        if (network == "grpc") {
            stream["grpcSettings"] = mapOf(
                "authority" to spec.authority, "serviceName" to spec.serviceName, "multiMode" to (spec.mode == "multi"),
            )
            stream["sockopt"] = emptyMap<String, Any>()
        } else if (network != "tcp") {
            val http = mutableMapOf("host" to spec.authority, "path" to spec.path)
            if (network == "xhttp") http["mode"] = spec.mode
            stream["${network}Settings"] = http
        }
        return mapOf("protocol" to security, "settings" to settings, "streamSettings" to stream)
    }
}
