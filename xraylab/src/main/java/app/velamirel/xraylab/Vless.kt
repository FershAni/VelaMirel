package app.velamirel.xraylab

import com.google.gson.Gson
import com.google.gson.JsonParser
import okhttp3.HttpUrl
import java.io.IOException
import java.net.InetAddress
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import kotlin.io.encoding.Base64

internal enum class ImportReason {
    MALFORMED, UNSUPPORTED_TRANSPORT, UNSUPPORTED_OPTION, UNSUPPORTED_VALUE,
    UNSAFE, DUPLICATE, TOO_LONG, UNSUPPORTED_PROTOCOL, COMMENT, GRPC, PACKET_ENCODING, LIMIT,
    DIRECT_OUTBOUND, BLOCK_OUTBOUND, DNS_OUTBOUND, FINAL_MASK, MASK_INVALID, MASK_UNKNOWN,
    MASK_HANDLER, MASK_TRANSPORT, MASK_SETTINGS, SS_PLUGIN, SS_METHOD, HYSTERIA2_INSECURE, HYSTERIA2_OBFS,
    SS_LOOPBACK, SS_LOCAL, SS_RESERVED, SS_CREDENTIAL, SS_NUMERIC, MASK_DELAY,
    HAPP_LIMITED, HAPP_VERSION, HAPP_MALFORMED,
    VMESS, TROJAN, SHADOWSOCKS, HYSTERIA, HYSTERIA2, TUIC, WIREGUARD, SOCKS, HTTP_PROXY,
    ANYTLS, MIERU, NAIVE, SELECTOR, LOOPBACK,
    SS_LABEL_ONLY, SS_NUMBER_FIELD,
}

// Untrusted scheme names and JSON values never become user-visible labels.
internal fun unsupportedProtocolReason(name: String, fromLink: Boolean = false): ImportReason = when (name.lowercase()) {
    "vmess" -> ImportReason.VMESS
    "trojan" -> ImportReason.TROJAN
    "ss", "shadowsocks" -> ImportReason.SHADOWSOCKS
    "hy", "hysteria" -> ImportReason.HYSTERIA
    "hy2", "hysteria2" -> ImportReason.HYSTERIA2
    "tuic" -> ImportReason.TUIC
    "wireguard", "wg" -> ImportReason.WIREGUARD
    "socks", "socks4", "socks5" -> ImportReason.SOCKS
    // A nested subscription URL is not evidence of an HTTP proxy.
    "http", "https" -> if (fromLink) ImportReason.UNSUPPORTED_PROTOCOL else ImportReason.HTTP_PROXY
    "anytls" -> ImportReason.ANYTLS
    "mieru" -> ImportReason.MIERU
    "naive", "naive+https", "naive+quic" -> ImportReason.NAIVE
    "direct", "freedom" -> ImportReason.DIRECT_OUTBOUND
    "block", "blackhole" -> ImportReason.BLOCK_OUTBOUND
    "dns" -> ImportReason.DNS_OUTBOUND
    "selector", "urltest" -> ImportReason.SELECTOR
    "loopback" -> ImportReason.LOOPBACK
    else -> ImportReason.UNSUPPORTED_PROTOCOL
}

internal data class ParsedLine(val profile: Profile?, val reason: ImportReason?)

/** Untrusted subscription content is never interpreted as an Xray configuration. */
object Vless {
    internal const val MAX_BYTES = 1_048_576
    internal const val MAX_LINK = 4096
    internal const val MAX_PROFILES = 256
    private val uuid = Regex("[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
    private val label = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
    private val localSuffixes = setOf("localhost", "local", "internal", "lan", "localdomain", "home")
    private val shortId = Regex("(?:[0-9a-f]{2}){0,8}")
    private val scheme = Regex("[a-zA-Z][a-zA-Z0-9+.-]*://")
    internal val fingerprints = setOf(
        "chrome", "firefox", "safari", "ios", "android", "edge", "qq", "random", "randomized",
    )
    private val flows = setOf("", "xtls-rprx-vision", "xtls-rprx-vision-udp443")
    private val xhttpModes = setOf("auto", "packet-up", "stream-up", "stream-one")
    // The pinned VLESS outbound has no packetEncoding setting. Its conditional
    // use of XUDP is not equivalent to a subscription requiring a specific encoding.
    private val options = setOf(
        "type", "security", "sni", "fp", "flow", "encryption", "headerType", "allowInsecure",
        "pbk", "sid", "spx", "alpn", "host", "path", "mode", "serviceName", "authority",
    )
    // Accept the corresponding explicit configuration spellings on input only.
    // Canonicalize before checking for duplicate fields, including escaped names.
    private fun canonicalOption(key: String) = when (key) {
        "network" -> "type"
        "serverName" -> "sni"
        "fingerprint" -> "fp"
        "publicKey" -> "pbk"
        "shortId" -> "sid"
        "spiderX" -> "spx"
        "insecure" -> "allowInsecure"
        else -> key
    }

    // VLESS 4.4.3–4.4.4 permit explicit empty TLS fields. In the pinned core
    // these equal omission. Never drop an ECH, certificate pin or name override.
    private val optionalTlsFields = setOf("ech", "pcs", "vcn")

    fun parse(text: String): List<Profile> = try {
        parseSubscriptionReport(text).profiles
    } catch (_: IOException) {
        emptyList()
    }

    internal fun compact(profiles: List<Profile>): String {
        require(profiles.size in 1..MAX_PROFILES)
        val content = profiles.joinToString("\n") { it.subscriptionLink() }
        require(content.encodeToByteArray().size <= MAX_BYTES)
        return content
    }

    internal fun parseLine(raw: String): Profile? = classifyLine(raw).profile

    /** Existing authenticated v1/v2 snapshots may contain names accepted before the import filter.
     * The connection path still verifies every resolved address on the physical network. */
    internal fun parseStoredLine(raw: String): Profile? = classify(raw, stored = true).profile

    internal fun localName(host: String) = ':' !in host && (
        '.' !in host || host == "home.arpa" || host.endsWith(".home.arpa") ||
            host.substringAfterLast('.') in localSuffixes
    )

    private fun reject(reason: ImportReason) = ParsedLine(null, reason)

    internal fun classifyLine(raw: String): ParsedLine = classify(raw, stored = false)

    private fun classify(raw: String, stored: Boolean): ParsedLine {
        if (raw.length > MAX_LINK) return reject(ImportReason.TOO_LONG)
        val link = raw.trim()
        if (link.startsWith('#')) return reject(ImportReason.COMMENT)
        if (!scheme.matchesAt(link, 0)) return reject(ImportReason.MALFORMED)
        val body = link.substringBefore('#')
        // URI syntax exceptions can include the entire source, including credentials.
        return try {
            when (val name = body.substringBefore(':').lowercase()) {
                "vless" -> parseOne(body, stored)
                "vmess", "trojan" -> parseRelayLink(body)
                "ss", "shadowsocks" -> parseShadowsocksLink(body, hasLabel = link.length > body.length + 1)
                "hysteria2", "hy2" -> parseHysteriaLink(body)
                else -> reject(unsupportedProtocolReason(name, fromLink = true))
            }
        } catch (_: Exception) {
            reject(ImportReason.MALFORMED)
        }
    }

    internal fun validName(name: String) = name.length in 1..253 && name.split('.').all(label::matches)

    internal fun validAuthority(value: String): Boolean {
        if (value.isEmpty()) return true
        if (!validName(value.substringBefore(':'))) return false
        if (':' !in value) return true
        val port = value.substringAfter(':')
        return port.length in 1..5 && port.first() != '0' && port.all { it in '0'..'9' } && port.toInt() <= 65535
    }

    internal fun addressIssue(host: String, stored: Boolean): ImportReason? {
        if ('%' in host || (':' !in host && !validName(host))) return ImportReason.MALFORMED
        if (!stored && localName(host)) return ImportReason.UNSAFE
        // Never resolve DNS names during import. Only pass URI-validated IPv6 or
        // canonical dotted-decimal IPv4 to the address parser.
        if (':' in host || host.all { it in '0'..'9' || it == '.' }) {
            if (!isLiteral(host) || !SubscriptionHttp.external(InetAddress.getByName(host))) {
                return ImportReason.UNSAFE
            }
        }
        return null
    }

    internal fun canonicalIpv6(value: String) = HttpUrl.Builder().scheme("https").host(value).build().host

    private fun parseOne(link: String, stored: Boolean): ParsedLine {
        val uri = URI(link)
        val id = uri.rawUserInfo?.lowercase() ?: return reject(ImportReason.MALFORMED)
        if (!uuid.matches(id) || uri.port !in 1..65535 || uri.rawPath !in listOf("", "/")) {
            return reject(ImportReason.MALFORMED)
        }
        val host = uri.host?.removeSurrounding("[", "]")?.lowercase() ?: return reject(ImportReason.MALFORMED)
        addressIssue(host, stored)?.let { return reject(it) }
        val params = mutableMapOf<String, String>()
        val query = uri.rawQuery ?: return reject(ImportReason.MALFORMED)
        for (pair in query.splitToSequence('&')) {
            val key = canonicalOption(URLDecoder.decode(pair.substringBefore('='), "UTF-8"))
            if (key == "fm" && (key in params || '=' !in pair)) return reject(ImportReason.MASK_INVALID)
            if (key.isEmpty() || key in params || '=' !in pair) return reject(ImportReason.MALFORMED)
            val value = URLDecoder.decode(pair.substringAfter('='), "UTF-8")
            // Only fm is consumed as strict JSON before any value can reach a Profile.
            if (value.any { it.isISOControl() && !(key == "fm" && it in "\r\n\t") }) {
                return reject(ImportReason.UNSAFE)
            }
            params[key] = value
        }
        val network = when (params["type"]?.lowercase()) {
            null, "tcp", "raw" -> "tcp"
            "ws", "websocket" -> "ws"
            "xhttp", "splithttp" -> "xhttp"
            "grpc" -> "grpc"
            else -> return reject(ImportReason.UNSUPPORTED_TRANSPORT)
        }
        val security = params["security"]?.lowercase() ?: return reject(ImportReason.MALFORMED)
        if (security == "none" || params["allowInsecure"]?.lowercase() in listOf("true", "1")) {
            return reject(ImportReason.UNSAFE)
        }
        if (security != "tls" && security != "reality") return reject(ImportReason.UNSUPPORTED_VALUE)
        if (network == "ws" && security != "tls") return reject(ImportReason.UNSUPPORTED_TRANSPORT)
        if ("packetEncoding" in params) return reject(ImportReason.PACKET_ENCODING)
        val mask = params.remove("fm")?.let { parseFinalMask(it, network) }
        mask?.reason?.let { return reject(it) }
        if (security == "tls") for (field in optionalTlsFields) {
            if (params[field] == "") params.remove(field)
        }
        if (params.keys.any { it !in options } ||
            security == "tls" && ("pbk" in params || "sid" in params || "spx" in params) ||
            security == "reality" && "alpn" in params ||
            network != "ws" && network != "xhttp" && ("host" in params || "path" in params) ||
            network != "grpc" && ("serviceName" in params || "authority" in params) ||
            network != "xhttp" && network != "grpc" && "mode" in params
        ) return reject(ImportReason.UNSUPPORTED_OPTION)
        if (params["allowInsecure"]?.lowercase() !in listOf(null, "false", "0") ||
            params.getOrDefault("headerType", "none") != "none" ||
            params.getOrDefault("encryption", "none") != "none"
        ) return reject(ImportReason.UNSUPPORTED_VALUE)
        val flow = params["flow"].orEmpty()
        if (flow !in flows || flow.isNotEmpty() && network != "tcp") return reject(ImportReason.UNSUPPORTED_VALUE)
        // Compare IPv6 identities by address, without resolving names or changing an explicit DNS SNI.
        val address = if (':' in host) canonicalIpv6(host) else host
        val requested = params["sni"]?.lowercase() ?: if (security == "tls") host else return reject(ImportReason.MALFORMED)
        val sni = when {
            validName(requested) -> requested
            security == "tls" && ':' in host && ':' in requested &&
                (requested == host || isLiteral(requested) && canonicalIpv6(requested) == address) -> address
            else -> return reject(ImportReason.MALFORMED)
        }
        // Keep TLS on the core's default and supply REALITY's required default explicitly.
        val fp = params["fp"]?.lowercase()?.takeIf { it.isNotEmpty() } ?: if (security == "reality") "chrome" else null
        if (fp == "unsafe" || sni == "frommitm") return reject(ImportReason.UNSAFE)
        if (fp != null && fp !in fingerprints) return reject(ImportReason.UNSUPPORTED_VALUE)
        val alpn = params["alpn"]
        if (alpn != null && !validAlpn(network, alpn)) return reject(ImportReason.UNSUPPORTED_VALUE)
        // The pinned Android uTLS preset stops at TLS 1.2 and has no HTTP/2 ALPN.
        if (fp == "android" && (security == "reality" || flow.isNotEmpty() || network == "grpc" || alpn?.startsWith("h2") == true)) {
            return reject(ImportReason.UNSUPPORTED_VALUE)
        }
        val pbk = params["pbk"]
        val sid = params["sid"].orEmpty().lowercase()
        val spiderX = params["spx"].orEmpty().ifEmpty { "/" }
        if (security == "reality") {
            if (pbk == null || pbk.length != 43 || !shortId.matches(sid)) return reject(ImportReason.MALFORMED)
            val codec = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT)
            val bytes = codec.decode(pbk)
            if (bytes.size != 32 || bytes.all { it == 0.toByte() } || codec.encode(bytes) != pbk) {
                return reject(ImportReason.MALFORMED)
            }
            // Xray interprets query parameters in spiderX as limits for padding, retries and concurrency.
            if (!validPath(spiderX)) return reject(ImportReason.UNSUPPORTED_VALUE)
        }
        val grpc = network == "grpc"
        val httpHost = params[if (grpc) "authority" else "host"]?.lowercase().orEmpty()
        val path = params["path"].orEmpty().ifEmpty { "/" }
        val serviceName = params["serviceName"].orEmpty()
        val mode = if (grpc) params["mode"] ?: "gun" else params["mode"].orEmpty().ifEmpty { "auto" }
        if (!validAuthority(httpHost) || !validHttpPath(network, path)) {
            return reject(ImportReason.UNSUPPORTED_VALUE)
        }
        if (grpc) {
            // The core supports an explicitly empty service. Never infer one for a missing field.
            if ("serviceName" !in params || !validGrpcService(serviceName)) return reject(ImportReason.GRPC)
            if (mode != "gun" && mode != "multi") return reject(ImportReason.UNSUPPORTED_VALUE)
        } else if (mode !in xhttpModes) return reject(ImportReason.UNSUPPORTED_VALUE)
        val profile = Profile(
            address, uri.port, security, id, sni, fp, flow, pbk, sid,
            network, alpn, spiderX, httpHost, path, mode, serviceName, finalMask = mask?.json,
            slowFirstWrite = mask?.slowFirstWrite == true,
        )
        // Escaping paths can expand the canonical line. Reserve a newline per profile
        // so every accepted set of 256 profiles fits the 1 MiB encrypted snapshot.
        if (profile.subscriptionLink().length >= MAX_LINK) {
            // Expanding a single compressed zero can add a byte to an old, full-length link.
            if (stored && address.length > host.length) {
                val old = profile.copy(host = host, sni = if (sni == address) host else sni)
                if (old.subscriptionLink().length < MAX_LINK) return ParsedLine(old, null)
            }
            return reject(ImportReason.TOO_LONG)
        }
        return ParsedLine(profile, null)
    }

    private fun validPath(value: String): Boolean =
        value.startsWith('/') && "//" !in value && value.split('/').none { it == "." || it == ".." } &&
            value.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it in "/-._~" }

    // Xray distinguishes a simple service name from a custom /service/method path.
    internal fun validGrpcService(name: String): Boolean = when {
        name.startsWith('/') -> name.lastIndexOf('/') > 1 && !name.endsWith('/') && validPath(name)
        name.isEmpty() -> true
        else -> '/' !in name && validPath("/$name")
    }

    internal fun validHttpPath(network: String, path: String): Boolean {
        if (!validPath(path.substringBefore('?'))) return false
        if ('?' !in path) return true
        // Xray converts WebSocket early data to uint32. Accept one bounded decimal only.
        if (network != "ws" || !path.substringAfter('?').startsWith("ed=")) return false
        val size = path.substringAfter("?ed=")
        return size.length in 1..4 && size.all { it in '0'..'9' } && size.toInt() in 1..4096
    }

    internal fun validAlpn(network: String, alpn: String): Boolean = when (alpn) {
        "http/1.1" -> network != "xhttp" && network != "grpc"
        "h2", "h2,http/1.1" -> network != "ws"
        else -> false
    }
}

@ConsistentCopyVisibility
data class Profile internal constructor(
    val host: String,
    val port: Int,
    val security: String,
    private val id: String,
    private val sni: String,
    private val fingerprint: String?,
    private val flow: String,
    private val pbk: String?,
    private val sid: String,
    val network: String = "tcp",
    private val alpn: String? = null,
    private val spiderX: String = "/",
    private val httpHost: String = "",
    private val path: String = "/",
    private val mode: String = "auto",
    private val serviceName: String = "",
    private val finalMask: String? = null,
    private val proxy: ProxySettings? = null,
    internal val slowFirstWrite: Boolean = false,
) {
    internal val usesRelayTls: Boolean get() = proxy?.usesTls == true
    internal val hasFinalMask: Boolean get() = finalMask != null || proxy?.hasFinalMask == true

    internal val hasDormantQuic = finalMask?.let { JsonParser.parseString(it).asJsonObject.has("quicParams") } == true

    override fun toString() = "Profile([redacted])"

    /** Only validated ASCII fields enter the encrypted snapshot. Never retain display labels. */
    internal fun subscriptionLink(): String = proxy?.link(host, port) ?: buildString {
        append("vless://").append(id).append('@')
        append(if (':' in host) "[$host]" else host)
        append(':').append(port).append("?security=").append(security)
        if (security == "reality" || sni != host) append("&sni=").append(sni)
        if (fingerprint != null) append("&fp=").append(fingerprint)
        if (flow.isNotEmpty()) append("&flow=").append(flow)
        if (pbk != null) append("&pbk=").append(pbk)
        if (sid.isNotEmpty()) append("&sid=").append(sid)
        if (alpn != null) append("&alpn=").append(URLEncoder.encode(alpn, "UTF-8"))
        if (spiderX != "/") append("&spx=").append(URLEncoder.encode(spiderX, "UTF-8"))
        if (network != "tcp") append("&type=").append(network)
        if (httpHost.isNotEmpty()) {
            append(if (network == "grpc") "&authority=" else "&host=").append(URLEncoder.encode(httpHost, "UTF-8"))
        }
        if (network == "grpc") append("&serviceName=").append(URLEncoder.encode(serviceName, "UTF-8"))
        if (path != "/") append("&path=").append(URLEncoder.encode(path, "UTF-8"))
        if (mode != "auto" && mode != "gun") append("&mode=").append(mode)
        if (finalMask != null) append("&fm=").append(URLEncoder.encode(finalMask, "UTF-8"))
    }

    /** Pin a physical network's resolved address without changing the TLS identity. */
    fun config(serverIp: String): String {
        require(isLiteral(serverIp))
        val outbound = proxy?.outbound(serverIp, port) ?: vlessOutbound(serverIp)
        return Gson().toJson(mapOf(
            "log" to mapOf("loglevel" to "none", "access" to "none", "error" to "none"),
            "inbounds" to emptyList<Any>(), "outbounds" to listOf(outbound),
        ))
    }

    private fun vlessOutbound(serverIp: String): Map<String, Any> {
        val identity = mutableMapOf<String, Any>("serverName" to sni)
        if (fingerprint != null) identity["fingerprint"] = fingerprint
        if (alpn != null) identity["alpn"] = alpn.split(',')
        if (security == "reality") {
            identity["password"] = requireNotNull(pbk)
            identity["shortId"] = sid
            identity["spiderX"] = spiderX
        }
        val stream = mutableMapOf<String, Any>("network" to network, "security" to security, "${security}Settings" to identity)
        if (network == "grpc") {
            val grpc = mutableMapOf<String, Any>("serviceName" to serviceName, "multiMode" to (mode == "multi"))
            if (httpHost.isNotEmpty()) grpc["authority"] = httpHost
            stream["grpcSettings"] = grpc
            // The native dialer uses the resulting socket configuration identity to reject stale reconnects.
            // No socket options supplied by the subscription are ever accepted.
            stream["sockopt"] = emptyMap<String, Any>()
        } else if (network != "tcp") {
            val transport = mutableMapOf("path" to path)
            if (httpHost.isNotEmpty()) transport["host"] = httpHost
            if (network == "xhttp") transport["mode"] = mode
            stream["${network}Settings"] = transport
        }
        // Only a canonical, validated mask from parseFinalMask may reach the transport.
        if (finalMask != null) stream["finalmask"] = JsonParser.parseString(finalMask)
        return mapOf(
            "protocol" to "vless",
            "settings" to mapOf("address" to serverIp, "port" to port, "id" to id, "encryption" to "none", "flow" to flow),
            "streamSettings" to stream,
        )
    }
}

internal fun isLiteral(value: String): Boolean {
    if (value.length !in 2..45) return false
    if (':' in value) {
        if (value.any { it !in "0123456789abcdefABCDEF:." }) return false
        return runCatching { URI("https://[$value]/").host != null }.getOrDefault(false)
    }
    val octets = value.split('.')
    return octets.size == 4 && octets.all {
        it.length in 1..3 && it.all { c -> c in '0'..'9' } &&
            (it.length == 1 || it.first() != '0') && it.toInt() <= 255
    }
}
