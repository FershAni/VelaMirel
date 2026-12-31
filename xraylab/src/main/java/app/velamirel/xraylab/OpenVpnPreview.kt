package app.velamirel.xraylab

import java.io.IOException
import java.io.InputStreamReader
import java.nio.charset.CharacterCodingException

internal data class OpenVpnPreview(
    val servers: Int,
    val transport: String,
    val needsFiles: Boolean,
    val credentials: Boolean,
)

private val externalFiles = setOf(
    "ca", "capath", "cert", "extra-certs", "key", "pkcs12", "secret", "crl-verify", "dh",
    "tls-auth", "tls-crypt", "tls-crypt-v2", "auth-user-pass", "http-proxy-user-pass", "askpass",
    "auth-gen-token-secret",
)
private val inlineFiles = externalFiles - setOf("capath", "askpass") + setOf("peer-fingerprint", "verify-hash")
private val credentialsOptions = setOf("auth-user-pass", "http-proxy-user-pass")
private val blockedOptions = setOf(
    "plugin", "up", "down", "route-up", "route-pre-down", "ipchange", "iproute", "tls-verify",
    "tls-crypt-v2-verify", "auth-user-pass-verify", "client-connect", "client-disconnect",
    "client-crresponse", "learn-address", "config", "cd", "chroot", "tmp-dir", "log", "log-append",
    "writepid", "status", "replay-persist", "tls-export-cert", "client-config-dir",
)
private val previewOptions = externalFiles + setOf("remote", "client", "tls-client", "proto", "dev", "script-security")
// Recognize option names only. A quoted name, --prefix or setenv opt wrapper must not
// turn an OpenVPN document into a subscription containing unrelated links.
private const val OPTION_PREFIX = """(?:(?:--)?["']?|["']--)"""
private val directive = Regex(
    """^[\s\uFEFF]*+(?:${OPTION_PREFIX}setenv["']?\s++["']?opt["']?\s++)?""" +
        """$OPTION_PREFIX([a-z0-9_<>/-]{1,48})["']?(?=\s|$)""",
    RegexOption.IGNORE_CASE,
)

private fun blocked(name: String) =
    name in blockedOptions || name == "management" || name.startsWith("management-")

internal fun isOpenVpnDirective(line: CharSequence): Boolean {
    val name = directive.find(line)?.groupValues?.get(1)?.lowercase() ?: return false
    return name.startsWith('<') || name in previewOptions || blocked(name)
}

private val whitespace = Regex("[ \\t]+")
private const val TCP = 1
private const val UDP = 2

private fun protocol(value: String?): Int = when (value?.lowercase()) {
    "udp", "udp4", "udp6" -> UDP
    "tcp", "tcp4", "tcp6", "tcp-client", "tcp4-client", "tcp6-client",
    "tcp-server", "tcp4-server", "tcp6-server" -> TCP
    else -> 0
}

/** A remote may override a protocol declared before or after it, including in <connection>. */
private class Remotes {
    var count = 0
    var default = 0
    var specified = 0
    var inherits = false
    val requiredBlocks = mutableSetOf<String>()
    val presentBlocks = mutableSetOf<String>()

    fun validate() {
        if (count == 0 || !presentBlocks.containsAll(requiredBlocks)) throw IOException()
    }

    fun include(group: Remotes) {
        count += group.count
        specified = specified or group.specified
        if (group.inherits) {
            if (group.default == 0) inherits = true else specified = specified or group.default
        }
    }

    fun label() = when (specified or (if (inherits) default else 0)) {
        TCP -> "TCP"
        UDP -> "UDP"
        TCP or UDP -> "TCP+UDP"
        else -> ""
    }
}

/**
 * Metadata only. Never resolve a reference, open a linked file, or interpret inline payloads.
 * The caller bounds the file before dispatch. A damaged profile must not fall through to TXT.
 */
internal fun inspectOpenVpn(bytes: ByteArray, explicit: Boolean): OpenVpnPreview? {
    val all = Remotes()
    var current = all
    var closing: String? = null
    var hasPayload = false
    var needsFiles = false
    var credentials = false
    var client = false
    var option = false
    var remote = false
    var distinctive = false
    var damaged = false
    fun recognized() = explicit || distinctive || (client && option) || (remote && (client || option))

    try {
        val reader = InputStreamReader(bytes.inputStream(), Charsets.UTF_8.newDecoder()).buffered()
        reader.useLines { lines ->
            for (raw in lines) {
                if (Thread.currentThread().isInterrupted) throw IOException()
                if ('\u0000' in raw) damaged = true
                if (closing != null) {
                    val content = raw.trim()
                    if (content.equals(closing, ignoreCase = true)) {
                        if (!hasPayload) throw IOException()
                        closing = null
                    } else if (content.startsWith("</") && content.endsWith('>')) {
                        throw IOException()
                    } else if (content.isNotEmpty()) hasPayload = true
                    continue
                }
                val match = directive.find(raw) ?: continue
                val name = match.groupValues[1].lowercase()
                if (blocked(name)) throw IOException()
                if (name.startsWith('<')) {
                    val tag = name.removeSurrounding("<", ">")
                    when {
                        tag == "connection" -> {
                            distinctive = true
                            if (current !== all) throw IOException()
                            current = Remotes()
                        }
                        tag == "/connection" -> {
                            if (current === all) throw IOException()
                            current.validate()
                            all.include(current)
                            current = all
                        }
                        tag in inlineFiles -> {
                            distinctive = true
                            if (tag in credentialsOptions) credentials = true
                            current.presentBlocks.add(tag)
                            hasPayload = false
                            closing = "</$tag>"
                        }
                        else -> throw IOException()
                    }
                    continue
                }
                if (name !in previewOptions) continue
                // Only fields needed for counting. Paths and credentials are never retained.
                if (raw.length > 8192) throw IOException()
                val args = raw.substring(match.range.last + 1).trimStart().split(whitespace, limit = 5)
                    .takeWhile { it.isNotEmpty() && !it.startsWith('#') && !it.startsWith(';') }
                    .map { it.trim('"', '\'') }
                val first = args.firstOrNull()
                when (name) {
                    "script-security" -> if (args.size != 1 || first !in listOf("0", "1")) throw IOException()
                    "client", "tls-client" -> if (first == null) client = true
                    "dev" -> if (first != null) option = true
                    "proto" -> {
                        option = true
                        current.default = protocol(first)
                        if (current.default == 0 || args.size != 1) damaged = true
                    }
                    "remote" -> {
                        remote = true
                        val port = args.getOrNull(1)
                        val transport = protocol(args.getOrNull(2))
                        val address = first != null && "://" !in first && ('.' in first || ':' in first)
                        if (port?.toIntOrNull() != null || address) distinctive = true
                        if (first.isNullOrEmpty() || "://" in first || args.size > 3 ||
                            (port != null && (port.toIntOrNull() ?: 0) !in 1..65535) ||
                            (args.size == 3 && transport == 0)) damaged = true
                        current.count++
                        if (transport == 0) current.inherits = true
                        current.specified = current.specified or transport
                    }
                    else -> {
                        // A file reference remains an OpenVPN marker even when the profile
                        // is incomplete and has no client or remote declaration.
                        distinctive = true
                        if (name in credentialsOptions) credentials = true
                        if (first.isNullOrEmpty() && name != "auth-user-pass" && name != "askpass") damaged = true
                        if (first == "[inline]") current.requiredBlocks.add(name)
                        if (first != null && first != "[inline]" && first != "stdin" && first != "none") {
                            needsFiles = true
                        }
                    }
                }
            }
        }
    } catch (_: CharacterCodingException) {
        if (recognized()) throw IOException()
        return null
    }
    if (!recognized()) return null
    if (damaged || closing != null || all !== current) throw IOException()
    all.validate()
    return OpenVpnPreview(all.count, all.label(), needsFiles, credentials)
}
