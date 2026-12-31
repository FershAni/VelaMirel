package app.velamirel.xraylab

import java.net.URLDecoder

private const val HIDDIFY_IMPORT = "hiddify://import/"
private const val V2RAYTUN_IMPORT = "v2raytun://import/"
private const val INSTALL_PROXY = "hiddify://install-proxy"

// Only these forms may yield an inline profile in a downloaded document.
internal fun hasProfileWrapper(line: CharSequence): Boolean {
    val start = line.trimStart()
    return start.startsWith(HAPP_ADD, true) || start.startsWith(HIDDIFY_IMPORT, true) ||
        start.startsWith(V2RAYTUN_IMPORT, true) || start.startsWith("$INSTALL_PROXY?", true)
}

private val subscriptionCommands = setOf(
    "sing-box://import-remote-profile",
    "clash://install-config", "clashmeta://install-config",
    "v2ray://install-config", "v2rayn://install-config", "v2rayng://install-config",
    "hiddify://install-sub", "hiddify://install-config",
)

// Only import commands with one target. Do not execute other client commands,
// dispatch Android intents, or interpret the target as another wrapper.
internal fun openImportTarget(raw: String): String? {
    val direct = when {
        raw.startsWith(HIDDIFY_IMPORT, true) -> raw.substring(HIDDIFY_IMPORT.length)
        raw.startsWith(V2RAYTUN_IMPORT, true) -> raw.substring(V2RAYTUN_IMPORT.length)
        else -> null
    }
    if (direct != null) {
        return direct.takeIf { it.startsWith("https://", true) || isProfileLink(it) }
    }
    // Avoid parsing queries of ordinary links or unbounded non-URI content.
    val start = raw.indexOf('?')
    if (start !in 1..40) return null
    val command = raw.substring(0, start).lowercase()
    val proxy = command == INSTALL_PROXY
    if (!proxy && command !in subscriptionCommands) return null
    val query = raw.substring(start + 1).substringBefore('#')
    var encoded: String? = null
    var named = false
    for (field in query.splitToSequence('&')) {
        if ('=' !in field) return null
        when (field.substringBefore('=')) {
            "url" -> if (encoded == null) encoded = field.substringAfter('=') else return null
            "name" -> if (!named) named = true else return null
            else -> return null
        }
    }
    val target = encoded ?: return null
    fun accepts(value: String) = if (proxy) isProfileLink(value) else value.startsWith("https://", true)
    // A literal inner URL is already escaped. Decoding it would change signed
    // parameters, including %23 and '+'. Require encoding for multi-field forms.
    val value = if (accepts(target)) {
        if (named) return null
        target
    } else {
        try {
            URLDecoder.decode(target, "UTF-8")
        } catch (_: IllegalArgumentException) {
            return null
        }
    }
    if (!accepts(value) || value.any { it.isISOControl() || it in "\uFFFD\u2028\u2029" }) return null
    // Let the regular import validator check device constraints in the label too.
    if ('#' !in raw) return value
    if ('#' in value) return null
    return value + "#" + raw.substringAfter('#')
}

/** A downloaded subscription may supply profiles, never another download address. */
internal fun classifyFeedLine(line: String): ParsedLine {
    val raw = line.trim()
    if (isProfileLink(raw) || raw.startsWith('#')) return Vless.classifyLine(line)
    val target = if (raw.startsWith(HAPP_ADD, true)) raw.substring(HAPP_ADD.length)
        else openImportTarget(raw)
    return Vless.classifyLine(target?.takeIf(::isProfileLink) ?: line)
}
