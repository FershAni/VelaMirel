package app.velamirel.client.core

import java.net.IDN

internal object MasqueSni {
    val russian: List<String> = listOf(
        "ya.ru", "yandex.ru", "2gis.com", "vk.ru", "max.ru",
        "rutube.ru", "vk.com", "mail.ru", "telemost.yandex.ru", "ozon.ru",
        "gosuslugi.ru", "apteka.ru", "2gis.ru", "avito.ru", "auto.ru",
        "dzen.ru", "kinopoisk.ru", "hh.ru", "lenta.ru", "gazeta.ru",
        "championat.com", "live.vkvideo.ru", "vk.me", "web.max.ru",
        "yandex.com", "yandex.net", "fd.oneme.ru",
    )
    val foreign: List<String> = listOf(
        "chatgpt.com", "www.apple.com", "www.google.com", "www.cloudflare.com",
        "cdn.jsdelivr.net", "cloudflare-dns.com", "example.org", "www.microsoft.com",
        "www.bing.com", "www.wikipedia.org", "aws.amazon.com", "deepseek.com",
        "cdnjs.cloudflare.com", "google.com", "googleapis.com",
    )
    val presets = russian + foreign

    private val errorCode = Regex("[A-Za-z0-9_-]{1,64}")

    fun forceH2(requested: Boolean, sessionSni: String, selectedSni: String): Boolean =
        requested && sessionSni.equals(selectedSni, ignoreCase = true)

    fun safeErrorCode(code: String?): String = when {
        code.isNullOrEmpty() -> ""
        errorCode.matches(code) -> code
        else -> "other"
    }

    // Validate the entire input before the settings store can strip a scheme, port or path.
    fun normalizeCustom(raw: String): String? {
        val name = raw.trim()
        if (name.length !in 3..253 || name.any { it.category == CharCategory.FORMAT }) return null
        val ascii = try {
            IDN.toASCII(name, IDN.USE_STD3_ASCII_RULES).lowercase()
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (ascii.length !in 3..253 || '.' !in ascii) return null
        val labels = ascii.split('.')
        for (label in labels) {
            if (label.length !in 1..63 || label.first() == '-' || label.last() == '-') return null
            if (label.startsWith("xn--") && IDN.toUnicode(label) == label) return null
        }
        if (labels.last().first() !in 'a'..'z') return null
        return ascii
    }
}
