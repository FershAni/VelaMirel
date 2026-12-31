package app.velamirel.client.settings

import java.net.IDN
import java.util.Locale

internal enum class SiteEditError { INVALID, FULL, DIRECT_PARENT }

data class DirectParentRule(val parent: String, val child: String)

internal data class SiteEdit(
    val selected: List<String>,
    val other: List<String>,
    val hosts: List<String> = emptyList(),
    val added: Int = 0,
    val moved: Int = 0,
    val error: SiteEditError? = null,
    val blockedBy: DirectParentRule? = null,
)

/** Validate the entire edit before moving any domain out of the other list. */
internal object SiteFilterRules {
    const val MAX_SITES = 256
    data class Routes(val warp: String, val direct: String, val overlaps: List<String>)

    // The engine checks direct rules before WARP. A direct child under a WARP
    // parent is a valid exception, but the reverse makes the WARP rule ineffective.
    fun directParent(warp: Collection<String>, direct: Collection<String>): DirectParentRule? {
        if (warp.isEmpty() || direct.isEmpty()) return null
        val parents = direct.toSet()
        for (child in warp) {
            var dot = child.indexOf('.')
            while (dot >= 0) {
                val parent = child.substring(dot + 1)
                if (parent in parents) return DirectParentRule(parent, child)
                dot = child.indexOf('.', dot + 1)
            }
        }
        return null
    }

    // Older builds allowed duplicates. On disk, preserve the effective direct route.
    // Importers must ask before choosing a route for any overlap.
    fun routes(warpCsv: String, directCsv: String, preferWarp: Boolean = false): Routes {
        val warp = VelaSettingsStore.normalizeDomainList(warpCsv)
        val direct = VelaSettingsStore.normalizeDomainList(directCsv)
        val overlaps = warp.intersect(direct.toSet())
        return Routes(
            VelaSettingsStore.formatDomainList(if (preferWarp) warp else warp.filterNot { it in overlaps }),
            VelaSettingsStore.formatDomainList(if (preferWarp) direct.filterNot { it in overlaps } else direct),
            overlaps.toList(),
        )
    }

    // Text copied from formatted pages may separate sites with non-breaking spaces.
    private val spaces = Regex("[\\s\\p{Z}]+")
    private val scheme = Regex("^(?:https?|tls|quic)://", RegexOption.IGNORE_CASE)
    private val urlSuffix = charArrayOf('/', '?', '#')

    /** A blank list clears a saved filter. A malformed or oversized list must not replace it. */
    fun parseListOrNull(input: String): List<String>? {
        if (input.isBlank()) return emptyList()
        return parseHosts(input) { return null }.toList()
    }

    private inline fun parseHosts(input: String, reject: (SiteEditError) -> Nothing): Set<String> {
        val requested = linkedSetOf<String>()
        for (word in spaces.splitToSequence(input.trim())) {
            for (item in word.splitToSequence(',', ';')) {
                if (item.isEmpty()) continue
                val value = item.replaceFirst(scheme, "")
                val suffix = value.indexOfAny(urlSuffix)
                val authority = if (suffix < 0) value else value.substring(0, suffix)
                requested += domain(authority) ?: reject(SiteEditError.INVALID)
                if (requested.size > MAX_SITES) reject(SiteEditError.FULL)
                // After a path, query or fragment begins, punctuation belongs to that URL.
                // Only whitespace can start a new site, even when the scheme was omitted.
                if (suffix >= 0) break
            }
        }
        if (requested.isEmpty()) reject(SiteEditError.INVALID)
        return requested
    }

    fun add(selected: List<String>, other: List<String>, input: String, addingWarp: Boolean = true): SiteEdit {
        fun fail(error: SiteEditError) = SiteEdit(selected, other, error = error)
        val requested = parseHosts(input) { return fail(it) }
        val merged = LinkedHashSet(selected)
        merged.addAll(requested)
        if (merged.size > MAX_SITES) return fail(SiteEditError.FULL)
        val remaining = other.filterNot { it in requested }
        val blocked = if (addingWarp) directParent(requested, remaining) else directParent(remaining, requested)
        if (blocked != null) {
            return SiteEdit(selected, other, error = SiteEditError.DIRECT_PARENT, blockedBy = blocked)
        }
        val moved = other.size - remaining.size
        return SiteEdit(
            selected = merged.toList(),
            other = remaining,
            hosts = requested.toList(),
            added = (merged.size - selected.size - moved).coerceAtLeast(0),
            moved = moved,
        )
    }

    private fun domain(authority: String): String? {
        if (':' in authority) {
            val port = authority.substringAfter(':').toIntOrNull() ?: return null
            if (port !in 1..65535) return null
        }
        val name = authority.substringBefore(':').removePrefix("*.").removeSuffix(".")
        val ascii = try {
            IDN.toASCII(name, IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT)
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (ascii.length !in 3..253 || '.' !in ascii || ascii.split('.').any { it.length !in 1..63 }) return null
        return ascii
    }
}
