package app.velamirel.xraylab

import android.content.Context
import java.net.IDN
import java.net.URI
import java.util.Locale

/** Implemented in :app. No reference from the Xray library to the primary VPN service. */
interface HybridDpiHost {
    suspend fun acquireHybridDpi(mobile: Boolean, bind: (Int) -> Boolean): HybridDpiLease?
}

interface HybridDpiLease {
    val socketPath: String
    suspend fun release()
}

internal const val HYBRID_RULE_LIMIT = 64
private val packagePattern = Regex("[a-zA-Z][a-zA-Z0-9_]*(?:[.][a-zA-Z][a-zA-Z0-9_]*)+")

internal fun normalizeHybridSite(text: String): String? {
    val name = text.trim().removePrefix("*.").removeSuffix(".")
    if (name.length !in 3..253 || '.' !in name || name.endsWith('.')) return null
    val ascii = runCatching { IDN.toASCII(name, IDN.USE_STD3_ASCII_RULES) }.getOrNull()
        ?.lowercase(Locale.ROOT) ?: return null
    val parts = ascii.split('.')
    if (ascii.length > 253 || parts.any { it.length !in 1..63 } || parts.last().none { it in 'a'..'z' }) return null
    return ascii
}

private val proofHosts = ProofTarget.entries.map { URI(it.url).host }

internal fun maskedDpiSite(sites: Set<String>, required: Set<String>): Boolean =
    sites.any { site ->
        (required + proofHosts).any { protected -> site == protected || site.endsWith(".$protected") }
    }

/** Only an explicit local choice can send a flow outside Xray. Never accept rules from a feed. */
internal data class HybridRules(
    val enabled: Boolean = false,
    val apps: Set<String> = emptySet(),
    val sites: Set<String> = emptySet(),
    val forceXray: Set<String> = emptySet(),
) {
    fun snapshot(): HybridRules? {
        if (maxOf(apps.size, sites.size, forceXray.size) > HYBRID_RULE_LIMIT) return null
        if (enabled && apps.isEmpty() && sites.isEmpty()) return null
        if (apps.any { it.length > 255 || !packagePattern.matches(it) }) return null
        val allowed = sites.map { normalizeHybridSite(it) ?: return null }.toSet()
        val required = forceXray.map { normalizeHybridSite(it) ?: return null }.toSet()
        if (maskedDpiSite(allowed, required)) return null
        return HybridRules(enabled, apps.toSet(), allowed, required)
    }

    // A previous release allowed the new proof host as a DPI rule. Only omit
    // conflicting sites when reading. Keep the saved preferences untouched.
    fun restoreSnapshot(): HybridRules? {
        if (sites.size > HYBRID_RULE_LIMIT) return null
        val usable = sites.filterTo(mutableSetOf()) { raw ->
            val site = normalizeHybridSite(raw) ?: return null
            !maskedDpiSite(setOf(site), emptySet())
        }
        if (usable.size == sites.size) return snapshot()
        return copy(sites = usable, enabled = enabled && (usable.isNotEmpty() || apps.isNotEmpty())).snapshot()
    }

    // getConnectionOwnerUid is not available before Q. Keep proof requests on Xray even
    // when an over-broad domain rule would match them and the caller UID is unknown.
    fun pinnedSites(): Set<String> = forceXray + proofHosts.filter { host ->
        sites.any { host == it || host.endsWith(".$it") }
    }
}

/** App-private only. Read and replace all lists in the same preference transaction. */
internal class HybridSettings(context: Context) {
    private val prefs = context.getSharedPreferences("xray-routing-v1", Context.MODE_PRIVATE)
    fun read(): HybridRules = runCatching {
        HybridRules(
            prefs.getBoolean("enabled", false),
            prefs.getStringSet("apps", null).orEmpty(),
            prefs.getStringSet("sites", null).orEmpty(),
            prefs.getStringSet("xray", null).orEmpty(),
        ).restoreSnapshot()
    }.getOrNull() ?: HybridRules()

    fun write(rules: HybridRules) {
        prefs.edit().putStringSet("apps", rules.apps).putStringSet("sites", rules.sites)
            .putStringSet("xray", rules.forceXray).putBoolean("enabled", rules.enabled).apply()
    }
}
