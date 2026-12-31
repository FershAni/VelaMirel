package app.velamirel.client.core

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeoutOrNull

internal data class SniMatch(val domain: String, val dnsMs: Int) {
    override fun toString() = "SniMatch(dnsMs=$dnsMs)"
}

internal class SniChanged : Exception()

internal object SniSearch {
    fun candidates(library: SniLibrary, isMobile: Boolean): List<String> {
        val clean = library.normalized()
        return buildSet {
            clean.saved(isMobile).takeIf { it.isNotEmpty() }?.let { add(it) }
            addAll(clean.favorites)
            addAll(MasqueSni.presets)
        }.toList()
    }

    suspend fun find(
        names: List<String>,
        isCurrent: () -> Boolean,
        progress: (Int, Int) -> Unit,
        probe: suspend (String) -> Int?,
        nowMs: () -> Long = { System.nanoTime() / 1_000_000L },
        budgetMs: Long = 45_000L,
    ): SniMatch? {
        val start = nowMs()
        suspend fun ready(): Boolean {
            currentCoroutineContext().ensureActive()
            if (!isCurrent()) throw SniChanged()
            return nowMs() - start < budgetMs
        }

        if (!ready()) return null
        val match = withTimeoutOrNull(budgetMs) {
            val targets = names.mapNotNull(MasqueSni::normalizeCustom).distinct()
            for ((index, domain) in targets.withIndex()) {
                if (!ready()) break
                progress(index + 1, targets.size)
                if (!ready()) break
                val dnsMs = probe(domain)
                if (!ready()) break
                if (dnsMs != null && dnsMs >= 0) return@withTimeoutOrNull SniMatch(domain, dnsMs)
            }
            null
        }
        return if (ready()) match else null
    }
}
