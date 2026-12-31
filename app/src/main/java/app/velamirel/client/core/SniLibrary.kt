package app.velamirel.client.core

import android.content.Context
import android.content.SharedPreferences

internal data class SniLibrary(
    val custom: Set<String> = emptySet(),
    val favorites: Set<String> = emptySet(),
    val wifi: String = "",
    val mobile: String = "",
) {
    companion object {
        const val MAX_CUSTOM = 64
    }

    override fun toString() = "SniLibrary(custom=${custom.size}, favorites=${favorites.size})"

    fun normalized(): SniLibrary {
        val names = LinkedHashSet<String>()
        for (raw in custom) {
            val name = MasqueSni.normalizeCustom(raw) ?: continue
            if (name !in MasqueSni.presets) names.add(name)
            if (names.size == MAX_CUSTOM) break
        }
        fun known(raw: String) = MasqueSni.normalizeCustom(raw)?.takeIf {
            it in names || it in MasqueSni.presets
        }
        return SniLibrary(
            custom = names,
            favorites = favorites.mapNotNullTo(LinkedHashSet(), ::known),
            wifi = known(wifi).orEmpty(),
            mobile = known(mobile).orEmpty(),
        )
    }

    fun saved(isMobile: Boolean): String = normalized().let { if (isMobile) it.mobile else it.wifi }

    fun effective(manual: String, isMobile: Boolean): String = manual.ifEmpty { saved(isMobile) }

    fun withResult(isMobile: Boolean, domain: String): SniLibrary =
        (if (isMobile) copy(mobile = domain) else copy(wifi = domain)).normalized()
}

/** Call on an IO dispatcher. Search priority depends on insertion order, which getStringSet loses. */
internal object SniStore {
    private const val STORE = "vela_sni_library_v1"
    private const val CUSTOM = "custom"
    private const val FAVORITES = "favorites"
    private const val WIFI = "wifi"
    private const val MOBILE = "mobile"

    private fun Context.preferences() = getSharedPreferences(STORE, Context.MODE_PRIVATE)

    private fun SharedPreferences.library(): SniLibrary {
        fun names(key: String) = getString(key, null).orEmpty().lineSequence().toCollection(LinkedHashSet())
        return SniLibrary(
            custom = names(CUSTOM),
            favorites = names(FAVORITES),
            wifi = getString(WIFI, null).orEmpty(),
            mobile = getString(MOBILE, null).orEmpty(),
        ).normalized()
    }

    @Synchronized
    fun readOrNull(context: Context): SniLibrary? = try {
        context.preferences().library()
    } catch (_: RuntimeException) {
        null
    }

    fun read(context: Context): SniLibrary = readOrNull(context) ?: SniLibrary()

    private fun SniLibrary.matches(other: SniLibrary) =
        wifi == other.wifi && mobile == other.mobile &&
            custom.toList() == other.custom.toList() && favorites.toList() == other.favorites.toList()

    fun save(context: Context, previous: SniLibrary, next: SniLibrary): Boolean = update(context) {
        val clean = next.normalized()
        if (!clean.matches(next) || !library().matches(previous)) return@update null
        edit()
            .putString(CUSTOM, clean.custom.joinToString("\n"))
            .putString(FAVORITES, clean.favorites.joinToString("\n"))
            .putString(WIFI, clean.wifi)
            .putString(MOBILE, clean.mobile)
    }

    fun clearResults(context: Context): Boolean = update(context) {
        edit().remove(WIFI).remove(MOBILE)
    }

    @Synchronized
    private fun update(context: Context, change: SharedPreferences.() -> SharedPreferences.Editor?): Boolean {
        return try {
            val prefs = context.preferences()
            val editor = prefs.change() ?: return false
            val before = listOf(CUSTOM, FAVORITES, WIFI, MOBILE).associateWith { prefs.getString(it, null) }
            var committed = false
            try {
                committed = editor.commit()
                committed
            } finally {
                // A failed disk commit may already have published the new values to in-process readers.
                if (!committed) {
                    val restore = prefs.edit()
                    for ((key, value) in before) restore.putString(key, value)
                    restore.apply()
                }
            }
        } catch (_: RuntimeException) {
            false
        }
    }
}
