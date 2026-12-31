package app.velamirel.client.core

import android.content.Context
import android.content.SharedPreferences

/** Device-local preferences for the built-in profile. Call from an IO dispatcher. */
internal object PersonalWarpStore {
    private const val STORE = "vela_personal_warp_v1"

    private val WarpSlot.key: String
        get() = when (this) {
            WarpSlot.WIFI -> "wifi"
            WarpSlot.MOBILE -> "mobile"
        }

    private fun Map<String, *>.point(key: String): String? =
        (this[key] as? String)?.takeIf { it in PersonalWarp.points }

    @Synchronized
    fun read(context: Context, slot: WarpSlot): WarpProfile? = try {
        val saved = context.getSharedPreferences(STORE, Context.MODE_PRIVATE).all
        saved.point(slot.key)?.let { WarpProfile(slot, it) }
    } catch (_: RuntimeException) {
        null
    }

    fun apply(context: Context, profile: WarpProfile): Boolean {
        if (profile.endpoint !in PersonalWarp.points) return false
        val key = profile.slot.key
        return update(context) { old ->
            val current = old.point(key)
            if (current != profile.endpoint) putString("${key}_previous", current)
            putString(key, profile.endpoint)
        }
    }

    fun undo(context: Context, slot: WarpSlot): Boolean = update(context) { old ->
        val key = slot.key
        if (old.point(key) == null) null
        else putString(key, old.point("${key}_previous")).remove("${key}_previous")
    }

    fun clear(context: Context): Boolean = update(context) { clear() }

    @Synchronized
    private fun update(
        context: Context,
        change: SharedPreferences.Editor.(Map<String, *>) -> SharedPreferences.Editor?,
    ): Boolean = try {
        val prefs = context.getSharedPreferences(STORE, Context.MODE_PRIVATE)
        val old = prefs.all
        val editor = prefs.edit().change(old)
        when {
            editor == null -> false
            editor.commit() -> true
            else -> {
                // Android can publish a failed commit in memory before reporting a disk error.
                val restore = prefs.edit().clear()
                for (slot in WarpSlot.entries) {
                    val key = slot.key
                    restore.putString(key, old.point(key))
                    restore.putString("${key}_previous", old.point("${key}_previous"))
                }
                restore.apply()
                false
            }
        }
    } catch (_: RuntimeException) {
        false
    }
}
