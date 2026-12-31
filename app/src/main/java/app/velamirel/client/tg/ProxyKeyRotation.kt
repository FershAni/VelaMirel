package app.velamirel.client.tg

enum class RotationResult { ACTIVE, SAVED, RESTORED, ERROR }

internal suspend fun rotateProxyKey(
    previous: String,
    next: String,
    running: Boolean,
    persist: (String) -> Boolean,
    restart: suspend (String) -> Boolean,
): RotationResult {
    if (previous == next) return RotationResult.ERROR
    // SharedPreferences can change in memory even if commit() returns false.
    fun store(key: String) = try { persist(key) } catch (_: Exception) { false }
    suspend fun start(key: String) = try { restart(key) } catch (_: Exception) { false }
    val written = store(next)
    if (written && !running) return RotationResult.SAVED
    if (written && start(next)) return RotationResult.ACTIVE
    val restored = store(previous)
    val recovered = !written || start(previous)
    return if (restored && recovered) RotationResult.RESTORED else RotationResult.ERROR
}
