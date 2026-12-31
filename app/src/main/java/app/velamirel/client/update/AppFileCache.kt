package app.velamirel.client.update

import java.io.File

internal enum class CacheMaintenance { MEASURE, REMOVE_EXPIRED, REMOVE_TEMPORARY }

internal data class AppCacheUsage(
    val diskBytes: Long,
    val temporaryBytes: Long,
    val removedBytes: Long,
    val failedFiles: Int,
    val cleanupBusy: Boolean,
)

internal data class UpdateCacheCleanup(
    val removedBytes: Long = 0,
    val failedFiles: Int = 0,
)

internal object AppFileCache {
    private const val EXPIRED_AFTER_MS = 24 * 60 * 60 * 1000L
    private val partialApkName = Regex("velamirel-[A-Za-z0-9._-]+\\.apk\\.part")

    fun temporaryUpdates(cacheDir: File, updatesDir: File): List<File> {
        val root = cacheDir.canonicalFile
        val directory = File(root, updatesDir.name)
        if (directory.canonicalFile != directory) return emptyList()
        return directory.listFiles().orEmpty().filter {
            partialApkName.matches(it.name) && it.canonicalFile == it && it.isFile
        }
    }

    fun cleanTemporaryUpdates(
        files: List<File>,
        operation: CacheMaintenance,
        nowMs: Long,
    ): UpdateCacheCleanup {
        var removedBytes = 0L
        var failedFiles = 0
        for (file in files) {
            val modified = file.lastModified()
            val eligible = when (operation) {
                CacheMaintenance.MEASURE -> false
                CacheMaintenance.REMOVE_EXPIRED -> modified in 1..(nowMs - EXPIRED_AFTER_MS)
                CacheMaintenance.REMOVE_TEMPORARY -> true
            }
            if (!eligible) continue
            val bytes = file.length()
            if (file.delete()) removedBytes += bytes
            else if (file.exists()) failedFiles++
        }
        return UpdateCacheCleanup(removedBytes, failedFiles)
    }

    fun diskUsageBytes(cacheDir: File): Long {
        val root = cacheDir.canonicalFile
        return root.walkTopDown()
            .onEnter { it.canonicalFile == it }
            .filter { it.isFile && it.canonicalFile == it }
            .sumOf { it.length() }
    }
}
