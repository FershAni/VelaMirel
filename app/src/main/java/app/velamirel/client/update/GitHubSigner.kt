package app.velamirel.client.update

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

private const val README_URL = "https://raw.githubusercontent.com/FershAni/VelaMirel/main/README.md"
private const val MAX_BYTES = 64 * 1024
private const val HEADING = "SHA-256 сертификата официальной сборки"
private val hexDigest = Regex("[a-fA-F0-9]{64}")

internal enum class GitHubSigner { MATCH, MISMATCH, CONFLICT, UNAVAILABLE }

// Only the explicitly labeled block is a certificate. An APK checksum is also 64 hex digits.
internal fun ApkSignerCheck.compareGitHub(readme: String?): GitHubSigner {
    if (fingerprints.isEmpty() || readme == null || readme.length > MAX_BYTES) return GitHubSigner.UNAVAILABLE
    val lines = readme.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
    val start = lines.indexOf(HEADING)
    if (start < 0 || lines.lastIndexOf(HEADING) != start ||
        lines.getOrNull(start + 1) != "```text" || lines.getOrNull(start + 3) != "```"
    ) return GitHubSigner.UNAVAILABLE
    val published = lines[start + 2]
    return when {
        !hexDigest.matches(published) -> GitHubSigner.UNAVAILABLE
        fingerprints.singleOrNull() != published.lowercase() -> GitHubSigner.MISMATCH
        !matchesOfficial -> GitHubSigner.CONFLICT
        else -> GitHubSigner.MATCH
    }
}

// A manual check downloads public text only. Never send the device fingerprint or update trust pins.
internal suspend fun readSignerReadme(): String? = withTimeoutOrNull(12_000) {
    withContext(Dispatchers.IO) {
        try {
            val connection = URL(README_URL).openConnection() as HttpsURLConnection
            try {
                connection.instanceFollowRedirects = false
                connection.useCaches = false
                connection.connectTimeout = 5_000
                connection.readTimeout = 6_000
                if (connection.responseCode != HttpURLConnection.HTTP_OK) return@withContext null
                connection.inputStream.use { input ->
                    val bytes = ByteArrayOutputStream()
                    val buffer = ByteArray(4096)
                    while (true) {
                        ensureActive()
                        val n = input.read(buffer)
                        if (n < 0) break
                        if (bytes.size() + n > MAX_BYTES) return@withContext null
                        bytes.write(buffer, 0, n)
                    }
                    bytes.toString("UTF-8")
                }
            } finally {
                connection.disconnect()
            }
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        }
    }
}
