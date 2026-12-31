package app.velamirel.client.update

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import app.velamirel.client.BuildConfig
import app.velamirel.client.core.VelaNative
import app.velamirel.client.dpi.VelaDpiProxyController
import com.google.gson.JsonParser
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class InstallLaunchOutcome {
    LAUNCHED,
    NEEDS_UNKNOWN_SOURCES_PERMISSION,
    FILE_MISSING,
    BLOCKED,
}

enum class UpdateKind { MAIN, FIX, HOTFIX }

data class ReleaseAsset(
    val name: String,
    val downloadUrl: String,
    val sizeBytes: Long,
)

data class UpdateReleaseInfo(
    val tagName: String,
    val version: String,
    val releaseNotes: String,
    val htmlUrl: String,
    val apkAsset: ReleaseAsset,
    val sha256SumsAsset: ReleaseAsset?,
    val kind: UpdateKind = UpdateKind.MAIN,
)

sealed class AppUpdateState {
    data object Idle : AppUpdateState()
    data object Checking : AppUpdateState()
    data class NoUpdate(
        val publishedVersion: String,
        val installedIsNewer: Boolean,
    ) : AppUpdateState()
    data class Available(
        val info: UpdateReleaseInfo,
        val bannerDismissed: Boolean = false,
    ) : AppUpdateState()

    data class Downloading(
        val info: UpdateReleaseInfo,
        val bytesRead: Long,
        val totalBytes: Long,
    ) : AppUpdateState()

    data class ReadyToInstall(
        val info: UpdateReleaseInfo,
        val apkFile: File,
        val verifiedSha256: String,
        val verifying: Boolean = false,
    ) : AppUpdateState()

    data class Error(
        val info: UpdateReleaseInfo?,
        val code: String,
        val detail: String = "",
        val publishedVersion: String? = info?.version,
    ) : AppUpdateState()
}

/**
 * In-app GitHub Releases updater for `FershAni/VelaMirel`.
 * Checks `/releases/latest`, skips drafts/pre-releases, picks the matching ABI APK,
 * requires SHA256SUMS.txt and the official APK signer before handing off to Android's installer
 * via `FileProvider`.
 */
object VelaAppUpdater {
    const val LATEST_RELEASE_API = "https://api.github.com/repos/FershAni/VelaMirel/releases/latest"
    const val GITHUB_RELEASES_URL = "https://github.com/FershAni/VelaMirel/releases"
    private const val MAX_JSON_BYTES = 1 * 1024 * 1024
    private const val MAX_SUMS_BYTES = 128 * 1024
    // The universal APK contains all four ABIs. Still bound the streamed response.
    private const val MAX_APK_BYTES = 320L * 1024L * 1024L
    private const val CONNECT_TIMEOUT_MS = 10_000
    private const val READ_TIMEOUT_MS = 15_000
    private const val MAX_REDIRECTS = 5
    private const val UPDATES_SUBDIR = "updates"

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val jobLock = Any()
    private val jobSeq = AtomicLong(0L)
    private var activeJob: Job? = null

    private val _state = MutableStateFlow<AppUpdateState>(AppUpdateState.Idle)
    val state: StateFlow<AppUpdateState> = _state.asStateFlow()

    internal suspend fun maintainFileCache(context: Context, operation: CacheMaintenance): AppCacheUsage =
        withContext(Dispatchers.IO) {
            val cacheDir = context.applicationContext.cacheDir
            val updatesDir = File(cacheDir, UPDATES_SUBDIR)
            val (cleanup, temporaryBytes, busy) = synchronized(jobLock) {
                val busy = _state.value is AppUpdateState.Downloading
                val temporary = AppFileCache.temporaryUpdates(cacheDir, updatesDir)
                val cleanup = if (busy) UpdateCacheCleanup() else {
                    AppFileCache.cleanTemporaryUpdates(temporary, operation, System.currentTimeMillis())
                }
                Triple(cleanup, temporary.sumOf { it.length() }, busy)
            }
            if (cleanup.removedBytes > 0L || cleanup.failedFiles > 0) {
                VelaNative.appendHostLog(
                    "cache",
                    "update_part_cleanup mode=${operation.name.lowercase(Locale.ROOT)} removed_bytes=${cleanup.removedBytes} failed_files=${cleanup.failedFiles}",
                )
            }
            AppCacheUsage(
                diskBytes = AppFileCache.diskUsageBytes(cacheDir),
                temporaryBytes = temporaryBytes,
                removedBytes = cleanup.removedBytes,
                failedFiles = cleanup.failedFiles,
                cleanupBusy = busy,
            )
        }

    fun checkForUpdates(context: Context, manual: Boolean) {
        val myToken: Long
        synchronized(jobLock) {
            val currentState = _state.value
            // Both the About entry and the banner reopen an already downloaded update offline.
            if (currentState is AppUpdateState.Checking || currentState is AppUpdateState.Downloading ||
                currentState is AppUpdateState.ReadyToInstall
            ) {
                return
            }
            activeJob?.cancel()
            myToken = jobSeq.incrementAndGet()
            if (manual) {
                _state.value = AppUpdateState.Checking
            }
            activeJob = scope.launch {
                try {
                    val rawJson = fetchUtf8WithRedirects(
                        urlStr = LATEST_RELEASE_API,
                        accept = "application/vnd.github+json",
                        maxBytes = MAX_JSON_BYTES,
                    )
                    currentCoroutineContext().ensureActive()
                    val result = evaluateLatestRelease(
                        rawJson = rawJson,
                        currentVersion = BuildConfig.VERSION_NAME,
                        supportedAbis = Build.SUPPORTED_ABIS?.toList().orEmpty(),
                    )
                    synchronized(jobLock) {
                        if (jobSeq.get() != myToken) return@launch
                        if (manual || result is AppUpdateState.Available) _state.value = result
                    }
                    if (result is AppUpdateState.Available) {
                        VelaNative.appendHostLog("updater", "update available: ${result.info.version} (${result.info.apkAsset.name})")
                    } else if (manual) {
                        if (result is AppUpdateState.NoUpdate) {
                            VelaNative.appendHostLog(
                                "updater",
                                "installed=${BuildConfig.VERSION_NAME} published=${result.publishedVersion} installed_newer=${result.installedIsNewer}",
                            )
                        }
                    }
                } catch (ce: CancellationException) {
                    throw ce
                } catch (err: Throwable) {
                    VelaNative.appendHostLog("updater", "check failed (manual=$manual): ${err.message}")
                    if (manual && jobSeq.get() == myToken) {
                        _state.value = AppUpdateState.Error(
                            info = null,
                            code = "check_failed",
                            detail = err.message.orEmpty().take(160),
                        )
                    }
                }
            }
        }
    }

    fun downloadAndVerify(context: Context, info: UpdateReleaseInfo) {
        val appCtx = context.applicationContext
        val myToken: Long
        synchronized(jobLock) {
            val current = _state.value
            if (current is AppUpdateState.Downloading || current is AppUpdateState.Checking ||
                (current is AppUpdateState.ReadyToInstall && current.verifying)
            ) return
            activeJob?.cancel()
            myToken = jobSeq.incrementAndGet()
            if (info.sha256SumsAsset == null) {
                _state.value = AppUpdateState.Error(info = info, code = "checksum_failed")
                return
            }
            _state.value = AppUpdateState.Downloading(
                info = info,
                bytesRead = 0L,
                totalBytes = info.apkAsset.sizeBytes,
            )
            activeJob = scope.launch {
                val updatesDir = File(appCtx.cacheDir, UPDATES_SUBDIR).apply { mkdirs() }
                val safeVer = info.version.replace(Regex("[^a-zA-Z0-9._-]"), "_")
                val partFile = File(updatesDir, "velamirel-$safeVer.apk.part")

                try {
                    val sumsAsset = info.sha256SumsAsset
                    val sumsText = fetchUtf8WithRedirects(
                        urlStr = sumsAsset.downloadUrl,
                        accept = "text/plain",
                        maxBytes = MAX_SUMS_BYTES,
                    )
                    currentCoroutineContext().ensureActive()
                    val sumsMap = parseSha256Sums(sumsText)
                    val expectedSha256 = sumsMap[info.apkAsset.name.lowercase(Locale.US)]
                    if (expectedSha256.isNullOrBlank()) {
                        error("checksum_entry_missing")
                    }

                    val digest = MessageDigest.getInstance("SHA-256")
                    val conn = openAllowedHttpsConnection(info.apkAsset.downloadUrl, "application/octet-stream")
                    var readTotal = 0L
                    try {
                        val code = conn.responseCode
                        if (code !in 200..299) {
                            error("http_$code")
                        }
                        val totalBytes = conn.contentLengthLong.takeIf { it > 0L } ?: info.apkAsset.sizeBytes
                        if (totalBytes > MAX_APK_BYTES) {
                            error("apk_too_large")
                        }
                        var lastEmitMs = 0L
                        conn.inputStream.use { input ->
                            FileOutputStream(partFile).use { output ->
                                val buf = ByteArray(32 * 1024)
                                while (true) {
                                    currentCoroutineContext().ensureActive()
                                    val n = input.read(buf)
                                    if (n <= 0) break
                                    readTotal += n
                                    if (readTotal > MAX_APK_BYTES) {
                                        error("apk_too_large")
                                    }
                                    digest.update(buf, 0, n)
                                    output.write(buf, 0, n)
                                    val now = System.currentTimeMillis()
                                    if (jobSeq.get() == myToken && (now - lastEmitMs >= 120L || readTotal == totalBytes)) {
                                        lastEmitMs = now
                                        _state.value = AppUpdateState.Downloading(
                                            info = info,
                                            bytesRead = readTotal,
                                            totalBytes = totalBytes,
                                        )
                                    }
                                }
                                output.flush()
                            }
                        }
                    } finally {
                        conn.disconnect()
                    }
                    if (readTotal <= 0L) {
                        error("empty_apk")
                    }

                    val actualSha256 = digest.digest().joinToString("") { "%02x".format(Locale.US, it) }
                    if (!actualSha256.equals(expectedSha256, ignoreCase = true)) {
                        partFile.delete()
                        VelaNative.appendHostLog("updater", "SHA-256 mismatch for ${info.apkAsset.name}")
                        if (jobSeq.get() == myToken) {
                            _state.value = AppUpdateState.Error(
                                info = info,
                                code = "sha256_mismatch",
                            )
                        }
                        return@launch
                    }

                    currentCoroutineContext().ensureActive()
                    val finalFile = File(updatesDir, "velamirel-$safeVer-$actualSha256.apk")
                    // Same private directory. Never expose a partially copied file to FileProvider.
                    if (!partFile.renameTo(finalFile)) error("apk_finalize_failed")
                    val failure = UpdateApkVerifier.verify(appCtx, finalFile, info.version)
                    if (failure != null) {
                        finalFile.delete()
                        if (jobSeq.get() == myToken) _state.value = AppUpdateState.Error(info, failure)
                        return@launch
                    }
                    updatesDir.listFiles()?.filter { it != finalFile && it.name.endsWith(".apk") }?.forEach { it.delete() }

                    if (jobSeq.get() == myToken) {
                        _state.value = AppUpdateState.ReadyToInstall(
                            info = info,
                            apkFile = finalFile,
                            verifiedSha256 = actualSha256,
                        )
                    }
                    VelaNative.appendHostLog("updater", "verified checksum and signing certificate for ${info.version}")
                } catch (ce: CancellationException) {
                    partFile.delete()
                    throw ce
                } catch (err: Throwable) {
                    partFile.delete()
                    VelaNative.appendHostLog("updater", "download failed: ${err.message}")
                    if (jobSeq.get() == myToken) {
                        val code = when (err.message) {
                            "checksum_entry_missing" -> "checksum_failed"
                            else -> "download_failed"
                        }
                        _state.value = AppUpdateState.Error(
                            info = info,
                            code = code,
                            detail = err.message.orEmpty().take(160),
                        )
                    }
                }
            }
        }
    }

    // The cache can change while the user is in Android's install-permission settings.
    internal fun recheckFile(file: File, expected: String, verifyArchive: () -> String?): String? {
        if (!file.isFile || file.length() !in 1L..MAX_APK_BYTES) return "invalid_apk"
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(64 * 1024)
            var total = 0L
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                total += count
                if (total > MAX_APK_BYTES) return "invalid_apk"
                digest.update(buffer, 0, count)
            }
        }
        if (digest.digest().toHexString() != expected) return "sha256_mismatch"
        return verifyArchive()
    }

    suspend fun launchApkInstall(context: Activity, apkFile: File): InstallLaunchOutcome {
        val ready = synchronized(jobLock) {
            val current = _state.value as? AppUpdateState.ReadyToInstall ?: return InstallLaunchOutcome.BLOCKED
            if (current.verifying || current.apkFile != apkFile) return InstallLaunchOutcome.BLOCKED
            _state.value = current.copy(verifying = true)
            current
        }
        val checking = ready.copy(verifying = true)
        try {
            val failure = withContext(Dispatchers.IO) {
                val reason = try {
                    recheckFile(apkFile, ready.verifiedSha256) {
                        UpdateApkVerifier.verify(context.applicationContext, apkFile, ready.info.version)
                    }
                } catch (_: IOException) {
                    "invalid_apk"
                } catch (_: SecurityException) {
                    "invalid_apk"
                }
                if (reason != null) {
                    // A cancelled activity can discard the result as we leave the IO dispatcher.
                    // Invalidate Ready here so finally cannot restore a deleted file.
                    _state.compareAndSet(checking, AppUpdateState.Error(ready.info, reason))
                    apkFile.delete()
                }
                reason
            }
            if (failure != null) return InstallLaunchOutcome.BLOCKED
            currentCoroutineContext().ensureActive()
            if (_state.value != checking || context.isFinishing || context.isDestroyed) {
                return InstallLaunchOutcome.BLOCKED
            }
            return openInstaller(context, apkFile)
        } finally {
            _state.compareAndSet(checking, ready)
        }
    }

    private fun openInstaller(context: Context, apkFile: File): InstallLaunchOutcome {
        if (!apkFile.isFile) return InstallLaunchOutcome.FILE_MISSING
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            runCatching {
                val permIntent = Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:${context.packageName}"),
                ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                context.startActivity(permIntent)
            }
            return InstallLaunchOutcome.NEEDS_UNKNOWN_SOURCES_PERMISSION
        }
        val uri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            apkFile,
        )
        val installIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return if (runCatching { context.startActivity(installIntent) }.isSuccess) {
            InstallLaunchOutcome.LAUNCHED
        } else {
            InstallLaunchOutcome.FILE_MISSING
        }
    }

    fun dismissBanner() {
        val cur = _state.value
        if (cur is AppUpdateState.Available) {
            _state.value = cur.copy(bannerDismissed = true)
        }
    }

    private fun isAllowedGithubHost(host: String): Boolean {
        val lower = host.lowercase(Locale.US)
        return lower == "api.github.com" ||
            lower == "github.com" ||
            lower.endsWith(".github.com") ||
            lower == "githubusercontent.com" ||
            lower.endsWith(".githubusercontent.com")
    }

    private fun openConfiguredConnection(
        url: URL,
        accept: String,
        proxy: Proxy?,
    ): HttpURLConnection {
        val raw = if (proxy != null) url.openConnection(proxy) else url.openConnection()
        return (raw as HttpURLConnection).apply {
            instanceFollowRedirects = false
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
            requestMethod = "GET"
            setRequestProperty("User-Agent", "VelaMirel/${BuildConfig.VERSION_NAME}")
            setRequestProperty("Accept", accept)
        }
    }

    private fun openAllowedHttpsConnection(startUrl: String, accept: String): HttpURLConnection {
        var currentUrl = startUrl
        repeat(MAX_REDIRECTS + 1) {
            val url = URL(currentUrl)
            if (!url.protocol.equals("https", ignoreCase = true) || !isAllowedGithubHost(url.host)) {
                error("disallowed_url_host")
            }
            var conn = openConfiguredConnection(url, accept, proxy = null)
            val code = try {
                conn.responseCode
            } catch (directErr: IOException) {
                conn.disconnect()
                val dpi = VelaDpiProxyController.state.value
                if (dpi.running && dpi.listenPort > 0) {
                    val socksProxy = Proxy(
                        Proxy.Type.SOCKS,
                        InetSocketAddress("127.0.0.1", dpi.listenPort),
                    )
                    conn = openConfiguredConnection(url, accept, proxy = socksProxy)
                    try {
                        conn.responseCode
                    } catch (proxyErr: Throwable) {
                        conn.disconnect()
                        throw proxyErr
                    }
                } else {
                    throw directErr
                }
            } catch (err: Throwable) {
                conn.disconnect()
                throw err
            }
            if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                val loc = conn.getHeaderField("Location").orEmpty()
                conn.disconnect()
                if (loc.isBlank()) error("empty_redirect")
                currentUrl = URL(url, loc).toString()
            } else {
                return conn
            }
        }
        error("too_many_redirects")
    }

    private fun fetchUtf8WithRedirects(urlStr: String, accept: String, maxBytes: Int): String {
        val conn = openAllowedHttpsConnection(urlStr, accept)
        return try {
            val code = conn.responseCode
            if (code !in 200..299) {
                error("http_$code")
            }
            conn.inputStream.use { input ->
                val out = ArrayList<Byte>(4096)
                val buf = ByteArray(4096)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    if (out.size + n > maxBytes) error("response_too_large")
                    for (i in 0 until n) out.add(buf[i])
                }
                String(out.toByteArray(), Charsets.UTF_8)
            }
        } finally {
            conn.disconnect()
        }
    }

    internal fun normalizeVersion(raw: String): String =
        raw.trim()
            .removePrefix("v")
            .removePrefix("V")
            .substringBefore('-')
            .substringBefore('+')
            .trim()

    internal fun isNewerVersion(remote: String, current: String): Boolean {
        val remParts = normalizeVersion(remote).split('.').mapNotNull { it.toIntOrNull() }
        val curParts = normalizeVersion(current).split('.').mapNotNull { it.toIntOrNull() }
        if (remParts.isEmpty() || curParts.isEmpty()) return false
        val maxLen = maxOf(remParts.size, curParts.size)
        for (i in 0 until maxLen) {
            val r = remParts.getOrElse(i) { 0 }
            val c = curParts.getOrElse(i) { 0 }
            if (r != c) return r > c
        }
        return false
    }

    internal fun selectBestApkAsset(
        assets: List<ReleaseAsset>,
        supportedAbis: List<String>,
    ): ReleaseAsset? {
        val apks = assets.filter { it.name.endsWith(".apk", ignoreCase = true) }
        if (apks.isEmpty()) return null
        for (abi in supportedAbis) {
            val normAbi = abi.trim().lowercase(Locale.US)
            if (normAbi.isEmpty()) continue
            val regex = Regex("(^|[-_.])${Regex.escape(normAbi)}(?![-_]64)([-_.]|$)")
            val match = apks.firstOrNull { regex.containsMatchIn(it.name.lowercase(Locale.US)) }
            if (match != null) return match
        }
        apks.firstOrNull { it.name.contains("universal", ignoreCase = true) }?.let { return it }
        val explicitAbiRegex = Regex("(^|[-_.])(arm64[-_]?v8a|armeabi([-_]?v7a)?|x86[-_]?64|x86)([-_.]|$)")
        return if (apks.size == 1 && !explicitAbiRegex.containsMatchIn(apks.first().name.lowercase(Locale.US))) {
            apks.first()
        } else {
            null
        }
    }

    internal fun parseSha256Sums(text: String): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        val lineRegex = Regex("^([0-9a-fA-F]{64})\\s+\\*?(.+)$")
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            val match = lineRegex.matchEntire(line) ?: continue
            val hash = match.groupValues[1].lowercase(Locale.US)
            val fileName = match.groupValues[2].trim().substringAfterLast('/').substringAfterLast('\\')
            if (fileName.isNotEmpty()) {
                out[fileName.lowercase(Locale.US)] = hash
            }
        }
        return out
    }

    internal fun evaluateLatestRelease(
        rawJson: String,
        currentVersion: String,
        supportedAbis: List<String>,
    ): AppUpdateState {
        val invalidRelease = AppUpdateState.Error(info = null, code = "check_failed")
        val root = runCatching { JsonParser.parseString(rawJson).asJsonObject }.getOrNull()
            ?: return invalidRelease
        if (root.get("draft")?.takeIf { it.isJsonPrimitive }?.asBoolean == true) return invalidRelease
        if (root.get("prerelease")?.takeIf { it.isJsonPrimitive }?.asBoolean == true) return invalidRelease
        val tagName = root.get("tag_name")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
        val version = normalizeVersion(tagName)
        if (!Regex("[vV]?[0-9]+[.][0-9]+[.][0-9]+").matches(tagName) ||
            version.split('.').any { it.toIntOrNull() == null }
        ) return invalidRelease
        if (!isNewerVersion(version, currentVersion)) {
            return AppUpdateState.NoUpdate(
                publishedVersion = version,
                installedIsNewer = isNewerVersion(currentVersion, version),
            )
        }

        val title = root.get("name")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
        val notes = root.get("body")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
        // Keep the tag numeric so 1.1.0 sees this release through /releases/latest too.
        val kind = when {
            title.startsWith("[HOTFIX]", ignoreCase = true) -> UpdateKind.HOTFIX
            title.startsWith("[FIX]", ignoreCase = true) -> UpdateKind.FIX
            title.startsWith("[MAIN]", ignoreCase = true) -> UpdateKind.MAIN
            version.substringAfterLast('.').toInt() > 0 -> UpdateKind.FIX
            else -> UpdateKind.MAIN
        }
        val htmlUrl = root.get("html_url")?.takeIf { it.isJsonPrimitive }?.asString?.trim()
            ?.takeIf { candidate ->
                runCatching {
                    val u = URL(candidate)
                    u.protocol.equals("https", ignoreCase = true) && isAllowedGithubHost(u.host)
                }.getOrDefault(false)
            } ?: GITHUB_RELEASES_URL
        val noApk = AppUpdateState.Error(info = null, code = "no_apk", publishedVersion = version)
        val assetsArr = root.get("assets")?.takeIf { it.isJsonArray }?.asJsonArray ?: return noApk
        val assets = ArrayList<ReleaseAsset>(assetsArr.size())
        for (el in assetsArr) {
            if (!el.isJsonObject) continue
            val obj = el.asJsonObject
            val name = obj.get("name")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
            val dlUrl = obj.get("browser_download_url")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
            val size = obj.get("size")?.takeIf { it.isJsonPrimitive }?.let {
                runCatching { it.asLong }.getOrDefault(0L)
            } ?: 0L
            if (name.isNotEmpty() && dlUrl.startsWith("https://")) {
                assets.add(ReleaseAsset(name = name, downloadUrl = dlUrl, sizeBytes = size))
            }
        }
        val apkAsset = selectBestApkAsset(assets, supportedAbis) ?: return noApk
        val shaAsset = assets.firstOrNull {
            it.name.equals("SHA256SUMS.txt", ignoreCase = true) ||
                it.name.endsWith("SHA256SUMS.txt", ignoreCase = true)
        }
        val info = UpdateReleaseInfo(
            tagName = tagName,
            version = version,
            releaseNotes = notes,
            htmlUrl = htmlUrl,
            apkAsset = apkAsset,
            sha256SumsAsset = shaAsset,
            kind = kind,
        )
        return AppUpdateState.Available(info)
    }
}
