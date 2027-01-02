package app.velamirel.client.dpi

import android.content.Context
import app.velamirel.client.core.CustomStrategyProbeResult
import app.velamirel.client.settings.VelaSettingsStore
import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.nio.charset.StandardCharsets
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/**
 * Single validated entry loaded from a remote ByeByeDPI strategy catalog.
 */
data class RemoteStrategyEntry(
    val id: String,
    val index: Int,
    val name: String,
    val args: String,
    val validation: DpiStrategyValidation,
)

/**
 * Cached or freshly downloaded remote strategy catalog snapshot.
 */
data class RemoteCatalogSnapshot(
    val sourceUrl: String,
    val sourceLabel: String,
    val fetchedAtMs: Long,
    val entries: List<RemoteStrategyEntry>,
)

enum class StrategyProbeProfile {
    FAST,
    YOUTUBE,
    FULL,
    CUSTOM,
    GITHUB,
}

enum class BatchTestStatus {
    PENDING,
    TESTING,
    OK_PQ,
    OK_TLS,
    PARTIAL,
    FAILED,
}

data class BatchStrategyTestState(
    val entry: RemoteStrategyEntry,
    val status: BatchTestStatus = BatchTestStatus.PENDING,
    val result: CustomStrategyProbeResult? = null,
)

/**
 * Dynamically fetches, parses, caches, and ranks remote ByeByeDPI strategy lists
 * (`romanvht/ByeByeDPI`'s `proxytest_strategies.list` via RU-resilient HTTPS mirrors
 * or a user-supplied custom HTTPS URL) without vendoring third-party GPL assets.
 */
object RemoteStrategyCatalog {
    const val BYEBYEDPI_JSDELIVR_URL =
        "https://cdn.jsdelivr.net/gh/romanvht/ByeByeDPI@master/app/src/main/assets/proxytest_strategies.list"
    const val BYEBYEDPI_RAW_GITHUB_URL =
        "https://raw.githubusercontent.com/romanvht/ByeByeDPI/master/app/src/main/assets/proxytest_strategies.list"
    const val MAX_REMOTE_BYTES = 256 * 1024
    const val MAX_CATALOG_STRATEGIES = 200
    const val CONNECT_TIMEOUT_MS = 8_000
    const val READ_TIMEOUT_MS = 8_000
    const val CACHE_FILE_NAME = "remote_strategy_catalog.json"
    const val PREF_KEY_SOURCE_URL = "remote_strategy_catalog_url"
    const val PREF_KEY_CUSTOM_PROBE_DOMAINS = "remote_strategy_probe_domains"
    const val MAX_PROBE_DOMAINS = 20

    val YOUTUBE_PROBE_DOMAINS: List<String> = listOf(
        "www.youtube.com",
        "youtube.com",
        "youtu.be",
        "redirector.googlevideo.com",
        "manifest.googlevideo.com",
        "i.ytimg.com",
        "i9.ytimg.com",
        "yt3.ggpht.com",
        "youtubei.googleapis.com",
        "signaler-pa.youtube.com",
    )

    val FULL_PROBE_DOMAINS: List<String> = YOUTUBE_PROBE_DOMAINS + listOf(
        "discord.com",
        "gateway.discord.gg",
        "graph.facebook.com",
        "instagram.com",
    )

    val GITHUB_PROBE_DOMAINS: List<String> = listOf(
        "github.com",
        "github.githubassets.com",
        "raw.githubusercontent.com",
        "avatars.githubusercontent.com",
        "api.github.com",
    )

    fun domainsForProfile(profile: StrategyProbeProfile, customRaw: String): List<String> = when (profile) {
        StrategyProbeProfile.FAST -> emptyList()
        StrategyProbeProfile.YOUTUBE -> YOUTUBE_PROBE_DOMAINS
        StrategyProbeProfile.FULL -> FULL_PROBE_DOMAINS
        StrategyProbeProfile.GITHUB -> GITHUB_PROBE_DOMAINS
        StrategyProbeProfile.CUSTOM -> parseCustomDomainsText(customRaw).ifEmpty { YOUTUBE_PROBE_DOMAINS }
    }

    internal fun usesCustomDomainFallback(profile: StrategyProbeProfile, raw: String): Boolean =
        profile == StrategyProbeProfile.CUSTOM && parseCustomDomainsText(raw).isEmpty()

    // Rust only attempts an HTTP body transfer in the fast probe or when www.youtube.com is requested.
    internal fun checksTlsOnly(domains: List<String>): Boolean =
        domains.isNotEmpty() && "www.youtube.com" !in domains

    internal fun probeStatus(domains: List<String>, result: CustomStrategyProbeResult?): BatchTestStatus = when {
        result?.ok != true -> BatchTestStatus.FAILED
        checksTlsOnly(domains) && result.domainsPassed < maxOf(domains.size, result.domainsTotal) -> BatchTestStatus.PARTIAL
        result.pqTlsOk -> BatchTestStatus.OK_PQ
        else -> BatchTestStatus.OK_TLS
    }

    fun parseCustomDomainsText(raw: String): List<String> {
        val seen = LinkedHashSet<String>()
        val out = ArrayList<String>()
        for (token in raw.split(Regex("[\\s,;]+"))) {
            var h = token.trim().lowercase()
            if (h.isEmpty()) continue
            if (h.startsWith("https://")) h = h.removePrefix("https://")
            if (h.startsWith("http://")) h = h.removePrefix("http://")
            h = h.substringBefore('/').substringBefore('?').substringBefore('#').substringBefore(':').trimEnd('.')
            if (h.length !in 3..253 || !h.contains('.') || h.contains("..")) continue
            if (!h.all { it in 'a'..'z' || it in '0'..'9' || it == '.' || it == '-' }) continue
            if (seen.add(h)) {
                out.add(h)
                if (out.size >= MAX_PROBE_DOMAINS) break
            }
        }
        return out
    }

    fun formatDomainProbeReport(
        strategyName: String,
        args: String,
        res: CustomStrategyProbeResult,
    ): String = buildString {
        appendLine(strategyName)
        appendLine(args)
        if (res.domainsTotal > 0) {
            val pct = (res.domainsPassed * 100) / res.domainsTotal
            val avg = if (res.handshakeMs > 0) " · ${res.handshakeMs} ms" else ""
            appendLine("${res.domainsPassed}/${res.domainsTotal} ($pct%)$avg")
        }
        for (d in res.domains) {
            if (d.ok) {
                val rtt = if (d.rttMs > 0) " · ${d.rttMs} ms" else ""
                appendLine("${d.host}  1/1$rtt")
            } else {
                val err = if (d.error.isNotBlank()) " (${d.error})" else ""
                appendLine("${d.host}  0/1$err")
            }
        }
    }.trimEnd()

    private val gson = GsonBuilder().disableHtmlEscaping().create()

    /**
     * Returns `""` when blank (meaning default mirrors), trimmed HTTPS URL when valid,
     * or `null` when the input uses a disallowed scheme or malformed syntax.
     */
    fun validateCustomUrl(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ""
        if (trimmed.any { it.isWhitespace() }) return null
        return runCatching {
            val uri = URI(trimmed)
            val scheme = uri.scheme?.lowercase() ?: return null
            if (scheme != "https") return null
            if (uri.host.isNullOrBlank()) return null
            trimmed
        }.getOrNull()
    }

    fun sourceLabelForUrl(url: String): String = when (url) {
        BYEBYEDPI_JSDELIVR_URL -> "jsDelivr"
        BYEBYEDPI_RAW_GITHUB_URL -> "GitHub Raw"
        else -> "HTTPS"
    }

    internal fun matchesSource(selected: String, actual: String): Boolean =
        if (selected.isBlank()) {
            actual == BYEBYEDPI_JSDELIVR_URL || actual == BYEBYEDPI_RAW_GITHUB_URL
        } else {
            validateCustomUrl(selected) == actual
        }

    /**
     * Parses either plain-text `.list`/`.txt` (1 strategy per line) or JSON
     * (`[...]` or `{"strategies":[...]}`), substituting `{sni}`, validating via
     * [DpiStrategyCatalog.validateByeDpiStrategy], and deduplicating by normalized args.
     */
    fun parseCatalogText(
        raw: String,
        defaultSni: String = DpiStrategyCatalog.DEFAULT_PLACEHOLDER_SNI,
    ): List<RemoteStrategyEntry> {
        val trimmed = raw.removePrefix("\uFEFF").trim()
        if (trimmed.isEmpty()) return emptyList()

        val candidates: List<Pair<String?, String>> = if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
            parseJsonCandidates(trimmed)
        } else {
            parsePlainListCandidates(trimmed)
        }

        val seenArgs = LinkedHashSet<String>()
        val entries = ArrayList<RemoteStrategyEntry>()
        for ((rawName, rawArgs) in candidates) {
            if (entries.size >= MAX_CATALOG_STRATEGIES) break
            val substituted = DpiStrategyCatalog.substitutePlaceholders(rawArgs, defaultSni)
            val validation = DpiStrategyCatalog.validateByeDpiStrategy(substituted)
            if (!validation.ok) continue
            if (!seenArgs.add(validation.normalizedArgs)) continue

            val index = entries.size + 1
            val cleanName = rawName
                ?.let { DpiStrategyCatalog.sanitizeName(it) }
                ?.takeIf { it.isNotEmpty() }
                ?: "#$index"
            entries.add(
                RemoteStrategyEntry(
                    id = "remote_$index",
                    index = index,
                    name = cleanName,
                    args = validation.normalizedArgs,
                    validation = validation,
                )
            )
        }
        return entries
    }

    /**
     * Orders batch results live: OOB-free PQ-OK first, then OOB PQ-OK, then OOB-free TLS-OK,
     * then OOB TLS-OK; within each tier higher pass-ratio wins first, then lowest latency.
     */
    fun sortBatchResults(items: List<BatchStrategyTestState>): List<BatchStrategyTestState> =
        items.sortedWith(
            compareBy<BatchStrategyTestState> { statusRank(it) }
                .thenByDescending { passRatioKey(it) }
                .thenBy { item ->
                    if (item.status == BatchTestStatus.OK_PQ || item.status == BatchTestStatus.OK_TLS) {
                        item.result?.handshakeMs?.takeIf { it > 0 } ?: Int.MAX_VALUE
                    } else {
                        Int.MAX_VALUE
                    }
                }
                .thenBy { it.entry.index }
        )

    private fun passRatioKey(item: BatchStrategyTestState): Int {
        if (item.status != BatchTestStatus.OK_PQ && item.status != BatchTestStatus.OK_TLS &&
            item.status != BatchTestStatus.PARTIAL
        ) return -1
        val res = item.result ?: return -1
        if (res.domainsTotal <= 0) return 10_000
        return (res.domainsPassed * 10_000) / res.domainsTotal
    }

    private fun statusRank(item: BatchStrategyTestState): Int = when (item.status) {
        BatchTestStatus.OK_PQ -> if (!item.entry.validation.hasOob) 0 else 1
        BatchTestStatus.OK_TLS -> if (!item.entry.validation.hasOob) 2 else 3
        BatchTestStatus.PARTIAL -> 4
        BatchTestStatus.TESTING -> 5
        BatchTestStatus.PENDING -> 6
        BatchTestStatus.FAILED -> 7
    }

    private fun parseJsonCandidates(trimmed: String): List<Pair<String?, String>> {
        val out = ArrayList<Pair<String?, String>>()
        val root = runCatching { JsonParser.parseString(trimmed) }.getOrNull() ?: return out
        val arr: JsonArray = when {
            root.isJsonArray -> root.asJsonArray
            root.isJsonObject -> root.asJsonObject.get("strategies")?.takeIf { it.isJsonArray }?.asJsonArray
                ?: return out
            else -> return out
        }
        for (el in arr) {
            when {
                el.isJsonPrimitive && el.asJsonPrimitive.isString -> {
                    out.add(null to el.asString)
                }
                el.isJsonObject -> {
                    val obj = el.asJsonObject
                    val args = obj.get("args")?.takeIf { it.isJsonPrimitive }?.asString ?: continue
                    val name = obj.get("name")?.takeIf { it.isJsonPrimitive }?.asString
                    out.add(name to args)
                }
            }
        }
        return out
    }

    private fun parsePlainListCandidates(trimmed: String): List<Pair<String?, String>> {
        val out = ArrayList<Pair<String?, String>>()
        for (rawLine in trimmed.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//")) continue
            val pipeIdx = line.indexOf('|')
            if (pipeIdx > 0 && !line.startsWith("-")) {
                val left = line.substring(0, pipeIdx).trim()
                val right = line.substring(pipeIdx + 1).trim()
                if (left.isNotEmpty() && right.startsWith("-")) {
                    out.add(left to right)
                    continue
                }
            }
            out.add(null to line)
        }
        return out
    }

    suspend fun fetchFromUrlOrMirrors(
        customUrl: String = "",
        defaultSni: String = DpiStrategyCatalog.DEFAULT_PLACEHOLDER_SNI,
    ): Result<RemoteCatalogSnapshot> = withContext(Dispatchers.IO) {
        val urls = if (customUrl.isNotBlank()) {
            val valid = validateCustomUrl(customUrl)
                ?: return@withContext Result.failure(IllegalArgumentException("HTTPS URL required"))
            listOf(valid)
        } else {
            listOf(BYEBYEDPI_JSDELIVR_URL, BYEBYEDPI_RAW_GITHUB_URL)
        }

        var lastError: Throwable? = null
        for (url in urls) {
            val attempt = runCatching {
                val body = downloadBoundedHttpsText(url)
                val entries = parseCatalogText(body, defaultSni)
                if (entries.isEmpty()) {
                    throw IllegalStateException("No valid strategies found")
                }
                RemoteCatalogSnapshot(
                    sourceUrl = url,
                    sourceLabel = sourceLabelForUrl(url),
                    fetchedAtMs = System.currentTimeMillis(),
                    entries = entries,
                )
            }
            if (attempt.isSuccess) return@withContext attempt
            lastError = attempt.exceptionOrNull()
        }
        Result.failure(lastError ?: IllegalStateException("Catalog download failed"))
    }

    private fun downloadBoundedHttpsText(urlStr: String): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "VelaMirel-Android")
            setRequestProperty("Accept", "text/plain, application/json;q=0.9, */*;q=0.5")
        }
        return try {
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code")
            }
            if (!conn.url.protocol.equals("https", ignoreCase = true)) {
                throw IllegalStateException("HTTPS redirect required")
            }
            val buffer = ByteArray(4096)
            val baos = ByteArrayOutputStream()
            conn.inputStream.use { input ->
                var total = 0
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    total += read
                    if (total > MAX_REMOTE_BYTES) {
                        throw IllegalStateException("Catalog exceeds 256 KB limit")
                    }
                    baos.write(buffer, 0, read)
                }
            }
            baos.toString(StandardCharsets.UTF_8.name())
        } finally {
            conn.disconnect()
        }
    }

    internal fun decodeCache(text: String, legacyUrl: String?): SavedCatalog? {
        val obj = JsonParser.parseString(text).asJsonObject
        val sourceUrl = validateCustomUrl(obj.get("sourceUrl")?.asString ?: return null)
            ?.takeIf { it.isNotBlank() } ?: return null
        // Only old files had a separate preference. Keep a mismatched draft visible as such.
        val selected = if (obj.has("selectedUrl")) {
            val url = obj.get("selectedUrl").asString
            if (!matchesSource(url, sourceUrl)) return null
            url
        } else {
            if (!obj.has("sourceLabel")) return null
            legacyUrl ?: sourceUrl
        }
        val fetchedAtMs = obj.get("fetchedAtMs")?.asLong?.takeIf { it > 0 } ?: return null
        val arr = obj.getAsJsonArray("entries") ?: return null
        if (arr.size() !in 1..MAX_CATALOG_STRATEGIES) return null
        val entries = ArrayList<RemoteStrategyEntry>(arr.size())
        val seenArgs = LinkedHashSet<String>()
        for (el in arr) {
            if (!el.isJsonObject) return null
            val item = el.asJsonObject
            val rawArgs = item.get("args")?.asString ?: return null
            val validation = DpiStrategyCatalog.validateByeDpiStrategy(rawArgs)
            if (!validation.ok || !seenArgs.add(validation.normalizedArgs)) return null
            val index = entries.size + 1
            val name = item.get("name")?.asString
                ?.let { DpiStrategyCatalog.sanitizeName(it) }
                ?.takeIf { it.isNotEmpty() }
                ?: "#$index"
            entries.add(
                RemoteStrategyEntry(
                    id = "remote_$index",
                    index = index,
                    name = name,
                    args = validation.normalizedArgs,
                    validation = validation,
                )
            )
        }
        return SavedCatalog(
            selected,
            RemoteCatalogSnapshot(sourceUrl, sourceLabelForUrl(sourceUrl), fetchedAtMs, entries),
        )
    }

    internal fun encodeCache(selectedUrl: String, snapshot: RemoteCatalogSnapshot): String {
        val root = JsonObject().apply {
            addProperty("selectedUrl", selectedUrl)
            addProperty("sourceUrl", snapshot.sourceUrl)
            addProperty("fetchedAtMs", snapshot.fetchedAtMs)
            val arr = JsonArray()
            for (entry in snapshot.entries) {
                arr.add(JsonObject().apply {
                    addProperty("name", entry.name)
                    addProperty("args", entry.args)
                })
            }
            add("entries", arr)
        }
        return gson.toJson(root)
    }

    fun loadSavedSourceUrl(context: Context): String = runCatching {
        context.getSharedPreferences(VelaSettingsStore.PREFS_NAME, Context.MODE_PRIVATE)
            .getString(PREF_KEY_SOURCE_URL, "")
            .orEmpty()
    }.getOrDefault("")

    fun loadCustomProbeDomains(context: Context): String = runCatching {
        context.getSharedPreferences(VelaSettingsStore.PREFS_NAME, Context.MODE_PRIVATE)
            .getString(PREF_KEY_CUSTOM_PROBE_DOMAINS, "")
            .orEmpty()
    }.getOrDefault("")

    fun saveCustomProbeDomains(context: Context, raw: String) {
        runCatching {
            context.getSharedPreferences(VelaSettingsStore.PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(PREF_KEY_CUSTOM_PROBE_DOMAINS, raw.trim())
                .apply()
        }
    }
}

internal data class SavedCatalog(
    val selectedUrl: String,
    val snapshot: RemoteCatalogSnapshot? = null,
    val recovered: Boolean = false,
) {
    fun matches(url: String): Boolean =
        snapshot != null && RemoteStrategyCatalog.matchesSource(url, snapshot.sourceUrl)
}

internal class CatalogSaveException(cause: Exception) : IOException(cause)

/** One file commits both the requested source and the actual mirror. All disk access runs on IO. */
internal class CatalogStore(
    directory: File,
    private val replace: (File, File) -> Unit = { from, to -> android.system.Os.rename(from.path, to.path) },
) {
    private val primary = File(directory, RemoteStrategyCatalog.CACHE_FILE_NAME)
    private val backup = File(directory, primary.name + ".previous")

    private companion object {
        val diskLock = Any()
        const val MAX_CACHE_BYTES = RemoteStrategyCatalog.MAX_REMOTE_BYTES * 8L
    }

    fun load(legacyUrl: String): SavedCatalog = synchronized(diskLock) {
        read(primary, legacyUrl)
            ?: read(backup, legacyUrl)?.copy(recovered = true)
            ?: SavedCatalog(legacyUrl)
    }

    private fun read(file: File, legacyUrl: String?): SavedCatalog? = runCatching {
        if (file.length() !in 1L..MAX_CACHE_BYTES) return null
        RemoteStrategyCatalog.decodeCache(file.readText(), legacyUrl)
    }.getOrNull()

    suspend fun refresh(
        url: String,
        fetch: suspend (String) -> Result<RemoteCatalogSnapshot> = { RemoteStrategyCatalog.fetchFromUrlOrMirrors(it) },
    ): Result<SavedCatalog> = withContext(Dispatchers.IO) {
        val selected = url.trim()
        val result = fetch(selected)
        val context = currentCoroutineContext()
        result.mapCatching { snapshot ->
            synchronized(diskLock) {
                context.ensureActive()
                try {
                    val text = RemoteStrategyCatalog.encodeCache(selected, snapshot)
                    val checked = requireNotNull(RemoteStrategyCatalog.decodeCache(text, selected))
                    // Never rotate a broken primary over a valid backup. For a legacy backup use
                    // its own source, since the separate preference may describe a failed update.
                    read(primary, null)?.let { old ->
                        val previous = requireNotNull(old.snapshot)
                        writeAtomic(backup, RemoteStrategyCatalog.encodeCache(old.selectedUrl, previous))
                    }
                    writeAtomic(primary, text)
                    checked
                } catch (e: Exception) {
                    throw CatalogSaveException(e)
                }
            }
        }
    }

    private fun writeAtomic(target: File, text: String) {
        val temp = File(target.parentFile, target.name + ".tmp")
        try {
            temp.outputStream().use { out ->
                out.write(text.toByteArray(StandardCharsets.UTF_8))
                out.fd.sync()
            }
            check(temp.length() in 1L..MAX_CACHE_BYTES)
            replace(temp, target)
        } finally {
            temp.delete()
        }
    }
}
