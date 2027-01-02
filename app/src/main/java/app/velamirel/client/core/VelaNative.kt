package app.velamirel.client.core

import android.content.Context
import android.os.SystemClock
import android.util.Log
import com.google.gson.GsonBuilder
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.annotations.SerializedName
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference

data class VelaCoreInfo(
    @SerializedName("engine") val engine: String = "",
    @SerializedName("version") val version: String = "",
    @SerializedName("virtualTunDnsV4") val virtualTunDnsV4: String = "192.0.2.3",
    @SerializedName("virtualTunDnsV6") val virtualTunDnsV6: String = "2001:db8:1111::3",
    @SerializedName("warpSafeMss") val warpSafeMss: Int = 1140,
    @SerializedName("handshakeCapBytes") val handshakeCapBytes: Int = 16384,
    @SerializedName("rescueCapMs") val rescueCapMs: Long = 52_000L,
    @SerializedName("stunDecoySampleBytes") val stunDecoySampleBytes: Int = 96,
    @SerializedName("dynamicJniMask") val dynamicJniMask: Int = 0,
    @SerializedName("initialWarpPhase") val initialWarpPhase: String = "h3_standard",
)

data class MirrlyListenPorts(
    val mtprotoPort: Int,
    val socks5Port: Int,
)

enum class DpiPreset(val code: Int, val key: String) {
    AUTO_BALANCED(0, "auto_balanced"),
    MOBILE_LTE(1, "mobile_lte"),
    HOME_ISP(2, "home_isp"),
    AGGRESSIVE_16KB(3, "aggressive_16kb");

    fun next(): DpiPreset = entries[(ordinal + 1) % entries.size]

    companion object {
        fun fromKey(raw: String?): DpiPreset =
            entries.firstOrNull { it.key == raw } ?: AUTO_BALANCED
    }
}

data class DpiTelemetrySnapshot(
    @SerializedName("running") val running: Boolean = false,
    @SerializedName("listenPort") val listenPort: Int = 0,
    @SerializedName("preset") val preset: String = "auto_balanced",
    @SerializedName("activeConns") val activeConns: Long = 0L,
    @SerializedName("totalConns") val totalConns: Long = 0L,
    @SerializedName("handshakeOk") val handshakeOk: Long = 0L,
    @SerializedName("zeroEof") val zeroEof: Long = 0L,
    @SerializedName("tcpResets") val tcpResets: Long = 0L,
    @SerializedName("synTimeouts") val synTimeouts: Long = 0L,
    @SerializedName("throttled16kb") val throttled16kb: Long = 0L,
    @SerializedName("rxBytes") val rxBytes: Long = 0L,
    @SerializedName("txBytes") val txBytes: Long = 0L,
)

enum class TunnelRoutingMode(val code: Int, val key: String) {
    DPI_ONLY(0, "dpi_only"),
    HYBRID_WARP_SPLIT(1, "hybrid_split"),
    FULL_WARP_AWG(2, "full_warp_awg"),
    FULL_WARP_MASQUE(3, "full_warp_masque");

    fun next(): TunnelRoutingMode = entries[(ordinal + 1) % entries.size]

    fun requiresWarpCredentials(): Boolean = this != DPI_ONLY

    companion object {
        fun fromKey(raw: String?): TunnelRoutingMode =
            entries.firstOrNull { it.key == raw } ?: HYBRID_WARP_SPLIT
    }
}

data class AwgEnrollmentResult(
    @SerializedName("ok") val ok: Boolean = false,
    @SerializedName("privateKey") val privateKey: String = "",
    @SerializedName("publicKey") val publicKey: String = "",
    @SerializedName("peerPublicKey") val peerPublicKey: String = "",
    @SerializedName("clientId") val clientId: String = "",
    @SerializedName("reserved") val reserved: List<Int> = emptyList(),
    @SerializedName("addressV4") val addressV4: String = "172.16.0.2",
    @SerializedName("addressV6") val addressV6: String = "",
    @SerializedName("regId") val regId: String = "",
    @SerializedName("token") val token: String = "",
    @SerializedName("accountType") val accountType: String = "free",
    @SerializedName("error") val error: String? = null,
)

data class TunWarpConfigPayload(
    @SerializedName("mode") val mode: Int = 0,
    @SerializedName("privateKey") val privateKey: String = "",
    @SerializedName("peerPublicKey") val peerPublicKey: String = "",
    @SerializedName("presharedKey") val presharedKey: String = "",
    @SerializedName("clientId") val clientId: String = "",
    @SerializedName("addressV4") val addressV4: String = "172.16.0.2",
    @SerializedName("addressV6") val addressV6: String = "",
    @SerializedName("customEndpoint") val customEndpoint: String = "",
    @SerializedName("strictCustomEndpoint") val strictCustomEndpoint: Boolean = false,
    @SerializedName("networkKey") val networkKey: String = "default",
    @SerializedName("customSplitDomains") val customSplitDomains: String = "",
    @SerializedName("customBypassDomains") val customBypassDomains: String = "",
    @SerializedName("bypassDomainsOnly") val bypassDomainsOnly: Boolean = false,
    @SerializedName("isCloudflareAnycast") val isCloudflareAnycast: Boolean = true,
    @SerializedName("s1") val s1: Int = 0,
    @SerializedName("s2") val s2: Int = 0,
    @SerializedName("s3") val s3: Int = 0,
    @SerializedName("s4") val s4: Int = 0,
    @SerializedName("jc") val jc: Int = 0,
    @SerializedName("jmin") val jmin: Int = 0,
    @SerializedName("jmax") val jmax: Int = 0,
    @SerializedName("h1") val h1: Long = 1L,
    @SerializedName("h1Max") val h1Max: Long = 1L,
    @SerializedName("h2") val h2: Long = 2L,
    @SerializedName("h2Max") val h2Max: Long = 2L,
    @SerializedName("h3") val h3: Long = 3L,
    @SerializedName("h3Max") val h3Max: Long = 3L,
    @SerializedName("h4") val h4: Long = 4L,
    @SerializedName("h4Max") val h4Max: Long = 4L,
    @SerializedName("customDnsV4") val customDnsV4: String = "",
    @SerializedName("customI1") val customI1: String = "",
    @SerializedName("customI2") val customI2: String = "",
    @SerializedName("customI3") val customI3: String = "",
    @SerializedName("customI4") val customI4: String = "",
    @SerializedName("customI5") val customI5: String = "",
    @SerializedName("disableJunk") val disableJunk: Boolean = false,
    @SerializedName("dpiOverridesOnly") val dpiOverridesOnly: Boolean = false,
    @SerializedName("dpiMethod") val dpiMethod: String = "auto",
    @SerializedName("dpiTlsRec") val dpiTlsRec: Boolean = true,
    @SerializedName("dpiAnti16kb") val dpiAnti16kb: Boolean = false,
    @SerializedName("dpiDropSack") val dpiDropSack: Boolean = false,
    @SerializedName("dpiCustomArgs") val dpiCustomArgs: String = "",
    @SerializedName("clockChanged") val clockChanged: Boolean = false,
    @SerializedName("handoverOnly") val handoverOnly: Boolean = false,
    @SerializedName("directUdpResetOnly") val directUdpResetOnly: Boolean = false,
    @SerializedName("screenStateOnly") val screenStateOnly: Boolean = false,
    @SerializedName("screenOn") val screenOn: Boolean = true,
    @SerializedName("awgI1Preset") val awgI1Preset: String = "auto",
    @SerializedName("disableI1Decoy") val disableI1Decoy: Boolean = false,
    @SerializedName("personalWarpHint") val personalWarpHint: String = "",
)

data class MasqueStatusSnapshot(
    @SerializedName("phase") val phase: String = "disconnected",
    @SerializedName("transport") val transport: String = "auto",
    @SerializedName("endpointFamily") val endpointFamily: String = "",
    @SerializedName("ipv4Available") val ipv4Available: Boolean = false,
    @SerializedName("ipv6Available") val ipv6Available: Boolean = false,
    @SerializedName("txBytes") val txBytes: Long = 0L,
    @SerializedName("rxBytes") val rxBytes: Long = 0L,
    @SerializedName("reconnectCount") val reconnectCount: Long = 0L,
    @SerializedName("activeDnsProvider") val activeDnsProvider: String = "",
    @SerializedName("dnsLatencyMs") val dnsLatencyMs: Long = 0L,
    @SerializedName("activeGameDnsProvider") val activeGameDnsProvider: String = "",
    @SerializedName("gameDnsLatencyMs") val gameDnsLatencyMs: Long = 0L,
    @SerializedName("smartDnsQueries") val smartDnsQueries: Long = 0L,
    @SerializedName("errorCode") val errorCode: String = "",
    @SerializedName("errorMessage") val errorMessage: String = "",
)

data class TunTelemetrySnapshot(
    @SerializedName("running") val running: Boolean = false,
    @SerializedName("preset") val preset: String = "auto_balanced",
    @SerializedName("activeTcpFlows") val activeTcpFlows: Long = 0L,
    @SerializedName("dpiFlows") val dpiFlows: Long = 0L,
    @SerializedName("telegramFlows") val telegramFlows: Long = 0L,
    @SerializedName("droppedQuic") val droppedQuic: Long = 0L,
    @SerializedName("tunRxPkts") val tunRxPkts: Long = 0L,
    @SerializedName("tunTxPkts") val tunTxPkts: Long = 0L,
    @SerializedName("dnsQueries") val dnsQueries: Long = 0L,
    @SerializedName("dnsCacheHits") val dnsCacheHits: Long = 0L,
    @SerializedName("dnsFastSynth") val dnsFastSynth: Long = 0L,
    @SerializedName("dnsAiSplit") val dnsAiSplit: Long = 0L,
    @SerializedName("dnsRttMs") val dnsRttMs: Long = 0L,
    @SerializedName("dpiHandshakeOk") val dpiHandshakeOk: Long = 0L,
    @SerializedName("dpiZeroEof") val dpiZeroEof: Long = 0L,
    @SerializedName("dpiThrottled16kb") val dpiThrottled16kb: Long = 0L,
    @SerializedName("rxBytes") val rxBytes: Long = 0L,
    @SerializedName("txBytes") val txBytes: Long = 0L,
    @SerializedName("warpMode") val warpMode: String = "disabled",
    @SerializedName("warpPhase") val warpPhase: Int = 0,
    @SerializedName("awgConnected") val awgConnected: Boolean = false,
    @SerializedName("awgHandshakes") val awgHandshakes: Long = 0L,
    @SerializedName("warpSplitPkts") val warpSplitPkts: Long = 0L,
    @SerializedName("telegramWarpUdp") val telegramWarpUdp: Long = 0L,
    @SerializedName("warpMssClamped") val warpMssClamped: Long = 0L,
    @SerializedName("awgRxBytes") val awgRxBytes: Long = 0L,
    @SerializedName("awgTxBytes") val awgTxBytes: Long = 0L,
    @SerializedName("awgEscalatedH2") val awgEscalatedH2: Boolean = false,
    @SerializedName("awgSampleNetwork") val awgSampleNetwork: String = "",
    @SerializedName("awgTcpDataAgeMs") val awgTcpDataAgeMs: Long = -1,
    @SerializedName("awgIssueAgeMs") val awgIssueAgeMs: Long = -1,
    @SerializedName("awgIssue") val awgIssue: String = "",
    @SerializedName("awgIssueCount") val awgIssueCount: Int = 0,
    @SerializedName("awgTcpDataPackets") val awgTcpDataPackets: Long = 0,
    @SerializedName("directQuicSent") val directQuicSent: Long = 0L,
    @SerializedName("directQuicReply") val directQuicReply: Long = 0L,
    @SerializedName("directQuicData") val directQuicData: Long = 0L,
    @SerializedName("directQuicTimeout") val directQuicTimeout: Long = 0L,
    @SerializedName("directQuicFallback") val directQuicFallback: Long = 0L,
)

internal enum class AutopilotDecision(val action: String, val reason: String) {
    ADJUSTED_HANDSHAKES("adjusted", "handshake_errors"),
    ADJUSTED_DATA("adjusted", "data_stalls"),
    RESTORED("restored", "quality_drop"),
    CONFIRMED("confirmed", "stable_data"),
    KEPT("kept", "check_incomplete"),
    RECOVERED("recovered", "traffic_recovered"),
    SELECTED("selected", "probe_ok"),
}

internal enum class AutopilotHealth(val code: String) {
    DATA_OK("data_ok"),
    CONNECT_TIMEOUT("connect_timeout"),
    HANDSHAKE_ERRORS("handshake_errors"),
    DATA_STALLS("data_stalls"),
    MIXED("mixed"),
    INSUFFICIENT("insufficient"),
}

private val historyNetworkKey = Regex("(wifi|cell)_[1-9][0-9]*_b[0-9]+_(vpn|standalone)")

// One video-server TCP relay. These counters do not describe the player's buffer or frames.
data class VideoTcpObservation(
    val bytes: Long,
    val activeSeconds: Int,
    val gapSeconds: Int,
    val ageMs: Long,
    val sampledAtMs: Long? = null,
) {
    internal fun remainingMs(nowMs: Long): Long {
        val sampled = sampledAtMs ?: return 0L
        if (nowMs < sampled) return 0L
        // Expire after three missed VPN monitor ticks, or sooner if the last data ages out.
        return (minOf(6_000L, 30_000L - ageMs) - (nowMs - sampled)).coerceAtLeast(0L)
    }
}

data class AutopilotStatusSnapshot(
    @SerializedName("state") val state: String = "idle",
    @SerializedName("diagnosis") val diagnosis: String = "idle",
    @SerializedName("activeLabel") val activeLabel: String = "",
    @SerializedName("activePresetCode") val activePresetCode: Int = 0,
    @SerializedName("scoreBps") val scoreBps: Long = 0L,
    @SerializedName("handshakeMs") val handshakeMs: Int = 0,
    @SerializedName("probeRxBytes") val probeRxBytes: Long = 0L,
    @SerializedName("recommendWarp") val recommendWarp: Boolean = false,
    @SerializedName("fromCache") val fromCache: Boolean = false,
    @SerializedName("mutationsCount") val mutationsCount: Int = 0,
    @SerializedName("elapsedMs") val elapsedMs: Long = 0L,
    @SerializedName("cachedTriplets") val cachedTriplets: Int = 0,
    @SerializedName("networkKey") val networkKey: String = "default",
    @SerializedName("ispAsn") val ispAsn: String = "unknown",
    @SerializedName("synthesizedArgs") val synthesizedArgs: String = "",
    @SerializedName("tspuProfile") val tspuProfile: String = "",
    @SerializedName("videoTcpSeen") val videoTcpSeen: Boolean = false,
    @SerializedName("decisionAction") val decisionAction: String = "",
    @SerializedName("decisionReason") val decisionReason: String = "",
    @SerializedName("runtimeHealth") val runtimeHealth: String = "",
    @SerializedName("historyScope") val historyScope: String = "",
    @SerializedName("historySamples") val historySamples: Int = 0,
    @SerializedName("historyFailures") val historyFailures: Int = -1,
    @SerializedName("historyRating") val historyRating: Int = -1,
    @Transient val videoObservation: VideoTcpObservation? = null,
) {
    // Unknown combinations are not evidence of an action. Health is independent.
    internal val decision: AutopilotDecision?
        get() = AutopilotDecision.entries.firstOrNull { it.action == decisionAction && it.reason == decisionReason }
    internal val health: AutopilotHealth?
        get() = AutopilotHealth.entries.firstOrNull { it.code == runtimeHealth }

    // Missing counters must not turn into a perfect history. Legacy keys have no known owner.
    internal val hasActiveHistory: Boolean
        get() = state == "active" && (historyScope == "provider" || historyScope == "memory") &&
            historySamples in 1..8 && historyFailures in 0..historySamples && historyRating in 0..100 &&
            historyNetworkKey.matches((networkKey as String?).orEmpty())
}

data class DomainProbeItem(
    val host: String,
    val ok: Boolean,
    val pqOk: Boolean = false,
    val rttMs: Int = 0,
    val error: String = "",
)

data class CustomStrategyProbeResult(
    val ok: Boolean = false,
    val pqTlsOk: Boolean = false,
    val httpStatus: Int = 0,
    val bodyBytes: Long = 0L,
    val handshakeMs: Int = 0,
    val totalMs: Long = 0L,
    val groups: Int = 0,
    val error: String = "",
    val warnings: List<String> = emptyList(),
    val domainsPassed: Int = 0,
    val domainsTotal: Int = 0,
    val domains: List<DomainProbeItem> = emptyList(),
)

fun interface VelaSocketProtector {
    fun protectAndBind(fd: Int): Boolean
}

/**
 * Panic-safe Kotlin JNI bridge to `libvelacore.so` (`velacore-ffi`), including RAII C-ABI
 * orchestration of `libmirrlyengine.so` without JNA (`libjnidispatch.so`).
 */
object VelaNative {
    private const val TAG = "VelaNative"
    private const val LOGCAT_TAG = "VelaMirel"
    private const val MAX_RING_LOGS = 2000
    private const val MAX_LOG_FILE_BYTES = 2L * 1024L * 1024L

    const val LIFECYCLE_SCREEN_STATE = 1
    const val LIFECYCLE_SCREEN_WAKEUP = 2
    const val LIFECYCLE_NETWORK_HANDOVER = 3
    const val LIFECYCLE_NETWORK_OFFLINE = 4

    const val QUERY_STATS_JSON = 0
    const val QUERY_SLI_JSON = 1
    const val QUERY_BALANCER_JSON = 2
    const val QUERY_LAST_START_ERROR = 3
    const val QUERY_PROBE_TRANSPORT = 4
    const val QUERY_PROBE_CUSTOM_DPI_STRATEGY = 5
    const val QUERY_PROBE_AWG_HANDSHAKE = 6
    private const val QUERY_INSPECT_DPI_STRATEGY = 7

    private val gson = GsonBuilder().disableHtmlEscaping().create()
    private val loadLock = Any()
    private val ringLock = Any()
    private val fileLock = Any()
    // A clear invalidates writes waiting in the executor and the cold-start tail import.
    @Volatile private var logEpoch = 0L
    private val recentLogs = DiagnosticLogRing(MAX_RING_LOGS)
    private val timeFmt = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
    private val fileLogExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "vela-log-writer").apply { isDaemon = true }
    }

    @Volatile
    private var logFileRef: File? = null

    @Volatile
    private var logFilePrevRef: File? = null

    @Volatile
    private var logFileInitialized: Boolean = false

    @Volatile
    var isLoaded: Boolean = false
        private set

    private val protector = AtomicReference<VelaSocketProtector?>()
    var socketProtector: VelaSocketProtector?
        get() = protector.get()
        set(value) = protector.set(value)

    internal fun swapSocketProtector(expected: VelaSocketProtector?, next: VelaSocketProtector?): Boolean =
        protector.compareAndSet(expected, next)

    fun initLogFile(context: Context) {
        if (logFileInitialized) return
        val dir = File(context.applicationContext.filesDir, "logs")
        val mainFile = File(dir, "velamirel_session.log")
        val prevFile = File(dir, "velamirel_session.prev.log")
        val epoch = logEpoch
        synchronized(fileLock) {
            if (logFileInitialized) return
            logFileRef = mainFile
            logFilePrevRef = prevFile
            logFileInitialized = true
        }
        fileLogExecutor.execute {
            runCatching {
                if (!dir.exists()) dir.mkdirs()
                val tail = synchronized(fileLock) {
                    if (!mainFile.isFile) return@synchronized emptyList()
                    val existing = mainFile.readLines(Charsets.UTF_8)
                    if (existing.size > 500) existing.subList(existing.size - 500, existing.size) else existing
                }
                if (tail.isNotEmpty()) {
                    synchronized(ringLock) {
                        if (epoch != logEpoch) return@execute
                        recentLogs.prependRestored(tail)
                    }
                }
            }
        }
    }

    fun ensureLoaded(): Boolean {
        if (isLoaded) return true
        synchronized(loadLock) {
            if (isLoaded) return true
            return try {
                System.loadLibrary("velacore")
                isLoaded = true
                true
            } catch (t: Throwable) {
                Log.e(TAG, "Failed to load libvelacore.so", t)
                false
            }
        }
    }

    /** Reverse-JNI entrypoint called by `libvelacore.so` & `libmirrlyengine.so` before `connect()`. */
    @JvmStatic
    fun onNativeProtectSocket(fd: Int): Int {
        if (fd < 0) return 0
        val protector = socketProtector ?: return 1
        return if (runCatching { protector.protectAndBind(fd) }.getOrDefault(false)) 1 else 0
    }

    fun formatNativeLevelTag(level: Int): String = when {
        level >= 2 -> "[ERR]"
        level == 1 -> "[WARN]"
        else -> "[INFO]"
    }

    /** Non-blocking reverse-JNI log sink receiving standard RFC 3629 UTF-8 bytes from native threads. */
    @JvmStatic
    fun onNativeLog(level: Int, utf8Bytes: ByteArray?) {
        if (utf8Bytes == null || utf8Bytes.isEmpty()) return
        val text = String(utf8Bytes, Charsets.UTF_8).trim()
        if (text.isEmpty()) return
        recordLogLine(level = level, prefix = formatNativeLevelTag(level), message = text)
    }

    fun appendHostLog(tag: String, message: String) {
        val clean = message.trim()
        if (clean.isEmpty()) return
        recordLogLine(level = 0, prefix = "[APP/$tag]", message = clean)
    }

    /** Off the UI thread. -3 only reads bridge state. fd=-1 cannot open a socket. */
    internal fun checkDynamicBindings(): Boolean {
        val registered = getCoreInfo()?.dynamicJniMask ?: 0
        val bridge = registered and 1 != 0 && masqueDnsBridge(-3) in 0..1
        val probe = registered and 2 != 0 &&
            probeWarpH2(-1, byteArrayOf(), byteArrayOf(), "", "") == "socket_unavailable"
        appendHostLog("jni_check", "registered=$registered bridge=$bridge h2=$probe")
        return bridge && probe
    }

    internal fun masqueDnsBridge(tunFd: Int): Int {
        if (!ensureLoaded()) return -1
        return try {
            nativeMasqueDnsBridge(tunFd)
        } catch (_: UnsatisfiedLinkError) {
            -1
        }
    }

    @JvmStatic
    private external fun nativeMasqueDnsBridge(tunFd: Int): Int

    internal fun probeWarpH2(fd: Int, key: ByteArray, pin: ByteArray, sni: String, address: String): String {
        if (!ensureLoaded()) return "native_unavailable"
        return try {
            nativeProbeWarpH2(fd, key, pin, sni.encodeToByteArray(), address.encodeToByteArray())
                ?.decodeToString() ?: "native_probe_failed"
        } catch (_: UnsatisfiedLinkError) {
            "native_probe_unavailable"
        }
    }

    @JvmStatic
    private external fun nativeProbeWarpH2(
        fd: Int, key: ByteArray, pin: ByteArray, sni: ByteArray, address: ByteArray,
    ): ByteArray?

    private fun recordLogLine(level: Int, prefix: String, message: String) {
        val formatted: String
        val epoch: Long
        synchronized(ringLock) {
            epoch = logEpoch
            val ts = timeFmt.format(Date())
            formatted = "[$ts] $prefix $message"
            recentLogs.append(formatted)
        }
        runCatching {
            when {
                level >= 2 -> Log.e(LOGCAT_TAG, formatted)
                level == 1 -> Log.w(LOGCAT_TAG, formatted)
                else -> Log.i(LOGCAT_TAG, formatted)
            }
        }
        val targetFile = logFileRef
        val prevFile = logFilePrevRef
        if (targetFile != null) {
            fileLogExecutor.execute {
                runCatching {
                    synchronized(fileLock) {
                        if (epoch != logEpoch) return@execute
                        targetFile.parentFile?.let { if (!it.exists()) it.mkdirs() }
                        if (targetFile.isFile && targetFile.length() > MAX_LOG_FILE_BYTES && prevFile != null) {
                            prevFile.delete()
                            targetFile.renameTo(prevFile)
                        }
                        FileOutputStream(targetFile, true).use { fos ->
                            fos.write((formatted + "\n").toByteArray(Charsets.UTF_8))
                        }
                    }
                }
            }
        }
    }

    fun clearLogs(): Boolean = synchronized(fileLock) {
        synchronized(ringLock) {
            logEpoch++
            recentLogs.clear()
        }
        val cleared = runCatching {
            logFileRef?.let { if (it.exists()) it.writeText("", Charsets.UTF_8) }
        }.isSuccess
        val previousCleared = runCatching {
            logFilePrevRef?.let { !it.exists() || it.delete() } ?: true
        }.getOrDefault(false)
        cleared && previousCleared
    }

    fun readPersistedLogs(maxLines: Int = MAX_RING_LOGS): List<String> {
        val fileLines = synchronized(fileLock) {
            runCatching {
                val f = logFileRef
                if (f != null && f.isFile) f.readLines(Charsets.UTF_8) else emptyList()
            }.getOrDefault(emptyList())
        }
        val memLines = synchronized(ringLock) { recentLogs.snapshot() }
        val source = if (fileLines.size >= memLines.size) fileLines else memLines
        return if (source.size <= maxLines) source else source.subList(source.size - maxLines, source.size)
    }

    fun snapshotLogs(): List<String> = synchronized(ringLock) { recentLogs.snapshot() }

    internal fun snapshotLogsForAnalysis() = synchronized(ringLock) { recentLogs.snapshotForAnalysis() }

    fun unpackListenPorts(packed: Long): MirrlyListenPorts {
        val mt = ((packed ushr 32) and 0xFFFF_FFFFL).toInt()
        val s5 = (packed and 0xFFFF_FFFFL).toInt()
        return MirrlyListenPorts(mtprotoPort = mt, socks5Port = s5)
    }

    fun getCoreInfo(): VelaCoreInfo? {
        if (!ensureLoaded()) return null
        val bytes = nativeGetCoreInfoUtf8() ?: return null
        val json = String(bytes, Charsets.UTF_8)
        return runCatching { gson.fromJson(json, VelaCoreInfo::class.java) }.getOrNull()
    }

    fun startDpiProxy(
        host: String = "127.0.0.1",
        preferredPort: Int = 1080,
        preset: DpiPreset = DpiPreset.AUTO_BALANCED,
        isMobile: Boolean = false,
    ): Int {
        if (host.trimStart().startsWith("unix:")) return -1
        if (!ensureLoaded()) return -100
        return nativeStartDpiProxy(
            hostUtf8 = host.ifBlank { "127.0.0.1" }.toByteArray(Charsets.UTF_8),
            preferredPort = preferredPort,
            presetCode = preset.code,
            isMobile = isMobile,
        )
    }

    internal fun startPrivateDpiProxy(path: String, preset: DpiPreset, isMobile: Boolean): Boolean {
        if (socketProtector == null || !path.startsWith('/') || !ensureLoaded()) return false
        return nativeStartDpiProxy("unix:$path".encodeToByteArray(), 0, preset.code, isMobile) == 1
    }

    fun reloadDpiProxy(
        preset: DpiPreset,
        isMobile: Boolean,
    ) {
        if (!isLoaded) return
        nativeReloadDpiProxy(preset.code, isMobile)
    }

    fun stopDpiProxy() {
        if (!isLoaded) return
        nativeStopDpiProxy()
    }

    fun parseDpiTelemetryJson(json: String?): DpiTelemetrySnapshot? {
        if (json.isNullOrBlank()) return null
        return runCatching {
            val parsed = gson.fromJson(json, DpiTelemetrySnapshot::class.java) ?: return@runCatching null
            val safePreset = (parsed.preset as Any? as? String)?.ifBlank { "auto_balanced" } ?: "auto_balanced"
            parsed.copy(preset = safePreset)
        }.getOrNull()
    }

    fun getDpiTelemetry(): DpiTelemetrySnapshot? {
        if (!isLoaded) return null
        val bytes = nativeGetDpiTelemetryUtf8() ?: return null
        return parseDpiTelemetryJson(String(bytes, Charsets.UTF_8))
    }

    fun startTunEngine(
        tunFd: Int,
        mtu: Int = 1280,
        dpiPreset: DpiPreset = DpiPreset.AUTO_BALANCED,
        isMobile: Boolean = false,
        mirrlySocks5Port: Int = 0,
        dropQuicOn443: Boolean = true,
        aiSplitEnabled: Boolean = true,
        aiDotSni: String = "d.webshiftvpn.ru",
        verifiedYoutubeProxyV4: String = "",
        youtubeEuDoh: Boolean = true,
        dohProvider: String = "auto",
        customDohUrl: String = "",
    ): Int {
        if (!ensureLoaded()) return -100
        return nativeStartTunEngine(
            tunFd = tunFd,
            mtu = mtu,
            dpiPresetCode = dpiPreset.code,
            isMobile = isMobile,
            mirrlySocks5Port = mirrlySocks5Port,
            dropQuicOn443 = dropQuicOn443,
            aiSplitEnabled = aiSplitEnabled,
            aiDotSniUtf8 = aiDotSni.toByteArray(Charsets.UTF_8),
            verifiedYtProxyV4Utf8 = verifiedYoutubeProxyV4.toByteArray(Charsets.UTF_8),
            youtubeEuDoh = youtubeEuDoh,
            dohProviderUtf8 = dohProvider.toByteArray(Charsets.UTF_8),
            customDohUrlUtf8 = customDohUrl.toByteArray(Charsets.UTF_8),
        )
    }

    fun reloadTunEngine(
        mtu: Int = 1280,
        dpiPreset: DpiPreset = DpiPreset.AUTO_BALANCED,
        isMobile: Boolean = false,
        mirrlySocks5Port: Int = 0,
        dropQuicOn443: Boolean = true,
        aiSplitEnabled: Boolean = true,
        aiDotSni: String = "d.webshiftvpn.ru",
        verifiedYoutubeProxyV4: String = "",
        youtubeEuDoh: Boolean = true,
        dohProvider: String = "auto",
        customDohUrl: String = "",
    ) {
        if (!isLoaded) return
        nativeReloadTunEngine(
            mtu = mtu,
            dpiPresetCode = dpiPreset.code,
            isMobile = isMobile,
            mirrlySocks5Port = mirrlySocks5Port,
            dropQuicOn443 = dropQuicOn443,
            aiSplitEnabled = aiSplitEnabled,
            aiDotSniUtf8 = aiDotSni.toByteArray(Charsets.UTF_8),
            verifiedYtProxyV4Utf8 = verifiedYoutubeProxyV4.toByteArray(Charsets.UTF_8),
            youtubeEuDoh = youtubeEuDoh,
            dohProviderUtf8 = dohProvider.toByteArray(Charsets.UTF_8),
            customDohUrlUtf8 = customDohUrl.toByteArray(Charsets.UTF_8),
        )
    }

    fun stopTunEngine() {
        if (!isLoaded) return
        nativeStopTunEngine()
    }

    fun parseTunTelemetryJson(json: String?): TunTelemetrySnapshot? {
        if (json.isNullOrBlank()) return null
        return runCatching {
            val parsed = gson.fromJson(json, TunTelemetrySnapshot::class.java) ?: return@runCatching null
            val safePreset = (parsed.preset as Any? as? String)?.ifBlank { "auto_balanced" } ?: "auto_balanced"
            val safeWarpMode = (parsed.warpMode as Any? as? String)?.ifBlank { "disabled" } ?: "disabled"
            parsed.copy(preset = safePreset, warpMode = safeWarpMode)
        }.getOrNull()
    }

    fun getTunTelemetry(): TunTelemetrySnapshot? {
        if (!isLoaded) return null
        val bytes = nativeGetTunTelemetryUtf8() ?: return null
        return parseTunTelemetryJson(String(bytes, Charsets.UTF_8))
    }

    fun enrollWarpAwgIdentity(deviceModel: String = android.os.Build.MODEL ?: "Android"): AwgEnrollmentResult? {
        if (!ensureLoaded()) return null
        val bytes = nativeEnrollWarpAwgIdentityUtf8(deviceModel.toByteArray(Charsets.UTF_8)) ?: return null
        return parseAwgEnrollmentJson(String(bytes, Charsets.UTF_8))
    }

    fun parseAwgEnrollmentJson(json: String?): AwgEnrollmentResult? {
        if (json.isNullOrBlank()) return null
        return runCatching { gson.fromJson(json, AwgEnrollmentResult::class.java) }.getOrNull()
    }

    fun buildTunWarpJson(payload: TunWarpConfigPayload): String = gson.toJson(payload)

    fun configureTunWarp(payload: TunWarpConfigPayload): Int {
        if (!ensureLoaded()) return -100
        return nativeConfigureTunWarpJson(buildTunWarpJson(payload).toByteArray(Charsets.UTF_8))
    }

    internal fun clearDnsCache(): Boolean =
        !isLoaded || nativeConfigureTunWarpJson("""{"clearDnsCacheOnly":true}""".encodeToByteArray()) == 0

    internal fun clearAwgEndpointHistory() {
        if (isLoaded) nativeConfigureTunWarpJson("""{"clearAwgEndpointHistoryOnly":true}""".encodeToByteArray())
    }

    fun applyDpiUserOverrides(
        method: String = "auto",
        tlsRecEnabled: Boolean = true,
        anti16kbEnabled: Boolean = false,
        dropSackEnabled: Boolean = false,
        customArgs: String = "",
    ): Int {
        if (!ensureLoaded()) return -100
        val payload = TunWarpConfigPayload(
            dpiOverridesOnly = true,
            dpiMethod = method.ifBlank { "auto" },
            dpiTlsRec = tlsRecEnabled,
            dpiAnti16kb = anti16kbEnabled,
            dpiDropSack = dropSackEnabled,
            dpiCustomArgs = customArgs.trim(),
        )
        return nativeConfigureTunWarpJson(buildTunWarpJson(payload).toByteArray(Charsets.UTF_8))
    }

    fun fireWarpStunPreburst(endpoint: String = "162.159.198.1:443", seed: Long = 1L): Int {
        if (!ensureLoaded()) return -100
        return nativeFireWarpStunPreburst(endpoint.toByteArray(Charsets.UTF_8), seed)
    }

    fun parseMasqueStatusJson(json: String?): MasqueStatusSnapshot? {
        if (json.isNullOrBlank()) return null
        return runCatching {
            val el = JsonParser.parseString(json)
            if (!el.isJsonObject) return@runCatching null
            val obj = el.asJsonObject
            MasqueStatusSnapshot(
                phase = obj.safeStr("phase", "disconnected"),
                transport = obj.safeStr("transport", "auto"),
                endpointFamily = obj.safeStr("endpointFamily", ""),
                ipv4Available = obj.safeBool("ipv4Available", false),
                ipv6Available = obj.safeBool("ipv6Available", false),
                txBytes = obj.safeLong("txBytes", 0L),
                rxBytes = obj.safeLong("rxBytes", 0L),
                reconnectCount = obj.safeLong("reconnectCount", 0L),
                activeDnsProvider = obj.safeStr("activeDnsProvider", ""),
                dnsLatencyMs = obj.safeLong("dnsLatencyMs", 0L),
                activeGameDnsProvider = obj.safeStr("activeGameDnsProvider", ""),
                gameDnsLatencyMs = obj.safeLong("gameDnsLatencyMs", 0L),
                smartDnsQueries = obj.safeLong("smartDnsQueries", 0L),
                errorCode = obj.safeStr("errorCode", ""),
                errorMessage = obj.safeStr("errorMessage", ""),
            )
        }.getOrNull()
    }

    private fun JsonObject.safeStr(key: String, default: String): String {
        val el = get(key) ?: return default
        if (el.isJsonNull || !el.isJsonPrimitive) return default
        val raw = runCatching { el.asString }.getOrNull() ?: return default
        return if (raw.isBlank() || raw == "null") default else raw
    }

    private fun JsonObject.safeBool(key: String, default: Boolean): Boolean {
        val el = get(key) ?: return default
        if (el.isJsonNull || !el.isJsonPrimitive) return default
        return runCatching { el.asBoolean }.getOrDefault(default)
    }

    private fun JsonObject.safeLong(key: String, default: Long): Long {
        val el = get(key) ?: return default
        if (el.isJsonNull || !el.isJsonPrimitive) return default
        return runCatching { el.asLong }.getOrDefault(default)
    }

    fun configureMirrlyTransport(
        cacheDir: String,
        dohMode: String = "auto",
        cfDomain: String = "",
        disableSecureHttp80: Boolean = true,
        tlsPadding: Boolean = true,
        tlsSplit: Boolean = true,
        isMobile: Boolean = false,
        ipv6Only: Boolean = false,
        screenOn: Boolean = true,
        powerSaveMode: Boolean = false,
        poolSize: Int = 4,
        bufferKb: Int = 256,
        networkGeneration: Long = 1L,
    ): Int {
        if (!ensureLoaded()) return -100
        return nativeConfigureMirrlyTransport(
            cacheDirUtf8 = cacheDir.toByteArray(Charsets.UTF_8),
            dohModeUtf8 = dohMode.toByteArray(Charsets.UTF_8),
            cfDomainUtf8 = cfDomain.toByteArray(Charsets.UTF_8),
            disableSecureHttp80 = disableSecureHttp80,
            tlsPadding = tlsPadding,
            tlsSplit = tlsSplit,
            isMobile = isMobile,
            ipv6Only = ipv6Only,
            screenOn = screenOn,
            powerSaveMode = powerSaveMode,
            poolSize = poolSize,
            bufferKb = bufferKb,
            networkGeneration = networkGeneration,
        )
    }

    fun startMirrlyMtproto(
        host: String,
        port: Int,
        dcIps: String,
        secret: String,
        verbose: Boolean = false,
    ): Int {
        if (!ensureLoaded()) return -100
        return nativeStartMirrlyMtproto(
            hostUtf8 = host.toByteArray(Charsets.UTF_8),
            port = port,
            dcIpsUtf8 = dcIps.toByteArray(Charsets.UTF_8),
            secretUtf8 = secret.toByteArray(Charsets.UTF_8),
            verbose = verbose,
        )
    }

    fun startMirrlySocks5(
        host: String = "127.0.0.1",
        port: Int = 0,
        verbose: Boolean = false,
    ): Int {
        if (!ensureLoaded()) return -100
        return nativeStartMirrlySocks5(
            hostUtf8 = host.toByteArray(Charsets.UTF_8),
            port = port,
            verbose = verbose,
        )
    }

    fun stopMirrlyMtproto(): Int = if (isLoaded) nativeStopMirrlyMtproto() else 0

    fun stopMirrlySocks5(): Int = if (isLoaded) nativeStopMirrlySocks5() else 0

    fun getMirrlyListenPorts(): MirrlyListenPorts {
        if (!isLoaded) return MirrlyListenPorts(0, 0)
        return unpackListenPorts(nativeGetMirrlyListenPorts())
    }

    fun notifyMirrlyLifecycle(
        action: Int,
        screenOn: Boolean = true,
        powerSaveMode: Boolean = false,
        isMobile: Boolean = false,
        ipv6Only: Boolean = false,
        networkGeneration: Long = 1L,
    ) {
        if (!isLoaded) return
        nativeNotifyMirrlyLifecycle(
            action = action,
            screenOn = screenOn,
            powerSaveMode = powerSaveMode,
            isMobile = isMobile,
            ipv6Only = ipv6Only,
            networkGeneration = networkGeneration,
        )
    }

    fun pushMirrlyPowerTelemetry(
        thermalStatus: Int,
        tempTenthsC: Int,
        rawMicroAmps: Int,
        isCharging: Boolean,
    ) {
        if (!isLoaded) return
        nativePushMirrlyPowerTelemetry(thermalStatus, tempTenthsC, rawMicroAmps, isCharging)
    }

    fun queryMirrlyJson(
        kind: Int,
        probeMode: Int = 1,
        probeDomain: String = "",
        timeoutMs: Int = 4_500,
    ): String {
        if (!ensureLoaded()) return ""
        val bytes = nativeQueryMirrlyJsonUtf8(
            queryKind = kind,
            probeMode = probeMode,
            probeDomainUtf8 = probeDomain.toByteArray(Charsets.UTF_8),
            timeoutMs = timeoutMs,
        ) ?: return ""
        return String(bytes, Charsets.UTF_8)
    }

    private fun JsonObject.videoObservation(): VideoTcpObservation? {
        // Check the optional group independently. Gson's numeric coercion can truncate a
        // fraction, overflow a counter or reject the entire status on a malformed field.
        fun number(key: String): Long? = get(key)?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }
            ?.asString?.toLongOrNull()
        val bytes = number("videoTcpBytes") ?: return null
        val active = number("videoTcpActiveSeconds") ?: return null
        val gap = number("videoTcpGapSeconds") ?: return null
        val age = number("videoTcpAgeMs") ?: return null
        if (active !in 1L..30L || bytes < active || gap !in 0L..28L || gap + active > 30 ||
            (active == 1L && gap != 0L) || age !in 0L..29_999L
        ) return null
        return VideoTcpObservation(bytes, active.toInt(), gap.toInt(), age)
    }

    fun parseAutopilotStatusJson(json: String?): AutopilotStatusSnapshot? {
        if (json.isNullOrBlank()) return null
        return runCatching {
            val fields = JsonParser.parseString(json).asJsonObject
            val parsed = gson.fromJson(fields, AutopilotStatusSnapshot::class.java) ?: return@runCatching null
            val safeState = (parsed.state as Any? as? String)?.ifBlank { "idle" } ?: "idle"
            val safeDiag = (parsed.diagnosis as Any? as? String)?.ifBlank { "idle" } ?: "idle"
            val safeSynth = (parsed.synthesizedArgs as Any? as? String).orEmpty()
            val safeProfile = (parsed.tspuProfile as Any? as? String).orEmpty()
            val decision = parsed.decision
            val hasHistory = parsed.hasActiveHistory
            parsed.copy(
                state = safeState,
                diagnosis = safeDiag,
                activeLabel = (parsed.activeLabel as String?).orEmpty(),
                networkKey = (parsed.networkKey as String?).orEmpty().ifBlank { "default" },
                ispAsn = (parsed.ispAsn as String?).orEmpty().ifBlank { "unknown" },
                synthesizedArgs = safeSynth,
                tspuProfile = safeProfile,
                decisionAction = decision?.action.orEmpty(),
                decisionReason = decision?.reason.orEmpty(),
                runtimeHealth = parsed.health?.code.orEmpty(),
                historyScope = if (hasHistory) parsed.historyScope else "",
                historySamples = if (hasHistory) parsed.historySamples else 0,
                historyFailures = if (hasHistory) parsed.historyFailures else -1,
                historyRating = if (hasHistory) parsed.historyRating else -1,
                videoObservation = if (safeState == "active" && parsed.videoTcpSeen) fields.videoObservation() else null,
            )
        }.getOrNull()
    }

    internal data class DpiStrategyInspection(
        val groups: Int,
        val accepted: List<String>,
        val effective: List<List<String>>,
        val inactive: List<String>,
        val httpReplacements: List<HttpModReplacement>,
        val warnings: List<String>,
        val error: String?,
    ) {
        val canApply: Boolean get() = groups > 0 && error == null
    }

    internal data class HttpModReplacement(
        val group: Int,
        val option: String,
        val removed: List<String>,
    )

    internal fun inspectDpiStrategy(args: String): DpiStrategyInspection? =
        parseDpiStrategyInspection(queryMirrlyJson(kind = QUERY_INSPECT_DPI_STRATEGY, probeDomain = args))

    internal fun parseDpiStrategyInspection(json: String): DpiStrategyInspection? = runCatching {
        val report = JsonParser.parseString(json).asJsonObject
        DpiStrategyInspection(
            groups = report.get("groups").asInt,
            accepted = report.getAsJsonArray("accepted").map { it.asString },
            effective = report.getAsJsonArray("effective")?.map { group ->
                group.asJsonArray.map { it.asString }
            }.orEmpty(),
            inactive = report.getAsJsonArray("inactive")?.map { it.asString }.orEmpty(),
            httpReplacements = report.getAsJsonArray("httpReplacements")?.map { value ->
                val entry = value.asJsonObject
                HttpModReplacement(
                    group = entry.get("group").asInt,
                    option = entry.get("option").asString,
                    removed = entry.getAsJsonArray("removed").map { it.asString },
                )
            }.orEmpty(),
            warnings = report.getAsJsonArray("warnings").map { it.asString },
            error = report.get("error").takeUnless { it.isJsonNull }?.asString,
        )
    }.getOrNull()

    /** Executes a blocking (off-UI-thread) live canary probe (fast 2-target or multi-domain) for a ByeDPI DSL string. */
    fun probeCustomDpiStrategy(
        args: String,
        isMobile: Boolean,
        timeoutMs: Int = 9_000,
        domains: List<String> = emptyList(),
    ): CustomStrategyProbeResult? {
        val cleanArgs = args.replace('\r', ' ').replace('\n', ' ').trim()
        val payload = if (domains.isEmpty()) {
            cleanArgs
        } else {
            "__VELA_PROBE_V2__\n$cleanArgs\n${domains.joinToString(",")}"
        }
        val raw = queryMirrlyJson(
            kind = QUERY_PROBE_CUSTOM_DPI_STRATEGY,
            probeMode = if (isMobile) 1 else 0,
            probeDomain = payload,
            timeoutMs = timeoutMs.coerceIn(2_000, 25_000),
        )
        if (raw.isBlank()) return null
        return parseCustomStrategyProbeJson(raw)
    }

    data class AwgHandshakeProbeResult(
        val ok: Boolean = false,
        val endpoint: String = "",
        val rttMs: Int = 0,
        val error: String = "",
        val httpMs: Int = 0,
        val dnsMs: Int = 0,
    )

    // A missing field from an older core, a string or a fractional time cannot qualify a point.
    private fun JsonObject.probeTime(key: String): Int {
        val value = get(key)?.takeIf { it.isJsonPrimitive }?.asJsonPrimitive ?: return 0
        if (!value.isNumber) return 0
        return value.asString.toIntOrNull()?.takeIf { it in 1..10_000 } ?: 0
    }

    fun probeAwgHandshake(
        payload: TunWarpConfigPayload,
        timeoutMs: Int = 4_200,
        checkConnectivity: Boolean = false,
    ): AwgHandshakeProbeResult {
        val raw = queryMirrlyJson(
            kind = QUERY_PROBE_AWG_HANDSHAKE,
            probeMode = if (checkConnectivity) 1 else 0,
            probeDomain = gson.toJson(payload),
            timeoutMs = timeoutMs.coerceIn(1_500, 10_000),
        )
        if (raw.isBlank()) {
            return AwgHandshakeProbeResult(ok = false, error = "empty_response")
        }
        return runCatching {
            val obj = JsonParser.parseString(raw).asJsonObject
            AwgHandshakeProbeResult(
                ok = obj.safeBool("ok", false),
                endpoint = obj.safeStr("endpoint", ""),
                rttMs = if (checkConnectivity) obj.probeTime("rttMs") else obj.safeLong("rttMs", 0L).toInt(),
                error = obj.safeStr("error", ""),
                httpMs = if (checkConnectivity) obj.probeTime("httpMs") else 0,
                dnsMs = if (checkConnectivity) obj.probeTime("dnsMs") else 0,
            )
        }.getOrElse {
            AwgHandshakeProbeResult(ok = false, error = "parse_error")
        }
    }

    fun parseCustomStrategyProbeJson(json: String?): CustomStrategyProbeResult? {
        if (json.isNullOrBlank()) return null
        return runCatching {
            val el = JsonParser.parseString(json)
            if (!el.isJsonObject) return@runCatching null
            val obj = el.asJsonObject
            val warns = obj.getAsJsonArray("warnings")?.mapNotNull {
                runCatching { it.asString }.getOrNull()?.takeIf { s -> s.isNotBlank() }
            }.orEmpty()
            val domainItems = obj.getAsJsonArray("domains")?.mapNotNull { itemEl ->
                if (!itemEl.isJsonObject) return@mapNotNull null
                val dObj = itemEl.asJsonObject
                val host = dObj.safeStr("host", "")
                if (host.isBlank()) return@mapNotNull null
                DomainProbeItem(
                    host = host,
                    ok = dObj.safeBool("ok", false),
                    pqOk = dObj.safeBool("pqOk", false),
                    rttMs = dObj.safeLong("rttMs", 0L).toInt(),
                    error = dObj.safeStr("error", ""),
                )
            }.orEmpty()
            CustomStrategyProbeResult(
                ok = obj.safeBool("ok", false),
                pqTlsOk = obj.safeBool("pqTlsOk", false),
                httpStatus = obj.safeLong("httpStatus", 0L).toInt(),
                bodyBytes = obj.safeLong("bodyBytes", 0L),
                handshakeMs = obj.safeLong("handshakeMs", 0L).toInt(),
                totalMs = obj.safeLong("totalMs", 0L),
                groups = obj.safeLong("groups", 0L).toInt(),
                error = obj.safeStr("error", ""),
                warnings = warns,
                domainsPassed = obj.safeLong("domainsPassed", 0L).toInt(),
                domainsTotal = obj.safeLong("domainsTotal", 0L).toInt(),
                domains = domainItems,
            )
        }.getOrNull()
    }

    fun startAutopilotProbe(
        storePath: String,
        networkKey: String,
        ispAsn: String,
        isMobile: Boolean,
        preferredPreset: DpiPreset,
        forceRescan: Boolean = false,
    ) {
        if (!ensureLoaded()) return
        nativeStartAutopilotProbe(
            storePathUtf8 = storePath.toByteArray(Charsets.UTF_8),
            networkKeyUtf8 = networkKey.toByteArray(Charsets.UTF_8),
            ispAsnUtf8 = ispAsn.toByteArray(Charsets.UTF_8),
            isMobile = isMobile,
            preferredPresetCode = preferredPreset.code,
            forceRescan = forceRescan,
        )
    }

    fun tickAutopilot(
        useTunCounters: Boolean,
        autoEnabled: Boolean,
    ): AutopilotStatusSnapshot? {
        if (!isLoaded) return null
        val started = SystemClock.elapsedRealtime()
        val bytes = nativeTickAutopilotUtf8(useTunCounters, autoEnabled) ?: return null
        val status = parseAutopilotStatusJson(String(bytes, Charsets.UTF_8)) ?: return null
        val video = status.videoObservation ?: return status
        return status.copy(videoObservation = if (useTunCounters && autoEnabled) video.copy(sampledAtMs = started) else null)
    }

    fun cancelAutopilotProbe() {
        if (!isLoaded) return
        nativeCancelAutopilotProbe()
    }

    fun clearAutopilotCache() {
        if (!isLoaded) return
        nativeClearAutopilotCache()
    }

    @JvmStatic
    private external fun nativeGetCoreInfoUtf8(): ByteArray?

    @JvmStatic
    private external fun nativeStartDpiProxy(
        hostUtf8: ByteArray,
        preferredPort: Int,
        presetCode: Int,
        isMobile: Boolean,
    ): Int

    @JvmStatic
    private external fun nativeReloadDpiProxy(
        presetCode: Int,
        isMobile: Boolean,
    )

    @JvmStatic
    private external fun nativeStopDpiProxy()

    @JvmStatic
    private external fun nativeGetDpiTelemetryUtf8(): ByteArray?

    @JvmStatic
    private external fun nativeStartTunEngine(
        tunFd: Int,
        mtu: Int,
        dpiPresetCode: Int,
        isMobile: Boolean,
        mirrlySocks5Port: Int,
        dropQuicOn443: Boolean,
        aiSplitEnabled: Boolean,
        aiDotSniUtf8: ByteArray,
        verifiedYtProxyV4Utf8: ByteArray,
        youtubeEuDoh: Boolean,
        dohProviderUtf8: ByteArray,
        customDohUrlUtf8: ByteArray,
    ): Int

    @JvmStatic
    private external fun nativeReloadTunEngine(
        mtu: Int,
        dpiPresetCode: Int,
        isMobile: Boolean,
        mirrlySocks5Port: Int,
        dropQuicOn443: Boolean,
        aiSplitEnabled: Boolean,
        aiDotSniUtf8: ByteArray,
        verifiedYtProxyV4Utf8: ByteArray,
        youtubeEuDoh: Boolean,
        dohProviderUtf8: ByteArray,
        customDohUrlUtf8: ByteArray,
    )

    @JvmStatic
    private external fun nativeStopTunEngine()

    @JvmStatic
    private external fun nativeGetTunTelemetryUtf8(): ByteArray?

    @JvmStatic
    private external fun nativeEnrollWarpAwgIdentityUtf8(deviceModelUtf8: ByteArray): ByteArray?

    @JvmStatic
    private external fun nativeConfigureTunWarpJson(configJsonUtf8: ByteArray): Int

    @JvmStatic
    private external fun nativeFireWarpStunPreburst(endpointUtf8: ByteArray, seed: Long): Int

    @JvmStatic
    private external fun nativeConfigureMirrlyTransport(
        cacheDirUtf8: ByteArray,
        dohModeUtf8: ByteArray,
        cfDomainUtf8: ByteArray,
        disableSecureHttp80: Boolean,
        tlsPadding: Boolean,
        tlsSplit: Boolean,
        isMobile: Boolean,
        ipv6Only: Boolean,
        screenOn: Boolean,
        powerSaveMode: Boolean,
        poolSize: Int,
        bufferKb: Int,
        networkGeneration: Long,
    ): Int

    @JvmStatic
    private external fun nativeStartMirrlyMtproto(
        hostUtf8: ByteArray,
        port: Int,
        dcIpsUtf8: ByteArray,
        secretUtf8: ByteArray,
        verbose: Boolean,
    ): Int

    @JvmStatic
    private external fun nativeStartMirrlySocks5(
        hostUtf8: ByteArray,
        port: Int,
        verbose: Boolean,
    ): Int

    @JvmStatic
    private external fun nativeStopMirrlyMtproto(): Int

    @JvmStatic
    private external fun nativeStopMirrlySocks5(): Int

    @JvmStatic
    private external fun nativeGetMirrlyListenPorts(): Long

    @JvmStatic
    private external fun nativeNotifyMirrlyLifecycle(
        action: Int,
        screenOn: Boolean,
        powerSaveMode: Boolean,
        isMobile: Boolean,
        ipv6Only: Boolean,
        networkGeneration: Long,
    )

    @JvmStatic
    private external fun nativePushMirrlyPowerTelemetry(
        thermalStatus: Int,
        tempTenthsC: Int,
        rawMicroAmps: Int,
        isCharging: Boolean,
    )

    @JvmStatic
    private external fun nativeQueryMirrlyJsonUtf8(
        queryKind: Int,
        probeMode: Int,
        probeDomainUtf8: ByteArray,
        timeoutMs: Int,
    ): ByteArray?

    @JvmStatic
    private external fun nativeStartAutopilotProbe(
        storePathUtf8: ByteArray,
        networkKeyUtf8: ByteArray,
        ispAsnUtf8: ByteArray,
        isMobile: Boolean,
        preferredPresetCode: Int,
        forceRescan: Boolean,
    )

    @JvmStatic
    private external fun nativeTickAutopilotUtf8(
        useTunCounters: Boolean,
        autoEnabled: Boolean,
    ): ByteArray?

    @JvmStatic
    private external fun nativeCancelAutopilotProbe()

    @JvmStatic
    private external fun nativeClearAutopilotCache()
}
