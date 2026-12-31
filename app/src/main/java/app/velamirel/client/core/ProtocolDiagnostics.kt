package app.velamirel.client.core

import android.content.Context
import app.velamirel.client.settings.VelaTuningSettings
import java.security.MessageDigest

data class ProtocolTrend(val passed: Int, val total: Int) {
    val mixed: Boolean get() = passed in 1 until total
    internal fun score() = "$passed/$total"
}

enum class AwgTrafficState { NOT_ACTIVE, NO_DATA, TCP_DATA, STALLED, NO_RX, DATA_AFTER_STALL }
enum class ProtocolAdvice { NONE, TRY_H2, CHECK_AWG, REPEAT, H2_STEADY }

data class ProtocolDiagnostics(
    val providerLabel: String,
    val persistent: Boolean,
    val customAwg: Boolean,
    val dpi: ProtocolTrend,
    val awg: ProtocolTrend,
    val quic: ProtocolTrend,
    val http2: ProtocolTrend,
    val h2Dns: Boolean,
    val awgTraffic: AwgTrafficState,
    val issueCount: Int,
    val awgTrouble: ProtocolTrend,
    val advice: ProtocolAdvice,
    val youtubeSite: ProtocolTrend = ProtocolTrend(0, 0),
    val youtubePreviews: ProtocolTrend = ProtocolTrend(0, 0),
    val youtubeVideo: ProtocolTrend = ProtocolTrend(0, 0),
)

internal data class AppliedAwgDiagnostic(val scope: String, val sinceUptimeMs: Long)

internal data class DiagnosticSession(
    val running: Boolean,
    val session: Long,
    val modeGeneration: Long,
    val appliedGeneration: Long,
    val mode: TunnelRoutingMode?,
    val applied: AppliedAwgDiagnostic? = null,
) {
    val usesAwg: Boolean get() = running && modeGeneration == appliedGeneration &&
        (mode == TunnelRoutingMode.FULL_WARP_AWG || mode == TunnelRoutingMode.HYBRID_WARP_SPLIT)
}

// Never expose a link handle, subscription, profile or provider key in the displayed report.
class DiagnosticStamp internal constructor(
    internal val provider: DiagnosticProvider,
    internal val session: DiagnosticSession,
    internal val epoch: Long,
    internal val options: String,
) {
    internal fun requireOptions(tuning: VelaTuningSettings, dpiArgs: String) {
        if (options != ProtocolHistory.options(tuning, dpiArgs)) throw ProbeUnavailable(changed = true)
    }
}

internal data class AwgObservation(val state: AwgTrafficState, val count: Int = 0) {
    companion object {
        fun read(
            link: ProbeLink,
            session: DiagnosticSession,
            live: TunTelemetrySnapshot?,
            maxAgeMs: Long = Long.MAX_VALUE,
        ): AwgObservation {
            if (!session.usesAwg) return AwgObservation(AwgTrafficState.NOT_ACTIVE)
            val mode = if (session.mode == TunnelRoutingMode.FULL_WARP_AWG) "full_tunnel" else "selective_split"
            if (live == null || !live.running || live.warpMode != mode || link.handle <= 0 ||
                link.networkKey == null || live.awgSampleNetwork != link.networkKey
            ) return AwgObservation(AwgTrafficState.NO_DATA)
            val issue = live.awgIssueCount > 0 && live.awgIssueAgeMs in 0L..minOf(90_000L, maxAgeMs) &&
                (live.awgIssue == "tcp_unanswered" || live.awgIssue == "initial_no_rx")
            val received = live.awgTcpDataPackets > 0 && live.awgTcpDataAgeMs in 0L..maxAgeMs
            val data = live.awgConnected && received && live.awgTcpDataAgeMs <= 30_000L
            val recovered = issue && received && live.awgTcpDataAgeMs < live.awgIssueAgeMs
            val state = when {
                recovered && data -> AwgTrafficState.DATA_AFTER_STALL
                recovered -> AwgTrafficState.NO_DATA
                issue && live.awgIssue == "initial_no_rx" -> AwgTrafficState.NO_RX
                issue -> AwgTrafficState.STALLED
                data -> AwgTrafficState.TCP_DATA
                else -> AwgTrafficState.NO_DATA
            }
            return AwgObservation(state, if (live.awgIssueAgeMs in 0L..maxAgeMs) live.awgIssueCount.coerceAtLeast(0) else 0)
        }
    }
}

/** Only this bounded, timestamped list of anonymous outcomes goes to disk. */
internal class ProtocolWindow {
    private data class Entry(val key: String, val at: Long, val passed: Boolean)
    private val entries = mutableListOf<Entry>()

    fun record(key: String, now: Long, success: Boolean?): ProtocolTrend {
        entries.removeAll { it.at > now || it.at < now - DAY }
        if (success != null) {
            if (entries.count { it.key == key } >= 5) entries.removeAt(entries.indexOfFirst { it.key == key })
            entries += Entry(key, now, success)
            if (entries.size > MAX_ENTRIES) entries.removeAt(0)
        }
        val selected = entries.filter { it.key == key }
        return ProtocolTrend(selected.count { it.passed }, selected.size)
    }

    fun encode(): String = entries.joinToString("\n") { "${it.key} ${it.at} ${if (it.passed) 1 else 0}" }

    companion object {
        private const val DAY = 86_400_000L
        private const val MAX_ENTRIES = 240
        private val validKey = Regex("[a-f0-9]{64}")

        fun decode(raw: String, now: Long): ProtocolWindow {
            val window = ProtocolWindow()
            if (raw.length > 24_000) return window
            val valid = mutableListOf<Entry>()
            for (row in raw.lineSequence().take(MAX_ENTRIES)) {
                val parts = row.split(' ')
                if (parts.size != 3 || !validKey.matches(parts[0])) continue
                val timestamp = parts[1].toLongOrNull() ?: continue
                if (timestamp !in (now - DAY)..now || parts[2] !in listOf("0", "1")) continue
                valid += Entry(parts[0], timestamp, parts[2] == "1")
            }
            valid.sortedBy { it.at }.forEach { window.record(it.key, it.at, it.passed) }
            return window
        }
    }
}

internal object ProtocolHistory {
    private const val STORE = "protocol_diagnostics_v1"
    private var temporary = ProtocolWindow()
    @Volatile var epoch = 0L
        private set
    @Volatile private var profileVersion = 0L

    private fun prefs(context: Context) = context.getSharedPreferences(STORE, Context.MODE_PRIVATE)

    @Synchronized fun clear(context: Context) {
        epoch++
        temporary = ProtocolWindow()
        prefs(context).edit().clear().apply()
    }

    // A personal preference changes the next start, not the identity or recorded outcomes.
    @Synchronized fun invalidatePlans() {
        epoch++
    }

    @Synchronized fun replaceProfile(context: Context) {
        epoch++
        profileVersion++
        temporary = ProtocolWindow()
        prefs(context).edit().remove("profile").apply()
    }

    // Arguments are scoped to one anonymous provider key. No host, route or strategy text is stored.
    private fun digest(vararg parts: Any): String {
        val hash = MessageDigest.getInstance("SHA-256")
        for (part in parts) {
            val value = part.toString().encodeToByteArray()
            hash.update(value.size.toString().encodeToByteArray())
            hash.update(':'.code.toByte())
            hash.update(value)
        }
        return hash.digest().joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }
    }

    // Keep the original empty-field digest for automatic and fixed presets, even with a saved manual address.
    private fun selectedManualEndpoint(t: VelaTuningSettings): String =
        if (t.warpEndpointPreset == "custom") t.customWarpEndpoint else ""

    fun awgScope(t: VelaTuningSettings) = digest(
        t.customAwgConfigEnabled, t.customAwgFallbackCfEndpoints, t.warpEndpointPreset, selectedManualEndpoint(t),
        t.awgJunkPreset, t.awgI1Preset, t.ipStackMode, t.warpIpv4Only, t.targetWarpSplitEnabled,
        if (t.customAwgConfigEnabled) profileVersion else 0L,
    )

    fun options(t: VelaTuningSettings, dpiArgs: String = "") = digest(
        awgScope(t), t.masqueSni, t.masqueTransport, t.masqueEndpoint, t.telegramWebViaAwg,
        t.dpiCustomArgs, t.dpiMobileCustomArgs, t.dpiManualStrategyActive, t.dpiMobileManualStrategyActive,
        t.dpiSplitByNetwork, dpiArgs, t.appListType, t.excludedPackages.contains("org.telegram.messenger"),
    )

    private fun awgKey(provider: DiagnosticProvider, tuning: VelaTuningSettings) =
        if (tuning.customAwgConfigEnabled) {
            digest(provider.key, "custom", tuning.customAwgFallbackCfEndpoints, tuning.ipStackMode, tuning.warpIpv4Only)
        } else {
            digest(provider.key, "builtin", tuning.warpEndpointPreset, selectedManualEndpoint(tuning),
                tuning.awgJunkPreset, tuning.awgI1Preset, tuning.ipStackMode, tuning.warpIpv4Only)
        }

    private fun storageKey(tuning: VelaTuningSettings) = if (tuning.customAwgConfigEnabled) "profile" else "builtin"

    private fun window(context: Context, persistent: Boolean, tuning: VelaTuningSettings, now: Long) =
        if (!persistent) temporary else ProtocolWindow.decode(
            runCatching { prefs(context).getString(storageKey(tuning), null) }.getOrNull().orEmpty(), now,
        )

    // Keep auto history intact. Manual addresses must not contribute to the automatic pool.
    private fun VelaTuningSettings.masqueChannel(name: String): String =
        if (masqueEndpoint.isEmpty()) name else "$name@$masqueEndpoint"

    // A handover only reads past tests. A running VPN must never manufacture successful probe results.
    internal fun previous(
        window: ProtocolWindow,
        provider: DiagnosticProvider,
        tuning: VelaTuningSettings,
        now: Long,
    ): String {
        fun past(channel: String, vararg options: Any) =
            window.record(digest(provider.key, channel, *options), now, null).score()
        return "scope=${if (provider.persistent) "provider" else "connection"}" +
            " profile=${if (tuning.customAwgConfigEnabled) "custom" else "builtin"}" +
            " awg_handshake=${past("awg", awgKey(provider, tuning))} quic=${past(tuning.masqueChannel("quic"))}" +
            " h2_dns=${past(tuning.masqueChannel("dns"), tuning.masqueSni)}"
    }

    @Synchronized fun previous(context: Context, provider: DiagnosticProvider, tuning: VelaTuningSettings): String {
        val now = System.currentTimeMillis()
        return previous(window(context, provider.persistent, tuning, now), provider, tuning, now)
    }

    internal fun summarize(
        window: ProtocolWindow,
        stamp: DiagnosticStamp,
        tuning: VelaTuningSettings,
        now: Long,
        dpiArgs: String,
        report: NetworkTestReport,
        h2Dns: Boolean,
        observation: AwgObservation,
    ): ProtocolDiagnostics {
        val provider = stamp.provider
        fun trend(protocol: String, ok: Boolean?, vararg options: Any) =
            window.record(digest(provider.key, protocol, *options), now, ok)
        fun result(s: ProbeChannelStatus): Boolean? = when (s.detail) {
            "no_profile", "no_identity", "warp_pin_mismatch", "warp_auth_failed", "probe_error" -> null
            else -> s.ok
        }
        val awgKey = awgKey(provider, tuning)
        val dpiResult = result(report.dpi)
        val services = report.dpi.youtubeOutcomes?.takeIf { dpiResult != null }
        val inconclusiveDpi = dpiResult == false && services != null &&
            services.site != false && services.previews != false && services.video != false
        val dpi = trend("dpi", if (inconclusiveDpi) null else dpiResult, dpiArgs)
        val site = trend("yt_site", services?.site, dpiArgs)
        val previews = trend("yt_previews", services?.previews, dpiArgs)
        val video = trend("yt_video", services?.video, dpiArgs)
        val awg = trend("awg", report.awg.awgHandshakeResult, awgKey)
        val quic = trend(tuning.masqueChannel("quic"), result(report.quic))
        val dnsPassed = h2Dns && report.http2.ok && report.http2.detail == "warp_dns_reply"
        val h2 = trend(
            tuning.masqueChannel(if (h2Dns) "dns" else "tls"),
            result(report.http2)?.let { if (h2Dns) dnsPassed else it },
            tuning.masqueSni,
        )
        val missingProfile = report.awg.detail == "no_profile" || report.awg.detail == "no_identity"
        val sample = if (missingProfile && observation.state != AwgTrafficState.NOT_ACTIVE) {
            AwgObservation(AwgTrafficState.NO_DATA)
        } else observation
        val traffic = trend("tcp", when (sample.state) {
            AwgTrafficState.TCP_DATA, AwgTrafficState.DATA_AFTER_STALL -> true
            AwgTrafficState.STALLED -> false
            else -> null
        }, awgKey, stamp.session.mode?.key.orEmpty())
        val stalled = sample.state == AwgTrafficState.STALLED || sample.state == AwgTrafficState.NO_RX
        val liveData = sample.state == AwgTrafficState.TCP_DATA || sample.state == AwgTrafficState.DATA_AFTER_STALL
        val failedHandshake = report.awg.awgHandshakeResult == false
        val unstable = traffic.mixed || awg.mixed || quic.mixed
        val advice = when {
            failedHandshake && liveData -> ProtocolAdvice.REPEAT
            (stalled || failedHandshake) && dnsPassed -> ProtocolAdvice.TRY_H2
            stalled -> ProtocolAdvice.CHECK_AWG
            unstable && dnsPassed && h2.total >= 2 && h2.passed == h2.total -> ProtocolAdvice.H2_STEADY
            unstable || dpi.mixed || h2.mixed || sample.state == AwgTrafficState.DATA_AFTER_STALL ->
                ProtocolAdvice.REPEAT
            else -> ProtocolAdvice.NONE
        }
        return ProtocolDiagnostics(provider.label, provider.persistent, tuning.customAwgConfigEnabled,
            dpi, awg, quic, h2, h2Dns, sample.state, sample.count, traffic, advice, site, previews, video)
    }

    @Synchronized fun record(
        context: Context,
        stamp: DiagnosticStamp,
        tuning: VelaTuningSettings,
        dpiArgs: String,
        report: NetworkTestReport,
        h2Dns: Boolean,
        observation: AwgObservation,
        effectiveSni: String,
    ): ProtocolDiagnostics {
        if (stamp.epoch != epoch) throw ProbeUnavailable(changed = true)
        stamp.requireOptions(tuning, dpiArgs)
        val now = System.currentTimeMillis()
        val window = window(context, stamp.provider.persistent, tuning, now)
        // The stamp belongs to the saved options. Partition only the H2 history by the applied name.
        val measured = tuning.copy(masqueSni = effectiveSni)
        val result = summarize(window, stamp, measured, now, dpiArgs, report, h2Dns, observation)
        if (stamp.provider.persistent) prefs(context).edit().putString(storageKey(tuning), window.encode()).apply()
        return result
    }
}
