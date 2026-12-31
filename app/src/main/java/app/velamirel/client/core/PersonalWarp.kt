package app.velamirel.client.core

import android.content.Context
import android.os.SystemClock
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.vpn.VelaVpnService
import app.velamirel.client.warp.WarpCredentialStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

internal enum class WarpSlot { WIFI, MOBILE }
internal data class WarpProfile(val slot: WarpSlot, val endpoint: String)
internal data class WarpSample(
    val endpoint: String,
    val rttMs: Int?,
    val httpMs: Int? = null,
    val dnsMs: Int? = null,
) {
    val totalMs: Int?
        get() = if (rttMs != null && rttMs in 1..10_000 && httpMs != null && httpMs in 1..10_000 &&
            dnsMs != null && dnsMs in 1..10_000
        ) httpMs + dnsMs else null
    val confirmed: Boolean get() = totalMs != null
}
internal enum class WarpBlock { NONE, OFFLINE, VPN, MANUAL, NO_IDENTITY }
internal enum class WarpMessage { NO_REPLY, CHANGED, ERROR, SAVED, RESTORED, IMPORTED, INVALID_FILE, EXPORTED, CANCELLED }
internal enum class WarpAction { START, START_FULL, CANCEL, APPLY, UNDO, IMPORT, EXPORT, CLOSE }

internal enum class WarpCheck(val endpoints: List<String>) {
    QUICK(PersonalWarp.points.take(4)),
    FULL(PersonalWarp.points),
}

internal data class PersonalWarpState(
    val slot: WarpSlot? = null,
    val active: WarpProfile? = null,
    val block: WarpBlock = WarpBlock.OFFLINE,
    val running: Boolean = false,
    val check: WarpCheck = WarpCheck.QUICK,
    val samples: List<WarpSample> = emptyList(),
    val candidate: WarpProfile? = null,
    val message: WarpMessage? = null,
    val busy: Boolean = false,
    val liveData: Boolean = false,
    val fileBusy: Boolean = false,
)

internal object PersonalWarp {
    // Keep in sync with VERIFIED_RU_WARP_ENDPOINTS. The native probe also checks membership.
    val points = listOf(
        "162.159.192.2:1014", "188.114.96.2:859", "188.114.97.2:890", "162.159.193.2:908",
        "162.159.192.2:854", "188.114.96.1:4500", "188.114.97.1:4500", "162.159.192.1:500",
        "188.114.96.1:500", "188.114.97.1:500", "162.159.192.1:4500", "162.159.193.2:1014",
        "162.159.193.1:500", "162.159.193.1:4500",
    )

    fun sample(endpoint: String, result: VelaNative.AwgHandshakeProbeResult): WarpSample {
        // A successful fallback cannot provide evidence for the requested endpoint.
        val rtt = result.rttMs.takeIf { result.ok && result.endpoint == endpoint && it > 0 }
        return WarpSample(
            endpoint, rtt,
            result.httpMs.takeIf { rtt != null && it in 1..10_000 },
            result.dnsMs.takeIf { rtt != null && it in 1..10_000 },
        )
    }

    fun best(slot: WarpSlot, samples: List<WarpSample>, check: WarpCheck = WarpCheck.QUICK): WarpProfile? =
        samples.asSequence().filter { it.endpoint in check.endpoints && it.confirmed }
            .minWithOrNull(
                compareBy<WarpSample> { it.totalMs }
                    .thenBy { it.rttMs }.thenBy { points.indexOf(it.endpoint) }
            )
            ?.let { WarpProfile(slot, it.endpoint) }

    fun canChoose(state: PersonalWarpState): Boolean {
        if (state.slot == null || state.busy || state.fileBusy || state.running || state.block != WarpBlock.NONE) return false
        val current = state.candidate
        if (current == null) {
            // Preserve explicit manual selection even when no point passed both checks.
            return state.samples.map { it.endpoint } == state.check.endpoints &&
                state.samples.none { it.confirmed } && state.samples.any { (it.rttMs ?: 0) > 0 }
        }
        return current.slot == state.slot && current.endpoint in state.check.endpoints &&
            state.samples.any { it.endpoint == current.endpoint && (it.rttMs ?: 0) > 0 }
    }

    fun choose(state: PersonalWarpState, sample: WarpSample): WarpProfile? {
        val slot = state.slot ?: return null
        if (!canChoose(state)) return null
        // A delayed tap from an earlier network can have an identical address and RTT.
        if (sample.endpoint !in state.check.endpoints || (sample.rttMs ?: 0) <= 0 ||
            state.samples.none { it === sample }
        ) return null
        return WarpProfile(slot, sample.endpoint)
    }

    fun slot(link: ProbeLink?): WarpSlot? {
        if (link == null || link.handle <= 0) return null
        return when (link.transport) {
            ProbeTransport.WIFI -> WarpSlot.WIFI
            ProbeTransport.MOBILE -> WarpSlot.MOBILE
            else -> null
        }
    }

    fun compatible(tuning: VelaTuningSettings) =
        !tuning.customAwgConfigEnabled && tuning.warpEndpointPreset == "auto"

    fun hint(
        tuning: VelaTuningSettings, mode: TunnelRoutingMode, networkKey: String,
        ipv6Only: Boolean, profile: WarpProfile?,
    ): String {
        if (profile == null || mode != TunnelRoutingMode.FULL_WARP_AWG || ipv6Only ||
            !compatible(tuning) || profile.endpoint !in points
        ) return ""
        val prefix = if (profile.slot == WarpSlot.MOBILE) "cell_" else "wifi_"
        val id = networkKey.removePrefix(prefix).toLongOrNull() ?: return ""
        return if (id > 0 && networkKey == prefix + id) profile.endpoint else ""
    }

    // PhysicalNetworkTracker also uses wifi_ for Ethernet. Check the actual transport and handle.
    fun currentHint(
        context: Context, tuning: VelaTuningSettings, mode: TunnelRoutingMode,
        networkKey: String, ipv6Only: Boolean,
    ): String {
        if (mode != TunnelRoutingMode.FULL_WARP_AWG || !compatible(tuning) || ipv6Only) return ""
        return try {
            val link = NetworkModeProbe.physical(context)?.second ?: return ""
            if (link.networkKey != networkKey) return ""
            val slot = slot(link) ?: return ""
            hint(tuning, mode, networkKey, ipv6Only, PersonalWarpStore.read(context, slot))
        } catch (_: RuntimeException) {
            // A transient platform error must not prevent the normal automatic start.
            ""
        }
    }

    suspend fun snapshot(context: Context): Pair<ProbeLink?, PersonalWarpState> = withContext(Dispatchers.IO) {
        val link = NetworkModeProbe.physical(context)?.second ?: return@withContext null to PersonalWarpState()
        val slot = slot(link) ?: return@withContext link to PersonalWarpState()
        val tuning = VelaSettingsStore.state.value
        val block = when {
            !compatible(tuning) -> WarpBlock.MANUAL
            !PersonalWarpProbe.ready(context, link) -> WarpBlock.VPN
            !WarpCredentialStore.hasAwgIdentity(context) -> WarpBlock.NO_IDENTITY
            else -> WarpBlock.NONE
        }
        val session = VelaVpnService.diagnosticSession()
        val applied = session.applied
        val live = if (session.mode == TunnelRoutingMode.FULL_WARP_AWG && session.usesAwg &&
            applied != null && applied.scope == ProtocolHistory.awgScope(tuning)
        ) {
            val age = SystemClock.uptimeMillis() - applied.sinceUptimeMs
            val state = AwgObservation.read(link, session, VelaVpnService.tunTelemetry.value, age).state
            state == AwgTrafficState.TCP_DATA || state == AwgTrafficState.DATA_AFTER_STALL
        } else false
        link to PersonalWarpState(slot, PersonalWarpStore.read(context, slot), block, liveData = live)
    }

    suspend fun save(context: Context, link: ProbeLink, profile: WarpProfile?): Boolean = withContext(Dispatchers.IO) {
        val slot = slot(link) ?: return@withContext false
        if ((profile != null && profile.slot != slot) || !PersonalWarpProbe.ready(context, link) ||
            !WarpCredentialStore.hasAwgIdentity(context)
        ) return@withContext false
        val saved = if (profile == null) PersonalWarpStore.undo(context, slot)
            else PersonalWarpStore.apply(context, profile)
        if (saved) ProtocolHistory.invalidatePlans()
        saved
    }
}
