package app.velamirel.client.core

import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.tg.VelaTelegramProxyController
import app.velamirel.client.vpn.VelaVpnService
import app.velamirel.client.warp.VelaWarpController
import com.google.gson.JsonParser

enum class MtState { OFF, UNKNOWN, LISTENING, CONNECTED, TRAFFIC }
enum class CallRoute { OFF, EXCLUDED, SPLIT_OFF, WAITING, HYBRID, AWG, MASQUE, UDP_QUEUED, UDP_UNKNOWN }

internal data class MtCounters(val active: Long, val down: Long, val up: Long) {
    companion object {
        // Never use the shared SOCKS/MTProto totals. Missing fields are not proof of inactivity.
        fun parse(json: String, port: Int): MtCounters? = runCatching {
            val obj = JsonParser.parseString(json).asJsonObject
            fun count(name: String): Long {
                val value = obj.getAsJsonPrimitive("mtproto_$name")
                require(value.isNumber)
                return value.asString.toLong().also { require(it >= 0) }
            }
            val running = obj.getAsJsonPrimitive("mtproto_running")
            require(running.isBoolean && running.asBoolean && port in 1..65535 && count("port") == port.toLong())
            MtCounters(count("connections_active"), count("bytes_down"), count("bytes_up"))
        }.getOrNull()
    }
}

internal data class TelegramSample(
    val requested: Boolean,
    val port: Int,
    val mt: MtCounters?,
    val tun: TunTelemetrySnapshot?,
    val masqueConnected: Boolean,
)

data class TelegramDiagnostics(
    val mtState: MtState,
    val port: Int,
    val active: Long,
    val callRoute: CallRoute,
) {
    internal fun logSummary(transport: ProbeTransport) =
        "link=$transport mtproto=$mtState active=$active call_route=$callRoute call_quality=not_tested"

    companion object {
        // NetworkModeProbe runs on Dispatchers.IO. Never dial the listener to measure its own traffic.
        internal fun sample(session: DiagnosticSession): TelegramSample {
            val proxy = VelaTelegramProxyController.state.value
            val port = if (proxy.running) runCatching { VelaNative.getMirrlyListenPorts().mtprotoPort }.getOrDefault(0) else 0
            val stats = if (proxy.running && port == proxy.listenPort && port in 1..65535) {
                runCatching { MtCounters.parse(VelaNative.queryMirrlyJson(VelaNative.QUERY_STATS_JSON), port) }.getOrNull()
            } else null
            val tun = when {
                !session.usesAwg -> null
                // A new physical address can retain the old key. Use the same handshake check as the VPN status.
                session.mode == TunnelRoutingMode.FULL_WARP_AWG -> VelaVpnService.telegramAwgSnapshot(session)
                else -> runCatching { VelaNative.getTunTelemetry() }.getOrNull()
            }
            return TelegramSample(
                proxy.running, port, stats, tun,
                VelaWarpController.state.value.masqueStatus?.phase == "connected",
            )
        }

        internal fun compare(
            before: TelegramSample, now: TelegramSample, session: DiagnosticSession,
            link: ProbeLink, tuning: VelaTuningSettings,
        ): TelegramDiagnostics {
            val a = before.mt
            val b = now.mt
            val traffic = a != null && b != null && before.port == now.port &&
                b.down >= a.down && b.up >= a.up && (b.down > a.down || b.up > a.up)
            val state = when {
                !now.requested -> MtState.OFF
                b == null -> MtState.UNKNOWN
                traffic -> MtState.TRAFFIC
                b.active > 0 -> MtState.CONNECTED
                else -> MtState.LISTENING
            }
            val mode = session.mode
            val hybrid = mode == TunnelRoutingMode.HYBRID_WARP_SPLIT
            val listed = "org.telegram.messenger" in tuning.excludedPackages
            val excluded = when (tuning.appListType) {
                "whitelist" -> !listed
                "blacklist" -> listed
                else -> false
            }
            val expected = if (hybrid) "selective_split" else "full_tunnel"
            fun matches(t: TunTelemetrySnapshot?) = t != null && t.running && t.warpMode == expected &&
                link.networkKey != null && t.awgSampleNetwork == link.networkKey
            val first = before.tun
            val last = now.tun
            val route = when {
                !session.running -> CallRoute.OFF
                session.modeGeneration != session.appliedGeneration || mode == null -> CallRoute.WAITING
                mode == TunnelRoutingMode.DPI_ONLY -> CallRoute.OFF
                excluded -> CallRoute.EXCLUDED
                hybrid && !tuning.targetWarpSplitEnabled -> CallRoute.SPLIT_OFF
                mode == TunnelRoutingMode.FULL_WARP_MASQUE ->
                    if (now.masqueConnected) CallRoute.MASQUE else CallRoute.WAITING
                last == null || !matches(last) || !last.awgConnected -> CallRoute.WAITING
                first == null || !matches(first) || first.telegramWarpUdp < 0 ||
                    last.telegramWarpUdp < first.telegramWarpUdp -> CallRoute.UDP_UNKNOWN
                last.telegramWarpUdp > first.telegramWarpUdp -> CallRoute.UDP_QUEUED
                hybrid -> CallRoute.HYBRID
                else -> CallRoute.AWG
            }
            return TelegramDiagnostics(state, if (b == null) 0 else now.port, b?.active ?: 0, route)
        }
    }
}
