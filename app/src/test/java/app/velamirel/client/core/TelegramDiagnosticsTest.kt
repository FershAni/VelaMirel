package app.velamirel.client.core

import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.vpn.awgStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TelegramDiagnosticsTest {
    private val wifi = ProbeLink(42L, 3L, ProbeTransport.WIFI)
    private val hybrid = DiagnosticSession(true, 7L, 2L, 2L, TunnelRoutingMode.HYBRID_WARP_SPLIT)
    private val settings = VelaTuningSettings(targetWarpSplitEnabled = true)
    private val tun = TunTelemetrySnapshot(
        running = true, warpMode = "selective_split", awgConnected = true, awgSampleNetwork = "wifi_42",
        telegramWarpUdp = 5, telegramFlows = 99, warpSplitPkts = 300,
    )
    private val counter = MtCounters(1, 21, 43)
    private val sample = TelegramSample(true, 1443, counter, tun, false)
    private val stats = """{"mtproto_running":true,"mtproto_port":1443,"mtproto_connections_active":1,
        "mtproto_bytes_up":43,"mtproto_bytes_down":21,"bytes_up":900,"connections_active":17}"""

    private fun report(
        now: TelegramSample = sample, session: DiagnosticSession = hybrid,
        options: VelaTuningSettings = settings, link: ProbeLink = wifi,
    ) = TelegramDiagnostics.compare(sample, now, session, link, options)

    @Test fun onlyDedicatedRunningListenerCountersAreAccepted() {
        assertEquals(counter, MtCounters.parse(stats, 1443))
        assertNull(MtCounters.parse(stats, 1444))
        for (invalid in listOf(
            "", "{}", "bad", stats.replace("true", "false"), stats.replace(":43", ":-1"),
            stats.replace(":21", ":0.5"), stats.replace("mtproto_bytes_down", "bytes_down"),
        )) assertNull(MtCounters.parse(invalid, 1443))
    }

    @Test fun presenceDoesNotImplyTraffic() {
        assertEquals(MtState.OFF, report(sample.copy(requested = false, mt = null)).mtState)
        assertEquals(MtState.UNKNOWN, report(sample.copy(mt = null)).mtState)
        assertEquals(MtState.LISTENING, report(sample.copy(mt = counter.copy(active = 0))).mtState)
        assertEquals(MtState.CONNECTED, report().mtState)
        assertEquals(MtState.TRAFFIC, report(sample.copy(mt = counter.copy(down = 22))).mtState)
        assertEquals(MtState.TRAFFIC, report(sample.copy(mt = counter.copy(up = 44))).mtState)
    }

    @Test fun portChangeAndCounterResetCannotReportTransfer() {
        assertEquals(MtState.CONNECTED, report(sample.copy(port = 1444, mt = counter.copy(up = 80))).mtState)
        assertEquals(MtState.CONNECTED, report(sample.copy(mt = counter.copy(up = 2, down = 80))).mtState)
    }

    @Test fun warpOffAndProxyAreIndependent() {
        for (session in listOf(hybrid.copy(running = false), hybrid.copy(mode = TunnelRoutingMode.DPI_ONLY))) {
            val result = report(session = session)
            assertEquals(CallRoute.OFF, result.callRoute)
            assertEquals(MtState.CONNECTED, result.mtState)
        }
        assertEquals(CallRoute.SPLIT_OFF, report(options = settings.copy(targetWarpSplitEnabled = false)).callRoute)
        assertEquals(CallRoute.HYBRID, report(sample.copy(requested = false, mt = null)).callRoute)
        assertEquals(CallRoute.WAITING, report(session = hybrid.copy(appliedGeneration = 1)).callRoute)
    }

    @Test fun onlyNewTelegramUdpForTheCurrentNetworkAndModeCounts() {
        assertEquals(CallRoute.HYBRID, report().callRoute)
        val activity = sample.copy(tun = tun.copy(telegramWarpUdp = 6))
        assertEquals(CallRoute.UDP_QUEUED, report(activity).callRoute)
        assertEquals(CallRoute.WAITING, report(activity, link = ProbeLink(88, 4, ProbeTransport.MOBILE)).callRoute)
        assertEquals(CallRoute.WAITING, report(sample.copy(tun = tun.copy(awgConnected = false))).callRoute)
        val awg = hybrid.copy(mode = TunnelRoutingMode.FULL_WARP_AWG)
        assertEquals(CallRoute.WAITING, report(activity, awg).callRoute)
        val full = sample.copy(tun = tun.copy(warpMode = "full_tunnel"))
        assertEquals(CallRoute.UDP_UNKNOWN, report(full, awg).callRoute)
        assertEquals(CallRoute.AWG, TelegramDiagnostics.compare(full, full, awg, wifi, settings).callRoute)
    }

    @Test fun missingOrResetCounterCannotProveInactivityOrTraffic() {
        for (session in listOf(hybrid, hybrid.copy(mode = TunnelRoutingMode.FULL_WARP_AWG))) {
            val current = if (session == hybrid) tun else tun.copy(warpMode = "full_tunnel")
            val now = sample.copy(tun = current)
            for (baseline in listOf(
                null, current.copy(running = false), current.copy(awgSampleNetwork = "wifi_19"),
                current.copy(telegramWarpUdp = -1), current.copy(telegramWarpUdp = 6),
            )) {
                val result = TelegramDiagnostics.compare(sample.copy(tun = baseline), now, session, wifi, settings)
                assertEquals(CallRoute.UDP_UNKNOWN, result.callRoute)
                assertEquals(MtState.CONNECTED, result.mtState)
                assertTrue(result.logSummary(ProbeTransport.WIFI).contains("call_quality=not_tested"))
            }
            val before = now.copy(tun = current.copy(telegramWarpUdp = 4))
            assertEquals(CallRoute.UDP_QUEUED, TelegramDiagnostics.compare(before, now, session, wifi, settings).callRoute)
        }
    }

    @Test fun sameNetworkHandleRequiresFreshFullAwgHandshakeBeforeReportingTelegramUdp() {
        val awg = hybrid.copy(mode = TunnelRoutingMode.FULL_WARP_AWG)
        fun afterHandover(handshakes: Long, udp: Long): TelegramSample {
            val live = tun.copy(warpMode = "full_tunnel", awgHandshakes = handshakes, telegramWarpUdp = udp)
            val status = awgStatus(wifi, wifi.generation, awg, live, previousHandshakes = 3)
            return sample.copy(tun = live.takeIf { status.connected })
        }
        fun route(before: TelegramSample, now: TelegramSample) =
            TelegramDiagnostics.compare(before, now, awg, wifi, settings).callRoute

        val pending = afterHandover(3, 5)
        val ready = afterHandover(4, 6)
        assertEquals(CallRoute.WAITING, route(pending, afterHandover(3, 6)))
        assertEquals(CallRoute.UDP_UNKNOWN, route(pending, ready))
        assertEquals(CallRoute.AWG, route(ready, ready))
        assertEquals(CallRoute.UDP_QUEUED, route(ready, afterHandover(4, 7)))
    }

    @Test fun masqueAndApplicationFilterAreExplicit() {
        val session = hybrid.copy(mode = TunnelRoutingMode.FULL_WARP_MASQUE)
        val live = sample.copy(tun = null, masqueConnected = true)
        val blocked = settings.copy(appListType = "blacklist", excludedPackages = setOf("org.telegram.messenger"))
        assertEquals(CallRoute.EXCLUDED, report(live, session, blocked).callRoute)
        assertEquals(CallRoute.EXCLUDED, report(live, session, settings.copy(appListType = "whitelist")).callRoute)
        assertEquals(CallRoute.MASQUE, report(live, session, blocked.copy(appListType = "whitelist")).callRoute)
        assertEquals(CallRoute.WAITING, report(sample, session).callRoute)
    }

    @Test fun wireFieldOptionalAndLogHasNoProfileOrAddress() {
        assertEquals(0L, VelaNative.parseTunTelemetryJson("{}")?.telegramWarpUdp)
        assertEquals(12L, VelaNative.parseTunTelemetryJson("""{"telegramWarpUdp":12}""")?.telegramWarpUdp)
        val summary = report().logSummary(ProbeTransport.WIFI)
        assertTrue(summary.contains("call_quality=not_tested"))
        assertFalse(summary.contains("1443"))
        assertFalse(summary.contains("wifi_42"))
    }
}
