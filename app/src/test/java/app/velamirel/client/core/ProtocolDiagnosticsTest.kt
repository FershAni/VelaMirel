package app.velamirel.client.core

import app.velamirel.client.settings.VelaTuningSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtocolDiagnosticsTest {
    private val now = 1_800_000_000_000L
    private val day = 86_400_000L
    private val key = "a".repeat(64)
    private val other = "b".repeat(64)
    private val link = ProbeLink(123L, 4L, ProbeTransport.MOBILE)
    private val session = DiagnosticSession(true, 7L, 2L, 2L, TunnelRoutingMode.FULL_WARP_AWG)
    private val tuning = VelaTuningSettings()
    private val ok = ProbeChannelStatus(true, 85)
    private val failed = ProbeChannelStatus(false, 0, "timeout")
    private val report = NetworkTestReport(
        link = link, dpi = ok, awg = ok.copy(handshakeOnly = true), quic = ok,
        http2 = ok.copy(detail = "warp_dns_reply"), recommendedMode = null, reasonKey = "",
    )
    private val live = TunTelemetrySnapshot(
        running = true, warpMode = "full_tunnel", awgConnected = true,
        awgSampleNetwork = "cell_123", awgTcpDataPackets = 2L, awgTcpDataAgeMs = 1_000L,
    )
    private val empty = ProtocolTrend(0, 0)
    private val pass = ProtocolTrend(1, 1)
    private val miss = ProtocolTrend(0, 1)

    private fun summarize(
        window: ProtocolWindow = ProtocolWindow(),
        providerKey: String = key,
        config: VelaTuningSettings = tuning,
        probe: NetworkTestReport = report,
        dns: Boolean = true,
        traffic: AwgTrafficState = AwgTrafficState.NO_DATA,
        mode: TunnelRoutingMode = TunnelRoutingMode.FULL_WARP_AWG,
        args: String = "default",
    ): ProtocolDiagnostics {
        val stamp = DiagnosticStamp(
            DiagnosticProvider(providerKey, "Carrier", true), session.copy(mode = mode),
            0L, ProtocolHistory.options(config),
        )
        return ProtocolHistory.summarize(window, stamp, config, now, args, probe, dns, AwgObservation(traffic))
    }

    @Test
    fun inactiveManualEndpointDoesNotSplitTheDiagnosticHistoryOrProbeScope() {
        val provider = DiagnosticProvider(key, "Carrier", true)
        for (preset in listOf("auto", "162.159.192.2:1014")) {
            val window = ProtocolWindow()
            val base = tuning.copy(warpEndpointPreset = preset)
            val remembered = base.copy(customWarpEndpoint = "192.0.2.1:443")
            assertEquals(ProtocolHistory.awgScope(base), ProtocolHistory.awgScope(remembered))
            assertEquals(ProtocolHistory.options(base), ProtocolHistory.options(remembered))
            summarize(window, config = base)
            assertTrue(ProtocolHistory.previous(window, provider, remembered, now).contains("awg_handshake=1/1"))
        }
    }

    @Test
    fun selectedManualEndpointKeepsSeparateHistoryAndProbeScopePerAddress() {
        val provider = DiagnosticProvider(key, "Carrier", true)
        val window = ProtocolWindow()
        val a = tuning.copy(warpEndpointPreset = "custom", customWarpEndpoint = "192.0.2.1:443")
        val b = a.copy(customWarpEndpoint = "192.0.2.2:443")
        assertFalse(ProtocolHistory.awgScope(a) == ProtocolHistory.awgScope(b))
        assertFalse(ProtocolHistory.options(a) == ProtocolHistory.options(b))
        summarize(window, config = a)
        assertTrue(ProtocolHistory.previous(window, provider, a, now).contains("awg_handshake=1/1"))
        assertTrue(ProtocolHistory.previous(window, provider, b, now).contains("awg_handshake=0/0"))
    }

    @Test
    fun handoverSummaryOnlyReadsConfirmedResultsForThisProviderAndProfile() {
        val window = ProtocolWindow()
        val provider = DiagnosticProvider(key, "Carrier", true)
        summarize(window)
        summarize(window, probe = report.copy(awg = failed), dns = false)
        val saved = window.encode()
        val history = ProtocolHistory.previous(window, provider, tuning, now)
        assertEquals("scope=provider profile=builtin awg_handshake=1/2 quic=2/2 h2_dns=1/1", history)
        assertEquals(saved, window.encode())
        val foreign = ProtocolHistory.previous(window, provider.copy(key = other, persistent = false), tuning, now)
        assertEquals("scope=connection profile=builtin awg_handshake=0/0 quic=0/0 h2_dns=0/0", foreign)
        val changed = ProtocolHistory.previous(window, provider, tuning.copy(customAwgConfigEnabled = true), now)
        assertTrue(changed.contains("profile=custom awg_handshake=0/0"))
        assertEquals(saved, window.encode())
    }

    @Test
    fun lastFiveOutcomesPerKeySurviveRoundTripAndUnknownDoesNotEvict() {
        val window = ProtocolWindow()
        window.record(other, now, false)
        listOf(false, true, true, false, true, true).forEachIndexed { index, result ->
            window.record(key, now + index, result)
        }
        val restored = ProtocolWindow.decode(window.encode(), now + 6)
        val trend = restored.record(key, now + 6, null)
        assertEquals(ProtocolTrend(4, 5), trend)
        assertTrue(trend.mixed)
        assertEquals(miss, restored.record(other, now + 6, null))
        assertFalse(miss.mixed)
        assertEquals(window.encode(), restored.encode())
    }

    @Test
    fun oldFutureMalformedAndOversizedEntriesAreDiscarded() {
        val valid = "$key ${now - day} 1"
        val raw = listOf(
            valid, "$key ${now - day - 1} 0", "$key ${now + 1} 0", "$key invalid 0",
            "unknown $now 1", "$key $now 2", "$key $now 1 extra", "$other $now 0",
        ).joinToString("\n")
        val restored = ProtocolWindow.decode(raw, now)
        assertEquals("$valid\n$other $now 0", restored.encode())
        assertEquals(pass, restored.record(key, now, null))
        assertEquals(empty, restored.record(key, now + 1, null))
        assertEquals(empty, restored.record(other, now - 1, null))
        assertEquals("", ProtocolWindow.decode("$valid\n" + "x".repeat(24_001), now).encode())
    }

    @Test
    fun shuffledHistoryRetainsTheNewestFiveOutcomesAndOtherProviders() {
        val rows = listOf(
            "$key $now 1", "$other ${now - 2} 0", "$key ${now - 4} 1", "$key ${now - 2} 1",
            "$key ${now - 1} 1", "$key ${now - 3} 1", "$key ${now - 5} 0",
        )
        val window = ProtocolWindow.decode(rows.joinToString("\n"), now)
        assertEquals(ProtocolTrend(5, 5), window.record(key, now, null))
        assertEquals(miss, window.record(other, now, null))
    }

    @Test
    fun globalLimitEvictsOldestProviderRecord() {
        val window = ProtocolWindow()
        fun id(i: Int) = i.toString(16).padStart(64, '0')
        for (i in 0..240) window.record(id(i), now + i, true)
        assertEquals(240, window.encode().lines().size)
        assertEquals(empty, window.record(id(0), now + 240, null))
        assertEquals(pass, window.record(id(1), now + 240, null))
        assertEquals(pass, window.record(id(240), now + 240, null))
    }

    @Test
    fun providerStrategyAndAwgProfileHaveSeparateHistories() {
        val window = ProtocolWindow()
        val first = summarize(
            window, probe = report.copy(awg = failed, dpi = failed),
            traffic = AwgTrafficState.STALLED, args = "private strategy",
        )
        assertEquals(miss, first.awg)
        assertEquals(miss, first.dpi)
        assertEquals(pass, first.quic)
        assertEquals(pass, first.http2)
        assertEquals(miss, first.awgTrouble)
        val second = summarize(window, providerKey = other, traffic = AwgTrafficState.TCP_DATA)
        assertEquals(pass, second.awg)
        assertEquals(pass, second.awgTrouble)
        assertEquals(pass, second.quic)
        val custom = tuning.copy(customAwgConfigEnabled = true)
        val profile = summarize(window, config = custom, traffic = AwgTrafficState.TCP_DATA)
        assertTrue(profile.customAwg)
        assertEquals(pass, profile.awg)
        assertEquals(pass, profile.awgTrouble)
        val strict = summarize(window, config = custom.copy(customAwgFallbackCfEndpoints = false))
        assertEquals(pass, strict.awg)
        val original = summarize(window, traffic = AwgTrafficState.TCP_DATA)
        assertEquals(ProtocolTrend(1, 2), original.awg)
        assertEquals(ProtocolTrend(1, 2), original.awgTrouble)
        val hybrid = summarize(window, mode = TunnelRoutingMode.HYBRID_WARP_SPLIT, traffic = AwgTrafficState.TCP_DATA)
        assertEquals(pass, hybrid.awgTrouble)
        assertFalse(window.encode().contains("private strategy"))
        assertFalse(window.encode().contains("Carrier"))
    }

    @Test
    fun inconclusiveProbeDoesNotCountAsProviderFailureOrEraseEvidence() {
        val window = ProtocolWindow()
        for (reason in listOf("no_profile", "no_identity", "warp_pin_mismatch", "warp_auth_failed", "probe_error")) {
            val unknown = failed.copy(detail = reason)
            val probe = report.copy(dpi = unknown, awg = unknown, quic = unknown, http2 = unknown)
            val result = summarize(window, probe = probe)
            assertEquals(listOf(empty, empty, empty, empty, empty),
                listOf(result.dpi, result.awg, result.quic, result.http2, result.awgTrouble))
            assertEquals(ProtocolAdvice.NONE, result.advice)
        }
        assertEquals("", window.encode())
        summarize(window)
        val previous = summarize(window, probe = report.copy(awg = failed.copy(detail = "no_profile")))
        assertEquals(pass, previous.awg)
        assertEquals(empty, previous.awgTrouble)
    }

    @Test
    fun unavailableProfileCannotRegisterLiveTcpOutcomes() {
        val window = ProtocolWindow()
        for (detail in listOf("no_profile", "no_identity")) {
            val probe = report.copy(awg = failed.copy(detail = detail, handshakeOnly = true))
            assertEquals(AwgTrafficState.NOT_ACTIVE,
                summarize(probe = probe, traffic = AwgTrafficState.NOT_ACTIVE).awgTraffic)
            for (state in listOf(AwgTrafficState.TCP_DATA, AwgTrafficState.DATA_AFTER_STALL, AwgTrafficState.STALLED)) {
                val result = summarize(window, probe = probe, traffic = state)
                assertEquals(empty, result.awg)
                assertEquals(empty, result.awgTrouble)
            }
        }
        assertEquals(pass, summarize(window, traffic = AwgTrafficState.TCP_DATA).awgTrouble)
    }

    @Test
    fun localAwgErrorsPreserveLiveTcpWithoutCountingAMissedHandshake() {
        for (detail in listOf("empty_response", "parse_error", "invalid_awg_cfg", "probe_error")) {
            val probe = report.copy(awg = failed.copy(detail = detail, handshakeOnly = true))
            val result = summarize(probe = probe, traffic = AwgTrafficState.TCP_DATA)
            assertEquals(detail, pass, result.http2)
            assertEquals(detail, empty, result.awg)
            assertEquals(detail, pass, result.awgTrouble)
            assertEquals(detail, ProtocolAdvice.NONE, result.advice)
        }
    }

    @Test
    fun handshakeFailureWithWorkingTcpOnlyRecommendsRepeatingEvenWithH2Dns() {
        for (detail in listOf("timeout", "udp_timeout", "udp_no_reply")) {
            val probe = report.copy(awg = failed.copy(detail = detail, handshakeOnly = true))
            for (state in listOf(AwgTrafficState.TCP_DATA, AwgTrafficState.DATA_AFTER_STALL)) {
                val result = summarize(probe = probe, traffic = state)
                assertEquals(detail, pass, result.http2)
                assertEquals(detail, miss, result.awg)
                assertEquals(detail, pass, result.awgTrouble)
                assertEquals(detail, ProtocolAdvice.REPEAT, result.advice)
            }
        }
    }

    @Test
    fun initialSilenceGivesAdviceButDoesNotCountAsFailedTcp() {
        val sample = live.copy(
            awgIssue = "initial_no_rx", awgIssueCount = 1, awgIssueAgeMs = 10L,
            awgTcpDataAgeMs = -1L, awgTcpDataPackets = 0L,
        )
        val state = AwgObservation.read(link, session, sample).state
        assertEquals(AwgTrafficState.NO_RX, state)
        val window = ProtocolWindow()
        val dns = summarize(window, traffic = state)
        assertEquals(ProtocolAdvice.TRY_H2, dns.advice)
        assertEquals(empty, dns.awgTrouble)
        val tls = summarize(window, probe = report.copy(http2 = ok), dns = false, traffic = state)
        assertEquals(ProtocolAdvice.CHECK_AWG, tls.advice)
        assertEquals(empty, tls.awgTrouble)
        assertEquals(miss, summarize(window, traffic = AwgTrafficState.STALLED).awgTrouble)
    }

    @Test
    fun tlsAloneNeverProvesWarpDnsAndOnlyConfirmedDnsSuggestsH2() {
        val window = ProtocolWindow()
        val tls = report.copy(http2 = ok.copy(detail = "tls_ok"))
        val tlsOnly = summarize(window, probe = tls, dns = false, traffic = AwgTrafficState.STALLED)
        assertFalse(tlsOnly.h2Dns)
        assertEquals(pass, tlsOnly.http2)
        assertEquals(ProtocolAdvice.CHECK_AWG, tlsOnly.advice)
        val dns = summarize(window, traffic = AwgTrafficState.STALLED)
        assertEquals(pass, dns.http2)
        assertEquals(ProtocolAdvice.TRY_H2, dns.advice)
        val missing = summarize(probe = tls, traffic = AwgTrafficState.STALLED)
        assertEquals(0, missing.http2.passed)
        assertEquals(ProtocolAdvice.CHECK_AWG, missing.advice)
        assertEquals(ProtocolAdvice.TRY_H2, summarize(probe = report.copy(awg = failed)).advice)
        assertEquals(ProtocolAdvice.NONE, summarize(probe = tls.copy(awg = failed), dns = false).advice)
    }

    @Test
    fun onlyRepeatedConfirmedDnsJustifiesSteadyH2DuringMixedResults() {
        val window = ProtocolWindow()
        summarize(window, probe = report.copy(quic = failed, http2 = ok), dns = false)
        val first = summarize(window)
        assertTrue(first.quic.mixed)
        assertEquals(ProtocolAdvice.REPEAT, first.advice)
        assertEquals(ProtocolAdvice.H2_STEADY, summarize(window).advice)
        val changed = summarize(window, config = tuning.copy(masqueSni = "new.example"))
        assertEquals(pass, changed.http2)
        assertEquals(ProtocolAdvice.REPEAT, changed.advice)
        assertEquals(ProtocolAdvice.REPEAT, summarize(window, probe = report.copy(http2 = failed)).advice)
    }

    @Test
    fun awgRequiresRecentTcpDataFromTheRunningTunnel() {
        fun state(snapshot: TunTelemetrySnapshot?) = AwgObservation.read(link, session, snapshot).state
        assertEquals(AwgTrafficState.TCP_DATA, state(live.copy(awgTcpDataAgeMs = 30_000L)))
        for (snapshot in listOf(
            null, live.copy(running = false), live.copy(awgConnected = false),
            live.copy(awgTcpDataAgeMs = -1L), live.copy(awgTcpDataAgeMs = 30_001L),
            live.copy(awgTcpDataPackets = 0L, awgHandshakes = 1L, rxBytes = 100_000L),
        )) assertEquals(AwgTrafficState.NO_DATA, state(snapshot))
    }

    @Test
    fun stallRecoversOnlyWhenTcpIsNewerThanTheIssue() {
        for (reason in listOf("tcp_unanswered", "initial_no_rx")) {
            val stalled = live.copy(awgIssue = reason, awgIssueAgeMs = 1_000L, awgIssueCount = 2)
            fun read(snapshot: TunTelemetrySnapshot) = AwgObservation.read(link, session, snapshot)
            val initial = if (reason == "tcp_unanswered") AwgTrafficState.STALLED else AwgTrafficState.NO_RX
            assertEquals(AwgObservation(initial, 2), read(stalled))
            assertEquals(initial, read(stalled.copy(awgIssueAgeMs = 90_000L, awgTcpDataPackets = 0L)).state)
            val recovered = read(stalled.copy(awgTcpDataAgeMs = 999L))
            assertEquals(AwgObservation(AwgTrafficState.DATA_AFTER_STALL, 2), recovered)
            val result = summarize(traffic = recovered.state)
            assertEquals(pass, result.awgTrouble)
            assertEquals(ProtocolAdvice.REPEAT, result.advice)
            val oldRecovery = read(stalled.copy(awgIssueAgeMs = 40_000L, awgTcpDataAgeMs = 30_001L))
            assertEquals(AwgTrafficState.NO_DATA, oldRecovery.state)
            assertEquals(empty, summarize(traffic = oldRecovery.state).awgTrouble)
            assertEquals(AwgTrafficState.TCP_DATA, read(stalled.copy(awgIssueAgeMs = 90_001L)).state)
            assertEquals(AwgTrafficState.TCP_DATA, read(stalled.copy(awgIssueAgeMs = -1L)).state)
            assertEquals(AwgTrafficState.TCP_DATA, read(stalled.copy(awgIssue = "other")).state)
        }
    }

    @Test
    fun modeAgeLimitsBothTcpAndIssueEvidenceIndependently() {
        fun state(sample: TunTelemetrySnapshot) =
            AwgObservation.read(link, session, sample, maxAgeMs = 1_000L).state
        assertEquals(AwgTrafficState.TCP_DATA, state(live))
        assertEquals(AwgTrafficState.NO_DATA, state(live.copy(awgTcpDataAgeMs = 1_001L)))
        for (reason in listOf("tcp_unanswered", "initial_no_rx")) {
            val previousIssue = live.copy(awgIssue = reason, awgIssueCount = 1, awgIssueAgeMs = 1_001L)
            assertEquals(AwgTrafficState.TCP_DATA, state(previousIssue))
            assertEquals(AwgTrafficState.NO_DATA, state(previousIssue.copy(awgTcpDataAgeMs = 1_002L)))
            val current = previousIssue.copy(awgTcpDataAgeMs = 1_002L, awgIssueAgeMs = 1_000L)
            val expected = if (reason == "tcp_unanswered") AwgTrafficState.STALLED else AwgTrafficState.NO_RX
            assertEquals(expected, state(current))
        }
    }

    @Test
    fun staleModeInactiveSessionAndForeignNetworksCannotSupplyAwgEvidence() {
        val issue = live.copy(awgIssue = "tcp_unanswered", awgIssueAgeMs = 1L, awgIssueCount = 10)
        for (otherSession in listOf(
            session.copy(running = false), session.copy(appliedGeneration = 1L),
            session.copy(mode = TunnelRoutingMode.DPI_ONLY), session.copy(mode = TunnelRoutingMode.FULL_WARP_MASQUE),
        )) assertEquals(AwgObservation(AwgTrafficState.NOT_ACTIVE), AwgObservation.read(link, otherSession, issue))
        val noData = AwgObservation(AwgTrafficState.NO_DATA)
        for (foreign in listOf(
            link.copy(handle = 0), link.copy(handle = 124), link.copy(transport = ProbeTransport.WIFI),
            link.copy(transport = ProbeTransport.OTHER),
        )) assertEquals(noData, AwgObservation.read(foreign, session, issue))
        val hybrid = session.copy(mode = TunnelRoutingMode.HYBRID_WARP_SPLIT)
        assertEquals(noData, AwgObservation.read(link, hybrid, issue))
        assertEquals(AwgTrafficState.TCP_DATA, AwgObservation.read(link, hybrid, live.copy(warpMode = "selective_split")).state)
    }
}
