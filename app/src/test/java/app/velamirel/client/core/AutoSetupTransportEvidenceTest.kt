package app.velamirel.client.core

import app.velamirel.client.settings.VelaTuningSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class AutoSetupTransportEvidenceTest {
    private val timeout = ProbeChannelStatus(false, 0, "timeout")
    private val tls = ProbeChannelStatus(true, 23, "H2")
    private val quic = ProbeChannelStatus(true, 17, "H3")
    private val partial = ProbeChannelStatus(false, 41, domainsPassed = 1)

    private fun plan(
        h2: ProbeChannelStatus,
        h3: ProbeChannelStatus = timeout,
        awg: ProbeChannelStatus = timeout,
        youtube: ProbeChannelStatus = timeout,
        traffic: AwgTrafficState = AwgTrafficState.NOT_ACTIVE,
        discord: ProbeChannelStatus = timeout,
    ) = VelaAutoSetupEngine.computePlan(
        isMobile = false, youtubeDpi = youtube, discordDpi = discord, awg = awg,
        masqueH3 = h3, masqueH2 = h2, telegramDc = timeout, runetOk = false,
        tuning = VelaTuningSettings(), awgTraffic = traffic,
    )

    private val handshake = ProbeChannelStatus(true, 12, handshakeOnly = true)
    private val dns = ProbeChannelStatus(true, 125, "warp_dns_reply")
    private val site = ProbeChannelStatus(true, 20, domainsPassed = 2, youtubeCdn = YoutubeCdnChecks(0, 0))

    @Test fun handshakeAndPreviewsAloneAreATrial() {
        for (traffic in listOf(AwgTrafficState.NOT_ACTIVE, AwgTrafficState.NO_DATA)) {
            val trial = plan(tls, quic, handshake, site, traffic)
            assertTrue(trial.tentativeAwg)
            val confirmed = plan(dns, quic, handshake, site, traffic, site)
            assertEquals(TunnelRoutingMode.FULL_WARP_MASQUE, confirmed.recommendedMode)
            assertEquals("http2", confirmed.recommendedMasqueTransport)
            assertFalse(confirmed.tentativeAwg)
        }
    }

    @Test fun unansweredAwgNeverWinsEvenWithAFreshHandshake() {
        for (traffic in listOf(AwgTrafficState.NO_RX, AwgTrafficState.STALLED)) {
            val none = plan(timeout, awg = handshake, traffic = traffic)
            assertNull(none.recommendedMode)
            assertEquals("awg_stalled", none.reasonKey)
            assertFalse(none.recommendStandaloneTgProxy)
            assertEquals(TunnelRoutingMode.DPI_ONLY, plan(timeout, timeout, handshake, site, traffic).recommendedMode)
            assertEquals(TunnelRoutingMode.FULL_WARP_MASQUE, plan(dns, quic, handshake, site, traffic).recommendedMode)
        }
    }

    @Test fun freshTcpAndRecoveryPreserveWorkingHybrid() {
        for (traffic in listOf(AwgTrafficState.TCP_DATA, AwgTrafficState.DATA_AFTER_STALL)) {
            val active = plan(dns, quic, handshake, site, traffic)
            assertEquals(TunnelRoutingMode.HYBRID_WARP_SPLIT, active.recommendedMode)
            assertFalse(active.tentativeAwg)
        }
    }

    @Test fun missedHandshakeCannotReplaceAnAwgTunnelReceivingData() {
        val missed = timeout.copy(handshakeOnly = true)
        val base = VelaTuningSettings(masqueTransport = "http3")
        for (traffic in listOf(AwgTrafficState.TCP_DATA, AwgTrafficState.DATA_AFTER_STALL)) {
            for (result in listOf(
                plan(timeout, awg = missed, traffic = traffic),
                plan(dns, quic, missed, traffic = traffic),
                plan(timeout, awg = missed, youtube = site, discord = site, traffic = traffic),
            )) {
                assertNull(result.recommendedMode)
                assertEquals("live_awg", result.reasonKey)
                assertFalse(result.awg.ok)
                assertFalse(result.enableAutopilot)
                assertFalse(result.recommendStandaloneTgProxy)
                assertSame(base, VelaAutoSetupEngine.buildAppliedTuning(base, TunnelRoutingMode.FULL_WARP_AWG, result))
            }
        }
    }

    @Test fun liveAwgTakesPrecedenceOverPartialDpiInBothRecommendations() {
        val probe = awgProbeStatus(VelaNative.AwgHandshakeProbeResult(error = "udp_timeout"))
        val live = AwgTrafficState.TCP_DATA
        val verdict = NetworkModeProbe.networkRecommendation(partial, probe, dns, dns, live, false)
        val setup = plan(dns, awg = probe, youtube = partial, traffic = live)
        assertEquals(null to "live_awg", verdict)
        assertEquals(setup.recommendedMode to setup.reasonKey, verdict)
        assertEquals(
            null to "partial",
            NetworkModeProbe.networkRecommendation(partial, probe, timeout, null, AwgTrafficState.NO_DATA, false),
        )
    }

    @Test fun nativeHandshakeErrorsHaveTheSameMeaningInNetworkTestAndAutoSetup() {
        val unanswered = listOf("udp_timeout", "udp_no_reply", "udp_blocked")
        val local = listOf("empty_response", "parse_error", "invalid_awg_cfg")
        for (error in unanswered + local) {
            val probe = awgProbeStatus(VelaNative.AwgHandshakeProbeResult(error = error))
            for (traffic in listOf(AwgTrafficState.TCP_DATA, AwgTrafficState.DATA_AFTER_STALL)) {
                val evidence = NetworkModeProbe.routeEvidence(timeout, probe, dns, traffic)
                val result = plan(dns, quic, probe, traffic = traffic)
                assertFalse(result.awg.ok)
                assertEquals(error, result.awg.detail)
                assertFalse(evidence.allowAwg)
                if (error in unanswered) {
                    assertEquals("live_awg", evidence.holdReason)
                    assertFalse(evidence.preferH2)
                    assertNull(result.recommendedMode)
                    assertEquals(evidence.holdReason, result.reasonKey)
                } else {
                    assertNull(evidence.holdReason)
                    assertTrue(evidence.preferH2)
                    assertEquals(TunnelRoutingMode.FULL_WARP_MASQUE, result.recommendedMode)
                    assertEquals("http2", result.recommendedMasqueTransport)
                }
            }
        }
    }

    @Test fun liveAwgConflictRequiresFreshDataAndAnActualHandshakeFailure() {
        val missed = timeout.copy(handshakeOnly = true)
        for (traffic in listOf(AwgTrafficState.NO_DATA, AwgTrafficState.STALLED, AwgTrafficState.NO_RX)) {
            assertEquals(TunnelRoutingMode.FULL_WARP_MASQUE, plan(dns, quic, missed, traffic = traffic).recommendedMode)
        }
        val live = AwgTrafficState.TCP_DATA
        val rejected = NetworkModeProbe.http2Status(tls, "server_pin_mismatch")
        assertEquals("warp_pin_mismatch", plan(rejected, quic, missed, traffic = live).reasonKey)
        assertEquals("no_profile", plan(timeout, awg = missed.copy(detail = "no_profile"), traffic = live).reasonKey)
        assertEquals("masque_h2_all", plan(dns, awg = missed.copy(detail = "probe_error"), traffic = live).reasonKey)
    }

    @Test fun knownVideoServerFailureCannotRecommendHybrid() {
        val failed = site.copy(ok = false, youtubeCdn = YoutubeCdnChecks(0, 2))
        assertEquals(TunnelRoutingMode.FULL_WARP_MASQUE, plan(dns, quic, handshake, failed).recommendedMode)
        val video = site.copy(youtubeCdn = YoutubeCdnChecks(1, 2))
        assertTrue(plan(dns, quic, handshake, video).tentativeAwg)
    }

    @Test fun failedPinIsNotOverriddenByQuicVersionOrPartialDpi() {
        val result = plan(NetworkModeProbe.http2Status(tls, "server_pin_mismatch"), quic, youtube = partial)
        assertTrue(result.masqueH3.ok)
        assertNull(result.recommendedMode)
        assertEquals("warp_pin_mismatch", result.reasonKey)
        assertFalse(result.recommendStandaloneTgProxy)
        val base = VelaTuningSettings(masqueTransport = "http2")
        assertSame(base, VelaAutoSetupEngine.buildAppliedTuning(base, TunnelRoutingMode.DPI_ONLY, result))
    }

    @Test fun rejectedIdentityDoesNotDisqualifyIndependentModes() {
        for (error in listOf(
            "identity_missing", "invalid_identity", "client_auth_missing", "connect_access_denied",
            "server_cert_rejected", "access_denied",
        )) {
            val result = plan(NetworkModeProbe.http2Status(tls, error), quic)
            assertNull(result.recommendedMode)
            assertEquals("warp_auth_failed", result.reasonKey)
        }
        val rejected = NetworkModeProbe.http2Status(tls, "invalid_identity")
        val awg = ProbeChannelStatus(true, 30, handshakeOnly = true)
        assertEquals(TunnelRoutingMode.FULL_WARP_AWG, plan(rejected, quic, awg).recommendedMode)
        val full = partial.copy(ok = true, domainsPassed = 2)
        assertEquals(TunnelRoutingMode.DPI_ONLY, plan(rejected, quic, youtube = full).recommendedMode)
    }

    @Test fun h2TimeoutIsNotAValidLoginAndDoesNotBlockIndependentQuic() {
        for (error in listOf("tls_timeout", "tcp_connect_failed", "socket_bind_failed")) {
            val lost = NetworkModeProbe.http2Status(tls, error)
            assertFalse(lost.ok)
            assertNull(plan(lost).recommendedMode)
            assertEquals("partial", plan(lost, youtube = partial).reasonKey)
            assertEquals("masque_h3_all", plan(lost, quic).reasonKey)
        }
        assertEquals("masque_h3_all", plan(tls, quic).reasonKey)
    }

    @Test fun authenticatedHttp2TakesPrecedenceOverVersionNegotiation() {
        val confirmed = NetworkModeProbe.http2Status(timeout, "connected dns=reply dns_ms=47")
        val result = plan(confirmed, quic)
        assertEquals(TunnelRoutingMode.FULL_WARP_MASQUE, result.recommendedMode)
        assertEquals("http2", result.recommendedMasqueTransport)
        assertEquals("masque_h2_all", result.reasonKey)
    }

    @Test fun missingAwgConfigurationDoesNotImplyNetworkBlocking() {
        for (detail in listOf("no_profile", "no_identity")) {
            val missing = ProbeChannelStatus(false, 0, detail, handshakeOnly = true)
            val result = plan(timeout, awg = missing)
            assertNull(result.recommendedMode)
            assertEquals(detail, result.reasonKey)
            assertEquals("masque_h3_all", plan(timeout, quic, missing).reasonKey)
        }
    }
}
