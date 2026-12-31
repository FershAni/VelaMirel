package app.velamirel.client.core

import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.dpi.DpiProxyUiState
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.tg.TelegramProxyState
import app.velamirel.client.warp.WarpUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkFailureEvidenceTest {
    private fun report(logs: List<String>, phase: String = "connected", dnsMs: Long = 0) =
        VelaProblemAnalyzer.analyze(
            vpnActive = true,
            tuning = VelaTuningSettings(),
            tunSnap = null,
            warpState = WarpUiState(
                mode = TunnelRoutingMode.FULL_WARP_MASQUE,
                masqueStatus = MasqueStatusSnapshot(
                    phase = phase, transport = "http2", dnsLatencyMs = dnsMs,
                    errorCode = if (phase == "error") "TUNNEL_CLOSED" else "",
                ),
            ),
            autopilotState = AutopilotUiState(enabled = true),
            dpiState = DpiProxyUiState(),
            tgState = TelegramProxyState(),
            logs = logs,
        )

    @Test fun stageEvidenceIsScopedAndDoesNotInventAServerError() {
        val report = report(listOf(
            "autopilot: dns_failed (no resolved primary/control IPs)",
            "autopilot: control host=example.test ok=false http=0 rx=0B ms=11 err=tcp_connect slot=1 ipv6=false",
            "autopilot: cand=x ok=false pq_ok=false http=0 rx=0B ms=12 err=timeout_tls_hs",
            "autopilot: cand=y ok=false pq_ok=true http=503 rx=2B ms=21 err=http_non_2xx",
            "autopilot: cand=z ok=false pq_ok=true http=403 rx=1B ms=23 err=http_non_2xx",
            "autopilot: cand=a ok=false pq_ok=false http=0 rx=0B ms=13 err=blackhole_timeout",
            "masque: H3 QUIC mid-session stall detected -> switching to HTTP/2",
            "autopilot: cand=w ok=true pq_ok=true http=200 rx=1430B ms=20 err=",
            "[APP/net_test] protocols quic=fail h2_dns=fail",
            "media_timing id=1 stage=relay_end reason=upstream_read_error error=ConnectionReset client_fin_ms=100",
        ))
        val summary = VelaProblemAnalyzer.formatSummaryHeader(report)
        assertTrue(summary.contains("dns=1 tcp=1 tls=1 quicH3=1 server5xx=1 unknown=2"))
        assertFalse(summary.contains("example.test"))
        assertFalse(summary.contains("MASQUE_H3_STALL"))
    }

    @Test fun h2AttemptsAndSummaryAreNotDoubleCounted() {
        val signals = VelaProblemAnalyzer.scanLogSignals(listOf(
            "[APP/warp_h2_auth] attempt=1/3 stage=tcp result=tcp_connect_failed",
            "[APP/warp_h2_auth] attempt=2/3 stage=tls_h2 result=tls_timeout_after_rx",
            "[APP/warp_h2_auth] attempt=3/3 stage=tls_h2 result=connect_server_error",
            "[APP/warp_h2_auth] result=connect_server_error attempts=3 pins_rejected=0",
            "[APP/warp_h2_auth] result=connected dns=timeout dns_ms=2500",
            "[APP/warp_h2_auth] result=connected dns=reply dns_ms=23",
            "[APP/warp_h2_auth] result=connected dns=tunnel_closed dns_ms=8",
        ))
        assertEquals(LogSignals(dnsFailures = 1, tcpFailures = 1, tlsFailures = 1, http5xx = 1,
            unclassifiedFailures = 1), signals)
    }

    @Test fun h2FailureAndSlowDnsAreNeverH3Stalls() {
        val closed = report(listOf("masque err: code=TUNNEL_CLOSED"), phase = "error")
        assertTrue(closed.findings.any { it.code == ProblemCode.MASQUE_TUNNEL_FAILED })
        assertEquals(0, closed.signals.masqueH3Blackholes)
        assertFalse(closed.findings.any { it.code == ProblemCode.MASQUE_H3_STALL })
        val connecting = report(listOf("H3 QUIC data blackhole detected"), phase = "connecting")
        assertFalse(connecting.findings.any { it.code == ProblemCode.MASQUE_H3_STALL })
        val slow = report(emptyList(), dnsMs = 2800)
        assertTrue(slow.findings.any { it.code == ProblemCode.MASQUE_DNS_SLOW })
    }

    @Test fun sameModeHandoverStartsFreshEvidenceForVpnAndStandalone() {
        for (tag in listOf("vpn", "dpi_proxy")) {
            val result = report(listOf(
                "autopilot: dns_failed",
                "H3 QUIC fatal error",
                "vela-tun: upstream fail sni=youtube.com err=timeout",
                "[INFO] [APP/$tag] physical handover",
                "autopilot: cand=x ok=false http=0 err=tls_handshake_failed",
            ))
            assertEquals(LogSignals(tlsFailures = 1), result.signals)
        }
    }
}
