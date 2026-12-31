package app.velamirel.client.core

import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.dpi.DpiProxyUiState
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.tg.TelegramProxyState
import app.velamirel.client.warp.CustomAwgSummary
import app.velamirel.client.warp.WarpUiState
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DiagnosticEvidenceTest {
    private val youtubeFails = List(4) { "vela-tun: upstream fail sni=r1.googlevideo.com" }
    private val oldCounters = TunTelemetrySnapshot(running = true, dpiZeroEof = 4, dpiThrottled16kb = 3)

    private fun codes(
        logs: List<String>,
        tuning: VelaTuningSettings = VelaTuningSettings(),
        transport: ProbeTransport? = ProbeTransport.WIFI,
        warp: WarpUiState = WarpUiState(mode = TunnelRoutingMode.DPI_ONLY),
        tun: TunTelemetrySnapshot = oldCounters,
    ) = VelaProblemAnalyzer.analyze(
        vpnActive = true,
        tuning = tuning,
        tunSnap = tun,
        warpState = warp,
        autopilotState = AutopilotUiState(enabled = false),
        dpiState = DpiProxyUiState(),
        tgState = TelegramProxyState(),
        logs = logs,
        physicalTransport = transport,
    ).findings.map { it.code }

    @Test fun handoverDoesNotInheritFailuresOrBlameYoutubeForOtherSites() {
        val afterHandover = codes(youtubeFails + "[APP/vpn] auto-mode handover Wi-Fi to LTE")
        assertFalse(ProblemCode.AUTOPILOT_OFF_DPI_FAIL in afterHandover)
        assertFalse(ProblemCode.YOUTUBE_GGC_THROTTLE in afterHandover)
        val unrelated = codes(List(5) { "upstream fail sni=example.org" })
        assertTrue(ProblemCode.AUTOPILOT_OFF_DPI_FAIL in unrelated)
        assertFalse(ProblemCode.YOUTUBE_GGC_THROTTLE in unrelated)
        assertTrue(ProblemCode.YOUTUBE_GGC_THROTTLE in codes(youtubeFails))
    }

    @Test fun autopilotActionRespectsManualSelectionForEachNetwork() {
        val mobileManual = VelaTuningSettings(
            dpiSplitByNetwork = true,
            dpiMobileManualStrategyActive = true,
            dpiMobileCustomArgs = "manual",
        )
        val action = ProblemCode.AUTOPILOT_OFF_DPI_FAIL
        assertTrue(action in codes(youtubeFails, mobileManual, ProbeTransport.WIFI))
        assertFalse(action in codes(youtubeFails, mobileManual, ProbeTransport.MOBILE))
        assertFalse(action in codes(youtubeFails, mobileManual, null))
        val shared = VelaTuningSettings(dpiManualStrategyActive = true, dpiCustomArgs = "manual")
        assertFalse(action in codes(youtubeFails, shared, ProbeTransport.WIFI))
        assertFalse(action in codes(youtubeFails, shared, ProbeTransport.MOBILE))
    }

    @Test fun customAwgRequiresFailureEvidenceAfterLatestConnection() {
        val tuning = VelaTuningSettings(customAwgConfigEnabled = true)
        val warp = WarpUiState(
            mode = TunnelRoutingMode.FULL_WARP_AWG,
            customAwgSummary = CustomAwgSummary(label = "Test", endpoint = "192.0.2.1:51820"),
        )
        val failed = "vela-awg: UDP unreachable after 3 endpoints"
        val startup = listOf(failed, "[APP/vpn] tun0 established", "[APP/tg_proxy] error starting listener")
        val waiting = TunTelemetrySnapshot(running = true, warpMode = "full_tunnel", awgConnected = false)
        fun hasError(logs: List<String>, tun: TunTelemetrySnapshot) =
            ProblemCode.CUSTOM_AWG_FAIL in codes(logs, tuning, warp = warp, tun = tun)
        assertFalse(hasError(startup, waiting))
        assertTrue(hasError(startup + failed, waiting))
        assertFalse(hasError(startup + failed, waiting.copy(awgConnected = true)))
        assertFalse(hasError(startup, waiting.copy(warpMode = "masque_h2", awgEscalatedH2 = true)))
        assertTrue(hasError(startup, waiting.copy(awgEscalatedH2 = true)))
    }

    @Test fun reportOmitsPreviousWinnerOnIdleDisableOwnerChangeAndManualOverride() {
        val winner = AutopilotStatusSnapshot(
            state = "active", networkKey = "wifi_19_b3_vpn", activeLabel = "old-winner",
            handshakeMs = 901, scoreBps = 123456, synthesizedArgs = "old-args",
            decisionAction = "restored", decisionReason = "quality_drop", runtimeHealth = "data_ok",
        )
        fun report(
            snapshot: AutopilotStatusSnapshot = winner,
            enabled: Boolean = true,
            tuning: VelaTuningSettings = VelaTuningSettings(),
        ) = VelaDiagnosticsFormatter.buildReport(
            device = DeviceReportInfo(
                "Test", "Test", "Model", "device", "11", 30, "patch", "Stock", "build",
                "arm64-v8a", "app.velamirel.client", "1.0.1", "now",
            ),
            coreInfo = null, masqueReady = true, vpnActive = true, isMobileNetwork = false,
            networkKey = "wifi_19", tuning = tuning, tunSnap = oldCounters,
            warpState = WarpUiState(mode = TunnelRoutingMode.DPI_ONLY),
            autopilotState = AutopilotUiState(enabled = enabled, snapshot = snapshot),
            dpiState = DpiProxyUiState(), tgState = TelegramProxyState(), logs = emptyList(),
        )
        val markers = listOf(
            "old-winner", "old-args", "hs=901ms", "bps=123456",
            "action=restored", "reason=quality_drop", "runtimeHealth=data_ok",
        )
        val live = report()
        assertTrue(markers.all { it in live })
        val stale = listOf(
            report(winner.copy(state = "idle")),
            report(enabled = false),
            report(winner.copy(networkKey = "wifi_19_b3_standalone")),
            report(tuning = VelaTuningSettings(dpiManualStrategyActive = true, dpiCustomArgs = "manual")),
        )
        stale.forEach { text -> assertTrue(markers.none { it in text }) }
    }

    @Test fun signedJsonFieldsAreRedactedWithoutLosingAdjacentSafeData() {
        for (field in listOf("sig", "signature", "auth")) {
            val text = VelaDiagnosticsFormatter.redactSensitiveLogLine("""{"$field":"sensitive","ok":"kept"}""")
            assertFalse(text.contains("sensitive"))
            assertTrue(text.contains("kept"))
        }
    }
}
