package app.velamirel.client.core

import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.dpi.DpiProxyUiState
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.tg.TelegramProxyState
import app.velamirel.client.warp.WarpUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class DiagnosticActionTest {
    private fun youtubeFinding(failures: Int) = VelaProblemAnalyzer.analyze(
        vpnActive = true,
        tuning = VelaTuningSettings(),
        tunSnap = TunTelemetrySnapshot(running = true),
        warpState = WarpUiState(mode = TunnelRoutingMode.DPI_ONLY),
        autopilotState = AutopilotUiState(),
        dpiState = DpiProxyUiState(),
        tgState = TelegramProxyState(),
        logs = List(failures) { "vela-tun: upstream fail sni=r1.googlevideo.com" },
    ).findings.singleOrNull { it.code == ProblemCode.YOUTUBE_GGC_THROTTLE }

    @Test fun repeatedVideoFailuresOfferATestInsteadOfDestructiveCleanup() {
        assertNull(youtubeFinding(3))
        val result = requireNotNull(youtubeFinding(4))
        assertEquals(ProblemAction.RUN_NETWORK_TEST, result.action)
        assertEquals("ytFails=4", result.detail)
    }
}
