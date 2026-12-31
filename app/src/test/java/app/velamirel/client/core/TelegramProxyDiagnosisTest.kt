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

class TelegramProxyDiagnosisTest {
    private val active = TelegramProxyState(running = true, listenPort = 1082)
    private val failed = "[MIRRLY] ws timeout on DC2"

    private fun report(
        logs: List<String>,
        tg: TelegramProxyState = active,
        vpn: Boolean = true,
        runtime: TunnelRoutingMode = TunnelRoutingMode.FULL_WARP_MASQUE,
    ) = VelaProblemAnalyzer.analyze(
        vpnActive = vpn,
        tuning = VelaTuningSettings(),
        tunSnap = null,
        warpState = WarpUiState(mode = TunnelRoutingMode.DPI_ONLY, runtimeMode = runtime),
        autopilotState = AutopilotUiState(),
        dpiState = DpiProxyUiState(),
        tgState = tg,
        logs = logs,
    )

    @Test fun recoveredListenerForgetsOldErrorsButPreservesVpnEvidence() {
        val before = listOf(
            "upstream fail sni=example.org",
            "[APP/tg_proxy] heartbeat detected dead listener; reviving",
            "[APP/tg_port] mtproto start failed requested=1443 rc=-3",
        )
        for (marker in listOf(
            "[APP/tg_port] mtproto listening requested=1082 actual=1082",
            "[APP/lifecycle] recovery component=telegram_proxy source=listener_heartbeat result=listener_started",
        )) {
            val recovered = report(before + marker)
            assertEquals(1, recovered.signals.upstreamFails)
            assertEquals(0, recovered.signals.tgErrors)
            assertTrue(recovered.findings.none { it.code == ProblemCode.TG_BYPASS_IN_WARP || it.code == ProblemCode.TG_PORT_BUSY })
            assertEquals(1, report(before + marker + failed).signals.tgErrors)
        }
    }

    @Test fun independentProbesAndProxyConfigurationDoNotImplyFailures() {
        val result = report(listOf(
            "[APP/tg_proxy] direct DC probe timeout",
            "[MIRRLY] direct TCP timeout",
            "[MIRRLY] timeout=5000 errors=0",
            "SOCKS5 Flowseal upstream unavailable",
            "unrelated recovery exhausted",
        ))
        assertEquals(0, result.signals.tgErrors)
        assertTrue(result.findings.none { it.code == ProblemCode.TG_BYPASS_IN_WARP })
    }

    @Test fun finalPortConflictAndGenericStartupFailureDoNotRequireVpn() {
        for ((reason, code) in listOf(
            "port_busy" to ProblemCode.TG_PORT_BUSY,
            "opaque_engine_failure" to ProblemCode.TG_START_FAILED,
        )) {
            val result = report(emptyList(), TelegramProxyState(lastError = reason), vpn = false)
            val finding = result.findings.single { it.code == code }
            assertEquals(ProblemAction.OPEN_TG_SETTINGS, finding.action)
            assertEquals(ProblemSeverity.ERROR, finding.severity)
            assertFalse(VelaProblemAnalyzer.formatSummaryHeader(result).contains(reason))
            assertTrue(result.findings.none { it.code == ProblemCode.ALL_HEALTHY })
        }
    }

    @Test fun manualStopAndCurrentModeOverrideOldWarpErrors() {
        val logs = listOf(failed)
        val stopped = report(logs + "[APP/lifecycle] stop component=telegram_proxy reason=requested", TelegramProxyState())
        assertEquals(0, stopped.signals.tgErrors)
        assertTrue(stopped.findings.none { it.code.name.startsWith("TG_") })
        assertTrue(report(logs, vpn = false).findings.none { it.code == ProblemCode.TG_BYPASS_IN_WARP })
        assertTrue(report(logs, runtime = TunnelRoutingMode.DPI_ONLY).findings.none { it.code == ProblemCode.TG_BYPASS_IN_WARP })
        for (mode in listOf(TunnelRoutingMode.FULL_WARP_MASQUE, TunnelRoutingMode.FULL_WARP_AWG)) {
            assertTrue(report(logs, runtime = mode).findings.any { it.code == ProblemCode.TG_BYPASS_IN_WARP })
        }
    }
}
