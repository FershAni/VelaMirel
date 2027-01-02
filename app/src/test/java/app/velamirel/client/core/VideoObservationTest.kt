package app.velamirel.client.core

import app.velamirel.client.autopilot.AutopilotUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class VideoObservationTest {
    private val current = """{
        "state":"active","videoTcpSeen":true,"networkKey":"wifi_17_b3_vpn",
        "decisionAction":"selected","decisionReason":"probe_ok","runtimeHealth":"mixed",
        "videoTcpBytes":4294967296,"videoTcpActiveSeconds":2,"videoTcpGapSeconds":28,"videoTcpAgeMs":0
    }"""

    private fun parse(json: String) = requireNotNull(VelaNative.parseAutopilotStatusJson(json))

    @Test fun oneWindowIsIndependentOfDecisionHealthAndOtherCounters() {
        val snapshot = parse(current)
        assertEquals(VideoTcpObservation(4_294_967_296L, 2, 28, 0), snapshot.videoObservation)
        assertEquals(AutopilotDecision.SELECTED, snapshot.decision)
        assertEquals(AutopilotHealth.MIXED, snapshot.health)
        val old = parse("""{"state":"active","videoTcpSeen":true,"probeRxBytes":24576,"rxBytes":65536}""")
        assertEquals(true, old.videoTcpSeen)
        assertNull(old.videoObservation)
    }

    @Test fun malformedOrPartialWindowCannotInvalidateTheRestOfTheSnapshot() {
        for (bad in listOf(
            current.replace("4294967296", "0"),
            current.replace("4294967296", "9223372036854775808"),
            current.replace("4294967296", "\"12345\""),
            current.replace("4294967296", "{}"),
            current.replace("Seconds\":2,", "Seconds\":0,"),
            current.replace("Seconds\":2,", "Seconds\":2.5,"),
            current.replace("Seconds\":28", "Seconds\":-1"),
            current.replace("Seconds\":28", "Seconds\":null"),
            current.replace("Seconds\":2,", "Seconds\":3,"),
            current.replace("Seconds\":2,", "Seconds\":1,"),
            current.replace("Ms\":0", "Ms\":30000"),
            current.replace("Ms\":0", "Ms\":-1"),
            current.replace(",\"videoTcpAgeMs\":0", ""),
            current.replace("true", "false"),
            current.replace("active", "warp_recommended"),
        )) {
            val parsed = parse(bad)
            assertNull(bad, parsed.videoObservation)
            assertEquals(AutopilotDecision.SELECTED, parsed.decision)
            assertEquals(AutopilotHealth.MIXED, parsed.health)
        }
    }

    @Test fun noNewMonitorTickOrOldDataCannotLeaveLiveFigures() {
        val sample = requireNotNull(parse(current).videoObservation)
        assertEquals(0L, sample.remainingMs(10_000))
        val live = sample.copy(sampledAtMs = 10_000)
        assertEquals(0L, live.remainingMs(9_999))
        assertEquals(1L, live.remainingMs(15_999))
        assertEquals(0L, live.remainingMs(16_000))
        val stale = live.copy(ageMs = 29_999)
        assertEquals(1L, stale.remainingMs(10_000))
        assertEquals(0L, stale.remainingMs(10_001))
    }

    @Test fun ownershipChangeAndLateResultsDiscardEvidence() {
        val snapshot = parse(current)
        val state = AutopilotUiState(snapshot = snapshot)
        assertEquals(snapshot, state.forNetworkOwner("wifi_17", vpnActive = true).snapshot)
        for (changed in listOf(
            state.forNetworkOwner("wifi_18", vpnActive = true),
            state.forNetworkOwner("wifi_17", vpnActive = false),
            state.forNetworkOwner(null, vpnActive = true),
            state.endSession().withMonitorResult(state.sessionId, snapshot),
        )) {
            assertNull(changed.snapshot.videoObservation)
        }
    }
}
