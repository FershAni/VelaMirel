package app.velamirel.client.core

import app.velamirel.client.autopilot.AutopilotUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AutopilotHistoryTest {
    private val current = """{"state":"active","networkKey":"wifi_42_b5_vpn","historyScope":"provider","historySamples":5,"historyFailures":1,"historyRating":78}"""

    @Test
    fun nativeHistoryRetainsScopeAndRecentProfileMeasurements() {
        val parsed = requireNotNull(VelaNative.parseAutopilotStatusJson(current))
        assertTrue(parsed.hasActiveHistory)
        assertEquals("provider", parsed.historyScope)
        assertEquals(5, parsed.historySamples)
        assertEquals(1, parsed.historyFailures)
        assertEquals(78, parsed.historyRating)
        val temporary = requireNotNull(VelaNative.parseAutopilotStatusJson(
            """{"state":"active","networkKey":"cell_19_b0_standalone","historyScope":"memory","historySamples":8,"historyFailures":8,"historyRating":0}""",
        ))
        assertTrue(temporary.hasActiveHistory)
        assertEquals("memory", temporary.historyScope)
        assertTrue(temporary.copy(historySamples = 1, historyFailures = 0, historyRating = 100).hasActiveHistory)
    }

    @Test
    fun incompleteOrInvalidHistoryNeverAdvertisesQualityOrLosesTheActiveState() {
        for (json in listOf(
            """{"state":"active","networkKey":"wifi_42_b5_vpn"}""",
            current.replace("\"provider\"", "null"),
            current.replace("provider", "unknown"),
            current.replace("\"wifi_42_b5_vpn\"", "null"),
            current.replace("wifi_42_b5_vpn", "wifi_42"),
            current.replace("\"historySamples\":5", "\"historySamples\":0"),
            current.replace("\"historySamples\":5", "\"historySamples\":9"),
            current.replace(",\"historyFailures\":1", ""),
            current.replace("\"historyFailures\":1", "\"historyFailures\":null"),
            current.replace("\"historyFailures\":1", "\"historyFailures\":6"),
            current.replace("\"historyFailures\":1", "\"historyFailures\":-1"),
            current.replace(",\"historyRating\":78", ""),
            current.replace("78", "-1"),
            current.replace("78", "101"),
        )) {
            val parsed = requireNotNull(VelaNative.parseAutopilotStatusJson(json))
            assertEquals("active", parsed.state)
            assertFalse(parsed.hasActiveHistory)
            assertEquals("", parsed.historyScope)
            assertEquals(0, parsed.historySamples)
            assertEquals(-1, parsed.historyFailures)
            assertEquals(-1, parsed.historyRating)
        }
    }

    @Test
    fun staleOwnerNetworkAndInactiveProfilesHideHistory() {
        val state = AutopilotUiState(snapshot = requireNotNull(VelaNative.parseAutopilotStatusJson(current)))
        assertTrue(state.forNetworkOwner("wifi_42", vpnActive = true).snapshot.hasActiveHistory)
        assertFalse(state.forNetworkOwner("wifi_42", vpnActive = false).snapshot.hasActiveHistory)
        assertFalse(state.forNetworkOwner("wifi_4", vpnActive = true).snapshot.hasActiveHistory)
        assertFalse(state.forNetworkOwner("cell_42", vpnActive = true).snapshot.hasActiveHistory)
        assertFalse(state.forNetworkOwner(null, vpnActive = true).snapshot.hasActiveHistory)
        assertFalse(state.copy(enabled = false).forNetworkOwner("wifi_42", vpnActive = true).snapshot.hasActiveHistory)
        assertFalse(state.endSession().withMonitorResult(state.sessionId, state.snapshot).snapshot.hasActiveHistory)
        for (status in listOf("idle", "probing", "offline", "inconclusive", "warp_recommended")) {
            assertFalse(state.snapshot.copy(state = status, fromCache = true).hasActiveHistory)
        }
    }
}
