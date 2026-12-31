package app.velamirel.client.core

import app.velamirel.client.autopilot.AutopilotUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class AutopilotDecisionTest {
    @Test fun acceptsOnlyKnownActionReasonPairsAndKeepsHealthIndependent() {
        val pairs = mapOf(
            "adjusted" to "handshake_errors" to AutopilotDecision.ADJUSTED_HANDSHAKES,
            "adjusted" to "data_stalls" to AutopilotDecision.ADJUSTED_DATA,
            "restored" to "quality_drop" to AutopilotDecision.RESTORED,
            "confirmed" to "stable_data" to AutopilotDecision.CONFIRMED,
            "kept" to "check_incomplete" to AutopilotDecision.KEPT,
            "recovered" to "traffic_recovered" to AutopilotDecision.RECOVERED,
            "selected" to "probe_ok" to AutopilotDecision.SELECTED,
        )
        val actions = pairs.keys.map { it.first }.distinct() + "unrecognized"
        val reasons = pairs.keys.map { it.second } + "unrecognized"
        for (action in actions) for (reason in reasons) {
            val parsed = requireNotNull(VelaNative.parseAutopilotStatusJson(
                """{"state":"active","decisionAction":"$action","decisionReason":"$reason","runtimeHealth":"data_ok"}""",
            ))
            val expected = pairs[action to reason]
            assertEquals(expected, parsed.decision)
            assertEquals(expected?.action.orEmpty(), parsed.decisionAction)
            assertEquals(expected?.reason.orEmpty(), parsed.decisionReason)
            assertEquals(AutopilotHealth.DATA_OK, parsed.health)
        }
    }

    @Test fun handlesLegacyAndExplicitlyNullFieldsWithoutBreakingTheSnapshot() {
        for (json in listOf(
            """{"state":"active"}""",
            """{"state":"active","decisionAction":null,"decisionReason":null,"runtimeHealth":null}""",
            """{"state":"active","decisionAction":"restored","runtimeHealth":"unexpected"}""",
        )) {
            val parsed = requireNotNull(VelaNative.parseAutopilotStatusJson(json))
            assertEquals(AutopilotStatusSnapshot(state = "active"), parsed)
        }
        for (health in AutopilotHealth.entries) {
            val parsed = requireNotNull(VelaNative.parseAutopilotStatusJson("""{"runtimeHealth":"${health.code}"}"""))
            assertEquals(health, parsed.health)
            assertNull(parsed.decision)
        }
    }

    @Test fun handoverAndLateTicksCannotRestoreAnOldDecisionOrHealth() {
        val old = AutopilotStatusSnapshot(
            state = "active", networkKey = "cell_10_b3_standalone",
            decisionAction = "restored", decisionReason = "quality_drop", runtimeHealth = "mixed",
        )
        val socks = AutopilotUiState(snapshot = old)
        assertEquals(old, socks.forNetworkOwner("cell_10", vpnActive = false).snapshot)
        val stopped = socks.endSession()
        listOf(
            socks.forNetworkOwner("cell_1", vpnActive = false),
            socks.forNetworkOwner("wifi_10", vpnActive = false),
            socks.forNetworkOwner("cell_10", vpnActive = true),
            socks.forNetworkOwner(null, vpnActive = false),
            stopped.withMonitorResult(socks.sessionId, old),
        ).forEach {
            assertNull(it.snapshot.decision)
            assertNull(it.snapshot.health)
        }
    }

    @Test fun currentProbeIsVisibleButOnlyGlobalCacheCountSurvivesHandover() {
        val probe = AutopilotStatusSnapshot(
            state = "probing", diagnosis = "probing", networkKey = "wifi_19_b3_vpn", fromCache = true,
            activeLabel = "current", synthesizedArgs = "current-args", cachedTriplets = 4,
        )
        val current = AutopilotUiState(snapshot = probe)
        assertEquals(probe, current.forNetworkOwner("wifi_19", vpnActive = true).snapshot)
        val rescue = current.copy(snapshot = probe.copy(
            state = "warp_recommended", diagnosis = "tspu_hard_block", recommendWarp = true,
        ))
        assertEquals(rescue, rescue.forNetworkOwner("wifi_19", vpnActive = true))
        for (ui in listOf(current, rescue)) {
            val hidden = AutopilotStatusSnapshot(cachedTriplets = 4)
            assertEquals(hidden, ui.forNetworkOwner("wifi_19", vpnActive = false).snapshot)
            assertEquals(hidden, ui.forNetworkOwner("wifi_190", vpnActive = true).snapshot)
            assertEquals(hidden, ui.forNetworkOwner(null, vpnActive = true).snapshot)
            assertEquals(hidden, ui.copy(enabled = false).forNetworkOwner("wifi_19", vpnActive = true).snapshot)
        }
    }
}
