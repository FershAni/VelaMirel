package app.velamirel.client.core

import app.velamirel.client.settings.VelaTuningSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AutoSetupStartTest {
    private val before = AutoSetupBackupSnapshot(
        previousTuning = VelaTuningSettings(vpnMode = "proxy", modeSplitByNetwork = false),
        previousMode = TunnelRoutingMode.FULL_WARP_MASQUE,
        previousAutopilotEnabled = false,
        previousTgRunning = true,
        previousVpnRunning = false,
        startedTgProxy = false,
    )
    private val mode = TunnelRoutingMode.DPI_ONLY
    private val next = before.previousTuning.copy(vpnMode = "vpn", modeSplitByNetwork = true, wifiRoutingMode = mode.key)

    @Test fun rejectedStartRestoresBothStoresBeforeReturning() {
        val writes = mutableListOf<Pair<VelaTuningSettings, TunnelRoutingMode>>()
        val accepted = VelaAutoSetupEngine.saveAndRequestVpn(before, next, mode, { tuning, routing ->
            writes.add(tuning to routing)
        }) {
            assertEquals(listOf(next to mode), writes)
            false
        }
        assertFalse(accepted)
        assertEquals(listOf(next to mode, before.previousTuning to before.previousMode), writes)
    }

    @Test fun rollbackPreservesAnEarlierPendingVpnRequest() {
        val pending = before.copy(previousVpnRequested = true)
        assertFalse(rollbackServices(pending, vpnActiveOrStarting = true).stopVpn)
        assertTrue(rollbackServices(before, vpnActiveOrStarting = true).stopVpn)
    }

    @Test fun acceptedStartKeepsTheProfileAndLiveVpnDoesNotStartTwice() {
        for (running in listOf(false, true)) {
            var starts = 0
            var writes = 0
            assertTrue(VelaAutoSetupEngine.saveAndRequestVpn(
                before.copy(previousVpnRunning = running), next, mode,
                persist = { tuning, routing ->
                    assertEquals(next, tuning)
                    assertEquals(mode, routing)
                    writes++
                },
                requestStart = {
                    starts++
                    true
                },
            ))
            assertEquals(1, writes)
            assertEquals(if (running) 0 else 1, starts)
        }
    }
}
