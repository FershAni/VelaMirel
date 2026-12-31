package app.velamirel.client.core

import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.xraylab.LabState
import org.junit.Assert.assertEquals
import org.junit.Test

class PrimaryControlTest {
    @Test fun xrayKeepsTheStopActionUntilItsVpnSlotIsReleased() {
        for (mode in listOf("vpn", "proxy")) for (socks in listOf(true, false)) {
            for ((state, control) in listOf(
                LabState.STARTING to PrimaryControl.XRAY_STARTING,
                LabState.RUNNING to PrimaryControl.XRAY_ON,
                LabState.STOPPING to PrimaryControl.XRAY_STOPPING,
            )) {
                for (vpn in listOf(false, true)) {
                    assertEquals(control, PrimaryControl.resolve(mode, vpn, socks, state))
                }
                assertEquals(true, control.active)
                assertEquals(true, control.xray)
                assertEquals(false, control.socks)
            }
            for (state in listOf(LabState.IDLE, LabState.ERROR)) {
                assertEquals(PrimaryControl.resolve(mode, false, socks), PrimaryControl.resolve(mode, false, socks, state))
                assertEquals(PrimaryControl.VPN_ON, PrimaryControl.resolve(mode, true, socks, state))
            }
        }
    }

    @Test fun activeVpnRemainsControllableAfterChangingTheNextMode() {
        for (mode in listOf("vpn", "proxy")) for (socks in listOf(true, false)) {
            assertEquals(PrimaryControl.VPN_ON, PrimaryControl.resolve(mode, true, socks))
        }
        assertEquals(PrimaryControl.VPN_OFF, PrimaryControl.resolve("vpn", false, true))
        assertEquals(PrimaryControl.SOCKS_ON, PrimaryControl.resolve("proxy", false, true))
        assertEquals(PrimaryControl.SOCKS_OFF, PrimaryControl.resolve("proxy", false, false))
    }

    @Test fun startupCombinesRestoreAndAutoConnectWithoutAToggle() {
        for (restore in listOf(true, false)) {
            assertEquals(StartupActions(false, true, false), startupActions(true, true, false, restore, false, false))
            assertEquals(StartupActions(false, true, true), startupActions(true, true, false, restore, false, true))
            assertEquals(StartupActions(false, false, false), startupActions(true, true, true, restore, false, true))
        }
        assertEquals(StartupActions(true, false, true), startupActions(false, true, false, false, true, false))
        assertEquals(StartupActions(false, false, true), startupActions(true, false, false, false, true, false))
    }

    @Test fun rollbackOnlyStopsServicesStartedFromSetup() {
        val snapshot = AutoSetupBackupSnapshot(
            previousTuning = VelaTuningSettings(),
            previousMode = TunnelRoutingMode.DPI_ONLY,
            previousAutopilotEnabled = true,
            previousTgRunning = true,
            previousVpnRunning = false,
            startedTgProxy = false,
        )
        assertEquals(RollbackServices(true, false), rollbackServices(snapshot, true))
        assertEquals(RollbackServices(false, false), rollbackServices(snapshot, false))
        assertEquals(RollbackServices(false, true), rollbackServices(
            snapshot.copy(previousVpnRunning = true, previousTgRunning = false, startedTgProxy = true), true
        ))
        assertEquals(RollbackServices(false, false), rollbackServices(
            snapshot.copy(previousVpnRunning = true, previousTgRunning = false), true
        ))
    }
}
