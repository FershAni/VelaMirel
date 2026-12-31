package app.velamirel.client.ui.screens

import app.velamirel.client.core.PrimaryControl
import org.junit.Assert.*
import org.junit.Test

class EntryPolicyTest {
    @Test fun firstLaunchIsInlineAndDoesNotInventAReadReceipt() {
        assertFalse(updateIsDue(12, 0, 12, true))
        assertFalse(updateIsDue(12, 0, 12, false))
        assertTrue(updateIsDue(12, 0, 13, true))
        assertFalse(updateIsDue(12, 13, 13, true))
    }

    @Test fun olderInstallCanStillSeeReleaseNotesAfterWizard() {
        assertTrue(updateIsDue(0, 11, 12, true))
        assertTrue(updateIsDue(0, 0, 12, true))
        assertFalse(updateIsDue(0, 11, 12, false))
        assertFalse(updateIsDue(12, 13, 12, true))
    }

    @Test fun liveNativeSwitchNeedsConsentButNoForcedStop() {
        assertEquals(SwitchAction.CONFIRM, switchAction(PrimaryControl.VPN_ON, ModeChoice.AWG))
        assertEquals(SwitchAction.SELECT, switchAction(PrimaryControl.VPN_OFF, ModeChoice.MIXED))
        assertEquals(SwitchAction.SELECT, switchAction(PrimaryControl.SOCKS_ON, ModeChoice.DPI))
    }

    @Test fun switchingEngineRequiresStopAndNeverStartsTheNextTunnel() {
        for (next in listOf(ModeChoice.XRAY, ModeChoice.MIXED)) {
            assertEquals(SwitchAction.STOP_FIRST, switchAction(PrimaryControl.VPN_ON, next))
        }
        for (next in ModeChoice.entries) {
            assertEquals(SwitchAction.STOP_FIRST, switchAction(PrimaryControl.XRAY_ON, next))
            assertEquals(SwitchAction.STOP_FIRST, switchAction(PrimaryControl.XRAY_STARTING, next))
            assertEquals(SwitchAction.WAIT, switchAction(PrimaryControl.XRAY_STOPPING, next))
        }
    }
}
