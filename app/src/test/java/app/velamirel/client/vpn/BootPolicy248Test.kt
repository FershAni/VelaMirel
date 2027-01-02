package app.velamirel.client.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BootPolicy248Test {
    @Test fun packageUpdatePreservesManualStopEvenWithBootAutostart() {
        assertFalse(shouldStartVpnOnBroadcast(bootCompleted = false, autostartOnBoot = true, desired = false))
        assertFalse(shouldStartVpnOnBroadcast(bootCompleted = false, autostartOnBoot = false, desired = false))
    }

    @Test fun systemBootHonorsAutostartWhenVpnWasStopped() {
        assertTrue(shouldStartVpnOnBroadcast(bootCompleted = true, autostartOnBoot = true, desired = false))
        assertFalse(shouldStartVpnOnBroadcast(bootCompleted = true, autostartOnBoot = false, desired = false))
    }

    @Test fun bothEventsRestoreRequestedVpnRegardlessOfAutostart() {
        for (bootCompleted in listOf(false, true)) {
            assertTrue(shouldStartVpnOnBroadcast(bootCompleted, autostartOnBoot = false, desired = true))
            assertTrue(shouldStartVpnOnBroadcast(bootCompleted, autostartOnBoot = true, desired = true))
        }
    }
}
