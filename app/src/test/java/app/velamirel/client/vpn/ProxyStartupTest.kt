package app.velamirel.client.vpn

import app.velamirel.client.core.PrimaryControl
import app.velamirel.client.core.StartupActions
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.settings.VelaTuningSettings
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProxyStartupTest {
    @Test fun queuedRestoreCannotOverrideStopButANewExplicitStartCanRun() {
        val guard = ProxyStartGuard()
        val pending = guard.snapshot()
        assertTrue(guard.accepts(pending, restoreOnly = true) { true })
        guard.stopped()
        assertFalse(guard.accepts(pending, restoreOnly = true) { true })
        assertFalse(guard.accepts(pending, restoreOnly = false) { true })
        val fresh = guard.snapshot()
        assertFalse(guard.accepts(fresh, restoreOnly = true) { false })
        assertTrue(guard.accepts(fresh, restoreOnly = false) { error("explicit request") })
    }

    @Test fun coldBootWaitsForBothListenersEvenWithoutSavedRequests() = runBlocking {
        val tracker = BootProxyJobs()
        val socks = Job()
        val telegram = Job()
        val pending = async(start = CoroutineStart.UNDISPATCHED) { tracker.await(listOf(socks, telegram)) }
        socks.complete()
        assertFalse(pending.isCompleted)
        telegram.complete()
        assertTrue(pending.await())
        assertFalse(socks.isCancelled)
        assertFalse(telegram.isCancelled)
    }

    @Test fun bootTimeoutCancelsPendingWorkAndDoesNotAffectTheNextLaunch() = runBlocking {
        val tracker = BootProxyJobs()
        val stuck = Job()
        assertFalse(tracker.await(listOf(stuck), limitMs = 1L))
        assertTrue(stuck.isCancelled)
        val next = Job().apply { complete() }
        assertTrue(tracker.await(listOf(next)))
    }

    @Test fun stopNotificationCancelsQueuedBootStarts() = runBlocking {
        val tracker = BootProxyJobs()
        val socks = Job()
        val telegram = Job()
        val pending = async(start = CoroutineStart.UNDISPATCHED) { tracker.await(listOf(socks, telegram)) }
        tracker.cancel()
        assertTrue(pending.await())
        assertTrue(socks.isCancelled)
        assertTrue(telegram.isCancelled)
    }

    @Test fun aSavedVpnRequestCannotReviveVpnInProxyModeOrAfterRevocation() {
        assertFalse(shouldReviveVpn(proxyMode = true, desired = true) { error("proxy selected") })
        assertFalse(shouldReviveVpn(proxyMode = false, desired = true) { false })
        assertTrue(shouldReviveVpn(proxyMode = false, desired = true) { true })
        assertFalse(shouldReviveVpn(proxyMode = false, desired = false) { error("no VPN requested") })
    }

    @Test fun vpnRestoresAnIndependentTelegramRequestWithoutEnablingAnUnrequestedProxy() {
        assertTrue(shouldStartTelegramWithVpn(syncTelegram = false, telegramRequested = true))
        assertFalse(shouldStartTelegramWithVpn(syncTelegram = false, telegramRequested = false))
        for (requested in listOf(false, true)) {
            assertTrue(shouldStartTelegramWithVpn(syncTelegram = true, telegramRequested = requested))
        }
    }

    @Test fun bootAndPackageUpdateSyncTelegramForBothSocksAutostartAndRestore() {
        val tuning = VelaTuningSettings(vpnMode = "proxy", tgSyncWithVpn = true)
        val both = StartupActions(false, true, true)
        assertEquals(both, tuning.copy(autostartOnBoot = true).bootProxyActions(false, false, false))
        assertEquals(both, tuning.bootProxyActions(false, true, false))
        val neither = StartupActions(false, false, false)
        assertEquals(neither, tuning.bootProxyActions(false, false, false))
        assertEquals(neither, tuning.bootProxyActions(true, true, false))
    }

    @Test fun standaloneTelegramRequestDoesNotStartSocksAndViceVersa() {
        val tuning = VelaTuningSettings(vpnMode = "proxy", tgSyncWithVpn = false)
        val telegramOnly = StartupActions(false, false, true)
        assertEquals(telegramOnly, tuning.bootProxyActions(false, false, true))
        assertEquals(telegramOnly, tuning.copy(tgAutostart = true).bootProxyActions(false, false, false))
        assertEquals(StartupActions(false, true, false), tuning.bootProxyActions(false, true, false))
    }

    @Test fun tileNeedsConfirmedRuntimeAndIgnoresStaleRuntimeAfterStop() {
        val mode = TunnelRoutingMode.DPI_ONLY
        val starting = QuickTileStatus(PrimaryControl.VPN_ON, null)
        assertTrue(starting.starting)
        assertFalse(starting.active)
        assertTrue(starting.control.active) // Still stoppable during startup.
        assertTrue(QuickTileStatus(PrimaryControl.VPN_ON, mode).active)
        assertFalse(QuickTileStatus(PrimaryControl.VPN_OFF, mode).active)
        assertFalse(QuickTileStatus(PrimaryControl.VPN_OFF, null).active)
        assertTrue(QuickTileStatus(PrimaryControl.SOCKS_ON, null).active)
        assertFalse(QuickTileStatus(PrimaryControl.SOCKS_OFF, mode).active)
    }
}
