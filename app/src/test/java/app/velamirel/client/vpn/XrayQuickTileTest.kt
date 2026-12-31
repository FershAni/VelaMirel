package app.velamirel.client.vpn

import app.velamirel.client.R
import app.velamirel.client.core.PrimaryControl
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.ui.XrayStatus
import app.velamirel.client.ui.mirrly.OrbVisualState
import app.velamirel.xraylab.LabState
import app.velamirel.xraylab.LiveState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class XrayQuickTileTest {
    @Test fun startupAndShutdownKeepTheStopActionWithoutClaimingARunningTunnel() {
        val starting = QuickTileStatus(
            PrimaryControl.XRAY_STARTING, TunnelRoutingMode.FULL_WARP_AWG, xrayHealth = LiveState.VERIFIED,
        )
        assertTrue(starting.starting)
        assertFalse(starting.active)
        assertTrue(starting.control.active)
        assertEquals(R.string.home_xray_starting, starting.xrayLabel)
        val stopping = starting.copy(control = PrimaryControl.XRAY_STOPPING)
        assertFalse(stopping.starting)
        assertFalse(stopping.active)
        assertTrue(stopping.control.active)
        assertEquals(R.string.home_xray_stopping, stopping.xrayLabel)
    }

    @Test fun onlyTheRunningXraySessionDeterminesTheTileMode() {
        for (runtime in listOf(null, TunnelRoutingMode.HYBRID_WARP_SPLIT, TunnelRoutingMode.DPI_ONLY)) {
            val standalone = QuickTileStatus(PrimaryControl.XRAY_ON, runtime, xrayHealth = LiveState.VERIFIED)
            assertTrue(standalone.active)
            assertEquals(R.string.home_xray_mode, standalone.xrayLabel)
            val hybrid = standalone.copy(hybridActive = true)
            assertTrue(hybrid.active)
            assertEquals(R.string.home_xray_hybrid, hybrid.xrayLabel)
            for (end in listOf(LabState.IDLE, LabState.ERROR)) {
                val stopped = hybrid.copy(control = PrimaryControl.resolve("vpn", false, false, end))
                assertFalse(stopped.active)
                assertNull(stopped.xrayLabel)
            }
        }
    }

    @Test fun failedOrPendingChecksKeepAStopActionButNeverShowConnected() {
        val control = PrimaryControl.resolve("proxy", false, true, LabState.RUNNING)
        for (hybrid in listOf(false, true)) {
            for ((health, label) in listOf(
                LiveState.IDLE to R.string.home_xray_waiting,
                LiveState.CHECKING to R.string.home_xray_checking,
                LiveState.RECONNECTING to R.string.home_xray_reconnecting,
                LiveState.LIMITED to R.string.home_xray_limited,
            )) {
                val tile = QuickTileStatus(control, TunnelRoutingMode.FULL_WARP_AWG, hybrid, health)
                assertEquals(label, tile.xrayLabel)
                assertFalse(tile.active)
                assertTrue(tile.control.active && tile.control.xray)
                val status = checkNotNull(XrayStatus.resolve(control, health))
                val expected = if (health == LiveState.LIMITED) OrbVisualState.WARNING else OrbVisualState.PROBING
                assertEquals(expected, status.orb)
                assertEquals(OrbVisualState.CONNECTED, XrayStatus.resolve(control, LiveState.VERIFIED)?.orb)
                assertTrue(tile.copy(xrayHealth = LiveState.VERIFIED).active)
            }
        }
    }

    @Test fun staleHealthCannotConfirmStartupOrShutdownOrChangeOtherModes() {
        for (state in LabState.entries) for (health in LiveState.entries) {
            val control = PrimaryControl.resolve("vpn", true, false, state)
            val status = XrayStatus.resolve(control, health)
            assertEquals(state == LabState.RUNNING && health == LiveState.VERIFIED, status?.orb == OrbVisualState.CONNECTED)
            if (state == LabState.IDLE || state == LabState.ERROR) {
                assertNull(status)
                val tile = QuickTileStatus(control, TunnelRoutingMode.HYBRID_WARP_SPLIT, true, health)
                assertTrue(tile.active)
                assertNull(tile.xrayLabel)
            }
        }
    }
}
