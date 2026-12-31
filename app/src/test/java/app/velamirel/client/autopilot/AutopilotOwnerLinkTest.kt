package app.velamirel.client.autopilot

import app.velamirel.client.core.AutopilotStatusSnapshot
import app.velamirel.client.core.DiagnosticProvider
import app.velamirel.client.core.ProbeLink
import app.velamirel.client.core.ProbeTransport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AutopilotOwnerLinkTest {
    private val vpn = AutopilotOwnerLink(vpn = true, generation = 8, handle = 43, mobile = false)
    private val socks = vpn.copy(vpn = false)

    @Test
    fun otherTrackerAdvancingGlobalGenerationDoesNotInvalidateAnUnchangedOwner() {
        val global = ProbeLink(43, 10, ProbeTransport.WIFI)
        val identity = AutopilotNetworkIdentity(global, true, 5, DiagnosticProvider.anonymous(global))
        assertTrue(vpn.matches(identity))
        assertFalse(socks.matches(identity))
        assertFalse(vpn.copy(handle = 44).matches(identity))
        assertFalse(vpn.copy(mobile = true).matches(identity))
        assertEquals("ok", vpn.readIfCurrent({ vpn }) { "ok" })
    }

    @Test
    fun offlineStatusWaitsForConnectivityAndOnlyKeepsTheSavedCount() {
        for (link in listOf(vpn, socks)) {
            val offline = requireNotNull(link.copy(handle = null).offlineStatus(2))
            assertEquals("offline", offline.state)
            assertEquals("offline", offline.diagnosis)
            assertEquals(2, offline.cachedTriplets)
            assertFalse(offline.hasActiveHistory)
            assertNull(link.offlineStatus(2))
        }
    }

    @Test
    fun changedGenerationOnExistingHandleRequiresFreshMeasurements() {
        assertTrue(vpn.copy(generation = vpn.generation + 1).changedOnSameHandle(vpn))
        assertFalse(vpn.changedOnSameHandle(null))
        assertFalse(vpn.changedOnSameHandle(vpn))
        assertFalse(vpn.changedOnSameHandle(socks.copy(generation = vpn.generation + 1)))
        assertFalse(vpn.copy(handle = 400).changedOnSameHandle(vpn))
    }

    @Test
    fun startupRechecksTransportAfterStandaloneTrackerRegistration() {
        assertTrue(socks.copy(mobile = true).needsStandaloneReload(startedMobile = false))
        assertTrue(socks.copy(mobile = false).needsStandaloneReload(startedMobile = true))
        assertFalse(socks.needsStandaloneReload(startedMobile = socks.mobile))
        assertFalse(socks.copy(handle = null).needsStandaloneReload(startedMobile = !socks.mobile))
        assertFalse(vpn.needsStandaloneReload(startedMobile = !vpn.mobile))
    }

    @Test
    fun staleOrOfflineMonitorDoesNotEnterNativeTick() {
        var calls = 0
        val offline = vpn.copy(handle = null)
        for (now in listOf(null, offline, socks, vpn.copy(generation = 9), vpn.copy(handle = 44))) {
            assertNull(vpn.readIfCurrent({ now }) { ++calls })
        }
        assertNull(offline.readIfCurrent({ offline }) { ++calls })
        assertEquals(0, calls)
    }

    @Test
    fun losingTheNetworkOrOwnerDuringNativeTickDiscardsTheResult() {
        for (owner in listOf(vpn, socks)) {
            val changes = listOf(
                owner.copy(handle = null), owner.copy(vpn = !owner.vpn),
                owner.copy(generation = 9), owner.copy(handle = 44),
            )
            for (after in changes) {
                var now = owner
                val published = owner.readIfCurrent({ now }) {
                    now = after
                    "old"
                }
                assertNull(published)
            }
        }
    }

    @Test
    fun vpnToStandaloneHandoverRejectsQueuedVpnReloadAndAcceptsCurrentSocksLink() {
        assertFalse(vpn.isCurrent(socks))
        assertFalse(socks.isCurrent(vpn))
        assertFalse(socks.isCurrent(null))
        assertFalse(socks.isCurrent(socks.copy(generation = 9)))
        assertTrue(socks.isCurrent(socks))
    }

    @Test
    fun lateOfflineCannotCancelReconnectOrAnotherOwner() {
        for (owner in listOf(vpn, socks)) {
            assertTrue(owner.lostNetwork(owner.copy(handle = null)))
            assertFalse(owner.lostNetwork(owner.copy(generation = 9)))
            assertFalse(owner.lostNetwork(owner.copy(handle = 44)))
            assertFalse(owner.lostNetwork(owner.copy(handle = null, vpn = !owner.vpn)))
            assertFalse(owner.lostNetwork(null))
        }
    }

    @Test
    fun offlineDropsLiveMetricsAndPreservesSavedStrategies() {
        val old = AutopilotStatusSnapshot(state = "active", cachedTriplets = 3, handshakeMs = 57)
        val before = AutopilotUiState(snapshot = old)
        val stopped = before.endSession()
        assertEquals(AutopilotStatusSnapshot(cachedTriplets = 3), stopped.snapshot)
        assertFalse(stopped.canStart(before.sessionId))
        assertEquals(stopped, stopped.withMonitorResult(before.sessionId, old))
        assertTrue(stopped.canStart(stopped.sessionId))
    }
}
