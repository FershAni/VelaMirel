package app.velamirel.xraylab

import org.junit.Assert.*
import org.junit.Test

class SessionDiagnosticLeaseTest {
    private val profile = Vless.parse("vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls").single()

    @Test fun diagnosticsFirstRejectsBothVpnStartsThroughDrainAndDoesNotReplay() {
        val gate = SessionGate()
        val lease = requireNotNull(gate.beginDiagnostics())
        assertNull(gate.beginDiagnostics())
        assertTrue(gate.diagnosticsCurrent(lease))
        assertFalse(gate.claimPrimary())
        assertThrows(IllegalStateException::class.java) { gate.begin(profile) }
        assertTrue(gate.cancelDiagnostics(lease))
        assertFalse(gate.cancelDiagnostics(lease))
        assertFalse(gate.diagnosticsCurrent(lease))
        assertNull(gate.beginDiagnostics())
        assertThrows(IllegalStateException::class.java) { gate.beginAuto(34, true) }
        assertFalse(gate.claimPrimary())
        assertEquals(LabState.IDLE, gate.state.value)
        assertTrue(gate.finishDiagnostics(lease))
        assertEquals(LabState.IDLE, gate.state.value)
        assertNull(gate.takeRequest(1) { fail("Rejected request was replayed") })
        val vpn = gate.begin(profile)
        assertNotNull(gate.takeRequest(vpn) {})
    }

    @Test fun primaryAndPendingOrRunningXrayRejectDiagnosticsUntilTeardown() {
        val gate = SessionGate()
        assertTrue(gate.claimPrimary())
        assertNull(gate.beginDiagnostics())
        gate.releasePrimary()
        val vpn = gate.beginAuto(41, false)
        assertNull(gate.beginDiagnostics())
        assertNotNull(gate.takeRequest(vpn) {})
        assertTrue(gate.running(vpn))
        assertNull(gate.beginDiagnostics())
        assertTrue(gate.requestStop())
        assertNull(gate.beginDiagnostics())
        gate.finish(vpn, false)
        assertNotNull(gate.beginDiagnostics())
    }

    @Test fun deniedOrFailedStartDoesNotLeaveReservationAndOldTokensCannotAffectNewRun() {
        val gate = SessionGate()
        val vpn = gate.begin(profile)
        assertNull(gate.beginDiagnostics())
        gate.finish(vpn, true)
        val old = requireNotNull(gate.beginDiagnostics())
        assertTrue(gate.finishDiagnostics(old))
        val current = requireNotNull(gate.beginDiagnostics())
        assertFalse(gate.cancelDiagnostics(old))
        assertFalse(gate.finishDiagnostics(old))
        assertFalse(gate.diagnosticsCurrent(old))
        assertTrue(gate.diagnosticsCurrent(current))
        assertFalse(gate.claimPrimary())
        assertTrue(gate.finishDiagnostics(current))
        assertTrue(gate.claimPrimary())
    }
}
