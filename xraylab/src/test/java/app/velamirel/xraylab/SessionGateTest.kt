package app.velamirel.xraylab

import org.junit.Assert.*
import org.junit.Test

class SessionGateTest {
    private val profile = Vless.parse("vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls").single()

    @Test fun primaryVpnAndXrayAreMutuallyExclusiveUntilTeardown() {
        val gate = SessionGate()
        assertTrue(gate.claimPrimary())
        assertThrows(IllegalStateException::class.java) { gate.begin(profile) }
        gate.releasePrimary()
        val id = gate.begin(profile)
        assertFalse(gate.claimPrimary())
        gate.takeRequest(id) {}
        assertTrue(gate.running(id))
        assertFalse(gate.claimPrimary())
        assertTrue(gate.requestStop())
        assertFalse(gate.claimPrimary())
        gate.finish(id, true)
        assertTrue(gate.claimPrimary())
    }

    @Test fun interruptedSessionReportsFailureAndUnlocksPrimary() {
        val gate = SessionGate()
        val id = gate.begin(profile)
        gate.takeRequest(id) {}
        assertTrue(gate.running(id))
        gate.finish(id, true)
        assertEquals(LabState.ERROR, gate.state.value)
        assertTrue(gate.claimPrimary())
        gate.finish(id, false)
        assertEquals(LabState.ERROR, gate.state.value)
    }

    @Test fun stopCancelsBoundTunnelExactlyOnceBeforeServiceDestruction() {
        val gate = SessionGate()
        var cancellations = 0
        val id = gate.begin(profile)
        gate.takeRequest(id) { cancellations++ }
        assertNull(gate.takeRequest(id) { fail("replaced active job") })
        assertTrue(gate.running(id))
        gate.requestStop()
        gate.requestStop()
        assertEquals(1, cancellations)
        assertEquals(LabState.STOPPING, gate.state.value)
        gate.finish(id, true)
        assertEquals(LabState.IDLE, gate.state.value)
    }

    @Test fun queuedStartCannotCrossStopOrRestart() {
        val gate = SessionGate()
        val cancelled = gate.begin(profile)
        assertFalse(gate.requestStop()) // Pending start must drain its own foreground request.
        assertEquals(LabState.IDLE, gate.state.value)
        val next = gate.begin(profile)
        assertNull(gate.takeRequest(cancelled) {})
        assertSame(profile, gate.takeRequest(next) {}?.profile)
        assertNull(gate.takeRequest(next) {})
        gate.finish(cancelled, true)
        assertTrue(gate.running(next))
        assertEquals(LabState.RUNNING, gate.state.value)
        assertThrows(IllegalStateException::class.java) { gate.begin(profile) }
        assertTrue(gate.requestStop())
        gate.finish(next, true)
        assertEquals(LabState.IDLE, gate.state.value)
    }

    @Test fun stopDuringNativeStartupRejectsLateSuccess() {
        val gate = SessionGate()
        val id = gate.begin(profile)
        gate.takeRequest(id) {}
        gate.requestStop()
        assertFalse(gate.running(id))
        gate.finish(id, false)
        val retry = gate.begin(profile)
        gate.finish(retry, true)
        assertEquals(LabState.ERROR, gate.state.value)
        assertNull(gate.takeRequest(retry) {})
    }
}
