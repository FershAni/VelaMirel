package app.velamirel.xraylab

import org.junit.Assert.*
import org.junit.Test

class SessionConsentReservationTest {
    private val profile = Vless.parse("vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls").single()

    @Test fun oneReservationBlocksDiagnosticsAndIsConsumedByActualQueue() {
        val gate = SessionGate()
        val lease = requireNotNull(gate.reserveConsent())
        assertNull(gate.reserveConsent())
        assertNull(gate.beginDiagnostics())
        assertThrows(IllegalStateException::class.java) { gate.begin(profile) }
        val id = gate.begin(profile, consent = lease)
        assertFalse(gate.releaseConsent(lease))
        assertEquals(profile, gate.takeRequest(id) {}?.profile)
        assertNull(gate.reserveConsent())
        gate.finish(id, false)
        val new = requireNotNull(gate.reserveConsent())
        assertThrows(IllegalStateException::class.java) { gate.beginAuto(3, false, consent = lease) }
        val next = gate.beginAuto(3, false, consent = new)
        assertNotNull(gate.takeRequest(next) {})
    }

    @Test fun denialOrDismissalFreesOnlyTheMatchingReservation() {
        val gate = SessionGate()
        val old = requireNotNull(gate.reserveConsent())
        assertTrue(gate.releaseConsent(old))
        val next = requireNotNull(gate.reserveConsent())
        assertFalse(gate.releaseConsent(old))
        assertNull(gate.beginDiagnostics())
        assertTrue(gate.releaseConsent(next))
        val diagnostic = requireNotNull(gate.beginDiagnostics())
        assertNull(gate.reserveConsent())
        assertTrue(gate.cancelDiagnostics(diagnostic))
        assertNull(gate.reserveConsent())
        assertTrue(gate.finishDiagnostics(diagnostic))
        assertNotNull(gate.reserveConsent())
    }

    @Test fun primaryClaimWinsAndFailedQueueCanBeReleased() {
        val gate = SessionGate()
        val lease = requireNotNull(gate.reserveConsent())
        assertTrue(gate.claimPrimary())
        assertThrows(IllegalStateException::class.java) { gate.begin(profile, consent = lease) }
        assertNull(gate.reserveConsent())
        gate.releasePrimary()
        assertThrows(IllegalStateException::class.java) { gate.begin(profile, consent = lease) }
        assertNull(gate.reserveConsent())
        assertTrue(gate.releaseConsent(lease))
        assertNotNull(gate.beginDiagnostics())
    }
}
