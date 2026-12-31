package app.velamirel.xraylab

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class LabActionTest {
    @Test
    fun lateCheckCannotSurviveNetworkLossOrSubscriptionReplacement() {
        val probe = CheckTicket(1L, 7L, 42L)
        assertTrue(probe.stillValid(probe, false))
        assertFalse(probe.stillValid(probe, true))
        assertFalse(probe.stillValid(probe.copy(revision = 8L), false))
        assertFalse(probe.stillValid(probe.copy(epoch = 2L), false))
        assertFalse(probe.stillValid(probe.copy(network = 43L), false))
        assertFalse(probe.stillValid(probe.copy(network = null), false))
    }

    @Test
    fun consentCannotBeReusedWhenProfileOrVpnChanges() {
        fun profile(host: String) = Vless.parse(
            "vless://00000000-0000-4000-8000-000000000001@$host:443?security=tls&type=tcp",
        ).single()
        val selected = profile("one.example")
        val ticket = ConsentTicket(selected, 1)
        assertSame(selected, ticket.approved(true, false, selected, 1))
        assertNull(ticket.approved(true, true, selected, 1))
        assertNull(ticket.approved(false, false, selected, 1))
        assertNull(ticket.approved(true, false, profile("two.example"), 1))
        assertNull(ticket.approved(true, false, selected, 2))
        assertNull(ticket.approved(true, false, null, 2))
    }
}
